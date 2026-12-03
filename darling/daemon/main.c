/*
 * Copyright (C) 2026 Lubos Dolezel
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "mdnsd.h"

#include <errno.h>
#include <fcntl.h>
#include <launch.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

struct pollent
{
	int fd;
	short events;
	void (*cb)(int fd, short revents, void* arg);
	void* arg;
	int removed;
};

static struct pollent* pollents;
static size_t npollents, cappollents;

struct timer
{
	struct timer* next;
	struct timespec when;
	timer_fn fn;
	void* arg;
};

static struct timer* timers;
static volatile sig_atomic_t terminate;

void log_msg(const char* fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsyslog(LOG_NOTICE, fmt, ap);
	va_end(ap);
}

char* xstrdup(const char* s)
{
	char* r = strdup(s != NULL ? s : "");
	if (r == NULL)
		abort();
	return r;
}

void* xcalloc(size_t n, size_t sz)
{
	void* r = calloc(n != 0 ? n : 1, sz != 0 ? sz : 1);
	if (r == NULL)
		abort();
	return r;
}

int poll_add_fd(int fd, short events, void (*cb)(int, short, void*), void* arg)
{
	if (npollents == cappollents)
	{
		size_t ncap = cappollents != 0 ? cappollents * 2 : 32;
		struct pollent* n = realloc(pollents, ncap * sizeof(*n));
		if (n == NULL)
			return -1;
		pollents = n;
		cappollents = ncap;
	}
	pollents[npollents].fd = fd;
	pollents[npollents].events = events;
	pollents[npollents].cb = cb;
	pollents[npollents].arg = arg;
	pollents[npollents].removed = 0;
	npollents++;
	return 0;
}

void poll_remove_fd(int fd)
{
	for (size_t i = 0; i < npollents; i++)
	{
		if (pollents[i].fd == fd && !pollents[i].removed)
		{
			/* the loop may be iterating over the table: compact it between rounds */
			pollents[i].removed = 1;
			pollents[i].fd = -1;
			return;
		}
	}
}

void poll_set_events(int fd, short events)
{
	for (size_t i = 0; i < npollents; i++)
	{
		if (pollents[i].fd == fd && !pollents[i].removed)
		{
			pollents[i].events = events;
			return;
		}
	}
}

static void now(struct timespec* ts)
{
	clock_gettime(CLOCK_MONOTONIC, ts);
}

void* timer_add(unsigned ms, timer_fn fn, void* arg)
{
	struct timer* t = xcalloc(1, sizeof(*t));
	now(&t->when);
	t->when.tv_sec += ms / 1000;
	t->when.tv_nsec += (long) (ms % 1000) * 1000000L;
	if (t->when.tv_nsec >= 1000000000L)
	{
		t->when.tv_sec++;
		t->when.tv_nsec -= 1000000000L;
	}
	t->fn = fn;
	t->arg = arg;
	t->next = timers;
	timers = t;
	return t;
}

void timer_cancel(void* timer)
{
	struct timer** p = &timers;
	while (*p != NULL)
	{
		if (*p == timer)
		{
			struct timer* t = *p;
			*p = t->next;
			free(t);
			return;
		}
		p = &(*p)->next;
	}
}

static int timer_due(const struct timespec* a, const struct timespec* b)
{
	return a->tv_sec < b->tv_sec || (a->tv_sec == b->tv_sec && a->tv_nsec <= b->tv_nsec);
}

static int next_timeout_ms(void)
{
	struct timespec n;
	long best = -1;

	now(&n);
	for (struct timer* t = timers; t != NULL; t = t->next)
	{
		long ms = (t->when.tv_sec - n.tv_sec) * 1000L + (t->when.tv_nsec - n.tv_nsec) / 1000000L;
		if (ms < 0)
			ms = 0;
		if (best < 0 || ms < best)
			best = ms;
	}
	if (best > 60000 || best < 0)
		return best < 0 ? -1 : 60000;
	return (int) best;
}

static void run_timers(void)
{
	struct timespec n;

	now(&n);
	for (;;)
	{
		struct timer* due = NULL;
		for (struct timer* t = timers; t != NULL; t = t->next)
		{
			if (timer_due(&t->when, &n))
			{
				due = t;
				break;
			}
		}
		if (due == NULL)
			return;
		timer_fn fn = due->fn;
		void* arg = due->arg;
		timer_cancel(due);
		fn(arg);
	}
}

static void on_signal(int sig)
{
	(void) sig;
	terminate = 1;
}

static void listener_event(int fd, short revents, void* arg)
{
	(void) arg;
	if (revents & POLLIN)
		ipc_accept(fd);
}

/*
 * launchd hands over the socket named "Listeners" in the job's Sockets dictionary. The job is
 * started when the first client connects, as on macOS.
 */
static int launchd_checkin(void)
{
	launch_data_t req = launch_data_new_string(LAUNCH_KEY_CHECKIN);
	launch_data_t resp = launch_msg(req);
	int fd = -1;

	launch_data_free(req);
	if (resp == NULL)
		return -1;
	if (launch_data_get_type(resp) == LAUNCH_DATA_DICTIONARY)
	{
		launch_data_t sockets = launch_data_dict_lookup(resp, LAUNCH_JOBKEY_SOCKETS);
		launch_data_t listeners = sockets != NULL ? launch_data_dict_lookup(sockets, "Listeners") : NULL;
		if (listeners != NULL && launch_data_get_type(listeners) == LAUNCH_DATA_ARRAY && launch_data_array_get_count(listeners) > 0)
		{
			launch_data_t one = launch_data_array_get_index(listeners, 0);
			if (one != NULL)
				fd = launch_data_get_fd(one);
		}
	}
	/* resp is kept alive: freeing it would close the descriptor in some launchd versions */
	return fd;
}

static int own_socket(const char* path)
{
	struct sockaddr_un sa;
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);

	if (fd < 0)
		return -1;
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	if (strlen(path) >= sizeof(sa.sun_path))
	{
		close(fd);
		return -1;
	}
	strcpy(sa.sun_path, path);
	unlink(path);
	mode_t old = umask(0);
	int rc = bind(fd, (struct sockaddr*) &sa, sizeof(sa));
	umask(old);
	if (rc < 0 || listen(fd, 100) < 0)
	{
		close(fd);
		return -1;
	}
	return fd;
}

int main(int argc, char** argv)
{
	const char* path = NULL;
	int listen_fd = -1;
	int standalone = 0;

	openlog("mDNSResponder", LOG_PID, LOG_DAEMON);
	for (int i = 1; i < argc; i++)
	{
		if (strcmp(argv[i], "-s") == 0 && i + 1 < argc)
		{
			path = argv[++i];
			standalone = 1;
		}
	}

	signal(SIGPIPE, SIG_IGN);
	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);

	if (!standalone)
		listen_fd = launchd_checkin();
	if (listen_fd < 0)
	{
		/* started by hand, or by a launchd that has no socket for this job */
		listen_fd = own_socket(path != NULL ? path : MDNS_UDS_SERVERPATH);
		if (listen_fd < 0)
		{
			log_msg("cannot listen on %s: %s", path != NULL ? path : MDNS_UDS_SERVERPATH, strerror(errno));
			return 1;
		}
		if (path == NULL)
			chmod(MDNS_UDS_SERVERPATH, 0666);
	}
	fcntl(listen_fd, F_SETFD, FD_CLOEXEC);
	fcntl(listen_fd, F_SETFL, fcntl(listen_fd, F_GETFL) | O_NONBLOCK);
	poll_add_fd(listen_fd, POLLIN, listener_event, NULL);

	unicast_init();
	avahi_init();

	while (!terminate)
	{
		struct pollfd* pfds;
		size_t n;

		/* drop the entries removed during the last round */
		size_t out = 0;
		for (size_t i = 0; i < npollents; i++)
		{
			if (!pollents[i].removed)
				pollents[out++] = pollents[i];
		}
		npollents = out;

		pfds = xcalloc(npollents, sizeof(*pfds));
		n = npollents;
		for (size_t i = 0; i < n; i++)
		{
			pfds[i].fd = pollents[i].fd;
			pfds[i].events = pollents[i].events;
		}

		/* work that Avahi's library queued before it waits for the socket */
		int timeout = next_timeout_ms();
		int rc = poll(pfds, (nfds_t) n, timeout);
		if (rc > 0)
		{
			for (size_t i = 0; i < n; i++)
			{
				if (pfds[i].revents != 0 && !pollents[i].removed)
					pollents[i].cb(pollents[i].fd, pfds[i].revents, pollents[i].arg);
			}
		}
		free(pfds);
		run_timers();
		ipc_reap();
	}

	conn_free_all();
	return 0;
}
