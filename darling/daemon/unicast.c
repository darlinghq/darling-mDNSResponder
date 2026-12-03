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

/*
 * Names that are not multicast DNS names are looked up through the system's resolver, as on
 * macOS, where such queries go to the DNS servers of the network configuration. The lookups
 * block, so each one runs on a worker thread and hands its answers to the event loop through a
 * pipe.
 *
 * DNSServiceGetAddrInfo goes through getaddrinfo(), DNSServiceQueryRecord through the resolver
 * library's res_query(), whose answer packet is parsed here.
 */

#include "mdnsd.h"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define UNICAST_TTL 60
#define LOOPBACK_TTL 1

struct result
{
	uint8_t* rd;
	size_t len;
	uint16_t type;
	uint32_t ttl;
	uint32_t ifindex;
};

struct ujob
{
	struct ujob* next;
	struct req* req; /* NULL once the request is gone; touched by the event loop only */
	int kind;
	char* name;
	uint32_t protocol;
	uint16_t rrtype, rrclass;
	struct result* res;
	size_t nres;
};

static int wake_pipe[2] = { -1, -1 };
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t res_lock = PTHREAD_MUTEX_INITIALIZER;
static struct ujob* done_list;

typedef int (*res_query_fn)(const char*, int, int, unsigned char*, int);
static res_query_fn res_query_ptr;

static void wake_event(int fd, short revents, void* arg)
{
	(void) fd;
	(void) revents;
	(void) arg;
	unicast_ready();
}

int unicast_init(void)
{
	void* lib;

	if (pipe(wake_pipe) != 0)
		return -1;
	for (int i = 0; i < 2; i++)
	{
		fcntl(wake_pipe[i], F_SETFD, FD_CLOEXEC);
		fcntl(wake_pipe[i], F_SETFL, fcntl(wake_pipe[i], F_GETFL) | O_NONBLOCK);
	}
	poll_add_fd(wake_pipe[0], POLLIN, wake_event, NULL);

	lib = dlopen("/usr/lib/libresolv.9.dylib", RTLD_NOW | RTLD_LOCAL);
	if (lib != NULL)
	{
		res_query_ptr = (res_query_fn) dlsym(lib, "res_9_query");
		if (res_query_ptr == NULL)
			res_query_ptr = (res_query_fn) dlsym(lib, "res_query");
	}
	return 0;
}

static void job_free(struct ujob* j)
{
	for (size_t i = 0; i < j->nres; i++)
		free(j->res[i].rd);
	free(j->res);
	free(j->name);
	free(j);
}

static void add_result(struct ujob* j, uint16_t type, const void* rd, size_t len, uint32_t ttl, uint32_t ifindex)
{
	struct result* n = realloc(j->res, (j->nres + 1) * sizeof(*n));
	if (n == NULL)
		return;
	j->res = n;
	n[j->nres].rd = malloc(len != 0 ? len : 1);
	if (n[j->nres].rd == NULL)
		return;
	memcpy(n[j->nres].rd, rd, len);
	n[j->nres].len = len;
	n[j->nres].type = type;
	n[j->nres].ttl = ttl;
	n[j->nres].ifindex = ifindex;
	j->nres++;
}

/* ---- worker side ---- */

static void work_addrinfo(struct ujob* j)
{
	struct addrinfo hints, *res = NULL, *ai;
	int want4 = j->protocol == 0 || (j->protocol & kDNSServiceProtocol_IPv4);
	int want6 = j->protocol == 0 || (j->protocol & kDNSServiceProtocol_IPv6);

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = (want4 && want6) ? AF_UNSPEC : (want4 ? AF_INET : AF_INET6);
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(j->name, NULL, &hints, &res) != 0 || res == NULL)
		return;
	/* the IPv6 addresses come first, as macOS delivers them */
	for (int pass = 0; pass < 2; pass++)
	{
		for (ai = res; ai != NULL; ai = ai->ai_next)
		{
			if (pass == 0 && ai->ai_family == AF_INET6 && want6)
			{
				struct in6_addr* a = &((struct sockaddr_in6*) ai->ai_addr)->sin6_addr;
				int loop = IN6_IS_ADDR_LOOPBACK(a);
				add_result(j, kDNSServiceType_AAAA, a, 16, loop ? LOOPBACK_TTL : UNICAST_TTL, loop ? IF_LOCAL : IF_ANY);
			}
			else if (pass == 1 && ai->ai_family == AF_INET && want4)
			{
				struct in_addr* a = &((struct sockaddr_in*) ai->ai_addr)->sin_addr;
				int loop = (ntohl(a->s_addr) >> 24) == 127;
				add_result(j, kDNSServiceType_A, a, 4, loop ? LOOPBACK_TTL : UNICAST_TTL, loop ? IF_LOCAL : IF_ANY);
			}
		}
	}
	freeaddrinfo(res);
}

/* skips a (possibly compressed) name; returns the position after it or -1 */
static int skip_name(const uint8_t* pkt, size_t len, size_t pos)
{
	while (pos < len)
	{
		uint8_t l = pkt[pos];
		if (l == 0)
			return (int) pos + 1;
		if ((l & 0xC0) == 0xC0)
			return pos + 2 <= len ? (int) pos + 2 : -1;
		if ((l & 0xC0) != 0 || pos + 1 + l > len)
			return -1;
		pos += 1 + l;
	}
	return -1;
}

/* appends the name at pos, uncompressed, to out; returns the position after the name in pkt or -1 */
static int expand_name(const uint8_t* pkt, size_t len, size_t pos, uint8_t* out, size_t* outlen, size_t outcap)
{
	int after = -1;
	int jumps = 0;

	while (pos < len)
	{
		uint8_t l = pkt[pos];
		if ((l & 0xC0) == 0xC0)
		{
			if (pos + 2 > len || ++jumps > 16)
				return -1;
			if (after < 0)
				after = (int) pos + 2;
			pos = ((size_t) (l & 0x3F) << 8) | pkt[pos + 1];
			continue;
		}
		if ((l & 0xC0) != 0 || pos + 1 + l > len || *outlen + 1 + l > outcap)
			return -1;
		out[(*outlen)++] = l;
		if (l == 0)
			return after >= 0 ? after : (int) pos + 1;
		memcpy(out + *outlen, pkt + pos + 1, l);
		*outlen += l;
		pos += 1 + l;
	}
	return -1;
}

/* the rdata of a record with the names in it uncompressed */
static int expand_rdata(const uint8_t* pkt, size_t len, size_t pos, size_t rdlen, uint16_t type, uint8_t* out, size_t* outlen)
{
	size_t cap = 4096;
	size_t end = pos + rdlen;
	*outlen = 0;
	switch (type)
	{
		case 2:  /* NS */
		case 5:  /* CNAME */
		case 12: /* PTR */
		case 39: /* DNAME */
			return expand_name(pkt, len, pos, out, outlen, cap) >= 0 ? 0 : -1;
		case 15: /* MX */
			if (rdlen < 3)
				return -1;
			memcpy(out, pkt + pos, 2);
			*outlen = 2;
			return expand_name(pkt, len, pos + 2, out, outlen, cap) >= 0 ? 0 : -1;
		case 33: /* SRV */
			if (rdlen < 7)
				return -1;
			memcpy(out, pkt + pos, 6);
			*outlen = 6;
			return expand_name(pkt, len, pos + 6, out, outlen, cap) >= 0 ? 0 : -1;
		case 6: /* SOA */
		{
			int p = expand_name(pkt, len, pos, out, outlen, cap);
			if (p < 0)
				return -1;
			p = expand_name(pkt, len, (size_t) p, out, outlen, cap);
			if (p < 0 || (size_t) p + 20 > end || *outlen + 20 > cap)
				return -1;
			memcpy(out + *outlen, pkt + p, 20);
			*outlen += 20;
			return 0;
		}
		default:
			if (rdlen > cap)
				return -1;
			memcpy(out, pkt + pos, rdlen);
			*outlen = rdlen;
			return 0;
	}
}

static void work_query(struct ujob* j)
{
	uint8_t pkt[4096];
	int n;

	if (res_query_ptr == NULL)
	{
		/* no resolver library: addresses can still be had */
		if (j->rrtype == kDNSServiceType_A || j->rrtype == kDNSServiceType_AAAA)
		{
			j->protocol = j->rrtype == kDNSServiceType_A ? kDNSServiceProtocol_IPv4 : kDNSServiceProtocol_IPv6;
			work_addrinfo(j);
		}
		return;
	}
	pthread_mutex_lock(&res_lock);
	n = res_query_ptr(j->name, j->rrclass != 0 ? j->rrclass : kDNSServiceClass_IN, j->rrtype, pkt, sizeof(pkt));
	pthread_mutex_unlock(&res_lock);
	if (n < 12 || (size_t) n > sizeof(pkt))
		return;

	size_t len = (size_t) n;
	unsigned qd = (pkt[4] << 8) | pkt[5];
	unsigned an = (pkt[6] << 8) | pkt[7];
	size_t pos = 12;

	for (unsigned i = 0; i < qd; i++)
	{
		int p = skip_name(pkt, len, pos);
		if (p < 0 || (size_t) p + 4 > len)
			return;
		pos = (size_t) p + 4;
	}
	for (unsigned i = 0; i < an; i++)
	{
		int p = skip_name(pkt, len, pos);
		if (p < 0 || (size_t) p + 10 > len)
			return;
		uint16_t type = (pkt[p] << 8) | pkt[p + 1];
		uint16_t cls = (pkt[p + 2] << 8) | pkt[p + 3];
		uint32_t ttl = ((uint32_t) pkt[p + 4] << 24) | (pkt[p + 5] << 16) | (pkt[p + 6] << 8) | pkt[p + 7];
		size_t rdlen = (pkt[p + 8] << 8) | pkt[p + 9];
		size_t rdpos = (size_t) p + 10;
		if (rdpos + rdlen > len)
			return;
		pos = rdpos + rdlen;
		if (type != j->rrtype || (j->rrclass != 0 && cls != j->rrclass))
			continue;
		uint8_t out[4096];
		size_t outlen;
		if (expand_rdata(pkt, len, rdpos, rdlen, type, out, &outlen) == 0)
			add_result(j, type, out, outlen, ttl, IF_ANY);
	}
}

static void* worker(void* arg)
{
	struct ujob* j = arg;

	if (j->kind == RK_ADDRINFO)
		work_addrinfo(j);
	else
		work_query(j);

	pthread_mutex_lock(&lock);
	j->next = done_list;
	done_list = j;
	pthread_mutex_unlock(&lock);
	char b = 1;
	ssize_t w = write(wake_pipe[1], &b, 1);
	(void) w;
	return NULL;
}

/* ---- event loop side ---- */

static void start_job(struct req* r, int kind)
{
	struct ujob* j = xcalloc(1, sizeof(*j));
	pthread_t th;
	pthread_attr_t attr;

	j->req = r;
	j->kind = kind;
	j->name = xstrdup(r->name);
	j->protocol = r->protocol;
	j->rrtype = r->rrtype;
	j->rrclass = r->rrclass;
	r->job = j;

	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	if (pthread_create(&th, &attr, worker, j) != 0)
	{
		r->job = NULL;
		job_free(j);
	}
	pthread_attr_destroy(&attr);
}

void unicast_start_addrinfo(struct req* r)
{
	start_job(r, RK_ADDRINFO);
}

void unicast_start_query(struct req* r)
{
	start_job(r, RK_QUERY);
}

void unicast_stop(struct req* r)
{
	if (r->job != NULL)
	{
		((struct ujob*) r->job)->req = NULL;
		r->job = NULL;
	}
}

static void deliver(struct ujob* j)
{
	struct req* r = j->req;

	if (r == NULL || r->dead)
		return;
	r->job = NULL;
	for (size_t i = 0; i < j->nres; i++)
	{
		struct result* x = &j->res[i];
		req_reply_record(r, j->kind == RK_ADDRINFO ? addrinfo_reply_op : query_reply_op, kDNSServiceFlagsAdd, x->ifindex, 0, j->name,
		                 x->type, kDNSServiceClass_IN, x->rd, x->len, x->ttl);
	}
}

void unicast_ready(void)
{
	char drain[64];
	struct ujob* list;

	while (read(wake_pipe[0], drain, sizeof(drain)) > 0)
		;
	pthread_mutex_lock(&lock);
	list = done_list;
	done_list = NULL;
	pthread_mutex_unlock(&lock);
	while (list != NULL)
	{
		struct ujob* j = list;
		list = j->next;
		deliver(j);
		job_free(j);
	}
}
