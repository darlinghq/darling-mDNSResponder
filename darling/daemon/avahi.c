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
 * The Avahi side of the daemon. The host's Avahi (avahi-daemon) is reached over the system D-Bus
 * with the host's libdbus-1 through Darling's wrapper (src/libdarlingdbus). The objects are the
 * ones of the org.freedesktop.Avahi D-Bus API: a browser, a resolver or a record browser per
 * request, and one entry group per published thing.
 *
 * Calls that create an object wait for the reply (a few milliseconds when Avahi is running); the
 * signals of the objects are read from the bus connection in the event loop.
 */

#include "mdnsd.h"
#include "darling_dbus.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define AVAHI_NAME "org.freedesktop.Avahi"
#define AVAHI_SERVER_IFACE "org.freedesktop.Avahi.Server"
#define AVAHI_GROUP_IFACE "org.freedesktop.Avahi.EntryGroup"
#define CALL_TIMEOUT_MS 3000
#define DEFAULT_SYSTEM_BUS "unix:path=/run/dbus/system_bus_socket"

/* AvahiLookupFlags, AvahiPublishFlags */
#define LOOKUP_USE_MULTICAST 2
#define LOOKUP_NO_ADDRESS 8
#define PUBLISH_UNIQUE 1
#define PUBLISH_NO_PROBE 2
#define PUBLISH_ALLOW_MULTIPLE 8

/* AvahiEntryGroupState */
#define GROUP_REGISTERING 1
#define GROUP_ESTABLISHED 2
#define GROUP_COLLISION 3
#define GROUP_FAILURE 4

#define AVAHI_IF_UNSPEC (-1)
#define AVAHI_PROTO_UNSPEC (-1)

#define RECORD_TTL 120

/*
 * The weak symbol comes from the wrapper library of libdbus-1: a host without libdbus-1 still
 * loads it, but calling into it aborts. Without the library there is no host bus.
 */
extern int darling_dbus_available(void) __attribute__((weak_import));

static const struct darling_dbus* D;
static int last_error_collision; /* the last failed call was refused because the name is taken */
static DBusConnection* bus;
static int up;           /* Avahi has an owner on the bus */
static time_t last_try;
static void* drain_timer;

enum
{
	AO_BROWSER = 1,
	AO_RESOLVER,
	AO_DOMAINS,
	AO_RECORDS,
	AO_GROUP,
};

struct aobj
{
	struct aobj* next;
	char* path;
	int role;
	struct req* req;
	struct entity* ent;
};

static struct aobj* objs;

/* what avahi.c keeps for a request */
struct qseen
{
	uint32_t ifindex;
	uint8_t* rd;
	size_t n;
	int refs;
	uint16_t type;
};

struct astate
{
	char* paths[2];
	size_t npaths;
	void* retry;
	struct qseen* qs;
	size_t nqs;
	char** doms;
	size_t ndoms;
};

struct egstate
{
	char* path;
};

/* ---- D-Bus helpers ---- */

struct arg
{
	char t; /* i u s q, y = ay, T = aay of TXT strings */
	int32_t i;
	uint32_t u;
	const char* s;
	uint16_t q;
	const uint8_t* p;
	size_t n;
};

#define AI(v) { .t = 'i', .i = (v) }
#define AU(v) { .t = 'u', .u = (v) }
#define AS(v) { .t = 's', .s = (v) }
#define AQ(v) { .t = 'q', .q = (v) }
#define AY(ptr, len) { .t = 'y', .p = (ptr), .n = (len) }
#define AT(ptr, len) { .t = 'T', .p = (ptr), .n = (len) }

static int append_args(DBusMessage* m, const struct arg* a, int na)
{
	DBusMessageIter it;
	D->message_iter_init_append(m, &it);
	for (int k = 0; k < na; k++)
	{
		switch (a[k].t)
		{
			case 'i':
				if (!D->message_iter_append_basic(&it, DBUS_TYPE_INT32, &a[k].i))
					return -1;
				break;
			case 'u':
				if (!D->message_iter_append_basic(&it, DBUS_TYPE_UINT32, &a[k].u))
					return -1;
				break;
			case 'q':
				if (!D->message_iter_append_basic(&it, DBUS_TYPE_UINT16, &a[k].q))
					return -1;
				break;
			case 's':
				/* libdbus aborts the process on a string that is not UTF-8 */
				if (!utf8_valid(a[k].s) || !D->message_iter_append_basic(&it, DBUS_TYPE_STRING, &a[k].s))
					return -1;
				break;
			case 'y':
			{
				DBusMessageIter sub;
				if (!D->message_iter_open_container(&it, DBUS_TYPE_ARRAY, "y", &sub))
					return -1;
				for (size_t b = 0; b < a[k].n; b++)
				{
					if (!D->message_iter_append_basic(&sub, DBUS_TYPE_BYTE, &a[k].p[b]))
						return -1;
				}
				if (!D->message_iter_close_container(&it, &sub))
					return -1;
				break;
			}
			case 'T':
			{
				DBusMessageIter outer;
				size_t pos = 0;
				const uint8_t* str;
				size_t sl;
				if (!D->message_iter_open_container(&it, DBUS_TYPE_ARRAY, "ay", &outer))
					return -1;
				/* a TXT record that is one empty string stands for "no strings" */
				if (!(a[k].n == 1 && a[k].p[0] == 0))
				{
					while (txt_wire_next(a[k].p, a[k].n, &pos, &str, &sl))
					{
						DBusMessageIter inner;
						if (!D->message_iter_open_container(&outer, DBUS_TYPE_ARRAY, "y", &inner))
							return -1;
						for (size_t b = 0; b < sl; b++)
						{
							if (!D->message_iter_append_basic(&inner, DBUS_TYPE_BYTE, &str[b]))
								return -1;
						}
						if (!D->message_iter_close_container(&outer, &inner))
							return -1;
					}
				}
				if (!D->message_iter_close_container(&it, &outer))
					return -1;
				break;
			}
			default:
				return -1;
		}
	}
	return 0;
}

static void schedule_drain(void);

/* a call, waiting for the answer; NULL if it failed, in which case *errname says why */
static DBusMessage* acall_to(const char* dest, const char* path, const char* iface, const char* method, const struct arg* a, int na,
                             int timeout_ms)
{
	DBusError err;
	DBusMessage* m;
	DBusMessage* reply;

	if (bus == NULL)
		return NULL;
	m = D->message_new_method_call(dest, path, iface, method);
	if (m == NULL)
		return NULL;
	if (append_args(m, a, na) != 0)
	{
		D->message_unref(m);
		return NULL;
	}
	D->error_init(&err);
	reply = D->connection_send_with_reply_and_block(bus, m, timeout_ms, &err);
	D->message_unref(m);
	last_error_collision = reply == NULL && err.name != NULL && strstr(err.name, "Collision") != NULL;
	D->error_free(&err);
	/* signals that arrived while waiting are in the queue and are not noticed by poll() */
	schedule_drain();
	return reply;
}

static DBusMessage* acall(const char* path, const char* iface, const char* method, const struct arg* a, int na)
{
	return acall_to(AVAHI_NAME, path, iface, method, a, na, CALL_TIMEOUT_MS);
}

/* a call that nobody waits for */
static void asend(const char* path, const char* iface, const char* method)
{
	DBusMessage* m;
	if (bus == NULL)
		return;
	m = D->message_new_method_call(AVAHI_NAME, path, iface, method);
	if (m == NULL)
		return;
	D->connection_send(bus, m, NULL);
	D->message_unref(m);
	D->connection_flush(bus);
}

struct rd
{
	DBusMessageIter it;
	int ok;
};

static void rd_init(struct rd* r, DBusMessage* m)
{
	r->ok = D->message_iter_init(m, &r->it) ? 1 : 0;
}

static int rd_expect(struct rd* r, int type)
{
	if (!r->ok || D->message_iter_get_arg_type(&r->it) != type)
	{
		r->ok = 0;
		return 0;
	}
	return 1;
}

static int32_t rd_i(struct rd* r)
{
	int32_t v = 0;
	if (rd_expect(r, DBUS_TYPE_INT32))
	{
		D->message_iter_get_basic(&r->it, &v);
		D->message_iter_next(&r->it);
	}
	return v;
}

static uint32_t rd_u(struct rd* r)
{
	uint32_t v = 0;
	if (rd_expect(r, DBUS_TYPE_UINT32))
	{
		D->message_iter_get_basic(&r->it, &v);
		D->message_iter_next(&r->it);
	}
	return v;
}

static uint16_t rd_q(struct rd* r)
{
	uint16_t v = 0;
	if (rd_expect(r, DBUS_TYPE_UINT16))
	{
		D->message_iter_get_basic(&r->it, &v);
		D->message_iter_next(&r->it);
	}
	return v;
}

static int rd_is_text(struct rd* r)
{
	if (!r->ok)
		return 0;
	int t = D->message_iter_get_arg_type(&r->it);
	if (t != DBUS_TYPE_STRING && t != DBUS_TYPE_OBJECT_PATH)
	{
		r->ok = 0;
		return 0;
	}
	return 1;
}

/* a string or an object path */
static const char* rd_s(struct rd* r)
{
	const char* v = "";
	if (rd_is_text(r))
	{
		D->message_iter_get_basic(&r->it, &v);
		D->message_iter_next(&r->it);
	}
	return v;
}

/* ay as a malloc'd buffer */
static uint8_t* rd_ay(struct rd* r, size_t* n)
{
	uint8_t* out = NULL;
	size_t cnt = 0;
	*n = 0;
	if (!rd_expect(r, DBUS_TYPE_ARRAY))
		return xcalloc(1, 1);
	DBusMessageIter sub;
	D->message_iter_recurse(&r->it, &sub);
	while (D->message_iter_get_arg_type(&sub) == DBUS_TYPE_BYTE)
	{
		uint8_t b;
		D->message_iter_get_basic(&sub, &b);
		out = realloc(out, cnt + 1);
		if (out == NULL)
			abort();
		out[cnt++] = b;
		D->message_iter_next(&sub);
	}
	D->message_iter_next(&r->it);
	*n = cnt;
	return out != NULL ? out : xcalloc(1, 1);
}

/* aay as TXT rdata (a TXT record always has at least one string) */
static uint8_t* rd_txt(struct rd* r, size_t* n)
{
	uint8_t* out = NULL;
	size_t cnt = 0;
	*n = 0;
	if (!rd_expect(r, DBUS_TYPE_ARRAY))
	{
		uint8_t* z = xcalloc(1, 1);
		*n = 1;
		return z;
	}
	DBusMessageIter outer;
	D->message_iter_recurse(&r->it, &outer);
	while (D->message_iter_get_arg_type(&outer) == DBUS_TYPE_ARRAY)
	{
		DBusMessageIter inner;
		size_t start = cnt;
		D->message_iter_recurse(&outer, &inner);
		out = realloc(out, cnt + 1);
		if (out == NULL)
			abort();
		out[cnt++] = 0;
		while (D->message_iter_get_arg_type(&inner) == DBUS_TYPE_BYTE)
		{
			uint8_t b;
			D->message_iter_get_basic(&inner, &b);
			out = realloc(out, cnt + 1);
			if (out == NULL)
				abort();
			out[cnt++] = b;
			D->message_iter_next(&inner);
		}
		/* a string of a TXT record is at most 255 octets */
		size_t sl = cnt - start - 1;
		if (sl > 255)
		{
			cnt = start + 256;
			sl = 255;
		}
		out[start] = (uint8_t) sl;
		D->message_iter_next(&outer);
	}
	D->message_iter_next(&r->it);
	if (cnt == 0)
	{
		out = xcalloc(1, 1);
		cnt = 1;
	}
	*n = cnt;
	return out;
}

/* ---- object registry ---- */

static void aobj_add(const char* path, int role, struct req* r, struct entity* e)
{
	struct aobj* o = xcalloc(1, sizeof(*o));
	o->path = xstrdup(path);
	o->role = role;
	o->req = r;
	o->ent = e;
	o->next = objs;
	objs = o;
}

static struct aobj* aobj_find(const char* path)
{
	for (struct aobj* o = objs; o != NULL; o = o->next)
	{
		if (strcmp(o->path, path) == 0)
			return o;
	}
	return NULL;
}

static void aobj_remove(struct aobj* o)
{
	for (struct aobj** p = &objs; *p != NULL; p = &(*p)->next)
	{
		if (*p == o)
		{
			*p = o->next;
			break;
		}
	}
	free(o->path);
	free(o);
}

static const char* role_iface(int role)
{
	switch (role)
	{
		case AO_BROWSER:
			return "org.freedesktop.Avahi.ServiceBrowser";
		case AO_RESOLVER:
			return "org.freedesktop.Avahi.ServiceResolver";
		case AO_DOMAINS:
			return "org.freedesktop.Avahi.DomainBrowser";
		case AO_RECORDS:
			return "org.freedesktop.Avahi.RecordBrowser";
		default:
			return AVAHI_GROUP_IFACE;
	}
}

/* forget an object; tell Avahi to free it if free_remote */
static void aobj_drop(const char* path, int free_remote)
{
	struct aobj* o = aobj_find(path);
	if (o == NULL)
		return;
	if (free_remote && up)
		asend(o->path, role_iface(o->role), "Free");
	aobj_remove(o);
}

/* ---- connection ---- */

int avahi_is_up(void)
{
	return up;
}

static int address_allowed(const char* address)
{
	if (strncmp(address, "unix:path=", 10) != 0 && strncmp(address, "unix:abstract=", 14) != 0)
		return 0;
	for (const unsigned char* c = (const unsigned char*) address; *c != '\0'; c++)
	{
		if (*c <= ' ' || *c >= 0x7f || *c == ';')
			return 0;
	}
	return strstr(address, "unixexec") == NULL;
}

static void bus_event(int fd, short revents, void* arg);
static void set_up(int is_up);

static void bus_close(void)
{
	if (bus == NULL)
		return;
	poll_remove_fd(avahi_bus_fd());
	D->connection_close(bus);
	D->connection_unref(bus);
	bus = NULL;
}

static int cached_bus_fd = -1;

int avahi_bus_fd(void)
{
	return cached_bus_fd;
}

static int bus_connect(void)
{
	DBusError err;
	const char* address = getenv("DBUS_SYSTEM_BUS_ADDRESS");
	int fd;

	if (bus != NULL)
		return 0;
	if (D == NULL)
		return -1;
	if (address == NULL || address[0] == '\0')
		address = DEFAULT_SYSTEM_BUS;
	else if (!address_allowed(address))
		return -1;

	D->error_init(&err);
	bus = D->connection_open_private(address, &err);
	if (bus != NULL && !D->bus_register(bus, &err))
	{
		D->connection_close(bus);
		D->connection_unref(bus);
		bus = NULL;
	}
	D->error_free(&err);
	if (bus == NULL)
		return -1;
	D->connection_set_exit_on_disconnect(bus, FALSE);
	if (!D->connection_get_unix_fd(bus, &fd))
	{
		bus_close();
		return -1;
	}
	cached_bus_fd = fd;
	poll_add_fd(fd, POLLIN, bus_event, NULL);

	D->error_init(&err);
	D->bus_add_match(bus,
	                 "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',"
	                 "member='NameOwnerChanged',arg0='" AVAHI_NAME "'",
	                 &err);
	D->error_free(&err);
	return 0;
}

/* whether Avahi is on the bus; with start set, the bus may start it (D-Bus activation) */
static int avahi_check(int start)
{
	DBusMessage* reply;

	if (bus == NULL)
		return 0;
	if (start)
	{
		reply = acall("/", AVAHI_SERVER_IFACE, "GetVersionString", NULL, 0);
		if (reply == NULL)
			return 0;
		D->message_unref(reply);
		return 1;
	}

	struct arg a[] = { AS(AVAHI_NAME) };
	int has = 0;
	reply = acall_to("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner", a, 1, 1000);
	if (reply != NULL)
	{
		struct rd rr;
		rd_init(&rr, reply);
		if (rd_expect(&rr, DBUS_TYPE_BOOLEAN))
		{
			dbus_bool_t b = 0;
			D->message_iter_get_basic(&rr.it, &b);
			has = b;
		}
		D->message_unref(reply);
	}
	return has;
}

int avahi_init(void)
{
	if (darling_dbus_available != NULL && !darling_dbus_available())
		return -1;
	D = darling_dbus_get(0);
	if (D == NULL)
		return -1;
	if (bus_connect() == 0 && avahi_check(0))
		set_up(1);
	return 0;
}

/* called before a request starts: Avahi is looked for (and started) if it is not known to be there */
static int avahi_ensure(void)
{
	time_t now = time(NULL);

	if (up)
		return 1;
	if (D == NULL)
		return 0;
	if (now - last_try < 2 && last_try != 0)
		return 0;
	last_try = now;
	if (bus == NULL && bus_connect() != 0)
		return 0;
	if (avahi_check(1))
		set_up(1);
	return up;
}

/* ---- request side ---- */

static struct astate* astate_of(struct req* r)
{
	if (r->avahi_state == NULL)
		r->avahi_state = xcalloc(1, sizeof(struct astate));
	return r->avahi_state;
}

static void state_add_path(struct req* r, const char* path)
{
	struct astate* s = astate_of(r);
	if (s->npaths < 2)
		s->paths[s->npaths++] = xstrdup(path);
}

static char* reply_path(DBusMessage* reply)
{
	struct rd r;
	char* out = NULL;
	if (reply == NULL)
		return NULL;
	rd_init(&r, reply);
	if (rd_is_text(&r))
		out = xstrdup(rd_s(&r));
	D->message_unref(reply);
	return out;
}

static int32_t avahi_if(uint32_t ifindex)
{
	return ifindex == IF_ANY ? AVAHI_IF_UNSPEC : (int32_t) ifindex;
}

/* an interface only Avahi's network side has no meaning for: nothing on the wire */
static int off_network(uint32_t ifindex)
{
	return ifindex == IF_LOCAL || ifindex == (uint32_t) -2 || ifindex == (uint32_t) -3;
}

static void start_resolver(struct req* r);

static void resolver_retry(void* arg)
{
	struct req* r = arg;
	r->timer = NULL;
	if (!r->dead && up)
		start_resolver(r);
}

static void start_resolver(struct req* r)
{
	char* domain = dns_without_trailing_dot(r->domain);
	struct arg a[] = { AI(avahi_if(r->ifindex)), AI(AVAHI_PROTO_UNSPEC), AS(r->name), AS(r->type), AS(domain),
		               AI(AVAHI_PROTO_UNSPEC), AU(LOOKUP_NO_ADDRESS | ((r->flags & kDNSServiceFlagsForceMulticast) ? LOOKUP_USE_MULTICAST : 0)) };
	char* path = reply_path(acall("/", AVAHI_SERVER_IFACE, "ServiceResolverNew", a, 7));
	free(domain);
	if (path == NULL)
		return;
	aobj_add(path, AO_RESOLVER, r, NULL);
	state_add_path(r, path);
	r->attached = 1;
	free(path);
}

static void start_browser(struct req* r)
{
	char* domain = dns_without_trailing_dot(r->domain);
	char* type;
	if (r->nsubtypes != 0)
	{
		size_t n = strlen(r->subtypes[0]) + strlen(r->type) + 8;
		type = xcalloc(1, n);
		snprintf(type, n, "%s._sub.%s", r->subtypes[0], r->type);
	}
	else
		type = xstrdup(r->type);
	struct arg a[] = { AI(avahi_if(r->ifindex)), AI(AVAHI_PROTO_UNSPEC), AS(type), AS(domain),
		               AU((r->flags & kDNSServiceFlagsForceMulticast) ? LOOKUP_USE_MULTICAST : 0) };
	char* path = reply_path(acall("/", AVAHI_SERVER_IFACE, "ServiceBrowserNew", a, 5));
	free(domain);
	free(type);
	if (path == NULL)
		return;
	aobj_add(path, AO_BROWSER, r, NULL);
	state_add_path(r, path);
	r->attached = 1;
	free(path);
}

static void start_domains(struct req* r)
{
	int btype = (r->flags & kDNSServiceFlagsBrowseDomains) ? 0 : 2;
	struct arg a[] = { AI(avahi_if(r->ifindex)), AI(AVAHI_PROTO_UNSPEC), AS("local"), AI(btype), AU(0) };
	char* path = reply_path(acall("/", AVAHI_SERVER_IFACE, "DomainBrowserNew", a, 5));
	if (path == NULL)
		return;
	aobj_add(path, AO_DOMAINS, r, NULL);
	state_add_path(r, path);
	r->attached = 1;
	free(path);
}

static void start_record_browser(struct req* r, const char* name, uint16_t type)
{
	char* n = dns_without_trailing_dot(name);
	struct arg a[] = { AI(avahi_if(r->ifindex)), AI(AVAHI_PROTO_UNSPEC), AS(n), AQ(r->rrclass != 0 ? r->rrclass : 1), AQ(type),
		               AU((r->flags & kDNSServiceFlagsForceMulticast) ? LOOKUP_USE_MULTICAST : 0) };
	char* path = reply_path(acall("/", AVAHI_SERVER_IFACE, "RecordBrowserNew", a, 6));
	free(n);
	if (path == NULL)
		return;
	aobj_add(path, AO_RECORDS, r, NULL);
	state_add_path(r, path);
	r->attached = 1;
	free(path);
}

void avahi_start_req(struct req* r)
{
	if (r->dead || r->attached || off_network(r->ifindex))
		return;
	if (r->kind != RK_BROWSE && r->kind != RK_RESOLVE && r->kind != RK_ENUM && r->kind != RK_QUERY && r->kind != RK_ADDRINFO)
		return;
	if (!avahi_ensure())
		return;
	switch (r->kind)
	{
		case RK_BROWSE:
			start_browser(r);
			break;
		case RK_RESOLVE:
			start_resolver(r);
			break;
		case RK_ENUM:
			start_domains(r);
			break;
		case RK_QUERY:
			start_record_browser(r, r->name, r->rrtype);
			break;
		case RK_ADDRINFO:
			if (r->protocol == 0 || (r->protocol & kDNSServiceProtocol_IPv6))
				start_record_browser(r, r->name, kDNSServiceType_AAAA);
			if (r->protocol == 0 || (r->protocol & kDNSServiceProtocol_IPv4))
				start_record_browser(r, r->name, kDNSServiceType_A);
			break;
		default:
			break;
	}
}

static void astate_free(struct req* r)
{
	struct astate* s = r->avahi_state;
	if (s == NULL)
		return;
	for (size_t i = 0; i < s->nqs; i++)
		free(s->qs[i].rd);
	free(s->qs);
	for (size_t i = 0; i < s->ndoms; i++)
		free(s->doms[i]);
	free(s->doms);
	for (size_t i = 0; i < s->npaths; i++)
		free(s->paths[i]);
	free(s);
	r->avahi_state = NULL;
}

/* stop the Avahi side of a request; the objects are freed on the Avahi side only if free_remote */
static void detach_req(struct req* r, int free_remote)
{
	struct astate* s = r->avahi_state;
	if (s != NULL)
	{
		for (size_t i = 0; i < s->npaths; i++)
			aobj_drop(s->paths[i], free_remote);
		s->npaths = 0;
		for (size_t i = 0; i < s->nqs; i++)
			free(s->qs[i].rd);
		free(s->qs);
		s->qs = NULL;
		s->nqs = 0;
	}
	r->attached = 0;
}

void avahi_stop_req(struct req* r)
{
	detach_req(r, 1);
	astate_free(r);
}

/* ---- replies from Avahi ---- */

static void qs_note(struct req* r, int add, uint32_t ifindex, const char* name, uint16_t type, uint16_t cls, const uint8_t* rd,
                    size_t n)
{
	struct astate* s = astate_of(r);
	struct qseen* q = NULL;
	for (size_t i = 0; i < s->nqs; i++)
	{
		if (s->qs[i].ifindex == ifindex && s->qs[i].type == type && s->qs[i].n == n && memcmp(s->qs[i].rd, rd, n) == 0)
		{
			q = &s->qs[i];
			break;
		}
	}
	if (q == NULL)
	{
		if (!add)
			return;
		s->qs = realloc(s->qs, (s->nqs + 1) * sizeof(*s->qs));
		if (s->qs == NULL)
			abort();
		q = &s->qs[s->nqs++];
		q->ifindex = ifindex;
		q->type = type;
		q->n = n;
		q->rd = xcalloc(1, n);
		memcpy(q->rd, rd, n);
		q->refs = 0;
	}
	int before = q->refs;
	q->refs += add ? 1 : -1;
	if (q->refs < 0)
		q->refs = 0;
	if (before == 0 && q->refs > 0)
		req_reply_record(r, r->kind == RK_ADDRINFO ? addrinfo_reply_op : query_reply_op, kDNSServiceFlagsAdd, ifindex, 0, name, type,
		                 cls, rd, n, RECORD_TTL);
	else if (before > 0 && q->refs == 0)
	{
		req_reply_record(r, r->kind == RK_ADDRINFO ? addrinfo_reply_op : query_reply_op, 0, ifindex, 0, name, type, cls, rd, n,
		                 RECORD_TTL);
		free(q->rd);
		*q = s->qs[--s->nqs];
	}
}

static void on_browser(struct aobj* o, DBusMessage* m, const char* member)
{
	struct rd r;
	int add = strcmp(member, "ItemNew") == 0;

	if (!add && strcmp(member, "ItemRemove") != 0)
		return;
	rd_init(&r, m);
	int32_t ifindex = rd_i(&r);
	(void) rd_i(&r); /* protocol */
	const char* name = rd_s(&r);
	const char* type = rd_s(&r);
	const char* domain = rd_s(&r);
	if (r.ok)
		browse_note(o->req, add, 0, (uint32_t) ifindex, name, type, domain);
}

static void on_resolver(struct aobj* o, DBusMessage* m, const char* member)
{
	struct req* req = o->req;
	struct rd r;

	if (strcmp(member, "Failure") == 0)
	{
		/* nothing answers for the service: macOS keeps asking, so does this */
		aobj_drop(o->path, 1);
		detach_req(req, 0);
		if (req->timer == NULL)
			req->timer = timer_add(5000, resolver_retry, req);
		return;
	}
	if (strcmp(member, "Found") != 0)
		return;
	rd_init(&r, m);
	int32_t ifindex = rd_i(&r);
	(void) rd_i(&r);
	const char* name = rd_s(&r);
	const char* type = rd_s(&r);
	const char* domain = rd_s(&r);
	const char* host = rd_s(&r);
	(void) rd_i(&r);
	(void) rd_s(&r); /* address */
	uint16_t port = rd_q(&r);
	size_t txtlen;
	uint8_t* txt = rd_txt(&r, &txtlen);
	if (r.ok)
	{
		char* full = join_dns_name(name, type, domain);
		resolve_note(req, (uint32_t) ifindex, full, host, port, txt, txtlen, domain);
		free(full);
	}
	free(txt);
}

static void on_domains(struct aobj* o, DBusMessage* m, const char* member)
{
	struct req* req = o->req;
	struct astate* s = astate_of(req);
	struct rd r;

	if (strcmp(member, "ItemNew") != 0)
		return;
	rd_init(&r, m);
	(void) rd_i(&r);
	(void) rd_i(&r);
	const char* domain = rd_s(&r);
	if (!r.ok || strcasecmp(domain, "local") == 0)
		return; /* "local." was reported when the request started */
	for (size_t i = 0; i < s->ndoms; i++)
	{
		if (strcasecmp(s->doms[i], domain) == 0)
			return;
	}
	s->doms = realloc(s->doms, (s->ndoms + 1) * sizeof(char*));
	if (s->doms == NULL)
		abort();
	s->doms[s->ndoms++] = xstrdup(domain);
	req_reply_enum(req, kDNSServiceFlagsAdd, 0, 0, domain);
}

static void on_records(struct aobj* o, DBusMessage* m, const char* member)
{
	struct rd r;
	int add = strcmp(member, "ItemNew") == 0;

	if (!add && strcmp(member, "ItemRemove") != 0)
		return;
	rd_init(&r, m);
	int32_t ifindex = rd_i(&r);
	(void) rd_i(&r);
	const char* name = rd_s(&r);
	uint16_t cls = rd_q(&r);
	uint16_t type = rd_q(&r);
	size_t n;
	uint8_t* rd = rd_ay(&r, &n);
	if (r.ok)
		qs_note(o->req, add, (uint32_t) ifindex, name, type, cls, rd, n);
	free(rd);
}

/* ---- publishing ---- */

static void group_new(struct entity* e);
static int service_publish(struct entity* e);

static const char* instance_of(const struct req* r)
{
	return r->actual_name != NULL ? r->actual_name : r->name;
}

static void local_established(struct entity* e)
{
	int first = !e->established;

	e->established = 1;
	if (e->is_service)
	{
		struct req* r = e->req;
		r->established = 1;
		if (r->reply_pending)
		{
			r->reply_pending = 0;
			req_reply_register(r, 0);
		}
		local_changed();
	}
	else if (e->req == NULL && first)
		entity_reply_record(e, 0);
}

static char* next_name(const char* name)
{
	/* "name" becomes "name (2)", "name (2)" becomes "name (3)" */
	size_t n = strlen(name);
	char* out = xcalloc(1, n + 16);
	const char* open = strrchr(name, '(');
	if (n > 4 && name[n - 1] == ')' && open != NULL && open > name && open[-1] == ' ')
	{
		char* end;
		long v = strtol(open + 1, &end, 10);
		if (end == name + n - 1 && v >= 2)
		{
			snprintf(out, n + 16, "%.*s(%ld)", (int) (open - name), name, v + 1);
			return out;
		}
	}
	snprintf(out, n + 16, "%s (2)", name);
	return out;
}

static void entity_failed(struct entity* e, int32_t err)
{
	if (e->is_service)
	{
		struct req* r = e->req;
		if (r->reply_pending)
			r->reply_pending = 0;
		/* a failed registration keeps its place until the client lets go of it */
		req_reply_register(r, err);
	}
	else if (e->req == NULL)
		entity_reply_record(e, err);
}

static void group_unpublish_remote(struct entity* e)
{
	struct egstate* g = e->avahi_state;
	if (g == NULL)
		return;
	aobj_drop(g->path, 1);
	free(g->path);
	free(g);
	e->avahi_state = NULL;
}

void avahi_unpublish_entity(struct entity* e)
{
	group_unpublish_remote(e);
	if (e->is_service && e->req != NULL)
	{
		/* when the registration is going away it no longer answers browses */
	}
}

static int publish_flags(const struct entity* e)
{
	int f = 0;
	if (e->flags & kDNSServiceFlagsUnique)
		f |= PUBLISH_UNIQUE;
	else if (e->flags & kDNSServiceFlagsKnownUnique)
		f |= PUBLISH_UNIQUE | PUBLISH_NO_PROBE;
	else if (e->flags & kDNSServiceFlagsShared)
		f |= PUBLISH_ALLOW_MULTIPLE;
	return f;
}

static void group_new(struct entity* e)
{
	char* path = reply_path(acall("/", AVAHI_SERVER_IFACE, "EntryGroupNew", NULL, 0));
	if (path == NULL)
		return;
	struct egstate* g = xcalloc(1, sizeof(*g));
	g->path = path;
	e->avahi_state = g;
	aobj_add(path, AO_GROUP, NULL, e);
}

static int group_call_ok(const char* path, const char* method, const struct arg* a, int na)
{
	DBusMessage* r = acall(path, AVAHI_GROUP_IFACE, method, a, na);
	if (r == NULL)
		return 0;
	D->message_unref(r);
	return 1;
}

/* returns 1 if the entry group is published, 0 if Avahi gave no group, -1 if the failure was reported */
static int service_publish(struct entity* e);

/* the name of the service is taken: another one is tried unless the client forbade it */
static void service_collision(struct entity* e)
{
	struct req* req = e->req;

	group_unpublish_remote(e);
	if (req->flags & kDNSServiceFlagsNoAutoRename)
	{
		entity_failed(e, kDNSServiceErr_NameConflict);
		return;
	}
	char* n = next_name(instance_of(req));
	free(req->actual_name);
	req->actual_name = n;
	/* the browse results of the old name go away with it */
	req->established = 0;
	e->established = 0;
	local_changed();
	if (service_publish(e) == 0)
		local_established(e);
}

static int service_publish(struct entity* e)
{
	struct req* r = e->req;
	struct egstate* g;
	char* domain = dns_without_trailing_dot(r->domain);
	const char* name = instance_of(r);
	int ok = 1;

	group_new(e);
	g = e->avahi_state;
	if (g == NULL)
	{
		free(domain);
		return 0;
	}
	{
		struct arg a[] = { AI(avahi_if(r->ifindex)), AI(AVAHI_PROTO_UNSPEC), AU(0), AS(name), AS(r->type), AS(domain), AS(r->host),
			               AQ(r->port), AT(r->txt, r->txtlen) };
		ok = group_call_ok(g->path, "AddService", a, 9);
	}
	for (size_t i = 0; ok && i < r->nsubtypes; i++)
	{
		size_t n = strlen(r->subtypes[i]) + strlen(r->type) + 8;
		char* sub = xcalloc(1, n);
		snprintf(sub, n, "%s._sub.%s", r->subtypes[i], r->type);
		struct arg a[] = { AI(avahi_if(r->ifindex)), AI(AVAHI_PROTO_UNSPEC), AU(0), AS(name), AS(r->type), AS(domain), AS(sub) };
		ok = group_call_ok(g->path, "AddServiceSubtype", a, 7);
		free(sub);
	}
	if (ok)
		ok = group_call_ok(g->path, "Commit", NULL, 0);
	free(domain);
	if (!ok)
	{
		if (last_error_collision)
		{
			service_collision(e);
			return -1;
		}
		/*
		 * Avahi refused the service (its rules for names and types are stricter than macOS's: a
		 * one-letter service type, for example, is invalid for it). The registration then stays
		 * a matter of this machine, as if the network were not there.
		 */
		group_unpublish_remote(e);
		r->not_on_network = 1;
		return 0;
	}
	return 1;
}

static int record_publish(struct entity* e)
{
	struct req* r = e->req;
	struct egstate* g;
	char* fullname = NULL;
	const char* name;
	uint16_t cls = e->rrclass != 0 ? e->rrclass : kDNSServiceClass_IN;
	int ok;

	if (r != NULL)
	{
		fullname = join_dns_name(instance_of(r), r->type, r->domain);
		name = fullname;
	}
	else
		name = e->name;
	char* plain = dns_without_trailing_dot(name);

	group_new(e);
	g = e->avahi_state;
	if (g == NULL)
	{
		free(plain);
		free(fullname);
		return 0;
	}
	struct arg a[] = { AI(avahi_if(e->ifindex)), AI(AVAHI_PROTO_UNSPEC), AU((uint32_t) publish_flags(e)), AS(plain), AQ(cls),
		               AQ(e->rrtype), AU(e->ttl != 0 ? e->ttl : 120), AY(e->rdata, e->rdlen) };
	ok = group_call_ok(g->path, "AddRecord", a, 8) && group_call_ok(g->path, "Commit", NULL, 0);
	free(plain);
	free(fullname);
	if (!ok)
	{
		int collision = last_error_collision;
		group_unpublish_remote(e);
		if (!collision)
			return 0; /* as for a service Avahi refuses */
		entity_failed(e, kDNSServiceErr_NameConflict);
		return -1;
	}
	return 1;
}

static int same_service_name(const struct req* a, const struct req* b)
{
	return strcasecmp(instance_of(a), instance_of(b)) == 0 && strcasecmp(a->type, b->type) == 0 &&
	       strcasecmp(a->domain, b->domain) == 0;
}

/*
 * Without Avahi, names are kept unique among the registrations made through this daemon, the way a
 * responder keeps them unique on a network: the second registration of a name is renamed, or fails
 * if the client asked for no renaming. Returns 0 if the registration failed.
 */
static int local_name_unique(struct entity* e)
{
	struct req* r = e->req;
	for (;;)
	{
		int taken = 0;
		for (struct req* o = all_reqs; o != NULL; o = o->all_next)
		{
			if (o != r && !o->dead && o->kind == RK_REGISTER && o->established && same_service_name(o, r))
				taken = 1;
		}
		if (!taken)
			return 1;
		if (r->flags & kDNSServiceFlagsNoAutoRename)
		{
			entity_failed(e, kDNSServiceErr_NameConflict);
			return 0;
		}
		char* n = next_name(instance_of(r));
		free(r->actual_name);
		r->actual_name = n;
	}
}

void avahi_publish_entity(struct entity* e)
{
	if (e->avahi_state != NULL)
		return;
	/* only services (and the records of a service) are visible to the other clients as such */
	if (off_network(e->ifindex) || !avahi_ensure())
	{
		if (!e->established)
		{
			if (e->is_service && !local_name_unique(e))
				return;
			local_established(e);
		}
		else if (e->is_service)
			local_changed();
		return;
	}
	int rc = e->is_service ? service_publish(e) : record_publish(e);
	if (rc == 0 && !e->established)
		local_established(e); /* Avahi gave no entry group: it stays a local matter */
}

void avahi_update_txt(struct req* r)
{
	for (struct entity* e = r->ents; e != NULL; e = e->next)
	{
		if (!e->is_service || e->avahi_state == NULL)
			continue;
		struct egstate* g = e->avahi_state;
		char* domain = dns_without_trailing_dot(r->domain);
		struct arg a[] = { AI(avahi_if(r->ifindex)), AI(AVAHI_PROTO_UNSPEC), AU(0), AS(instance_of(r)), AS(r->type), AS(domain),
			               AT(r->txt, r->txtlen) };
		group_call_ok(g->path, "UpdateServiceTxt", a, 7);
		free(domain);
	}
}

static void on_group(struct aobj* o, DBusMessage* m, const char* member)
{
	struct entity* e = o->ent;
	struct rd r;

	if (strcmp(member, "StateChanged") != 0)
		return;
	rd_init(&r, m);
	int32_t state = rd_i(&r);
	if (!r.ok)
		return;

	switch (state)
	{
		case GROUP_ESTABLISHED:
			local_established(e);
			break;
		case GROUP_COLLISION:
			if (e->is_service)
				service_collision(e);
			else
			{
				group_unpublish_remote(e);
				entity_failed(e, kDNSServiceErr_NameConflict);
			}
			break;
		case GROUP_FAILURE:
			group_unpublish_remote(e);
			entity_failed(e, kDNSServiceErr_Unknown);
			break;
		default:
			break;
	}
}

/* ---- Avahi coming and going ---- */

static void set_up(int is_up)
{
	if (is_up == up)
		return;
	up = is_up;
	if (is_up)
	{
		for (struct req* r = all_reqs; r != NULL; r = r->all_next)
		{
			if (r->dead)
				continue;
			if (r->kind == RK_REGISTER)
			{
				for (struct entity* e = r->ents; e != NULL; e = e->next)
					avahi_publish_entity(e);
			}
			else
				avahi_start_req(r);
		}
		local_changed();
	}
	else
	{
		for (struct req* r = all_reqs; r != NULL; r = r->all_next)
		{
			if (r->dead)
				continue;
			if (r->kind == RK_REGISTER)
			{
				for (struct entity* e = r->ents; e != NULL; e = e->next)
				{
					struct egstate* g = e->avahi_state;
					if (g != NULL)
					{
						aobj_drop(g->path, 0);
						free(g->path);
						free(g);
						e->avahi_state = NULL;
					}
				}
				continue;
			}
			if (r->timer != NULL)
			{
				timer_cancel(r->timer);
				r->timer = NULL;
			}
			detach_req(r, 0);
			if (r->kind == RK_BROWSE)
				browse_clear_source(r, 0);
		}
		local_changed();
	}
}

/* ---- the event loop's part ---- */

static void dispatch_message(DBusMessage* m)
{
	const char* member;
	const char* path;

	if (D->message_get_type(m) != DBUS_MESSAGE_TYPE_SIGNAL)
		return;
	member = D->message_get_member(m);
	path = D->message_get_path(m);
	if (member == NULL || path == NULL)
		return;

	if (D->message_is_signal(m, "org.freedesktop.DBus", "NameOwnerChanged"))
	{
		struct rd r;
		rd_init(&r, m);
		const char* name = rd_s(&r);
		(void) rd_s(&r);
		const char* newowner = rd_s(&r);
		if (r.ok && strcmp(name, AVAHI_NAME) == 0)
			set_up(newowner[0] != '\0');
		return;
	}

	struct aobj* o = aobj_find(path);
	if (o == NULL)
		return;
	switch (o->role)
	{
		case AO_BROWSER:
			on_browser(o, m, member);
			break;
		case AO_RESOLVER:
			on_resolver(o, m, member);
			break;
		case AO_DOMAINS:
			on_domains(o, m, member);
			break;
		case AO_RECORDS:
			on_records(o, m, member);
			break;
		case AO_GROUP:
			on_group(o, m, member);
			break;
	}
}

static void drain(void)
{
	DBusMessage* m;

	if (bus == NULL)
		return;
	while ((m = D->connection_pop_message(bus)) != NULL)
	{
		dispatch_message(m);
		D->message_unref(m);
	}
}

static void drain_cb(void* arg)
{
	(void) arg;
	drain_timer = NULL;
	drain();
}

static void schedule_drain(void)
{
	if (drain_timer == NULL)
		drain_timer = timer_add(0, drain_cb, NULL);
}

static void bus_event(int fd, short revents, void* arg)
{
	(void) fd;
	(void) arg;
	if (bus == NULL)
		return;
	if (!D->connection_read_write(bus, 0) || !D->connection_get_is_connected(bus) || (revents & (POLLHUP | POLLERR)))
	{
		/* the system bus went away: so did Avahi, as far as we can tell */
		drain();
		bus_close();
		set_up(0);
		return;
	}
	drain();
}

