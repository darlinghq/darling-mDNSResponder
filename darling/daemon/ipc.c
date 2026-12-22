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
 * The server side of the dnssd_ipc protocol. The layout of the requests and replies is what
 * mDNSShared/dnssd_clientstub.c writes and reads.
 *
 * Every request normally gets its own connection. The first thing the server sends is a 32-bit
 * error code for the request; after that come the replies of long-running requests. A request
 * that cannot have its error code on the connection (requests multiplexed over a connection made
 * by DNSServiceCreateConnection, and the requests that change a registration) carries a
 * descriptor of a second socket in its last byte, and the error code goes there.
 */

#include "mdnsd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#define MAX_REQUEST_SIZE (1u << 20)
#define MAX_OUT_QUEUE (4u << 20)
/* RFC 6763 asks for at most 15 characters in a service name; macOS takes any label */
#define MAX_LABEL 63
#define DAEMON_VERSION 1310140001u /* mDNSResponder-1310.140.1, the sources of libsystem_dnssd */

struct req* all_reqs;
static struct conn* conns;

/* ---- small tools ---- */

char* dns_with_trailing_dot(const char* s)
{
	size_t n = strlen(s);
	char* r = malloc(n + 2);
	if (r == NULL)
		abort();
	memcpy(r, s, n);
	if (n == 0 || r[n - 1] != '.')
		r[n++] = '.';
	r[n] = '\0';
	return r;
}

char* dns_without_trailing_dot(const char* s)
{
	char* r = xstrdup(s);
	size_t n = strlen(r);
	if (n > 1 && r[n - 1] == '.' && r[n - 2] != '\\')
		r[n - 1] = '\0';
	return r;
}

/* instance name with the dots and backslashes escaped, then the type and the domain */
char* join_dns_name(const char* instance, const char* type, const char* domain)
{
	size_t cap = strlen(instance) * 2 + strlen(type) + strlen(domain) + 8;
	char* r = malloc(cap);
	char* p = r;
	if (r == NULL)
		abort();
	for (const char* c = instance; *c != '\0'; c++)
	{
		if (*c == '.' || *c == '\\')
			*p++ = '\\';
		*p++ = *c;
	}
	if (*instance != '\0')
		*p++ = '.';
	size_t tl = strlen(type);
	memcpy(p, type, tl);
	p += tl;
	if (tl == 0 || type[tl - 1] != '.')
		*p++ = '.';
	size_t dl = strlen(domain);
	memcpy(p, domain, dl);
	p += dl;
	if (dl == 0 || domain[dl - 1] != '.')
		*p++ = '.';
	*p = '\0';
	return r;
}

/* TXT rdata is a series of length-prefixed strings; the lengths have to add up exactly */
int txt_wire_valid(const uint8_t* txt, size_t len)
{
	size_t pos = 0;
	while (pos < len)
	{
		size_t l = txt[pos];
		if (pos + 1 + l > len)
			return 0;
		pos += 1 + l;
	}
	return 1;
}

int txt_wire_next(const uint8_t* txt, size_t len, size_t* pos, const uint8_t** str, size_t* strl)
{
	if (*pos >= len)
		return 0;
	size_t l = txt[*pos];
	if (*pos + 1 + l > len)
		return 0;
	*str = txt + *pos + 1;
	*strl = l;
	*pos += 1 + l;
	return 1;
}

/*
 * A service type is _name._tcp or _name._udp (a trailing dot is allowed), optionally followed by
 * comma-separated subtypes, as DNSServiceBrowse documents it. Returns 0 on success; *base and
 * *subs are allocated.
 */
int regtype_split(const char* regtype, char** base, char*** subs, size_t* nsubs)
{
	char* copy = xstrdup(regtype);
	char* comma = strchr(copy, ',');
	char** list = NULL;
	size_t n = 0;

	if (comma != NULL)
		*comma = '\0';

	size_t bl = strlen(copy);
	if (bl > 0 && copy[bl - 1] == '.')
		copy[--bl] = '\0';
	/* "_" label "." ("_tcp" | "_udp") */
	char* dot = strchr(copy, '.');
	if (copy[0] != '_' || dot == NULL || dot == copy + 1 || strchr(dot + 1, '.') != NULL ||
	    (strcmp(dot + 1, "_tcp") != 0 && strcmp(dot + 1, "_udp") != 0) || dot - copy > MAX_LABEL)
	{
		free(copy);
		return -1;
	}

	if (comma != NULL)
	{
		char* s = comma + 1;
		while (s != NULL)
		{
			char* next = strchr(s, ',');
			if (next != NULL)
				*next++ = '\0';
			if (*s == '\0')
			{
				free(copy);
				for (size_t i = 0; i < n; i++)
					free(list[i]);
				free(list);
				return -1;
			}
			list = realloc(list, (n + 1) * sizeof(char*));
			if (list == NULL)
				abort();
			list[n++] = xstrdup(s);
			s = next;
		}
	}
	/* the subtypes were cut from the same buffer as the type */
	*base = xstrdup(copy);
	*subs = list;
	*nsubs = n;
	free(copy);
	return 0;
}

/* ---- connections ---- */

static void conn_event(int fd, short revents, void* arg);

static void put32(uint8_t** p, uint32_t v)
{
	uint32_t n = htonl(v);
	memcpy(*p, &n, 4);
	*p += 4;
}

static void conn_flush(struct conn* c)
{
	while (c->outoff < c->outlen)
	{
		ssize_t n = send(c->fd, c->out + c->outoff, c->outlen - c->outoff, 0);
		if (n < 0)
		{
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
			{
				poll_set_events(c->fd, POLLIN | POLLOUT);
				return;
			}
			c->dead = 1;
			return;
		}
		c->outoff += (size_t) n;
	}
	c->outoff = c->outlen = 0;
	poll_set_events(c->fd, POLLIN);
	if (c->close_after_write)
		c->dead = 1;
}

static void conn_write(struct conn* c, const void* data, size_t len)
{
	if (c->dead)
		return;
	if (c->outlen + len > MAX_OUT_QUEUE)
	{
		/* a client that does not read its replies */
		c->dead = 1;
		return;
	}
	if (c->outlen + len > c->outcap)
	{
		size_t ncap = c->outcap != 0 ? c->outcap : 512;
		while (ncap < c->outlen + len)
			ncap *= 2;
		uint8_t* n = realloc(c->out, ncap);
		if (n == NULL)
			abort();
		c->out = n;
		c->outcap = ncap;
	}
	memcpy(c->out + c->outlen, data, len);
	c->outlen += len;
	conn_flush(c);
}

static void req_free(struct req* r)
{
	free(r->name);
	free(r->type);
	for (size_t i = 0; i < r->nsubtypes; i++)
		free(r->subtypes[i]);
	free(r->subtypes);
	free(r->domain);
	free(r->host);
	free(r->txt);
	for (size_t i = 0; i < r->nitems; i++)
	{
		free(r->items[i].name);
		free(r->items[i].type);
		free(r->items[i].domain);
	}
	free(r->items);
	free(r->last_host);
	free(r->last_txt);
	for (size_t i = 0; i < r->nseen; i++)
		free(r->seen[i]);
	free(r->seen);
	free(r->seen_len);
	free(r->actual_name);
	free(r);
}

static void entity_free(struct entity* e)
{
	avahi_unpublish_entity(e);
	free(e->name);
	free(e->rdata);
	free(e);
}

void req_kill(struct req* r)
{
	struct req** p;

	if (r->dead)
		return;
	r->dead = 1;
	avahi_stop_req(r);
	unicast_stop(r);
	if (r->timer != NULL)
		timer_cancel(r->timer);
	r->timer = NULL;
	while (r->ents != NULL)
	{
		struct entity* e = r->ents;
		r->ents = e->next;
		entity_free(e);
	}
	for (p = &r->conn->reqs; *p != NULL; p = &(*p)->next)
	{
		if (*p == r)
		{
			*p = r->next;
			break;
		}
	}
	for (p = &all_reqs; *p != NULL; p = &(*p)->all_next)
	{
		if (*p == r)
		{
			*p = r->all_next;
			break;
		}
	}
	int was_registration = r->kind == RK_REGISTER;
	req_free(r);
	if (was_registration)
		local_changed();
}

static void conn_free(struct conn* c)
{
	struct conn** p;

	while (c->reqs != NULL)
		req_kill(c->reqs);
	while (c->ents != NULL)
	{
		struct entity* e = c->ents;
		c->ents = e->next;
		entity_free(e);
	}
	for (int i = 0; i < c->nfds; i++)
		close(c->fds[i]);
	poll_remove_fd(c->fd);
	close(c->fd);
	for (p = &conns; *p != NULL; p = &(*p)->next)
	{
		if (*p == c)
		{
			*p = c->next;
			break;
		}
	}
	free(c->in);
	free(c->out);
	free(c);
}

void ipc_reap(void)
{
	struct conn* c = conns;
	while (c != NULL)
	{
		struct conn* next = c->next;
		if (c->dead)
			conn_free(c);
		c = next;
	}
}

void conn_free_all(void)
{
	while (conns != NULL)
		conn_free(conns);
}

void ipc_accept(int listen_fd)
{
	for (;;)
	{
		int fd = accept(listen_fd, NULL, NULL);
		if (fd < 0)
			return;
		fcntl(fd, F_SETFD, FD_CLOEXEC);
		fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
		struct conn* c = xcalloc(1, sizeof(*c));
		c->fd = fd;
		c->next = conns;
		conns = c;
		poll_add_fd(fd, POLLIN, conn_event, c);
	}
}

/* ---- replies ---- */

void req_reply(struct req* r, uint32_t op, uint32_t flags, uint32_t ifindex, int32_t err, const void* payload, size_t plen)
{
	if (r->dead || r->noreply || r->conn->dead)
		return;
	size_t total = sizeof(ipc_msg_hdr) + 12 + plen;
	uint8_t* buf = xcalloc(1, total);
	ipc_msg_hdr* h = (ipc_msg_hdr*) buf;
	uint8_t* p = buf + sizeof(*h);

	h->version = htonl(VERSION);
	h->datalen = htonl((uint32_t) (12 + plen));
	h->ipc_flags = 0;
	h->op = htonl(op);
	h->client_context.u32[0] = r->ctx[0];
	h->client_context.u32[1] = r->ctx[1];
	h->reg_index = 0;
	put32(&p, flags);
	put32(&p, ifindex);
	put32(&p, (uint32_t) err);
	if (plen != 0)
		memcpy(p, payload, plen);
	conn_write(r->conn, buf, total);
	free(buf);
}

/* a payload under construction */
struct pbuf
{
	uint8_t* p;
	size_t len, cap;
};

static void pb_put(struct pbuf* b, const void* d, size_t n)
{
	if (b->len + n > b->cap)
	{
		size_t ncap = b->cap != 0 ? b->cap : 256;
		while (ncap < b->len + n)
			ncap *= 2;
		b->p = realloc(b->p, ncap);
		if (b->p == NULL)
			abort();
		b->cap = ncap;
	}
	memcpy(b->p + b->len, d, n);
	b->len += n;
}

static void pb_str(struct pbuf* b, const char* s)
{
	pb_put(b, s, strlen(s) + 1);
}

static void pb_u16(struct pbuf* b, uint16_t v)
{
	uint16_t n = htons(v);
	pb_put(b, &n, 2);
}

static void pb_u32(struct pbuf* b, uint32_t v)
{
	uint32_t n = htonl(v);
	pb_put(b, &n, 4);
}

void req_reply_enum(struct req* r, uint32_t flags, uint32_t ifindex, int32_t err, const char* domain)
{
	struct pbuf b = {0};
	char* d = dns_with_trailing_dot(domain);
	pb_str(&b, d);
	free(d);
	req_reply(r, enumeration_reply_op, flags, ifindex, err, b.p, b.len);
	free(b.p);
}

void req_reply_browse(struct req* r, uint32_t flags, uint32_t ifindex, int32_t err, const char* name, const char* type,
                      const char* domain)
{
	struct pbuf b = {0};
	char* t = dns_with_trailing_dot(type);
	char* d = dns_with_trailing_dot(domain);
	pb_str(&b, name);
	pb_str(&b, t);
	pb_str(&b, d);
	req_reply(r, browse_reply_op, flags, ifindex, err, b.p, b.len);
	free(t);
	free(d);
	free(b.p);
}

void req_reply_resolve(struct req* r, uint32_t flags, uint32_t ifindex, int32_t err, const char* fullname, const char* target,
                       uint16_t port, const uint8_t* txt, size_t txtlen)
{
	struct pbuf b = {0};
	char* t = dns_with_trailing_dot(target);
	pb_str(&b, fullname);
	pb_str(&b, t);
	pb_u16(&b, port); /* a port is in network byte order in the message */
	pb_u16(&b, (uint16_t) txtlen);
	if (txtlen != 0)
		pb_put(&b, txt, txtlen);
	req_reply(r, resolve_reply_op, flags, ifindex, err, b.p, b.len);
	free(t);
	free(b.p);
}

/* query and getaddrinfo results */
void req_reply_record(struct req* r, uint32_t op, uint32_t flags, uint32_t ifindex, int32_t err, const char* name, uint16_t type,
                      uint16_t cls, const uint8_t* rdata, size_t rdlen, uint32_t ttl)
{
	struct pbuf b = {0};
	char* n = dns_with_trailing_dot(name);
	pb_str(&b, n);
	pb_u16(&b, type);
	pb_u16(&b, cls);
	pb_u16(&b, (uint16_t) rdlen);
	if (rdlen != 0)
		pb_put(&b, rdata, rdlen);
	pb_u32(&b, ttl);
	req_reply(r, op, flags, ifindex, err, b.p, b.len);
	free(n);
	free(b.p);
}

void req_reply_register(struct req* r, int32_t err)
{
	struct pbuf b = {0};
	const char* name = r->actual_name != NULL ? r->actual_name : r->name;
	char* t = dns_with_trailing_dot(r->type);
	char* d = dns_with_trailing_dot(r->domain != NULL && r->domain[0] != '\0' ? r->domain : "local");
	pb_str(&b, name);
	pb_str(&b, t);
	pb_str(&b, d);
	req_reply(r, reg_service_reply_op, kDNSServiceFlagsAdd, 0, err, b.p, b.len);
	free(t);
	free(d);
	free(b.p);
}

static void reply_record(struct conn* c, uint32_t op, const uint32_t* ctx, uint32_t reg_index, int32_t err)
{
	uint8_t buf[sizeof(ipc_msg_hdr) + 12];
	ipc_msg_hdr* h = (ipc_msg_hdr*) buf;
	uint8_t* p = buf + sizeof(*h);

	memset(buf, 0, sizeof(buf));
	h->version = htonl(VERSION);
	h->datalen = htonl(12);
	h->op = htonl(op);
	h->client_context.u32[0] = ctx[0];
	h->client_context.u32[1] = ctx[1];
	h->reg_index = htonl(reg_index);
	put32(&p, 0);
	put32(&p, 0);
	put32(&p, (uint32_t) err);
	conn_write(c, buf, sizeof(buf));
}

/* the callback of DNSServiceRegisterRecord */
void entity_reply_record(struct entity* e, int32_t err)
{
	if (e->conn->dead || e->req != NULL)
		return;
	reply_record(e->conn, reg_record_reply_op, e->uid, e->reg_index, err);
}

/* ---- request handling ---- */

struct msg
{
	struct conn* c;
	uint32_t op;
	uint32_t ctx[2];
	uint32_t ipc_flags;
	uint32_t reg_index;
	const char* ptr;
	const char* end;
	struct entity* publish_after_reply;
};

static struct req* req_new(struct conn* c, int kind, const struct msg* m)
{
	struct req* r = xcalloc(1, sizeof(*r));
	r->conn = c;
	r->kind = kind;
	r->ctx[0] = m->ctx[0];
	r->ctx[1] = m->ctx[1];
	r->noreply = (m->ipc_flags & IPC_FLAGS_NOREPLY) != 0;
	r->next = c->reqs;
	c->reqs = r;
	r->all_next = all_reqs;
	all_reqs = r;
	return r;
}

static struct req* find_req(struct conn* c, const uint32_t ctx[2], int kind)
{
	for (struct req* r = c->reqs; r != NULL; r = r->next)
	{
		if (kind != 0 && r->kind != kind)
			continue;
		if (r->ctx[0] == ctx[0] && r->ctx[1] == ctx[1])
			return r;
	}
	return NULL;
}

/*
 * Strings reach libdbus, which aborts the process on anything but well-formed UTF-8 (and DNS-SD
 * names are UTF-8), so a request with another encoding is refused as a bad parameter.
 */
int utf8_valid(const char* s)
{
	const unsigned char* p = (const unsigned char*) s;

	while (*p != 0)
	{
		uint32_t cp;
		int extra;

		if (*p < 0x80)
		{
			p++;
			continue;
		}
		if (*p >= 0xC2 && *p <= 0xDF)
		{
			cp = *p & 0x1F;
			extra = 1;
		}
		else if (*p >= 0xE0 && *p <= 0xEF)
		{
			cp = *p & 0x0F;
			extra = 2;
		}
		else if (*p >= 0xF0 && *p <= 0xF4)
		{
			cp = *p & 0x07;
			extra = 3;
		}
		else
			return 0;
		for (int i = 1; i <= extra; i++)
		{
			if ((p[i] & 0xC0) != 0x80)
				return 0;
			cp = (cp << 6) | (p[i] & 0x3F);
		}
		if ((extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) || cp > 0x10FFFF || (cp & 0xFFFFF800) == 0xD800 ||
		    (cp >= 0xFDD0 && cp <= 0xFDEF) || (cp & 0xFFFF) == 0xFFFF || (cp & 0xFFFF) == 0xFFFE)
			return 0;
		p += extra + 1;
	}
	return 1;
}

static int need_string(struct msg* m, char* buf, int buflen)
{
	int rc = get_string(&m->ptr, m->end, buf, buflen);
	if (rc == 0 && !utf8_valid(buf))
	{
		m->ptr = NULL;
		return -1;
	}
	return rc;
}

static int is_multicast_name(const char* name)
{
	size_t n = strlen(name);
	if (n > 0 && name[n - 1] == '.')
		n--;
	if (n >= 5 && strncasecmp(name + n - 5, "local", 5) == 0 && (n == 5 || name[n - 6] == '.'))
		return 1;
	return 0;
}

/*
 * A DNS-SD name for an Avahi lookup: names under local (and the zones of the link-local
 * addresses) are answered by multicast, everything else by the unicast resolver. Queries on
 * the local-only interface, or made with ForceMulticast, are for the multicast side.
 */
int unicast_applies(const char* name)
{
	return !is_multicast_name(name);
}

static int32_t handle_enum(struct msg* m)
{
	uint32_t flags = get_flags(&m->ptr, m->end);
	uint32_t ifindex = get_uint32(&m->ptr, m->end);
	if (m->ptr == NULL)
		return kDNSServiceErr_BadParam;
	if ((flags & (kDNSServiceFlagsBrowseDomains | kDNSServiceFlagsRegistrationDomains)) == 0)
		return kDNSServiceErr_BadParam;

	struct req* r = req_new(m->c, RK_ENUM, m);
	r->flags = flags;
	r->ifindex = ifindex;
	return 0;
}

/* the local domain always exists; macOS reports it with the Add bit and no Default bit */
static void enum_start(struct req* r)
{
	req_reply_enum(r, kDNSServiceFlagsAdd, 0, 0, "local.");
	avahi_start_req(r);
}

static int32_t handle_browse(struct msg* m)
{
	char regtype[kDNSServiceMaxDomainName], domain[kDNSServiceMaxDomainName];
	uint32_t flags = get_flags(&m->ptr, m->end);
	uint32_t ifindex = get_uint32(&m->ptr, m->end);
	need_string(m, regtype, sizeof(regtype));
	need_string(m, domain, sizeof(domain));
	if (m->ptr == NULL)
		return kDNSServiceErr_BadParam;

	/*
	 * QUIRK: DNSServiceBrowse rejects flags it does not define with kDNSServiceErr_BadParam
	 * (not BadFlags). Not documented. Evidence: black-box observation on macOS 10.14.4 (tier
	 * 2): flags = 0x0FFFFFFF returned -65540 with no side effects.
	 * Test: test_quirk_browse_unknown_flags_badparam (tests/src/dnssd_errors.c)
	 */
	const uint32_t allowed = kDNSServiceFlagsShareConnection | kDNSServiceFlagsIncludeP2P | kDNSServiceFlagsIncludeAWDL |
	                         kDNSServiceFlagsBackgroundTrafficClass | kDNSServiceFlagsForceMulticast;
	if (flags & ~allowed)
		return kDNSServiceErr_BadParam;

	char* base;
	char** subs;
	size_t nsubs;
	if (regtype_split(regtype, &base, &subs, &nsubs) != 0)
		return kDNSServiceErr_BadParam;

	struct req* r = req_new(m->c, RK_BROWSE, m);
	r->flags = flags;
	r->ifindex = ifindex;
	r->type = base;
	r->subtypes = subs;
	r->nsubtypes = nsubs;
	r->domain = xstrdup(domain[0] != '\0' ? domain : "local.");
	return 0;
}

static int32_t handle_resolve(struct msg* m)
{
	char name[256], regtype[kDNSServiceMaxDomainName], domain[kDNSServiceMaxDomainName];
	uint32_t flags = get_flags(&m->ptr, m->end);
	uint32_t ifindex = get_uint32(&m->ptr, m->end);
	need_string(m, name, sizeof(name));
	need_string(m, regtype, sizeof(regtype));
	need_string(m, domain, sizeof(domain));
	if (m->ptr == NULL || domain[0] == '\0')
		return kDNSServiceErr_BadParam;

	char* base;
	char** subs;
	size_t nsubs;
	if (regtype_split(regtype, &base, &subs, &nsubs) != 0 || nsubs != 0)
		return kDNSServiceErr_BadParam;

	struct req* r = req_new(m->c, RK_RESOLVE, m);
	r->flags = flags;
	r->ifindex = ifindex;
	r->name = xstrdup(name);
	r->type = base;
	r->domain = xstrdup(domain);
	return 0;
}

static int32_t handle_query(struct msg* m)
{
	char name[kDNSServiceMaxDomainName];
	uint32_t flags = get_flags(&m->ptr, m->end);
	uint32_t ifindex = get_uint32(&m->ptr, m->end);
	need_string(m, name, sizeof(name));
	uint16_t type = get_uint16(&m->ptr, m->end);
	uint16_t cls = get_uint16(&m->ptr, m->end);
	if (m->ptr == NULL)
		return kDNSServiceErr_BadParam;

	struct req* r = req_new(m->c, RK_QUERY, m);
	r->flags = flags;
	r->ifindex = ifindex;
	r->name = xstrdup(name);
	r->rrtype = type;
	r->rrclass = cls;
	return 0;
}

static int32_t handle_addrinfo(struct msg* m)
{
	char name[kDNSServiceMaxDomainName];
	uint32_t flags = get_flags(&m->ptr, m->end);
	uint32_t ifindex = get_uint32(&m->ptr, m->end);
	uint32_t protocol = get_uint32(&m->ptr, m->end);
	need_string(m, name, sizeof(name));
	if (m->ptr == NULL || (protocol & ~(uint32_t) (kDNSServiceProtocol_IPv4 | kDNSServiceProtocol_IPv6)) != 0)
		return kDNSServiceErr_BadParam;

	struct req* r = req_new(m->c, RK_ADDRINFO, m);
	r->flags = flags;
	r->ifindex = ifindex;
	r->name = xstrdup(name);
	r->protocol = protocol;
	/*
	 * An address literal is answered with the address. (macOS 10.14.4 stayed silent for
	 * "127.0.0.1"; a request that can never be answered helps no caller.)
	 */
	return 0;
}

/* the name the machine calls itself, for a registration made without one */
static char* default_instance_name(void)
{
	char host[256];
	if (gethostname(host, sizeof(host)) != 0 || host[0] == '\0')
		return xstrdup("Darling");
	host[sizeof(host) - 1] = '\0';
	char* dot = strchr(host, '.');
	if (dot != NULL)
		*dot = '\0';
	return xstrdup(host);
}

static int32_t handle_register(struct msg* m)
{
	char name[256], regtype[kDNSServiceMaxDomainName], domain[kDNSServiceMaxDomainName], host[kDNSServiceMaxDomainName];
	uint32_t flags = get_flags(&m->ptr, m->end);
	uint32_t ifindex = get_uint32(&m->ptr, m->end);
	need_string(m, name, sizeof(name));
	need_string(m, regtype, sizeof(regtype));
	need_string(m, domain, sizeof(domain));
	need_string(m, host, sizeof(host));
	if (m->ptr == NULL || m->ptr + 4 > m->end)
		return kDNSServiceErr_BadParam;
	uint16_t port;
	memcpy(&port, m->ptr, 2); /* kept in network byte order */
	m->ptr += 2;
	port = ntohs(port);
	uint16_t txtlen = get_uint16(&m->ptr, m->end);
	const char* txt = get_rdata(&m->ptr, m->end, txtlen);
	if (m->ptr == NULL)
		return kDNSServiceErr_BadParam;

	/*
	 * QUIRK: a service name over 63 bytes is refused with kDNSServiceErr_BadParam, and a TXT
	 * record whose strings do not add up to its length with kDNSServiceErr_Invalid. The limit
	 * is documented (a DNS label); the codes are not. Evidence: black-box observation on macOS
	 * 10.14.4 (tier 2): a 299 byte name returned -65540, "abcde" as TXT returned -65549.
	 * Test: test_register_parameters (tests/src/dnssd_errors.c)
	 */
	if (strlen(name) > MAX_INSTANCE_NAME)
		return kDNSServiceErr_BadParam;
	if ((m->ipc_flags & IPC_FLAGS_NOREPLY) && (flags & kDNSServiceFlagsNoAutoRename))
		return kDNSServiceErr_BadParam;
	char* base;
	char** subs;
	size_t nsubs;
	if (regtype_split(regtype, &base, &subs, &nsubs) != 0)
		return kDNSServiceErr_BadParam;
	if (!txt_wire_valid((const uint8_t*) txt, txtlen))
	{
		free(base);
		for (size_t i = 0; i < nsubs; i++)
			free(subs[i]);
		free(subs);
		return kDNSServiceErr_Invalid;
	}

	struct req* r = req_new(m->c, RK_REGISTER, m);
	r->flags = flags;
	r->ifindex = ifindex;
	r->name = name[0] != '\0' ? xstrdup(name) : default_instance_name();
	r->type = base;
	r->subtypes = subs;
	r->nsubtypes = nsubs;
	r->domain = xstrdup(domain[0] != '\0' ? domain : "local.");
	r->host = xstrdup(host);
	r->port = port;
	/* an empty TXT record is a single empty string on the wire */
	r->txtlen = txtlen != 0 ? txtlen : 1;
	r->txt = xcalloc(1, r->txtlen);
	if (txtlen != 0)
		memcpy(r->txt, txt, txtlen);
	r->reply_pending = !r->noreply;
	struct entity* e = xcalloc(1, sizeof(*e));
	e->req = r;
	e->conn = m->c;
	e->is_service = 1;
	e->reg_index = TXT_RECORD_INDEX;
	e->flags = flags;
	e->ifindex = ifindex;
	e->next = r->ents;
	r->ents = e;
	return 0;
}

static struct entity* find_entity(struct entity* list, uint32_t reg_index)
{
	for (struct entity* e = list; e != NULL; e = e->next)
	{
		if (!e->is_service && e->reg_index == reg_index)
			return e;
	}
	return NULL;
}

/* the registration an AddRecord, UpdateRecord or RemoveRecord is for */
static struct req* record_target(struct msg* m)
{
	if (m->c->shared)
		return find_req(m->c, m->ctx, RK_REGISTER);
	for (struct req* r = m->c->reqs; r != NULL; r = r->next)
	{
		if (r->kind == RK_REGISTER)
			return r;
	}
	return NULL;
}

static int32_t handle_reg_record(struct msg* m)
{
	char name[kDNSServiceMaxDomainName];
	uint32_t flags = get_flags(&m->ptr, m->end);
	uint32_t ifindex = get_uint32(&m->ptr, m->end);
	need_string(m, name, sizeof(name));
	uint16_t type = get_uint16(&m->ptr, m->end);
	uint16_t cls = get_uint16(&m->ptr, m->end);
	uint16_t rdlen = get_uint16(&m->ptr, m->end);
	const char* rdata = get_rdata(&m->ptr, m->end, rdlen);
	uint32_t ttl = get_uint32(&m->ptr, m->end);
	if (m->ptr == NULL)
		return kDNSServiceErr_BadParam;
	if (!m->c->shared)
		return kDNSServiceErr_BadReference;
	if (find_entity(m->c->ents, m->reg_index) != NULL)
		return kDNSServiceErr_BadParam;

	struct entity* e = xcalloc(1, sizeof(*e));
	e->conn = m->c;
	e->reg_index = m->reg_index;
	e->uid[0] = m->ctx[0];
	e->uid[1] = m->ctx[1];
	e->flags = flags;
	e->ifindex = ifindex;
	e->name = xstrdup(name);
	e->rrtype = type;
	e->rrclass = cls;
	e->ttl = ttl;
	e->rdlen = rdlen;
	e->rdata = xcalloc(1, rdlen);
	if (rdlen != 0)
		memcpy(e->rdata, rdata, rdlen);
	e->next = m->c->ents;
	m->c->ents = e;
	/* the callback follows the error code */
	m->publish_after_reply = e;
	return 0;
}

static int32_t handle_add_record(struct msg* m)
{
	uint32_t flags = get_flags(&m->ptr, m->end);
	uint16_t type = get_uint16(&m->ptr, m->end);
	uint16_t rdlen = get_uint16(&m->ptr, m->end);
	const char* rdata = get_rdata(&m->ptr, m->end, rdlen);
	uint32_t ttl = get_uint32(&m->ptr, m->end);
	if (m->ptr == NULL)
		return kDNSServiceErr_BadParam;
	struct req* r = record_target(m);
	if (r == NULL)
		return kDNSServiceErr_BadReference;
	if (find_entity(r->ents, m->reg_index) != NULL)
		return kDNSServiceErr_BadParam;

	struct entity* e = xcalloc(1, sizeof(*e));
	e->req = r;
	e->conn = m->c;
	e->reg_index = m->reg_index;
	e->flags = flags;
	e->ifindex = r->ifindex;
	e->rrtype = type;
	e->rrclass = kDNSServiceClass_IN;
	e->ttl = ttl != 0 ? ttl : 4500;
	e->rdlen = rdlen;
	e->rdata = xcalloc(1, rdlen);
	if (rdlen != 0)
		memcpy(e->rdata, rdata, rdlen);
	e->next = r->ents;
	r->ents = e;
	avahi_publish_entity(e);
	return 0;
}

static int32_t handle_update_record(struct msg* m)
{
	uint32_t flags = get_flags(&m->ptr, m->end);
	uint16_t rdlen = get_uint16(&m->ptr, m->end);
	const char* rdata = get_rdata(&m->ptr, m->end, rdlen);
	uint32_t ttl = get_uint32(&m->ptr, m->end);
	(void) flags;
	if (m->ptr == NULL)
		return kDNSServiceErr_BadParam;

	struct req* r = record_target(m);
	if (m->reg_index == TXT_RECORD_INDEX)
	{
		if (r == NULL)
			return kDNSServiceErr_BadReference;
		if (rdlen != 0 && !txt_wire_valid((const uint8_t*) rdata, rdlen))
			return kDNSServiceErr_Invalid;
		free(r->txt);
		r->txtlen = rdlen != 0 ? rdlen : 1;
		r->txt = xcalloc(1, r->txtlen);
		if (rdlen != 0)
			memcpy(r->txt, rdata, rdlen);
		avahi_update_txt(r);
		local_changed();
		return 0;
	}

	struct entity* e = r != NULL ? find_entity(r->ents, m->reg_index) : NULL;
	if (e == NULL)
		e = find_entity(m->c->ents, m->reg_index);
	if (e == NULL)
		return kDNSServiceErr_BadReference;
	free(e->rdata);
	e->rdlen = rdlen;
	e->rdata = xcalloc(1, rdlen);
	if (rdlen != 0)
		memcpy(e->rdata, rdata, rdlen);
	if (ttl != 0)
		e->ttl = ttl;
	/* Avahi cannot change a published record: it is published again */
	avahi_unpublish_entity(e);
	avahi_publish_entity(e);
	return 0;
}

static int32_t handle_remove_record(struct msg* m)
{
	uint32_t flags = get_flags(&m->ptr, m->end);
	(void) flags;
	if (m->ptr == NULL)
		return kDNSServiceErr_BadParam;
	struct req* r = record_target(m);
	struct entity** list = r != NULL ? &r->ents : &m->c->ents;
	struct entity* e = find_entity(*list, m->reg_index);
	if (e == NULL && r != NULL)
	{
		list = &m->c->ents;
		e = find_entity(*list, m->reg_index);
	}
	if (e == NULL)
		return kDNSServiceErr_BadReference;
	for (struct entity** p = list; *p != NULL; p = &(*p)->next)
	{
		if (*p == e)
		{
			*p = e->next;
			break;
		}
	}
	entity_free(e);
	return 0;
}

static void send_property(struct conn* c, const char* property)
{
	uint8_t buf[8];
	uint8_t* p = buf;

	if (strcmp(property, kDNSServiceProperty_DaemonVersion) == 0)
	{
		put32(&p, 4);
		put32(&p, DAEMON_VERSION);
		conn_write(c, buf, 8);
	}
	else
	{
		put32(&p, 0);
		conn_write(c, buf, 4);
	}
}

/* returns the error code for the request, and finishes starting the request */
static int32_t handle_request(struct msg* m, struct req** created)
{
	*created = NULL;
	switch (m->op)
	{
		case connection_request:
		case connection_delegate_request:
			m->c->shared = 1;
			return 0;
		case enumeration_request:
			return handle_enum(m);
		case browse_request:
			return handle_browse(m);
		case resolve_request:
			return handle_resolve(m);
		case query_request:
			return handle_query(m);
		case addrinfo_request:
			return handle_addrinfo(m);
		case reg_service_request:
			return handle_register(m);
		case reg_record_request:
			return handle_reg_record(m);
		case add_record_request:
			return handle_add_record(m);
		case update_record_request:
			return handle_update_record(m);
		case remove_record_request:
			return handle_remove_record(m);
		case reconfirm_record_request:
			/* Avahi has no way to ask for a cached record to be verified */
			return 0;
		case setdomain_request:
			return kDNSServiceErr_Unsupported;
		case port_mapping_request:
			return kDNSServiceErr_NATPortMappingUnsupported;
		case getproperty_request:
		case getpid_request:
		case release_request:
			return 0;
		default:
			return kDNSServiceErr_Unsupported;
	}
}

static int op_needs_error_socket(struct conn* c, uint32_t op)
{
	switch (op)
	{
		case reg_record_request:
		case add_record_request:
		case update_record_request:
		case remove_record_request:
			return 1;
		case enumeration_request:
		case reg_service_request:
		case browse_request:
		case resolve_request:
		case query_request:
		case addrinfo_request:
		case port_mapping_request:
			return c->shared;
		default:
			return 0;
	}
}

static void start_new_request(struct conn* c, struct req* before)
{
	/* the request created by the handler is the newest one on the connection */
	struct req* r = c->reqs;
	if (r == NULL || r == before)
		return;
	switch (r->kind)
	{
		case RK_ENUM:
			enum_start(r);
			break;
		case RK_BROWSE:
			local_browse_sync(r);
			avahi_start_req(r);
			break;
		case RK_RESOLVE:
			local_resolve_sync(r);
			avahi_start_req(r);
			break;
		case RK_QUERY:
			if ((r->flags & kDNSServiceFlagsForceMulticast) || is_multicast_name(r->name) || r->ifindex == IF_LOCAL)
				avahi_start_req(r);
			else
				unicast_start_query(r);
			break;
		case RK_ADDRINFO:
			if (is_multicast_name(r->name) && avahi_is_up())
				avahi_start_req(r);
			else
				unicast_start_addrinfo(r);
			break;
		case RK_REGISTER:
			local_changed();
			for (struct entity* e = r->ents; e != NULL; e = e->next)
				avahi_publish_entity(e);
			break;
		default:
			break;
	}
}

static void process_message(struct conn* c, const ipc_msg_hdr* h, uint32_t datalen, const char* data)
{
	struct msg m;
	int errfd = -1;
	int separate, queued;
	int32_t err;
	struct req* created = NULL;
	struct req* before = c->reqs;
	char getprop[256] = "";

	m.c = c;
	m.op = ntohl(h->op);
	m.ctx[0] = h->client_context.u32[0];
	m.ctx[1] = h->client_context.u32[1];
	m.ipc_flags = ntohl(h->ipc_flags);
	m.reg_index = ntohl(h->reg_index);
	m.ptr = data;
	m.end = data + datalen;
	m.publish_after_reply = NULL;

	if (m.op == cancel_request)
	{
		struct req* r = find_req(c, m.ctx, 0);
		if (r != NULL)
			req_kill(r);
		return;
	}
	if (m.op == send_bpf_OBSOLETE)
		return; /* a packet filter descriptor: nothing to do for it */

	/* a queued request has no error socket: only an error is reported, through the callback */
	queued = (m.ipc_flags & IPC_FLAGS_NOERRSD) != 0;
	separate = !queued && op_needs_error_socket(c, m.op);
	if (separate)
	{
		char ctrl[64];
		if (need_string(&m, ctrl, sizeof(ctrl)) < 0 || c->nfds == 0)
		{
			/* the message cannot be answered */
			for (int i = 0; i < c->nfds; i++)
				close(c->fds[i]);
			c->nfds = 0;
			c->dead = 1;
			return;
		}
		errfd = c->fds[0];
		memmove(c->fds, c->fds + 1, (size_t) (c->nfds - 1) * sizeof(int));
		c->nfds--;
	}

	if (m.op == getproperty_request)
		need_string(&m, getprop, sizeof(getprop));

	err = handle_request(&m, &created);

	if (separate)
	{
		uint32_t n = htonl((uint32_t) err);
		ssize_t w = send(errfd, &n, 4, MSG_NOSIGNAL);
		(void) w;
		close(errfd);
	}
	else if (queued)
	{
		if (err != 0)
			reply_record(c, async_error_op, m.ctx, m.reg_index, err);
	}
	else
	{
		uint32_t n = htonl((uint32_t) err);
		conn_write(c, &n, 4);
		if (err != 0)
			c->close_after_write = 1;
	}

	if (err != 0)
	{
		/* the handler may have created a request before it failed: none does */
		return;
	}
	if (m.publish_after_reply != NULL)
		avahi_publish_entity(m.publish_after_reply);
	if (m.op == getproperty_request)
		send_property(c, getprop);
	else if (m.op == getpid_request)
	{
		int32_t pid = -1;
		conn_write(c, &pid, 4);
	}
	else
		start_new_request(c, before);
}

static void conn_process(struct conn* c)
{
	while (!c->dead && c->inlen >= sizeof(ipc_msg_hdr))
	{
		ipc_msg_hdr h;
		memcpy(&h, c->in, sizeof(h));
		uint32_t version = ntohl(h.version);
		uint32_t datalen = ntohl(h.datalen);
		size_t total;

		if (version != VERSION || datalen > MAX_REQUEST_SIZE)
		{
			c->dead = 1;
			return;
		}
		total = sizeof(h) + datalen;
		if (c->inlen < total)
			return;

		/* the data is copied: the handlers keep nothing that points into it, but the buffer is reused */
		char* data = malloc(datalen + 1);
		if (data == NULL)
			abort();
		memcpy(data, c->in + sizeof(h), datalen);
		data[datalen] = '\0';
		memmove(c->in, c->in + total, c->inlen - total);
		c->inlen -= total;
		process_message(c, &h, datalen, data);
		free(data);
	}
}

static void conn_event(int fd, short revents, void* arg)
{
	struct conn* c = arg;

	(void) fd;
	if (revents & POLLOUT)
		conn_flush(c);

	if (revents & (POLLIN | POLLHUP | POLLERR))
	{
		for (;;)
		{
			uint8_t chunk[4096];
			char cbuf[CMSG_SPACE(sizeof(int) * 4)];
			struct iovec iov = { chunk, sizeof(chunk) };
			struct msghdr mh;

			memset(&mh, 0, sizeof(mh));
			mh.msg_iov = &iov;
			mh.msg_iovlen = 1;
			mh.msg_control = cbuf;
			mh.msg_controllen = sizeof(cbuf);
			ssize_t n = recvmsg(c->fd, &mh, 0);
			if (n < 0)
			{
				if (errno == EINTR)
					continue;
				if (errno != EAGAIN && errno != EWOULDBLOCK)
					c->dead = 1;
				break;
			}
			if (n == 0)
			{
				c->dead = 1;
				break;
			}
			for (struct cmsghdr* cm = CMSG_FIRSTHDR(&mh); cm != NULL; cm = CMSG_NXTHDR(&mh, cm))
			{
				if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS)
				{
					size_t cnt = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
					int* fds = (int*) CMSG_DATA(cm);
					for (size_t i = 0; i < cnt; i++)
					{
						if (c->nfds < (int) (sizeof(c->fds) / sizeof(c->fds[0])))
							c->fds[c->nfds++] = fds[i];
						else
							close(fds[i]);
					}
				}
			}
			if (c->inlen + (size_t) n > c->incap)
			{
				size_t ncap = c->incap != 0 ? c->incap : 1024;
				while (ncap < c->inlen + (size_t) n)
					ncap *= 2;
				uint8_t* nb = realloc(c->in, ncap);
				if (nb == NULL)
					abort();
				c->in = nb;
				c->incap = ncap;
			}
			memcpy(c->in + c->inlen, chunk, (size_t) n);
			c->inlen += (size_t) n;
			conn_process(c);
			if (c->dead)
				break;
		}
	}
	if (c->dead)
		conn_free(c);
}
