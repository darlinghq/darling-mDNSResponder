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
 * Darling's mDNSResponder. It answers the dnssd_ipc protocol that libsystem_dnssd speaks on
 * /var/run/mDNSResponder (the protocol is defined by mDNSShared/dnssd_ipc.h and the client in
 * mDNSShared/dnssd_clientstub.c) and carries the requests out through the host's Avahi.
 *
 * Structure:
 *   main.c     event loop (poll), timers, launchd check-in, the listening socket
 *   ipc.c      client connections, request parsing, replies
 *   avahi.c    the Avahi side: D-Bus connection, browsers, resolvers, entry groups
 *   local.c    what happens without Avahi: services registered through this daemon are visible to
 *              the other clients of this daemon, nothing else is on the network
 *   unicast.c  names that are not multicast DNS names: the host's resolver, on worker threads
 */

#ifndef MDNSD_H
#define MDNSD_H

#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include <time.h>

#include "dns_sd.h"
#include "dnssd_ipc.h"

#define IF_ANY    0u
#define IF_LOCAL  0xFFFFFFFFu  /* kDNSServiceInterfaceIndexLocalOnly */

/* DNS-SD allows 63 octets for a service instance name */
#define MAX_INSTANCE_NAME 63

struct conn;
struct req;
struct entity;

enum req_kind
{
	RK_CONNECTION = 1,
	RK_ENUM,
	RK_BROWSE,
	RK_RESOLVE,
	RK_QUERY,
	RK_ADDRINFO,
	RK_REGISTER,
};

/* a service seen by a browse (one per interface, domain, type, name) */
struct bitem
{
	uint32_t ifindex;
	char* name;
	char* type;
	char* domain;
	int local_ref;  /* 1 if a registration made through this daemon provides it */
	int avahi_refs; /* Avahi reports it once per IP protocol */
	int reported;   /* the client has been told it exists */
	int mark;       /* scratch for local_browse_sync */
};

struct req
{
	struct req* next;     /* in conn->reqs */
	struct req* all_next; /* in all_reqs */
	struct conn* conn;
	int kind;
	uint32_t ctx[2];      /* client_context, echoed in every reply */
	uint32_t flags;
	uint32_t ifindex;
	int noreply;
	int dead;

	/* the Avahi objects this request owns are found through avahi.c */
	int attached;         /* the Avahi side of the request is running */
	void* avahi_state;    /* avahi.c: object paths of the request */

	/* request parameters, which kinds use them varies */
	char* name;           /* instance name, query name, host name, ... */
	char* type;           /* regtype without subtypes */
	char** subtypes;
	size_t nsubtypes;
	char* domain;
	char* host;
	uint16_t port;        /* host byte order */
	uint8_t* txt;         /* TXT rdata, always at least one byte */
	size_t txtlen;
	uint16_t rrtype, rrclass;
	uint32_t protocol;    /* kDNSServiceProtocol_* of GetAddrInfo */

	/* browse */
	struct bitem* items;
	size_t nitems;

	/* resolve: the last result sent */
	char* last_host;
	uint16_t last_port;
	uint8_t* last_txt;
	size_t last_txtlen;
	int resolved;

	/* addrinfo/query: addresses or records sent so far, to suppress duplicates */
	uint8_t** seen;
	size_t* seen_len;
	size_t nseen;

	/* register */
	struct entity* ents;  /* the service and its additional records */
	char* actual_name;    /* the name that is registered, after renaming */
	int renames;
	int established;      /* the service is registered (local or on the network) */
	int reply_pending;    /* the registration callback has not been sent yet */
	int not_on_network;   /* Avahi refused it: only the clients of this daemon can see it */

	void* timer;          /* timeout or retry */
	void* job;            /* unicast.c */
};

/* one thing published through one Avahi entry group: the service, or one record */
struct entity
{
	struct entity* next;
	struct req* req;      /* the registration it belongs to, NULL for DNSServiceRegisterRecord */
	struct conn* conn;
	uint32_t reg_index;   /* TXT_RECORD_INDEX for the service itself */
	uint32_t uid[2];      /* client_context of a DNSServiceRegisterRecord */
	uint32_t flags;
	uint32_t ifindex;
	char* name;           /* full name of a record */
	uint16_t rrtype, rrclass;
	uint32_t ttl;
	uint8_t* rdata;
	size_t rdlen;
	int is_service;
	int established;
	void* avahi_state;
};

struct conn
{
	struct conn* next;
	int fd;
	int dead;
	int shared;               /* DNSServiceCreateConnection: requests are multiplexed */
	uint8_t* in;
	size_t inlen, incap;
	int fds[8];               /* descriptors received with the data, oldest first */
	int nfds;
	uint8_t* out;
	size_t outlen, outoff, outcap;
	struct req* reqs;
	struct entity* ents;      /* records of DNSServiceRegisterRecord */
	int close_after_write;
};

extern struct req* all_reqs;

/* main.c */
typedef void (*timer_fn)(void* arg);
void* timer_add(unsigned ms, timer_fn fn, void* arg);
void timer_cancel(void* timer);
void log_msg(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
int poll_add_fd(int fd, short events, void (*cb)(int fd, short revents, void* arg), void* arg);
void poll_remove_fd(int fd);
void poll_set_events(int fd, short events);

/* ipc.c */
void ipc_accept(int listen_fd);
void conn_free_all(void);
void ipc_reap(void);
void req_kill(struct req* r);
void req_reply(struct req* r, uint32_t op, uint32_t flags, uint32_t ifindex, int32_t err, const void* payload, size_t plen);
void req_reply_enum(struct req* r, uint32_t flags, uint32_t ifindex, int32_t err, const char* domain);
void req_reply_browse(struct req* r, uint32_t flags, uint32_t ifindex, int32_t err, const char* name, const char* type, const char* domain);
void req_reply_resolve(struct req* r, uint32_t flags, uint32_t ifindex, int32_t err, const char* fullname, const char* target,
                       uint16_t port, const uint8_t* txt, size_t txtlen);
void req_reply_record(struct req* r, uint32_t op, uint32_t flags, uint32_t ifindex, int32_t err, const char* name, uint16_t type,
                      uint16_t cls, const uint8_t* rdata, size_t rdlen, uint32_t ttl);
void req_reply_register(struct req* r, int32_t err);
void entity_reply_record(struct entity* e, int32_t err);

/* tools shared by the files */
char* xstrdup(const char* s);
void* xcalloc(size_t n, size_t sz);
char* join_dns_name(const char* instance, const char* type, const char* domain);
char* dns_with_trailing_dot(const char* s);
char* dns_without_trailing_dot(const char* s);
int utf8_valid(const char* s);
int txt_wire_valid(const uint8_t* txt, size_t len);
int txt_wire_next(const uint8_t* txt, size_t len, size_t* pos, const uint8_t** str, size_t* strlen_out);

/* local.c: services registered through this daemon, as seen by the other clients */
int avahi_is_up(void);
void local_changed(void);              /* a registration appeared, changed or went away */
void local_browse_sync(struct req* r);
void local_resolve_sync(struct req* r);
void browse_note(struct req* r, int add, int local, uint32_t ifindex, const char* name, const char* type, const char* domain);
void browse_clear_source(struct req* r, int local);
void resolve_note(struct req* r, uint32_t ifindex, const char* fullname, const char* target, uint16_t port,
                  const uint8_t* txt, size_t txtlen, const char* domain);
int regtype_split(const char* regtype, char** base, char*** subs, size_t* nsubs);
int ifindex_matches(uint32_t want, uint32_t have);

/* avahi.c */
int avahi_init(void);
int avahi_bus_fd(void);
void avahi_start_req(struct req* r);   /* connects to Avahi if needed and starts the Avahi side of r */
void avahi_stop_req(struct req* r);
void avahi_publish_entity(struct entity* e);
void avahi_unpublish_entity(struct entity* e);
void avahi_update_txt(struct req* r);

/* unicast.c */
int unicast_init(void);
void unicast_ready(void);
int unicast_applies(const char* name);  /* the name is not a multicast DNS name */
void unicast_start_addrinfo(struct req* r);
void unicast_start_query(struct req* r);
void unicast_stop(struct req* r);

#endif
