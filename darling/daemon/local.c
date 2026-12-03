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
 * The part of the daemon that does not need Avahi: browse results and resolve results are kept
 * per request, and services registered through this daemon are matched against them. With Avahi
 * running, registrations go to the network and the network (Avahi shows a host its own services
 * too) is the source of results; only services registered on kDNSServiceInterfaceIndexLocalOnly
 * stay a local matter. Without Avahi the daemon behaves like a machine on a network with no one
 * else on it: registrations succeed, the machine's other clients see them, and nothing else
 * ever answers.
 */

#include "mdnsd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

int ifindex_matches(uint32_t want, uint32_t have)
{
	if (want == IF_ANY)
		return 1;
	if (want == have)
		return 1;
	return have == IF_ANY && want == IF_LOCAL;
}

static int same_domain(const char* a, const char* b)
{
	size_t la = strlen(a), lb = strlen(b);
	if (la > 0 && a[la - 1] == '.')
		la--;
	if (lb > 0 && b[lb - 1] == '.')
		lb--;
	return la == lb && strncasecmp(a, b, la) == 0;
}

static int same_type(const char* a, const char* b)
{
	return same_domain(a, b);
}

/* the registration is something a client of this daemon can find without Avahi's help */
static int reg_visible(const struct req* reg)
{
	if (reg->dead || reg->kind != RK_REGISTER || !reg->established)
		return 0;
	if (avahi_is_up())
		return reg->ifindex == IF_LOCAL || reg->not_on_network;
	return 1;
}

static const char* reg_name(const struct req* reg)
{
	return reg->actual_name != NULL ? reg->actual_name : reg->name;
}

static int reg_matches_browse(const struct req* reg, const struct req* b)
{
	if (!reg_visible(reg) || !same_type(reg->type, b->type) || !same_domain(reg->domain, b->domain))
		return 0;
	if (!ifindex_matches(b->ifindex, reg->ifindex))
		return 0;
	if (b->nsubtypes != 0)
	{
		for (size_t i = 0; i < reg->nsubtypes; i++)
		{
			if (strcasecmp(reg->subtypes[i], b->subtypes[0]) == 0)
				return 1;
		}
		return 0;
	}
	return 1;
}

static struct bitem* find_item(struct req* r, uint32_t ifindex, const char* name, const char* type, const char* domain)
{
	for (size_t i = 0; i < r->nitems; i++)
	{
		struct bitem* it = &r->items[i];
		if (it->ifindex == ifindex && strcmp(it->name, name) == 0 && same_type(it->type, type) && same_domain(it->domain, domain))
			return it;
	}
	return NULL;
}

void browse_note(struct req* r, int add, int local, uint32_t ifindex, const char* name, const char* type, const char* domain)
{
	struct bitem* it = find_item(r, ifindex, name, type, domain);

	if (it == NULL)
	{
		if (!add)
			return;
		struct bitem* n = realloc(r->items, (r->nitems + 1) * sizeof(*n));
		if (n == NULL)
			abort();
		r->items = n;
		it = &r->items[r->nitems++];
		memset(it, 0, sizeof(*it));
		it->ifindex = ifindex;
		it->name = xstrdup(name);
		it->type = xstrdup(type);
		it->domain = xstrdup(domain);
	}
	if (local)
	{
		it->local_ref = add;
		it->mark = 0;
	}
	else
	{
		it->avahi_refs += add ? 1 : -1;
		if (it->avahi_refs < 0)
			it->avahi_refs = 0;
	}

	int present = it->local_ref + it->avahi_refs > 0;
	if (present && !it->reported)
	{
		it->reported = 1;
		req_reply_browse(r, kDNSServiceFlagsAdd, it->ifindex, 0, it->name, it->type, it->domain);
	}
	else if (!present)
	{
		if (it->reported)
			req_reply_browse(r, 0, it->ifindex, 0, it->name, it->type, it->domain);
		free(it->name);
		free(it->type);
		free(it->domain);
		*it = r->items[--r->nitems];
	}
}

/* the source is gone (Avahi stopped): everything it provided disappears */
void browse_clear_source(struct req* r, int local)
{
	for (size_t i = r->nitems; i > 0; i--)
	{
		if (i > r->nitems)
			continue;
		struct bitem* it = &r->items[i - 1];
		if (local)
			it->local_ref = 0;
		else
			it->avahi_refs = 0;
		if (it->local_ref + it->avahi_refs == 0)
		{
			char* name = xstrdup(it->name);
			char* type = xstrdup(it->type);
			char* domain = xstrdup(it->domain);
			uint32_t ifindex = it->ifindex;
			/* browse_note removes and announces it */
			it->avahi_refs = 1;
			browse_note(r, 0, 0, ifindex, name, type, domain);
			free(name);
			free(type);
			free(domain);
		}
	}
}

void local_browse_sync(struct req* b)
{
	for (size_t i = 0; i < b->nitems; i++)
		b->items[i].mark = b->items[i].local_ref;

	for (struct req* reg = all_reqs; reg != NULL; reg = reg->all_next)
	{
		if (reg->kind == RK_REGISTER && reg_matches_browse(reg, b))
			browse_note(b, 1, 1, IF_LOCAL, reg_name(reg), reg->type, reg->domain);
	}

	for (size_t i = b->nitems; i > 0; i--)
	{
		if (i - 1 < b->nitems && b->items[i - 1].mark)
		{
			struct bitem* it = &b->items[i - 1];
			char* name = xstrdup(it->name);
			char* type = xstrdup(it->type);
			char* domain = xstrdup(it->domain);
			uint32_t ifindex = it->ifindex;
			browse_note(b, 0, 1, ifindex, name, type, domain);
			free(name);
			free(type);
			free(domain);
		}
	}
}

static char* local_host_target(const struct req* reg)
{
	if (reg->host != NULL && reg->host[0] != '\0')
		return dns_with_trailing_dot(reg->host);
	char host[256];
	if (gethostname(host, sizeof(host)) != 0)
		strcpy(host, "localhost");
	host[sizeof(host) - 1] = '\0';
	char* dot = strchr(host, '.');
	if (dot != NULL)
		*dot = '\0';
	char* r = join_dns_name("", host, "local.");
	return r;
}

void resolve_note(struct req* r, uint32_t ifindex, const char* fullname, const char* target, uint16_t port, const uint8_t* txt,
                  size_t txtlen, const char* domain)
{
	(void) domain;
	if (r->resolved && r->last_host != NULL && strcasecmp(r->last_host, target) == 0 && r->last_port == port &&
	    r->last_txtlen == txtlen && (txtlen == 0 || memcmp(r->last_txt, txt, txtlen) == 0))
		return;
	r->resolved = 1;
	free(r->last_host);
	free(r->last_txt);
	r->last_host = xstrdup(target);
	r->last_port = port;
	r->last_txtlen = txtlen;
	r->last_txt = xcalloc(1, txtlen);
	if (txtlen != 0)
		memcpy(r->last_txt, txt, txtlen);
	req_reply_resolve(r, 0, ifindex, 0, fullname, target, port, txt, txtlen);
}

void local_resolve_sync(struct req* r)
{
	for (struct req* reg = all_reqs; reg != NULL; reg = reg->all_next)
	{
		if (!reg_visible(reg) || !same_type(reg->type, r->type) || !same_domain(reg->domain, r->domain) ||
		    !ifindex_matches(r->ifindex, reg->ifindex) || strcmp(reg_name(reg), r->name) != 0)
			continue;
		char* full = join_dns_name(reg_name(reg), reg->type, reg->domain);
		char* target = local_host_target(reg);
		resolve_note(r, IF_LOCAL, full, target, reg->port, reg->txt, reg->txtlen, reg->domain);
		free(full);
		free(target);
		return;
	}
}

/* a registration appeared, changed or went away */
void local_changed(void)
{
	/* the callbacks run client code only through the socket: nothing is freed under the loop */
	for (struct req* r = all_reqs; r != NULL; r = r->all_next)
	{
		if (r->dead)
			continue;
		if (r->kind == RK_BROWSE)
			local_browse_sync(r);
		else if (r->kind == RK_RESOLVE)
			local_resolve_sync(r);
	}
}
