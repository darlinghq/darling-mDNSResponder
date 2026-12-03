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
 * Exports of macOS's libsystem_dnssd that the portable flavour of Apple's client
 * (mDNSShared/dnssd_clientstub.c) does not define.
 */

#include <dns_sd.h>
#include <stdint.h>
#include <uuid/uuid.h>

/*
 * A delegate connection asks the daemon to act for another process (identified by its pid or by
 * an audit uuid), which needs entitlements. Darling has no per-process delegation: the daemon
 * serves every client alike, so the connection is an ordinary one.
 */
DNSServiceErrorType DNSSD_API DNSServiceCreateDelegateConnection(DNSServiceRef *sdRef, int32_t pid, uuid_t uuid)
{
	(void) pid;
	(void) uuid;
	return DNSServiceCreateConnection(sdRef);
}

/*
 * Private call that releases a peer-to-peer (AirDrop-style) connection held for a service
 * instance. Darling has no peer-to-peer interfaces, so there is never anything to release.
 */
DNSServiceErrorType DNSSD_API PeerConnectionRelease(const char *name, const char *regtype, const char *domain);

DNSServiceErrorType DNSSD_API PeerConnectionRelease(const char *name, const char *regtype, const char *domain)
{
	(void) name;
	(void) regtype;
	(void) domain;
	return kDNSServiceErr_NoError;
}
