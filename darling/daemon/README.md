# Darling's mDNSResponder

Copyright (C) 2026 Lubos Dolezel. Licensed under the Apache License, Version 2.0 (like the rest of
this repository).

`libsystem_dnssd` (Apple's client, `mDNSShared/`) talks to a daemon over the unix socket
`/var/run/mDNSResponder`. This directory is that daemon for Darling. It is not Apple's mDNSResponder:
Apple's daemon would announce the machine on UDP 5353 next to the host's own responder (Avahi), and
both would claim the same host name. This one speaks the client protocol and has the host's Avahi do
the network work.

The protocol is the one the client implements (`mDNSShared/dnssd_ipc.h`, `dnssd_clientstub.c`); the
daemon compiles Apple's `dnssd_ipc.c` for the encoding helpers and was written from the client side of
the protocol, `dns_sd.h`, and the Avahi D-Bus API documentation.

## Layering

```
application ── dns_sd.h ── libsystem_dnssd ── /var/run/mDNSResponder ── this daemon ── system D-Bus ── avahi-daemon
CFNetServices (CFNetwork) ── libsystem_dnssd
getaddrinfo (Libinfo's mDNS module) ── libsystem_dnssd
```

The host side is reached with the host's libdbus-1 through Darling's wrapper library
(`src/libdarlingdbus`), as the other Darling daemons that talk to the host's buses do.

launchd starts the daemon on the first connection to the socket (`com.apple.mDNSResponder.plist`, the
`Listeners` socket). `mDNSResponder -s <path>` serves a socket of its own instead, for tests.

## What is done by whom

| Request | Avahi object |
|---|---|
| DNSServiceBrowse | ServiceBrowser |
| DNSServiceResolve | ServiceResolver (with the address lookup off: the target host is reported) |
| DNSServiceRegister | EntryGroup: AddService, AddServiceSubtype, Commit |
| DNSServiceAddRecord, RegisterRecord | one EntryGroup per record: AddRecord |
| DNSServiceUpdateRecord, TXT | UpdateServiceTxt; other records are published again |
| DNSServiceRemoveRecord | the record's EntryGroup is freed |
| DNSServiceQueryRecord (.local) | RecordBrowser |
| DNSServiceGetAddrInfo (.local) | RecordBrowser for A and AAAA |
| DNSServiceEnumerateDomains | "local." at once; DomainBrowser for the others |
| DNSServiceQueryRecord, DNSServiceGetAddrInfo (other names) | the system resolver on a worker thread (`unicast.c`) |

## Behaviour

* Name conflicts: Avahi reports a name collision for a name taken on the network or by another
  registration; the daemon renames the service ("name" becomes "name (2)") unless the client passed
  kDNSServiceFlagsNoAutoRename, in which case the callback gets kDNSServiceErr_NameConflict.
* Without Avahi (no system bus, Avahi not installed or not running): the machine is a network with no
  one else on it. Registrations succeed, the clients of the daemon see each other's services (and
  conflicts are detected between them), and nothing else ever answers: a query for a name under local
  stays silent (DNSServiceGetAddrInfo asks the system resolver, which may know the name). If Avahi appears or goes away while requests are running, results
  that came from it are reported as removed, the requests are started again (or published again), and
  nothing breaks.
* A service Avahi refuses to publish (it is stricter about service types and names than macOS) stays a
  registration of this machine: it succeeds and the clients of the daemon see it.
* kDNSServiceInterfaceIndexLocalOnly registrations are never given to Avahi. Browses on index Any see
  them as well.

## What Avahi cannot do

* Wide-area (unicast DNS-SD) browsing and registration in domains other than local: Avahi 0.8 removed
  wide-area support; the requests are accepted and find nothing.
* Sleep proxy / keepalive records, NAT port mappings (DNSServiceNATPortMappingCreate returns
  kDNSServiceErr_NATPortMappingUnsupported), DNSServiceSetDefaultDomainForUser (kDNSServiceErr_Unsupported),
  peer-to-peer and AWDL interfaces (nothing is found there), DNSSEC flags (ignored).
* DNSServiceReconfirmRecord is accepted and does nothing.
* Changing a record other than the TXT record of a service withdraws and announces the record again;
  there is no update call for it.
* kDNSServiceFlagsTimeout is not honoured.
