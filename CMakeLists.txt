project(darling-mDNSResponder)

# Darling's Bonjour stack has two parts.
#
# libsystem_dnssd is Apple's open-source DNS-SD client library (mDNSShared/), built unchanged
# in its portable flavour, plus the deprecated mach-based entry points (DNSServiceDiscovery.c)
# and a few compatibility exports (darling/client/).
#
# The daemon it talks to over /var/run/mDNSResponder is not Apple's mDNSResponder: that one
# would announce the machine on UDP 5353 next to the host's own mDNS responder (Avahi). Darling's
# daemon (darling/daemon/) serves the same client protocol and hands the work to the host's
# Avahi over the system D-Bus. Apple's complete daemon (mDNSCore, mDNSMacOSX, mDNSPosix) is not built.

include_directories(
	mDNSShared
	mDNSMacOSX
)

add_compile_options(
	-fwrapv
)

#
# libSystem component (`libsystem_dnssd`)
#
set(DYLIB_INSTALL_NAME "/usr/lib/system/libsystem_dnssd.dylib")
set(DYLIB_COMPAT_VERSION "1.0.0")
set(DYLIB_CURRENT_VERSION "1096.60.2")

# The ppc slice has the client library of the portable flavour: no libdispatch (DNSServiceSetDispatchQueue is
# compiled out), no Blocks and no mach based DNSServiceDiscovery.c
add_circular(system_dnssd
	FAT PPC PPC_STRICT
	PPC_SOURCES
		mDNSShared/dnssd_clientlib.c
		mDNSShared/dnssd_clientstub.c
		mDNSShared/dnssd_ipc.c
		darling/client/dnssd_compat.c
	PPC_SIBLINGS system_c system_kernel platform system_malloc system_pthread system_dyld system_asl
	SOURCES
		mDNSMacOSX/DNSServiceDiscovery.c
		mDNSShared/dnssd_clientlib.c
		mDNSShared/dnssd_clientstub.c
		mDNSShared/dnssd_ipc.c
		darling/client/dnssd_compat.c
	SIBLINGS
		system_dyld
		compiler_rt
		system_kernel
		platform
		system_pthread
		system_malloc
		system_c
		system_blocks
		libdispatch_shared
		system_asl
)

target_compile_definitions(system_dnssd_obj PRIVATE
	__DARWIN_NON_CANCELABLE=1
)

install(TARGETS system_dnssd DESTINATION libexec/darling/usr/lib/system)

#
# Darling's mDNSResponder: the dnssd_ipc server on top of the host's Avahi
#
add_subdirectory(darling/daemon)
