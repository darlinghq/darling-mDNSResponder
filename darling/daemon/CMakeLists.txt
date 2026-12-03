project(darling-mdnsd)

# Darling's mDNSResponder: serves the dnssd_ipc protocol of libsystem_dnssd on
# /var/run/mDNSResponder and carries the requests out through the host's Avahi,
# reached over the system D-Bus with the host's libdbus-1 (see src/libdarlingdbus).

find_package(PkgConfig REQUIRED)
pkg_check_modules(PC_DBUS REQUIRED dbus-1)
include_directories(${PC_DBUS_INCLUDE_DIRS})

add_darling_executable(mDNSResponder
	main.c
	ipc.c
	avahi.c
	local.c
	unicast.c
	# Apple's helpers for the wire format, shared with the client library
	${CMAKE_CURRENT_SOURCE_DIR}/../../mDNSShared/dnssd_ipc.c
)
target_include_directories(mDNSResponder PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../mDNSShared)
target_link_libraries(mDNSResponder system dbus darling_dbus_loader)

install(TARGETS mDNSResponder DESTINATION libexec/darling/usr/sbin)
install(FILES com.apple.mDNSResponder.plist DESTINATION libexec/darling/System/Library/LaunchDaemons)
