// Copyright (C) 2026 Lubos Dolezel
#include <arpa/inet.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct mdns_address_s;
extern struct mdns_address_s *mdns_address_create_from_ip_address_string(const char *);
extern const struct sockaddr *mdns_address_get_sockaddr(struct mdns_address_s *);
extern uint16_t mdns_address_get_port(struct mdns_address_s *);
extern void mdns_release(void *);
extern size_t mdns_tlv16_get_required_length(uint16_t);
extern int32_t mdns_tlv16_set(uint8_t *, const uint8_t *, uint16_t, uint16_t, const uint8_t *, uint8_t **);
extern int32_t mdns_tlv16_get_value(const uint8_t *, const uint8_t *, uint16_t, size_t *, const uint8_t **, const uint8_t **);

int main(void)
{
    struct mdns_address_s *ipv4 = mdns_address_create_from_ip_address_string("192.0.2.10:5353");
    assert(ipv4 && mdns_address_get_port(ipv4) == 5353);
    const struct sockaddr_in *v4 = (const struct sockaddr_in *)mdns_address_get_sockaddr(ipv4);
    assert(v4->sin_family == AF_INET && ntohl(v4->sin_addr.s_addr) == UINT32_C(0xc000020a));
    mdns_release(ipv4);

    struct mdns_address_s *ipv6 = mdns_address_create_from_ip_address_string("[2001:db8::5]:443");
    assert(ipv6 && mdns_address_get_port(ipv6) == 443);
    struct in6_addr expected;
    assert(inet_pton(AF_INET6, "2001:db8::5", &expected) == 1);
    const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)mdns_address_get_sockaddr(ipv6);
    assert(v6->sin6_family == AF_INET6 && !memcmp(&v6->sin6_addr, &expected, sizeof(expected)));
    mdns_release(ipv6);
    assert(!mdns_address_create_from_ip_address_string("[2001:db8::5]:65536"));

    uint8_t buffer[7] = {0};
    const uint8_t payload[] = {7, 42, 8};
    assert(mdns_tlv16_get_required_length(sizeof(payload)) == sizeof(buffer));
    assert(mdns_tlv16_set(buffer, buffer + 6, 0x1234, sizeof(payload), payload, NULL) != 0);
    uint8_t *written = NULL;
    assert(mdns_tlv16_set(buffer, buffer + sizeof(buffer), 0x1234, sizeof(payload), payload, &written) == 0);
    assert(written == buffer + sizeof(buffer));
    assert(!memcmp(buffer, "\x12\x34\x00\x03", 4));
    size_t length = 0;
    const uint8_t *value = NULL;
    assert(mdns_tlv16_get_value(buffer, written, 0x1234, &length, &value, NULL) == 0);
    assert(length == sizeof(payload) && value && !memcmp(value, payload, length));
    assert(mdns_tlv16_get_value(buffer, written - 1, 0x1234, NULL, NULL, NULL) != 0);
    puts("PASS address parsing and exact-capacity TLV serialization");
    return 0;
}
