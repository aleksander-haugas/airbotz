#include "ip_reputation_discovery.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int
main(void)
{
    char ip[64];

    assert(ip_rep_discovery_parse_endpoint("8.8.8.8:443", ip,
        sizeof(ip)) == 0);
    assert(strcmp(ip, "8.8.8.8") == 0);
    assert(ip_rep_discovery_parse_endpoint("[2001:4860:4860::8888]:53",
        ip, sizeof(ip)) == 0);
    assert(strcmp(ip, "2001:4860:4860::8888") == 0);

    assert(ip_rep_discovery_parse_endpoint("192.168.1.1:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("10.0.0.1:22", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("100.64.0.1:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("192.0.2.10:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("198.51.100.10:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("192.2.0.2:443", ip,
        sizeof(ip)) == 0);
    assert(strcmp(ip, "192.2.0.2") == 0);
    assert(ip_rep_discovery_parse_endpoint("198.51.99.1:443", ip,
        sizeof(ip)) == 0);
    assert(strcmp(ip, "198.51.99.1") == 0);
    assert(ip_rep_discovery_parse_endpoint("[fe80::1]:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("[fd00::1]:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("[2001:db8::1]:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("*:*", ip, sizeof(ip)) == -1);
    assert(ip_rep_discovery_parse_endpoint("8.8.8.8", ip,
        sizeof(ip)) == -1);
    assert(ip_rep_discovery_parse_endpoint("8.8.8.8:0", ip,
        sizeof(ip)) == -1);
    assert(ip_rep_discovery_parse_endpoint("8.8.8.8:65536", ip,
        sizeof(ip)) == -1);
    assert(ip_rep_discovery_parse_endpoint("[2001:4860::1%em0]:443",
        ip, sizeof(ip)) == -1);
    assert(ip_rep_discovery_parse_endpoint("not-an-ip:443", ip,
        sizeof(ip)) == -1);

    puts("PASS: public remote endpoint parsing, IPv4/IPv6 normalization and private/reserved exclusion");
    return 0;
}
