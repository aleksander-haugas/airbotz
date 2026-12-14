#include "abuseipdb_client.h"
#include <stdio.h>

#define CHECK(x, m) do { if (!(x)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

int
main(void)
{
    struct abuseipdb_response response;
    CHECK(abuseipdb_public_ip_valid("8.8.8.8"), "public IPv4 accepted");
    CHECK(abuseipdb_public_ip_valid("2001:4860:4860::8888"), "public IPv6 accepted");
    CHECK(!abuseipdb_public_ip_valid("10.0.0.1"), "RFC1918 IPv4 rejected");
    CHECK(!abuseipdb_public_ip_valid("192.168.1.1"), "private IPv4 rejected");
    CHECK(!abuseipdb_public_ip_valid("127.0.0.1"), "loopback IPv4 rejected");
    CHECK(!abuseipdb_public_ip_valid("169.254.1.1"), "link-local IPv4 rejected");
    CHECK(!abuseipdb_public_ip_valid("224.0.0.1"), "multicast IPv4 rejected");
    CHECK(!abuseipdb_public_ip_valid("::1"), "loopback IPv6 rejected");
    CHECK(!abuseipdb_public_ip_valid("fe80::1"), "link-local IPv6 rejected");
    CHECK(!abuseipdb_public_ip_valid("fd00::1"), "ULA IPv6 rejected");
    CHECK(!abuseipdb_public_ip_valid("not-an-ip"), "malformed address rejected");
    CHECK(abuseipdb_check("key", "127.0.0.1", 90, &response) ==
          ABUSEIPDB_INVALID_INPUT, "invalid target rejected before network");
    puts("PASS: AbuseIPDB public-address validation and preflight rejection");
    return 0;
}
