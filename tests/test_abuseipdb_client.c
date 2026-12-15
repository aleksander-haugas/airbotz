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
    CHECK(abuseipdb_parse_rate_limit_header(
        "X-RateLimit-Limit: 10000\\r\\n", &response) == 1,
        "rate-limit limit header parsed");
    CHECK(response.rate_limit_limit == 10000 &&
          (response.rate_limit_present & ABUSEIPDB_RATE_LIMIT_HEADER_LIMIT),
        "rate-limit limit value retained");
    CHECK(abuseipdb_parse_rate_limit_header(
        "x-ratelimit-remaining: 9876\\r\\n", &response) == 1,
        "case-insensitive remaining header parsed");
    CHECK(response.rate_limit_remaining == 9876 &&
          (response.rate_limit_present & ABUSEIPDB_RATE_LIMIT_HEADER_REMAINING),
        "rate-limit remaining value retained");
    CHECK(abuseipdb_parse_rate_limit_header(
        "X-RateLimit-Reset: 1799955797\\r\\n", &response) == 1,
        "rate-limit reset header parsed");
    CHECK(response.rate_limit_reset == 1799955797 &&
          (response.rate_limit_present & ABUSEIPDB_RATE_LIMIT_HEADER_RESET),
        "rate-limit reset timestamp retained");
    CHECK(abuseipdb_parse_rate_limit_header(
        "X-RateLimit-Remaining: -1\\r\\n", &response) == -1,
        "negative rate-limit value rejected");
    CHECK(abuseipdb_parse_rate_limit_header(
        "X-RateLimit-Limit: 12x\\r\\n", &response) == -1,
        "malformed rate-limit value rejected");
    CHECK(abuseipdb_parse_rate_limit_header(
        "Content-Type: application/json\\r\\n", &response) == 0,
        "unrelated response header ignored");
    puts("PASS: AbuseIPDB public-address validation, preflight rejection and rate-limit header parsing");
    return 0;
}
