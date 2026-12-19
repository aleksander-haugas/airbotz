#include "tor_exit_client.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\\n", message); \
        return 1; \
    } \
} while (0)

int
main(void)
{
    char query[128];

    CHECK(tor_exit_build_query("8.8.8.8", query, sizeof(query)) == 0,
        "build public IPv4 TorDNSEL query");
    CHECK(strcmp(query, "8.8.8.8.dnsel.torproject.org.") == 0,
        "query reverses IPv4 octets");
    CHECK(tor_exit_build_query("192.0.2.1", query, sizeof(query)) == -1,
        "reject documentation IPv4");
    CHECK(tor_exit_build_query("10.0.0.1", query, sizeof(query)) == -1,
        "reject private IPv4");
    CHECK(tor_exit_build_query("2001:4860:4860::8888", query,
        sizeof(query)) == -1, "reject unsupported IPv6 query");
    CHECK(tor_exit_build_query("not-an-ip", query, sizeof(query)) == -1,
        "reject malformed address");
    CHECK(tor_exit_build_query("8.8.8.8", query, 8) == -1,
        "reject undersized query buffer");

    CHECK(tor_exit_classify_a_record("127.0.0.2") == TOR_EXIT_LISTED,
        "documented TorDNSEL positive response");
    CHECK(tor_exit_classify_a_record("127.0.0.1") == TOR_EXIT_DNS_ERROR,
        "unknown response is inconclusive");
    CHECK(tor_exit_classify_a_record("1.2.3.4") == TOR_EXIT_DNS_ERROR,
        "unexpected response is inconclusive");
    CHECK(tor_exit_classify_a_record(NULL) == TOR_EXIT_DNS_ERROR,
        "null response is inconclusive");

    puts("PASS: TorDNSEL query construction and response classification");
    return 0;
}
