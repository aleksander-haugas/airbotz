#define _POSIX_C_SOURCE 200809L
#include "uceprotect_client.h"

#include <arpa/inet.h>
#include <netdb.h>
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

    CHECK(uceprotect_build_query("8.8.8.8", 1, query, sizeof(query)) == 0,
        "build level 1 query");
    CHECK(strcmp(query, "8.8.8.8.dnsbl-1.uceprotect.net.") == 0,
        "level 1 query name");
    CHECK(uceprotect_build_query("8.8.8.8", 2, query, sizeof(query)) == 0,
        "build level 2 query");
    CHECK(strcmp(query, "8.8.8.8.dnsbl-2.uceprotect.net.") == 0,
        "level 2 query name");
    CHECK(uceprotect_build_query("8.8.8.8", 3, query, sizeof(query)) == 0,
        "build level 3 query");
    CHECK(strcmp(query, "8.8.8.8.dnsbl-3.uceprotect.net.") == 0,
        "level 3 query name");
    CHECK(uceprotect_build_query("192.168.1.1", 1, query, sizeof(query)) == -1,
        "reject private IPv4");
    CHECK(uceprotect_build_query("2001:4860:4860::8888", 1,
        query, sizeof(query)) == -1, "reject unsupported IPv6");
    CHECK(uceprotect_build_query("8.8.8.8", 0, query, sizeof(query)) == -1,
        "reject level zero");
    CHECK(uceprotect_build_query("8.8.8.8", 4, query, sizeof(query)) == -1,
        "reject level four");
    CHECK(uceprotect_build_query("8.8.8.8", 3, query, 8) == -1,
        "reject undersized query buffer");

    CHECK(uceprotect_classify_a_record("127.0.0.2") ==
        UCEPROTECT_LISTED, "accept observed positive response");
    CHECK(uceprotect_classify_a_record("127.0.0.1") ==
        UCEPROTECT_DNS_ERROR, "do not infer undocumented negative A code");
    CHECK(uceprotect_classify_a_record("127.0.0.3") ==
        UCEPROTECT_DNS_ERROR, "reject undocumented positive response");
    CHECK(uceprotect_classify_a_record("8.8.8.8") ==
        UCEPROTECT_DNS_ERROR, "reject unexpected public A response");
    CHECK(uceprotect_classify_a_record("not-an-address") ==
        UCEPROTECT_DNS_ERROR, "reject malformed A response");

    CHECK(uceprotect_classify_resolver_error(HOST_NOT_FOUND) ==
        UCEPROTECT_NOT_LISTED, "NXDOMAIN means not listed");
    CHECK(uceprotect_classify_resolver_error(NO_DATA) ==
        UCEPROTECT_NOT_LISTED, "NODATA means not listed");
    CHECK(uceprotect_classify_resolver_error(TRY_AGAIN) ==
        UCEPROTECT_DNS_ERROR, "temporary resolver error is inconclusive");
    CHECK(uceprotect_classify_resolver_error(NO_RECOVERY) ==
        UCEPROTECT_DNS_ERROR, "resolver failure is inconclusive");
    CHECK(uceprotect_classify_resolver_error(NETDB_INTERNAL) ==
        UCEPROTECT_DNS_ERROR, "internal resolver failure is inconclusive");

    puts("PASS: UCEPROTECT query construction and DNS response classification");
    return 0;
}
