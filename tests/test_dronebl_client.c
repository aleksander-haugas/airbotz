#define _POSIX_C_SOURCE 200809L
#include "dronebl_client.h"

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
    static const unsigned int known_codes[] = {
        2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18
    };
    char query[128];
    char code[32];
    size_t i;

    CHECK(dronebl_build_query("8.8.4.4", query, sizeof(query)) == 0,
        "build public IPv4 query");
    CHECK(strcmp(query, "4.4.8.8.dnsbl.dronebl.org.") == 0,
        "reverse IPv4 octets and append DroneBL zone");
    CHECK(dronebl_build_query("192.168.1.1", query, sizeof(query)) == -1,
        "reject private IPv4");
    CHECK(dronebl_build_query("2001:4860:4860::8888", query,
        sizeof(query)) == -1, "reject unsupported IPv6 query");

    for (i = 0; i < sizeof(known_codes) / sizeof(known_codes[0]); i++) {
        char record[32];
        (void)snprintf(record, sizeof(record), "127.0.0.%u",
            known_codes[i]);
        CHECK(dronebl_classify_a_record(record, code, sizeof(code)) ==
            DRONEBL_LISTED, "accept documented DroneBL category");
        CHECK(strcmp(code, record) == 0,
            "preserve documented DroneBL return code");
    }

    CHECK(dronebl_classify_a_record("127.0.0.4", code, sizeof(code)) ==
        DRONEBL_DNS_ERROR, "reject undocumented return code");
    CHECK(dronebl_classify_a_record("127.0.0.255", code, sizeof(code)) ==
        DRONEBL_DNS_ERROR, "do not promote unknown return code");
    CHECK(dronebl_classify_a_record("127.0.1.2", code, sizeof(code)) ==
        DRONEBL_DNS_ERROR, "reject nonstandard loopback response");
    CHECK(dronebl_classify_a_record("8.8.8.8", code, sizeof(code)) ==
        DRONEBL_DNS_ERROR, "reject unexpected non-loopback response");
    CHECK(dronebl_classify_a_record("not-an-address", code, sizeof(code)) ==
        DRONEBL_DNS_ERROR, "reject malformed A record text");

    CHECK(dronebl_classify_resolver_error(HOST_NOT_FOUND) ==
        DRONEBL_NOT_LISTED, "authoritative NXDOMAIN is not listed");
    CHECK(dronebl_classify_resolver_error(NO_DATA) ==
        DRONEBL_NOT_LISTED, "successful response without A data is not listed");
    CHECK(dronebl_classify_resolver_error(TRY_AGAIN) ==
        DRONEBL_DNS_ERROR, "temporary resolver failure remains inconclusive");
    CHECK(dronebl_classify_resolver_error(NO_RECOVERY) ==
        DRONEBL_DNS_ERROR, "non-recoverable resolver failure remains inconclusive");
    CHECK(dronebl_classify_resolver_error(NETDB_INTERNAL) ==
        DRONEBL_DNS_ERROR, "internal resolver failure remains inconclusive");

    puts("PASS: DroneBL query construction, category-code validation and resolver classification");
    return 0;
}
