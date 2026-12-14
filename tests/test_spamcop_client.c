#define _POSIX_C_SOURCE 200809L
#include "spamcop_client.h"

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
    char code[32];

    CHECK(spamcop_build_query("8.8.4.4", query, sizeof(query)) == 0,
        "build public IPv4 query");
    CHECK(strcmp(query, "4.4.8.8.bl.spamcop.net.") == 0,
        "reverse IPv4 octets and append SpamCop zone");
    CHECK(spamcop_build_query("192.168.1.1", query, sizeof(query)) == -1,
        "reject private IPv4");
    CHECK(spamcop_build_query("2001:4860:4860::8888", query,
        sizeof(query)) == -1, "do not invent unsupported IPv6 query zone");
    CHECK(spamcop_check("2001:4860:4860::8888", code, sizeof(code)) ==
        SPAMCOP_UNSUPPORTED_IP, "report IPv6 as unsupported, not clean");
    CHECK(spamcop_check("192.168.1.1", code, sizeof(code)) ==
        SPAMCOP_INVALID_IP, "reject private address before DNS");
    puts("PASS: SpamCop SCBL query construction and address validation");
    return 0;
}
