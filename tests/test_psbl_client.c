#define _POSIX_C_SOURCE 200809L
#include "psbl_client.h"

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

    CHECK(psbl_build_query("8.8.4.4", query, sizeof(query)) == 0,
        "build public IPv4 query");
    CHECK(strcmp(query, "4.4.8.8.psbl.surriel.com.") == 0,
        "reverse IPv4 octets and append PSBL zone");
    CHECK(psbl_build_query("192.168.1.1", query, sizeof(query)) == -1,
        "reject private IPv4");
    CHECK(psbl_build_query("2001:4860:4860::8888", query,
        sizeof(query)) == -1, "reject unsupported IPv6");
    CHECK(psbl_build_query("8.8.8.8", query, 4) == -1,
        "reject undersized query buffer");

    puts("PASS: PSBL query construction and public IPv4 validation");
    return 0;
}
