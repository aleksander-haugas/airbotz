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

static const char *
psbl_result_name(enum psbl_result result)
{
    switch (result) {
    case PSBL_LISTED: return "LISTED";
    case PSBL_NOT_LISTED: return "NOT_LISTED";
    case PSBL_DNS_ERROR: return "DNS_ERROR";
    case PSBL_INVALID_IP: return "INVALID_IP";
    case PSBL_UNSUPPORTED_IP: return "UNSUPPORTED_IP";
    default: return "UNKNOWN";
    }
}

int
main(int argc, char **argv)
{
    char query[128];

    if (argc == 3 && strcmp(argv[1], "--live") == 0) {
        enum psbl_result result = psbl_check(argv[2]);
        printf("PSBL_RESULT=%s\\n", psbl_result_name(result));
        return result == PSBL_LISTED || result == PSBL_NOT_LISTED ? 0 : 2;
    }
    if (argc != 1) {
        fprintf(stderr, "Usage: %s [--live PUBLIC_IPV4]\\n", argv[0]);
        return 2;
    }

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
