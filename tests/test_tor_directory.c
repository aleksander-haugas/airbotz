#include "tor_directory.h"

#include <stdio.h>
#include <string.h>

#define CHECK(x, m) do { if (!(x)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

int
main(void)
{
    static const char document[] =
        "{\"version\":\"1.\",\"relays_published\":\"2026-12-19 12:00:00\","
        "\"relays\":["
        "{\"nickname\":\"relayone\",\"fingerprint\":\"0123456789012345678901234567890123456789\","
        "\"or_addresses\":[\"8.8.8.8:9001\",\"[2606:4700:4700::1111]:443\"],"
        "\"exit_addresses\":[\"8.8.8.8\",\"1.1.1.1\"]},"
        "{\"nickname\":\"relaytwo\",\"or_addresses\":[\"9.9.9.9:9001\"],"
        "\"exit_addresses\":[]}"
        "]}";
    struct tor_directory_address addresses[8];
    size_t count = 0, i;
    int found_v6 = 0, found_exit = 0, found_non_exit = 0;

    CHECK(tor_directory_parse(document, sizeof(document) - 1,
        addresses, 8, &count) == 0, "parse valid Onionoo details");
    CHECK(count == 4, "deduplicate shared OR and exit address");
    for (i = 0; i < count; i++) {
        if (strcmp(addresses[i].address, "2606:4700:4700::1111") == 0)
            found_v6 = 1;
        if (strcmp(addresses[i].address, "8.8.8.8") == 0 &&
            addresses[i].is_exit)
            found_exit = 1;
        if (strcmp(addresses[i].address, "9.9.9.9") == 0 &&
            !addresses[i].is_exit)
            found_non_exit = 1;
    }
    CHECK(found_v6, "retain public IPv6 relay address");
    CHECK(found_exit, "mark exit address even when also OR address");
    CHECK(found_non_exit, "retain non-exit relay address");
    {
        int is_exit = 0;
        CHECK(tor_directory_lookup(addresses, count, "8.8.8.8",
            &is_exit) == 1 && is_exit,
            "identify IPv4 Tor exit address");
        CHECK(tor_directory_lookup(addresses, count,
            "2606:4700:4700::1111", &is_exit) == 1 && !is_exit,
            "identify IPv6 Tor relay address");
        CHECK(tor_directory_lookup(addresses, count, "4.2.2.2",
            &is_exit) == 0, "identify IP absent from Tor directory");
        CHECK(tor_directory_lookup(addresses, count, "192.0.2.1",
            &is_exit) == -1, "reject non-public IP lookup");
        CHECK(tor_directory_lookup(addresses, count, "not-an-ip",
            &is_exit) == -1, "reject malformed IP lookup");
    }
    count = 99;
    CHECK(tor_directory_parse("{\"relays\":[]}", 13, addresses, 8,
        &count) != 0 && count == 0, "reject empty relay directory");
    CHECK(tor_directory_parse("{\"relays\":[{}]}", 14, addresses, 8,
        &count) != 0, "reject relay directory without public addresses");
    CHECK(tor_directory_parse(document, sizeof(document) - 1,
        addresses, 2, &count) != 0 && count == 0,
        "reject address capacity overflow");
    CHECK(tor_directory_parse("not-json", 8, addresses, 8, &count) != 0,
        "reject malformed JSON");
    CHECK(tor_directory_parse(document, TOR_DIRECTORY_JSON_MAX_BYTES + 1U,
        addresses, 8, &count) != 0, "reject oversized document");

    puts("PASS: Onionoo relay directory parsing, IPv4/IPv6 normalization and exit classification");
    return 0;
}
