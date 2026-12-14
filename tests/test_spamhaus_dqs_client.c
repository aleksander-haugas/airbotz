#include "spamhaus_dqs_client.h"
#include <stdio.h>
#include <string.h>

#define CHECK(x, m) do { if (!(x)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

int
main(void)
{
    const char *key = "0123456789abcdefghijklmnop";
    char query[256];
    CHECK(spamhaus_dqs_key_valid(key), "26-character DQS key accepted");
    CHECK(!spamhaus_dqs_key_valid("short"), "short DQS key rejected");
    CHECK(!spamhaus_dqs_key_valid("0123456789abcdefghijklm!"), "invalid DNS label rejected");
    CHECK(spamhaus_dqs_build_query(key, "8.8.4.4", query, sizeof(query)) == 0,
          "IPv4 query built");
    CHECK(strcmp(query, "4.4.8.8.0123456789abcdefghijklmnop.zen.dq.spamhaus.net") == 0,
          "IPv4 octets reversed and DQS zone formatted");
    CHECK(spamhaus_dqs_build_query(key, "2001:4860:4860::8888",
                                   query, sizeof(query)) == 0,
          "IPv6 query built");
    CHECK(strcmp(query,
          "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.6.8.4.6.8.0.1.0.0.2.0123456789abcdefghijklmnop.zen.dq.spamhaus.net") == 0,
          "IPv6 nibble sequence reversed");
    CHECK(spamhaus_dqs_build_query(key, "192.168.1.1", query, sizeof(query)) != 0,
          "private IPv4 rejected");
    CHECK(spamhaus_dqs_build_query("bad", "8.8.8.8", query, sizeof(query)) != 0,
          "invalid key rejected before DNS");
    puts("PASS: Spamhaus DQS key validation and IPv4/IPv6 ZEN query construction");
    return 0;
}
