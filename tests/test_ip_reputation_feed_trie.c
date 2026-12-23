#include "ip_reputation_feed_trie.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

static int
make_prefix(struct ip_rep_feed_prefix *prefix, int family,
    const char *address, unsigned prefix_length)
{
    memset(prefix, 0, sizeof(*prefix));
    prefix->family = family;
    prefix->prefix_length = (uint8_t)prefix_length;
    return inet_pton(family, address, prefix->address) == 1 ? 0 : -1;
}

int
main(void)
{
    struct ip_rep_feed_trie_item items[6];
    struct ip_rep_feed_trie *trie = NULL;
    unsigned char address[16];
    uint16_t mask = 0;
    size_t nodes;

    memset(items, 0, sizeof(items));
    CHECK(make_prefix(&items[0].prefix, AF_INET, "10.0.0.0", 8) == 0,
        "create IPv4 /8");
    items[0].source_index = 0;
    CHECK(make_prefix(&items[1].prefix, AF_INET, "10.1.0.0", 16) == 0,
        "create overlapping IPv4 /16");
    items[1].source_index = 1;
    CHECK(make_prefix(&items[2].prefix, AF_INET, "10.1.2.0", 24) == 0,
        "create overlapping IPv4 /24");
    items[2].source_index = 2;
    CHECK(make_prefix(&items[3].prefix, AF_INET, "10.1.2.0", 24) == 0,
        "create duplicate IPv4 /24");
    items[3].source_index = 1;
    CHECK(make_prefix(&items[4].prefix, AF_INET6, "2001:db8::", 32) == 0,
        "create IPv6 /32");
    items[4].source_index = 3;
    CHECK(make_prefix(&items[5].prefix, AF_INET6, "2001:db8:1::", 48) == 0,
        "create overlapping IPv6 /48");
    items[5].source_index = 4;

    CHECK(ip_rep_feed_trie_build(items, 6, &trie) == 0 && trie != NULL,
        "build IPv4 and IPv6 prefix index");
    CHECK(inet_pton(AF_INET, "10.1.2.99", address) == 1,
        "parse IPv4 lookup address");
    CHECK(ip_rep_feed_trie_lookup(trie, AF_INET, address, &mask) == 0 &&
        mask == (uint16_t)((1U << 0) | (1U << 1) | (1U << 2)),
        "accumulate all overlapping IPv4 source matches");
    CHECK(inet_pton(AF_INET, "10.9.1.1", address) == 1,
        "parse IPv4 parent-only address");
    CHECK(ip_rep_feed_trie_lookup(trie, AF_INET, address, &mask) == 0 &&
        mask == (uint16_t)(1U << 0),
        "retain matching less-specific IPv4 prefix");
    CHECK(inet_pton(AF_INET, "192.0.2.1", address) == 1,
        "parse unmatched IPv4 address");
    CHECK(ip_rep_feed_trie_lookup(trie, AF_INET, address, &mask) == 0 &&
        mask == 0,
        "return empty mask for unmatched IPv4 address");
    CHECK(inet_pton(AF_INET6, "2001:db8:1::abcd", address) == 1,
        "parse IPv6 lookup address");
    CHECK(ip_rep_feed_trie_lookup(trie, AF_INET6, address, &mask) == 0 &&
        mask == (uint16_t)((1U << 3) | (1U << 4)),
        "accumulate overlapping IPv6 source matches");
    CHECK(ip_rep_feed_trie_lookup(trie, AF_INET, address, &mask) == 0 &&
        mask == 0,
        "keep address families isolated");
    nodes = ip_rep_feed_trie_node_count(trie);
    CHECK(nodes >= 2 && nodes <= IP_REP_FEED_TRIE_MAX_NODES,
        "report bounded node count");
    ip_rep_feed_trie_destroy(trie);
    trie = NULL;

    items[0].prefix.prefix_length = 33;
    CHECK(ip_rep_feed_trie_build(items, 1, &trie) == -1 && trie == NULL,
        "reject invalid IPv4 prefix length without publishing index");
    items[0].prefix.prefix_length = 8;
    items[0].prefix.address[3] = 1;
    CHECK(ip_rep_feed_trie_build(items, 1, &trie) == -1 && trie == NULL,
        "reject non-normalized CIDR network address");
    CHECK(ip_rep_feed_trie_build(NULL, IP_REP_FEED_TRIE_MAX_PREFIXES + 1U,
        &trie) == -1 && trie == NULL,
        "reject prefix count above hard limit");
    CHECK(ip_rep_feed_trie_lookup(NULL, AF_INET, address, &mask) == -1 &&
        mask == 0,
        "reject lookup against absent index");


    memset(items, 0, sizeof(items));
    CHECK(make_prefix(&items[0].prefix, AF_INET, "0.0.0.0", 0) == 0,
        "create IPv4 default route");
    items[0].source_index = 15;
    CHECK(make_prefix(&items[1].prefix, AF_INET, "203.0.113.9", 32) == 0,
        "create IPv4 host route");
    items[1].source_index = 14;
    CHECK(make_prefix(&items[2].prefix, AF_INET6, "::", 0) == 0,
        "create IPv6 default route");
    items[2].source_index = 13;
    CHECK(make_prefix(&items[3].prefix, AF_INET6,
        "2001:db8::1", 128) == 0, "create IPv6 host route");
    items[3].source_index = 12;
    CHECK(ip_rep_feed_trie_build(items, 4, &trie) == 0 && trie != NULL,
        "build default and host route boundaries");
    CHECK(inet_pton(AF_INET, "198.51.100.77", address) == 1,
        "parse IPv4 default route lookup");
    CHECK(ip_rep_feed_trie_lookup(trie, AF_INET, address, &mask) == 0 &&
        mask == (uint16_t)(1U << 15),
        "IPv4 /0 matches and highest source bit is preserved");
    CHECK(inet_pton(AF_INET, "203.0.113.9", address) == 1,
        "parse exact IPv4 host route");
    CHECK(ip_rep_feed_trie_lookup(trie, AF_INET, address, &mask) == 0 &&
        mask == (uint16_t)((1U << 15) | (1U << 14)),
        "IPv4 /32 adds only the exact host source");
    CHECK(inet_pton(AF_INET, "203.0.113.10", address) == 1,
        "parse adjacent IPv4 host");
    CHECK(ip_rep_feed_trie_lookup(trie, AF_INET, address, &mask) == 0 &&
        mask == (uint16_t)(1U << 15),
        "IPv4 /32 does not match an adjacent host");
    CHECK(inet_pton(AF_INET6, "2001:db8::1", address) == 1,
        "parse exact IPv6 host route");
    CHECK(ip_rep_feed_trie_lookup(trie, AF_INET6, address, &mask) == 0 &&
        mask == (uint16_t)((1U << 13) | (1U << 12)),
        "IPv6 /0 and /128 both match the exact host");
    CHECK(inet_pton(AF_INET6, "2001:db8::2", address) == 1,
        "parse adjacent IPv6 host");
    CHECK(ip_rep_feed_trie_lookup(trie, AF_INET6, address, &mask) == 0 &&
        mask == (uint16_t)(1U << 13),
        "IPv6 /128 does not match an adjacent host");
    ip_rep_feed_trie_destroy(trie);
    trie = NULL;

    CHECK(ip_rep_feed_trie_build(NULL, 0, &trie) == 0 && trie != NULL,
        "allow a valid empty trie");
    CHECK(inet_pton(AF_INET, "192.0.2.1", address) == 1,
        "parse lookup for empty trie");
    CHECK(ip_rep_feed_trie_lookup(trie, AF_INET, address, &mask) == 0 &&
        mask == 0, "empty trie returns no source matches");
    ip_rep_feed_trie_destroy(trie);
    trie = NULL;

    puts("PASS: bounded IPv4/IPv6 CIDR trie, overlapping-prefix source masks and invalid-input rejection");
    return 0;
}
