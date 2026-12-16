#include "ip_reputation_feed_trie.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

struct ip_rep_feed_trie_node {
    uint32_t child[2];
    uint16_t source_mask;
};

struct ip_rep_feed_trie {
    struct ip_rep_feed_trie_node *nodes;
    size_t node_count;
    size_t node_capacity;
    uint32_t ipv4_root;
    uint32_t ipv6_root;
};

static int
trie_grow(struct ip_rep_feed_trie *trie)
{
    size_t capacity;
    struct ip_rep_feed_trie_node *nodes;

    if (trie->node_count >= IP_REP_FEED_TRIE_MAX_NODES)
        return -1;
    if (trie->node_count < trie->node_capacity)
        return 0;

    capacity = trie->node_capacity ? trie->node_capacity * 2U : 256U;
    if (capacity > IP_REP_FEED_TRIE_MAX_NODES)
        capacity = IP_REP_FEED_TRIE_MAX_NODES;
    if (capacity <= trie->node_capacity ||
        capacity > SIZE_MAX / sizeof(*nodes))
        return -1;

    nodes = realloc(trie->nodes, capacity * sizeof(*nodes));
    if (!nodes)
        return -1;
    memset(nodes + trie->node_capacity, 0,
        (capacity - trie->node_capacity) * sizeof(*nodes));
    trie->nodes = nodes;
    trie->node_capacity = capacity;
    return 0;
}

static int
prefix_valid(const struct ip_rep_feed_prefix *prefix)
{
    size_t address_length, whole_bytes, i;
    unsigned remaining_bits;
    int max_bits;

    if (prefix->family == AF_INET) {
        address_length = 4U;
        max_bits = 32;
    } else if (prefix->family == AF_INET6) {
        address_length = 16U;
        max_bits = 128;
    } else {
        return 0;
    }
    if (prefix->prefix_length > max_bits)
        return 0;

    whole_bytes = prefix->prefix_length / 8U;
    remaining_bits = prefix->prefix_length % 8U;
    if (remaining_bits != 0) {
        unsigned char host_mask =
            (unsigned char)((1U << (8U - remaining_bits)) - 1U);
        if ((prefix->address[whole_bytes] & host_mask) != 0)
            return 0;
        whole_bytes++;
    }
    for (i = whole_bytes; i < address_length; i++) {
        if (prefix->address[i] != 0)
            return 0;
    }
    return 1;
}

static unsigned
address_bit(const unsigned char *address, unsigned bit)
{
    return (unsigned)((address[bit / 8U] >> (7U - (bit % 8U))) & 1U);
}

static int
insert_prefix(struct ip_rep_feed_trie *trie,
    const struct ip_rep_feed_trie_item *item)
{
    uint32_t node;
    unsigned bit;

    node = item->prefix.family == AF_INET ?
        trie->ipv4_root : trie->ipv6_root;
    for (bit = 0; bit < item->prefix.prefix_length; bit++) {
        unsigned direction = address_bit(item->prefix.address, bit);
        uint32_t next = trie->nodes[node].child[direction];

        if (next == 0) {
            if (trie_grow(trie) != 0)
                return -1;
            next = (uint32_t)trie->node_count;
            trie->node_count++;
            trie->nodes[node].child[direction] = next;
        }
        node = next;
    }
    trie->nodes[node].source_mask |=
        (uint16_t)(1U << item->source_index);
    return 0;
}

int
ip_rep_feed_trie_build(const struct ip_rep_feed_trie_item *items,
    size_t item_count, struct ip_rep_feed_trie **trie_out)
{
    struct ip_rep_feed_trie *trie;
    size_t i;

    if (trie_out)
        *trie_out = NULL;
    if (!trie_out || (!items && item_count != 0) ||
        item_count > IP_REP_FEED_TRIE_MAX_PREFIXES)
        return -1;

    trie = calloc(1, sizeof(*trie));
    if (!trie)
        return -1;

    if (trie_grow(trie) != 0)
        goto fail;
    trie->node_count = 1U;
    trie->ipv4_root = 0U;

    if (trie_grow(trie) != 0)
        goto fail;
    trie->ipv6_root = (uint32_t)trie->node_count;
    trie->node_count++;

    for (i = 0; i < item_count; i++) {
        if (items[i].source_index >= 16U ||
            !prefix_valid(&items[i].prefix) ||
            insert_prefix(trie, &items[i]) != 0)
            goto fail;
    }

    *trie_out = trie;
    return 0;

fail:
    ip_rep_feed_trie_destroy(trie);
    return -1;
}

void
ip_rep_feed_trie_destroy(struct ip_rep_feed_trie *trie)
{
    if (!trie)
        return;
    free(trie->nodes);
    memset(trie, 0, sizeof(*trie));
    free(trie);
}

int
ip_rep_feed_trie_lookup(const struct ip_rep_feed_trie *trie,
    int family, const unsigned char *address, uint16_t *source_mask)
{
    uint32_t node;
    unsigned bit, max_bits;
    uint16_t matches;

    if (source_mask)
        *source_mask = 0;
    if (!trie || !address || !source_mask || !trie->nodes)
        return -1;
    if (family == AF_INET) {
        node = trie->ipv4_root;
        max_bits = 32U;
    } else if (family == AF_INET6) {
        node = trie->ipv6_root;
        max_bits = 128U;
    } else {
        return -1;
    }

    matches = trie->nodes[node].source_mask;
    for (bit = 0; bit < max_bits; bit++) {
        unsigned direction = address_bit(address, bit);
        node = trie->nodes[node].child[direction];
        if (node == 0)
            break;
        matches |= trie->nodes[node].source_mask;
    }
    *source_mask = matches;
    return 0;
}

size_t
ip_rep_feed_trie_node_count(const struct ip_rep_feed_trie *trie)
{
    return trie ? trie->node_count : 0;
}
