#ifndef AIRBOTZ_IP_REPUTATION_FEED_TRIE_H
#define AIRBOTZ_IP_REPUTATION_FEED_TRIE_H

#include "ip_reputation_feed.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define IP_REP_FEED_TRIE_MAX_NODES 8388608U
#define IP_REP_FEED_TRIE_MAX_PREFIXES 262144U

struct ip_rep_feed_trie_item {
    struct ip_rep_feed_prefix prefix;
    uint8_t source_index;
};

struct ip_rep_feed_trie;

/*
 * Build a bounded binary prefix index. source_index identifies one of the
 * store's at-most-16 source slots. Build is all-or-nothing: *trie is NULL
 * unless every prefix is validated and indexed successfully.
 */
int ip_rep_feed_trie_build(const struct ip_rep_feed_trie_item *items,
    size_t item_count, struct ip_rep_feed_trie **trie);

/* Release an index returned by build(). */
void ip_rep_feed_trie_destroy(struct ip_rep_feed_trie *trie);

/*
 * Return a bit for every source with at least one matching prefix. Matching
 * prefixes along the address path are accumulated, preserving overlapping
 * CIDRs and source membership. Invalid arguments return -1.
 */
int ip_rep_feed_trie_lookup(const struct ip_rep_feed_trie *trie,
    int family, const unsigned char *address, uint16_t *source_mask);

/* Number of allocated trie nodes, including the two family roots. */
size_t ip_rep_feed_trie_node_count(const struct ip_rep_feed_trie *trie);

#endif
