#ifndef AIRBOTZ_IP_REPUTATION_FEED_STORE_H
#define AIRBOTZ_IP_REPUTATION_FEED_STORE_H

#include "ip_reputation_feed.h"
#include "ip_reputation_feed_approval.h"
#include "ip_reputation_feed_trie.h"

#include <stddef.h>
#include <time.h>

#define IP_REP_FEED_STORE_MAX_SOURCES 16U
#define IP_REP_FEED_STORE_MAX_PREFIXES 32768U

struct ip_rep_feed_store_entry {
    int active;
    char source_id[IP_REP_FEED_CATALOG_ID_LEN];
    char independence_group[IP_REP_FEED_CATALOG_GROUP_LEN];
    time_t expires_at;
    time_t approval_expires_at;
    size_t prefix_count;
    struct ip_rep_feed_prefix *prefixes;
};

struct ip_rep_feed_store {
    struct ip_rep_feed_store_entry entries[IP_REP_FEED_STORE_MAX_SOURCES];
    size_t total_prefixes;
    struct ip_rep_feed_trie *index;
};

/*
 * This bounded in-memory cache is deliberately separate from acquisition,
 * persistence, reputation aggregation and PF. Callers must serialize access.
 */
void ip_rep_feed_store_init(struct ip_rep_feed_store *store);
void ip_rep_feed_store_destroy(struct ip_rep_feed_store *store);

/*
 * Load only a current snapshot whose approval explicitly permits reputation
 * use. A failed replacement leaves the previous source entry unchanged.
 */
int ip_rep_feed_store_load_approved(
    struct ip_rep_feed_store *store,
    const struct ip_rep_feed_approval *approval, time_t now);

/* Optional recovery: 0 loaded, 1 snapshot absent, -1 invalid/expired/I/O.
 * Non-success leaves an existing source entry unchanged, except an invalid
 * or withdrawn approval, which retains the normal immediate-revocation gate. */
int ip_rep_feed_store_restore_approved_optional(
    struct ip_rep_feed_store *store,
    const struct ip_rep_feed_approval *approval, time_t now);

/* Remove a source, returning 0 if removed and -1 if absent or invalid. */
int ip_rep_feed_store_remove(struct ip_rep_feed_store *store,
    const char *source_id);

/* Remove entries whose feed or approval review deadline is <= now. */
size_t ip_rep_feed_store_expire(struct ip_rep_feed_store *store, time_t now);

/*
 * Count distinct independence groups containing an IPv4 or IPv6 address.
 * Multiple feeds sharing one provenance group count once. Returns 0 on a
 * valid query (including no matches), -1 on invalid input. Expired entries
 * are ignored even before an explicit expire() call.
 */
int ip_rep_feed_store_contains(const struct ip_rep_feed_store *store,
    const char *address, time_t now, size_t *independent_groups);

size_t ip_rep_feed_store_source_count(const struct ip_rep_feed_store *store);
size_t ip_rep_feed_store_prefix_count(const struct ip_rep_feed_store *store);

#endif
