#ifndef AIRBOTZ_IP_REPUTATION_FEED_AGGREGATE_H
#define AIRBOTZ_IP_REPUTATION_FEED_AGGREGATE_H

#include "ip_reputation.h"
#include "ip_reputation_feed_store.h"

#include <stddef.h>
#include <time.h>

/*
 * Feed matches are reported separately from API/DNSBL observations.
 * A feed non-match is not a negative reputation result and never increases
 * evaluated_sources. Feed groups are deduplicated by approved provenance.
 */
struct ip_rep_combined_summary {
    struct ip_rep_summary providers;
    size_t feed_listed_groups;
};

/*
 * Aggregate ordinary provider observations and, for the malicious category,
 * add the number of fresh independent approved feed groups matching address.
 * The caller must have explicitly loaded reputation-approved feeds.
 */
int ip_rep_aggregate_with_feeds(enum ip_rep_category category,
    const struct ip_rep_observation *observations, size_t observation_count,
    const struct ip_rep_feed_store *feed_store, const char *address,
    time_t now, struct ip_rep_combined_summary *summary);

#endif
