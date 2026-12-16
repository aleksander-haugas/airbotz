#include "ip_reputation_feed_aggregate.h"

#include <string.h>

int
ip_rep_aggregate_with_feeds(enum ip_rep_category category,
    const struct ip_rep_observation *observations, size_t observation_count,
    const struct ip_rep_feed_store *feed_store, const char *address,
    time_t now, struct ip_rep_combined_summary *summary)
{
    size_t feed_groups = 0;

    if (!summary || !feed_store || now <= 0)
        return -1;
    memset(summary, 0, sizeof(*summary));

    if (ip_rep_aggregate(category, observations, observation_count,
            now, &summary->providers) != 0)
        return -1;

    if (category != IP_REP_CATEGORY_MALICIOUS)
        return 0;
    if (!address)
        return -1;
    if (ip_rep_feed_store_contains(feed_store, address, now,
            &feed_groups) != 0) {
        memset(summary, 0, sizeof(*summary));
        return -1;
    }

    summary->feed_listed_groups = feed_groups;
    return 0;
}
