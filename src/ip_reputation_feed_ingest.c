#include "ip_reputation_feed_ingest.h"

#include "ip_reputation_feed.h"
#include "ip_reputation_feed_snapshot.h"

#include <stdlib.h>
#include <string.h>

int
ip_rep_feed_ingest_approved(
    const struct ip_rep_feed_approval *approval,
    time_t now, time_t fetched_at, const void *feed, size_t feed_length,
    struct ip_rep_feed_metadata *metadata, size_t *prefix_count)
{
    struct ip_rep_feed_metadata validated;
    struct ip_rep_feed_prefix *prefixes;
    size_t count = 0;
    int result = -1;

    if (prefix_count)
        *prefix_count = 0;
    if (metadata)
        memset(metadata, 0, sizeof(*metadata));
    if (!approval || !feed || !metadata || !prefix_count ||
        approval->max_prefixes == 0 ||
        approval->max_prefixes > IP_REP_FEED_MAX_PREFIXES ||
        feed_length == 0 || feed_length > IP_REP_FEED_MAX_BYTES ||
        feed_length > approval->max_bytes)
        return -1;

    prefixes = calloc(approval->max_prefixes, sizeof(*prefixes));
    if (!prefixes)
        return -1;

    if (ip_rep_feed_validate_acquired(approval, now, fetched_at, feed,
            feed_length, prefixes, approval->max_prefixes, &count,
            &validated) != 0)
        goto done;

    result = ip_rep_feed_snapshot_save_approved(approval, &validated,
        feed, feed_length, now);
    if (result == 0 || result == -2) {
        *metadata = validated;
        *prefix_count = count;
    }

done:
    free(prefixes);
    return result;
}
