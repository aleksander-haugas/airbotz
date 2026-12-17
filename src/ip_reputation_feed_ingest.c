#include "ip_reputation_feed_ingest.h"

#include "ip_reputation_feed.h"
#include "ip_reputation_feed_snapshot.h"
#include "ip_reputation_feed_download.h"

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

int
ip_rep_feed_acquire_approved(
    const struct ip_rep_feed_approval *approval, time_t now,
    struct ip_rep_feed_metadata *metadata, size_t *prefix_count)
{
    unsigned char *feed;
    size_t feed_length = 0;
    int result;

    if (metadata)
        memset(metadata, 0, sizeof(*metadata));
    if (prefix_count)
        *prefix_count = 0;
    if (!approval || !metadata || !prefix_count || now <= 0 ||
        approval->max_bytes == 0 ||
        approval->max_bytes > IP_REP_FEED_APPROVAL_MAX_BYTES)
        return -1;

    feed = malloc(approval->max_bytes);
    if (!feed)
        return -1;

    result = ip_rep_feed_download_https(approval, now, feed,
        approval->max_bytes, &feed_length);
    if (result == 0)
        result = ip_rep_feed_ingest_approved(approval, now, now, feed,
            feed_length, metadata, prefix_count);

    memset(feed, 0, approval->max_bytes);
    free(feed);
    return result;
}

enum ip_rep_feed_cycle_result
ip_rep_feed_acquire_cycle_executor(
    size_t source_index, const struct ip_rep_feed_batch_entry *entry,
    time_t now, void *context)
{
    const struct ip_rep_feed_approval *approval;
    struct ip_rep_feed_metadata metadata;
    struct ip_rep_feed_prefix *prefixes = NULL;
    unsigned char *feed = NULL;
    size_t feed_length = 0, prefix_count = 0;
    enum ip_rep_feed_download_result download_result;
    enum ip_rep_feed_cycle_result result = IP_REP_FEED_CYCLE_INVALID;
    int save_result;

    struct ip_rep_feed_metadata *metadata_out = context;

    (void)source_index;
    if (!entry || !entry->approval || now <= 0)
        return IP_REP_FEED_CYCLE_INVALID;
    approval = entry->approval;

    if (approval->download_approved != 1 ||
        (approval->state != IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED &&
         approval->state != IP_REP_FEED_APPROVAL_REPUTATION_APPROVED))
        return IP_REP_FEED_CYCLE_BLOCKED;
    if (approval->max_bytes == 0 ||
        approval->max_bytes > IP_REP_FEED_APPROVAL_MAX_BYTES ||
        approval->max_prefixes == 0 ||
        approval->max_prefixes > IP_REP_FEED_MAX_PREFIXES)
        return IP_REP_FEED_CYCLE_INVALID;

    feed = malloc(approval->max_bytes);
    prefixes = calloc(approval->max_prefixes, sizeof(*prefixes));
    if (!feed || !prefixes) {
        result = IP_REP_FEED_CYCLE_RETRY;
        goto done;
    }

    download_result = ip_rep_feed_download_https_result(approval, now,
        feed, approval->max_bytes, &feed_length);
    if (download_result == IP_REP_FEED_DOWNLOAD_RETRY) {
        result = IP_REP_FEED_CYCLE_RETRY;
        goto done;
    }
    if (download_result == IP_REP_FEED_DOWNLOAD_BLOCKED) {
        result = IP_REP_FEED_CYCLE_BLOCKED;
        goto done;
    }
    if (download_result != IP_REP_FEED_DOWNLOAD_SUCCESS) {
        result = IP_REP_FEED_CYCLE_INVALID;
        goto done;
    }

    if (ip_rep_feed_validate_acquired(approval, now, now, feed,
            feed_length, prefixes, approval->max_prefixes, &prefix_count,
            &metadata) != 0) {
        result = IP_REP_FEED_CYCLE_INVALID;
        goto done;
    }

    save_result = ip_rep_feed_snapshot_save_approved(approval, &metadata,
        feed, feed_length, now);
    result = save_result == 0 ? IP_REP_FEED_CYCLE_SUCCESS :
        IP_REP_FEED_CYCLE_RETRY;
    if (result == IP_REP_FEED_CYCLE_SUCCESS && metadata_out)
        *metadata_out = metadata;

done:
    if (feed) {
        memset(feed, 0, approval->max_bytes);
        free(feed);
    }
    free(prefixes);
    return result;
}

int
ip_rep_feed_restore_approved(
    const struct ip_rep_feed_approval *approval, time_t now,
    struct ip_rep_feed_metadata *metadata,
    struct ip_rep_feed_prefix *prefixes, size_t prefix_capacity,
    size_t *prefix_count)
{
    struct ip_rep_feed_metadata restored_metadata;
    unsigned char *feed = NULL;
    size_t feed_length = 0, parsed_count = 0;
    int result = -1;

    if (prefix_count)
        *prefix_count = 0;
    if (metadata)
        memset(metadata, 0, sizeof(*metadata));
    if (prefixes && prefix_capacity > 0 &&
        prefix_capacity <= IP_REP_FEED_MAX_PREFIXES)
        memset(prefixes, 0, prefix_capacity * sizeof(*prefixes));
    if (!approval || !metadata || !prefixes || !prefix_count ||
        prefix_capacity == 0 ||
        prefix_capacity > IP_REP_FEED_MAX_PREFIXES ||
        approval->max_prefixes == 0 ||
        approval->max_prefixes > IP_REP_FEED_MAX_PREFIXES ||
        prefix_capacity > approval->max_prefixes ||
        approval->max_bytes == 0 ||
        approval->max_bytes > IP_REP_FEED_APPROVAL_MAX_BYTES ||
        now <= 0)
        return -1;

    feed = malloc(approval->max_bytes);
    if (!feed)
        return -1;

    if (ip_rep_feed_snapshot_load_approved(approval, now,
            &restored_metadata, feed, approval->max_bytes,
            &feed_length) != 0)
        goto done;

    if (restored_metadata.prefix_count > prefix_capacity ||
        ip_rep_feed_parse_source(approval->source_id, (const char *)feed,
            feed_length, prefixes, prefix_capacity, &parsed_count) != 0 ||
        parsed_count != restored_metadata.prefix_count)
        goto done;

    *metadata = restored_metadata;
    *prefix_count = parsed_count;
    result = 0;

done:
    if (result != 0) {
        memset(prefixes, 0, prefix_capacity * sizeof(*prefixes));
        memset(metadata, 0, sizeof(*metadata));
        *prefix_count = 0;
    }
    memset(feed, 0, approval->max_bytes);
    free(feed);
    return result;
}


int
ip_rep_feed_restore_approved_optional(
    const struct ip_rep_feed_approval *approval, time_t now,
    struct ip_rep_feed_metadata *metadata,
    struct ip_rep_feed_prefix *prefixes, size_t prefix_capacity,
    size_t *prefix_count)
{
    struct ip_rep_feed_metadata restored_metadata;
    unsigned char *feed = NULL;
    size_t feed_length = 0, parsed_count = 0;
    int result = -1;

    if (prefix_count)
        *prefix_count = 0;
    if (metadata)
        memset(metadata, 0, sizeof(*metadata));
    if (prefixes && prefix_capacity > 0 &&
        prefix_capacity <= IP_REP_FEED_MAX_PREFIXES)
        memset(prefixes, 0, prefix_capacity * sizeof(*prefixes));
    if (!approval || !metadata || !prefixes || !prefix_count ||
        prefix_capacity == 0 ||
        prefix_capacity > IP_REP_FEED_MAX_PREFIXES ||
        approval->max_prefixes == 0 ||
        approval->max_prefixes > IP_REP_FEED_MAX_PREFIXES ||
        prefix_capacity > approval->max_prefixes ||
        approval->max_bytes == 0 ||
        approval->max_bytes > IP_REP_FEED_APPROVAL_MAX_BYTES ||
        now <= 0)
        return -1;

    feed = malloc(approval->max_bytes);
    if (!feed)
        return -1;

    result = ip_rep_feed_snapshot_load_approved_optional(approval, now,
        &restored_metadata, feed, approval->max_bytes, &feed_length);
    if (result != 0)
        goto done;

    result = -1;
    if (restored_metadata.prefix_count > prefix_capacity ||
        ip_rep_feed_parse_source(approval->source_id, (const char *)feed,
            feed_length, prefixes, prefix_capacity, &parsed_count) != 0 ||
        parsed_count != restored_metadata.prefix_count)
        goto done;

    *metadata = restored_metadata;
    *prefix_count = parsed_count;
    result = 0;

done:
    if (result != 0) {
        memset(prefixes, 0, prefix_capacity * sizeof(*prefixes));
        memset(metadata, 0, sizeof(*metadata));
        *prefix_count = 0;
    }
    memset(feed, 0, approval->max_bytes);
    free(feed);
    return result;
}
