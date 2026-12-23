#include "ip_reputation_feed_approval_store.h"
#include "ip_reputation_feed_catalog.h"
#include "storage.h"

#include <string.h>

#define APPROVAL_STORE_KEY "approvals"

int
ip_rep_feed_approval_store_save(
    const struct ip_rep_feed_approval *records, size_t count, time_t now)
{
    unsigned char encoded[IP_REP_FEED_APPROVAL_CODEC_MAX_BYTES];
    size_t encoded_length = 0;

    if (ip_rep_feed_approval_codec_encode(records, count, now, encoded,
            sizeof(encoded), &encoded_length) != 0)
        return -1;
    return storage_save_ip_reputation_feed_snapshot(APPROVAL_STORE_KEY,
        encoded, encoded_length);
}

int
ip_rep_feed_approval_store_restore(
    struct ip_rep_feed_approval *records, size_t capacity,
    size_t *record_count, time_t now)
{
    unsigned char encoded[IP_REP_FEED_APPROVAL_CODEC_MAX_BYTES];
    struct ip_rep_feed_approval decoded[
        IP_REP_FEED_APPROVAL_CODEC_MAX_RECORDS];
    struct ip_rep_feed_approval ordered[
        IP_REP_FEED_APPROVAL_CODEC_MAX_RECORDS];
    size_t encoded_length = 0, decoded_count = 0, ordered_count = 0;
    size_t i, j;
    int load_result;

    if (record_count)
        *record_count = 0;
    if (!record_count || (!records && capacity) ||
        capacity > IP_REP_FEED_APPROVAL_CODEC_MAX_RECORDS || now <= 0)
        return -1;

    load_result = storage_load_ip_reputation_feed_snapshot_optional(
        APPROVAL_STORE_KEY, encoded, sizeof(encoded), &encoded_length);
    if (load_result == 1)
        return 1;
    if (load_result != 0 ||
        ip_rep_feed_approval_codec_decode(encoded, encoded_length, now,
            decoded, IP_REP_FEED_APPROVAL_CODEC_MAX_RECORDS,
            &decoded_count) != 0)
        return -1;

    memset(ordered, 0, sizeof(ordered));
    for (i = 0; i < ip_rep_feed_catalog_count(); i++) {
        const struct ip_rep_feed_candidate *candidate =
            ip_rep_feed_catalog_get(i);
        if (!candidate ||
            candidate->kind != IP_REP_FEED_CANDIDATE_COMMUNITY)
            continue;
        for (j = 0; j < decoded_count; j++) {
            if (strcmp(candidate->source_id, decoded[j].source_id) == 0) {
                if (ordered_count >= IP_REP_FEED_APPROVAL_CODEC_MAX_RECORDS)
                    return -1;
                ordered[ordered_count++] = decoded[j];
                break;
            }
        }
    }

    /* Every decoded source must still be represented by the current
     * community-feed catalogue; never silently retain an unknown approval. */
    if (ordered_count != decoded_count || ordered_count > capacity)
        return -1;
    if (ordered_count)
        memcpy(records, ordered, ordered_count * sizeof(ordered[0]));
    *record_count = ordered_count;
    return 0;
}
