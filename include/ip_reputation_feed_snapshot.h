#ifndef AIRBOTZ_IP_REPUTATION_FEED_SNAPSHOT_H
#define AIRBOTZ_IP_REPUTATION_FEED_SNAPSHOT_H

#include "ip_reputation_feed_metadata.h"

#include "storage.h"

#define IP_REP_FEED_SNAPSHOT_MAX_BYTES STORAGE_IP_REPUTATION_FEED_MAX_BYTES

int ip_rep_feed_snapshot_encode(const struct ip_rep_feed_metadata *metadata,
    const void *feed, size_t feed_length, void *output, size_t output_capacity,
    size_t *output_length);
int ip_rep_feed_snapshot_decode(const void *snapshot, size_t snapshot_length,
    struct ip_rep_feed_metadata *metadata, void *feed, size_t feed_capacity,
    size_t *feed_length);
int ip_rep_feed_snapshot_save(const struct ip_rep_feed_metadata *metadata,
    const void *feed, size_t feed_length);
int ip_rep_feed_snapshot_load(const char *source_id,
    struct ip_rep_feed_metadata *metadata, void *feed, size_t feed_capacity,
    size_t *feed_length);

#endif
