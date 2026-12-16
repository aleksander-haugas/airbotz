#ifndef AIRBOTZ_IP_REPUTATION_FEED_INGEST_H
#define AIRBOTZ_IP_REPUTATION_FEED_INGEST_H

#include "ip_reputation_feed_validate.h"

#include <stddef.h>
#include <time.h>

/*
 * Validate already acquired feed bytes and persist a source-bound snapshot.
 * The caller is responsible for obtaining the bytes through the approved
 * downloader. Storage must already be initialized. No activation, scheduling,
 * aggregation, or PF changes are performed.
 */
int ip_rep_feed_acquire_approved(
    const struct ip_rep_feed_approval *approval, time_t now,
    struct ip_rep_feed_metadata *metadata, size_t *prefix_count);

int ip_rep_feed_ingest_approved(
    const struct ip_rep_feed_approval *approval,
    time_t now, time_t fetched_at, const void *feed, size_t feed_length,
    struct ip_rep_feed_metadata *metadata, size_t *prefix_count);

#endif
