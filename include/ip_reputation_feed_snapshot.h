#ifndef AIRBOTZ_IP_REPUTATION_FEED_SNAPSHOT_H
#define AIRBOTZ_IP_REPUTATION_FEED_SNAPSHOT_H

#include "ip_reputation_feed_metadata.h"
#include "ip_reputation_feed_approval.h"

#include "storage.h"

#define IP_REP_FEED_SNAPSHOT_MAX_BYTES STORAGE_IP_REPUTATION_FEED_MAX_BYTES

int ip_rep_feed_snapshot_encode(const struct ip_rep_feed_metadata *metadata,
    const void *feed, size_t feed_length, void *output, size_t output_capacity,
    size_t *output_length);
int ip_rep_feed_snapshot_decode(const void *snapshot, size_t snapshot_length,
    struct ip_rep_feed_metadata *metadata, void *feed, size_t feed_capacity,
    size_t *feed_length);

/*
 * Low-level persistence primitive for already validated internal callers.
 * External acquisition paths must use save_approved() so the source review,
 * endpoint, provenance, resource limits and expiry are checked first.
 */
int ip_rep_feed_snapshot_save(const struct ip_rep_feed_metadata *metadata,
    const void *feed, size_t feed_length);
int ip_rep_feed_snapshot_save_approved(
    const struct ip_rep_feed_approval *approval,
    const struct ip_rep_feed_metadata *metadata, const void *feed,
    size_t feed_length, time_t now);
int ip_rep_feed_snapshot_load(const char *source_id,
    struct ip_rep_feed_metadata *metadata, void *feed, size_t feed_capacity,
    size_t *feed_length);

/* Restore with explicit absence semantics: 0 loaded, 1 absent, -1 invalid,
 * expired, incompatible or inaccessible. Output metadata/feed stay empty on
 * either non-success result; feed_length is zero. */
int ip_rep_feed_snapshot_load_approved_optional(
    const struct ip_rep_feed_approval *approval, time_t now,
    struct ip_rep_feed_metadata *metadata, void *feed, size_t feed_capacity,
    size_t *feed_length);

/* Restore only while the matching download approval remains current. */
int ip_rep_feed_snapshot_load_approved(
    const struct ip_rep_feed_approval *approval, time_t now,
    struct ip_rep_feed_metadata *metadata, void *feed, size_t feed_capacity,
    size_t *feed_length);

#endif
