#ifndef AIRBOTZ_IP_REPUTATION_FEED_INGEST_H
#define AIRBOTZ_IP_REPUTATION_FEED_INGEST_H

#include "ip_reputation_feed_validate.h"
#include "ip_reputation_feed.h"
#include "ip_reputation_feed_cycle.h"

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

/*
 * Executor adapter for ip_rep_feed_cycle_run_batch_durable(). It performs one
 * approved HTTPS acquisition, validates the response, and saves the snapshot.
 * Transport failures map to RETRY, policy denial to BLOCKED, deterministic
 * response/validation failures to INVALID, and snapshot storage failures to
 * RETRY. It never activates prefixes or changes PF.
 */
enum ip_rep_feed_cycle_result ip_rep_feed_acquire_cycle_executor(
    size_t source_index, const struct ip_rep_feed_batch_entry *entry,
    time_t now, void *context);

/*
 * Restore canonical prefixes only from a current, matching approved snapshot.
 * Output prefixes and metadata are cleared on failure. This does not activate
 * the feed or add it to reputation aggregation.
 */
int ip_rep_feed_restore_approved(
    const struct ip_rep_feed_approval *approval, time_t now,
    struct ip_rep_feed_metadata *metadata,
    struct ip_rep_feed_prefix *prefixes, size_t prefix_capacity,
    size_t *prefix_count);

/* Optional restore: 0 loaded, 1 snapshot absent, -1 invalid, expired or I/O.
 * Outputs are cleared for both non-success results. */
int ip_rep_feed_restore_approved_optional(
    const struct ip_rep_feed_approval *approval, time_t now,
    struct ip_rep_feed_metadata *metadata,
    struct ip_rep_feed_prefix *prefixes, size_t prefix_capacity,
    size_t *prefix_count);

#endif
