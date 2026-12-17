#ifndef AIRBOTZ_IP_REPUTATION_FEED_RECOVERY_H
#define AIRBOTZ_IP_REPUTATION_FEED_RECOVERY_H

#include "ip_reputation_feed_approval_store.h"
#include "ip_reputation_feed_cycle_store.h"
#include "ip_reputation_feed_store.h"
#include "ip_reputation_feed_snapshot.h"
#include "ip_reputation_feed_cycle.h"

#define IP_REP_FEED_RECOVERY_MAX_SOURCES IP_REP_FEED_APPROVAL_CODEC_MAX_RECORDS

enum ip_rep_feed_recovery_snapshot_state {
    IP_REP_FEED_RECOVERY_NOT_AUTHORIZED = 0,
    IP_REP_FEED_RECOVERY_SNAPSHOT_ABSENT,
    IP_REP_FEED_RECOVERY_SNAPSHOT_VALID,
    IP_REP_FEED_RECOVERY_SNAPSHOT_INVALID
};

struct ip_rep_feed_recovery {
    struct ip_rep_feed_approval approvals[IP_REP_FEED_RECOVERY_MAX_SOURCES];
    struct ip_rep_feed_batch_entry entries[IP_REP_FEED_RECOVERY_MAX_SOURCES];
    struct ip_rep_feed_cycle_state cycle_states[IP_REP_FEED_RECOVERY_MAX_SOURCES];
    struct ip_rep_feed_metadata metadata[IP_REP_FEED_RECOVERY_MAX_SOURCES];
    enum ip_rep_feed_recovery_snapshot_state snapshot_states[
        IP_REP_FEED_RECOVERY_MAX_SOURCES];
    /* 0 restored, 1 not attempted, -1 could not install a valid snapshot. */
    int prefix_restore_results[IP_REP_FEED_RECOVERY_MAX_SOURCES];
    size_t approval_count;
    int cycle_state_result;
    struct ip_rep_feed_store reputation_store;
};

/* Initialize/destroy the owned in-memory recovery result. */
void ip_rep_feed_recovery_init(struct ip_rep_feed_recovery *recovery);
void ip_rep_feed_recovery_destroy(struct ip_rep_feed_recovery *recovery);

/*
 * Restore in fail-closed order: approvals, source-keyed cycle state, then
 * approved snapshot metadata and (only for reputation-approved sources)
 * prefixes. Returns 0 when approval policy was restored, 1 when no approval
 * file exists, and -1 for corrupt/inaccessible approval or cycle state.
 *
 * Invalid/expired individual feed snapshots are reported per source and are
 * never treated as first-run absence. A missing approved snapshot is reported
 * as ABSENT and remains eligible for a later explicit scheduler decision.
 * This function performs no downloads, executor calls, scheduling, daemon
 * integration, PF changes or other network activity.
 *
 * refresh_interval_seconds is copied to each recovered batch entry. The
 * caller must serialize storage and recovery-store access.
 */
int ip_rep_feed_recovery_restore(struct ip_rep_feed_recovery *recovery,
    time_t now, unsigned refresh_interval_seconds);

/* Run a bounded durable batch from successfully restored policy/state. */
/*
 * Force one explicitly selected, currently download-approved source through
 * the normal HTTPS/validation/snapshot pipeline, then durably record its cycle.
 * The refresh interval and prior terminal cycle result do not suppress this
 * explicit administrator request.
 */
int ip_rep_feed_recovery_refresh_source_durable(
    struct ip_rep_feed_recovery *recovery, const char *source_id, time_t now,
    enum ip_rep_feed_cycle_result *cycle_result, size_t *prefix_count);

int ip_rep_feed_recovery_run_batch_durable(
    struct ip_rep_feed_recovery *recovery, time_t now,
    size_t max_dispatch, size_t start_cursor,
    unsigned base_delay_seconds, unsigned max_delay_seconds,
    size_t *executed_count, size_t *next_cursor);

#endif
