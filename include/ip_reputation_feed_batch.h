#ifndef AIRBOTZ_IP_REPUTATION_FEED_BATCH_H
#define AIRBOTZ_IP_REPUTATION_FEED_BATCH_H

#include "ip_reputation_feed_scheduler.h"

#include <stddef.h>
#include <time.h>

#define IP_REP_FEED_BATCH_MAX_SOURCES 32U
#define IP_REP_FEED_BATCH_MAX_DISPATCH 8U
#define IP_REP_FEED_BATCH_MAX_RETRY_SECONDS (30U * 24U * 60U * 60U)

struct ip_rep_feed_batch_entry {
    const struct ip_rep_feed_approval *approval;
    const struct ip_rep_feed_metadata *metadata;
    int snapshot_present;
    unsigned refresh_interval_seconds;
    time_t retry_after;
};

/*
 * Computes deterministic exponential retry delay. failure_count=1 uses
 * base_delay_seconds; subsequent failures double the delay up to the
 * bounded maximum. No sleeping, persistence, jitter or network activity.
 */
int ip_rep_feed_retry_deadline(time_t now, unsigned failure_count,
    unsigned base_delay_seconds, unsigned max_delay_seconds,
    time_t *retry_after);

/*
 * Selects due source indexes in caller order. retry_after suppresses a
 * source until that time. max_dispatch bounds this planning batch; it does
 * not create workers or perform downloads. Invalid/duplicate entries reject
 * the complete plan and leave output_count zero.
 */
int ip_rep_feed_scheduler_plan_batch(
    const struct ip_rep_feed_batch_entry *entries, size_t entry_count,
    time_t now, size_t max_dispatch, size_t *selected_indexes,
    size_t selected_capacity, size_t *selected_count);

/*
 * Round-robin variant. start_cursor identifies the first source examined;
 * next_cursor advances to the position after the last selected source.
 * If nothing is selected, next_cursor remains start_cursor.
 */
int ip_rep_feed_scheduler_plan_batch_cursor(
    const struct ip_rep_feed_batch_entry *entries, size_t entry_count,
    time_t now, size_t max_dispatch, size_t start_cursor,
    size_t *selected_indexes, size_t selected_capacity,
    size_t *selected_count, size_t *next_cursor);

#endif
