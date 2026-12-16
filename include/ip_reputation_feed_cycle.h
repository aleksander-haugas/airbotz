#ifndef AIRBOTZ_IP_REPUTATION_FEED_CYCLE_H
#define AIRBOTZ_IP_REPUTATION_FEED_CYCLE_H

#include "ip_reputation_feed_batch.h"

enum ip_rep_feed_cycle_result {
    IP_REP_FEED_CYCLE_NONE = 0,
    IP_REP_FEED_CYCLE_SUCCESS,
    IP_REP_FEED_CYCLE_RETRY,
    IP_REP_FEED_CYCLE_BLOCKED,
    IP_REP_FEED_CYCLE_INVALID
};

struct ip_rep_feed_cycle_state {
    enum ip_rep_feed_cycle_result last_result;
    unsigned consecutive_failures;
    time_t retry_after;
    time_t last_attempt_at;
    time_t last_success_at;
};

/*
 * Plans a bounded cycle using the existing fair batch planner. BLOCKED and
 * INVALID sources remain excluded until explicitly reset. No I/O occurs.
 * The cursor indexes the compact list of non-terminal sources.
 */
int ip_rep_feed_cycle_plan(
    const struct ip_rep_feed_batch_entry *entries,
    const struct ip_rep_feed_cycle_state *states, size_t entry_count,
    time_t now, size_t max_dispatch, size_t start_cursor,
    size_t *selected_indexes, size_t selected_capacity,
    size_t *selected_count, size_t *next_cursor);

/*
 * Records a simulated/externally completed result. RETRY uses bounded
 * exponential backoff; SUCCESS clears failures; BLOCKED/INVALID are
 * terminal until reset. This function performs no network or storage I/O.
 */
int ip_rep_feed_cycle_record(
    struct ip_rep_feed_cycle_state *state,
    enum ip_rep_feed_cycle_result result, time_t now,
    unsigned base_delay_seconds, unsigned max_delay_seconds);

/* Explicitly re-enables a terminal source after its policy/configuration changes. */
int ip_rep_feed_cycle_reset(struct ip_rep_feed_cycle_state *state);

#endif
