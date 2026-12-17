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

/*
 * Optional executor-driven batch runner. The caller supplies the operation
 * for one selected source; this coordinator invokes it sequentially and
 * records its returned outcome. No executor is installed or called
 * implicitly, and this API is not wired into the daemon.
 */
typedef enum ip_rep_feed_cycle_result (*ip_rep_feed_cycle_executor_fn)(
    size_t source_index, const struct ip_rep_feed_batch_entry *entry,
    time_t now, void *context);

int ip_rep_feed_cycle_run_batch(
    const struct ip_rep_feed_batch_entry *entries,
    struct ip_rep_feed_cycle_state *states, size_t entry_count,
    time_t now, size_t max_dispatch, size_t start_cursor,
    ip_rep_feed_cycle_executor_fn executor, void *context,
    unsigned base_delay_seconds, unsigned max_delay_seconds,
    size_t *executed_count, size_t *next_cursor);

/*
 * Durable variant: after each executor outcome, persist the complete state
 * set before dispatching the next source. The persistence callback must use
 * an atomic full-set replacement and return zero only when durable. On a
 * persistence error, the current in-memory source state is rolled back and
 * the batch stops; earlier committed outcomes remain intact. executed_count
 * counts only outcomes whose state was durably persisted.
 */
typedef int (*ip_rep_feed_cycle_persist_fn)(
    const struct ip_rep_feed_batch_entry *entries,
    const struct ip_rep_feed_cycle_state *states, size_t entry_count,
    void *context);

int ip_rep_feed_cycle_run_batch_durable(
    const struct ip_rep_feed_batch_entry *entries,
    struct ip_rep_feed_cycle_state *states, size_t entry_count,
    time_t now, size_t max_dispatch, size_t start_cursor,
    ip_rep_feed_cycle_executor_fn executor, void *executor_context,
    ip_rep_feed_cycle_persist_fn persist, void *persist_context,
    unsigned base_delay_seconds, unsigned max_delay_seconds,
    size_t *executed_count, size_t *next_cursor);

/* Explicitly re-enables a terminal source after its policy/configuration changes. */
int ip_rep_feed_cycle_reset(struct ip_rep_feed_cycle_state *state);

#endif
