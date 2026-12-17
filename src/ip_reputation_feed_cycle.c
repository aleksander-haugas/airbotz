#include "ip_reputation_feed_cycle.h"

#include <stdint.h>
#include <string.h>

static int
state_valid(const struct ip_rep_feed_cycle_state *state)
{
    if (!state || state->last_result < IP_REP_FEED_CYCLE_NONE ||
        state->last_result > IP_REP_FEED_CYCLE_INVALID ||
        state->retry_after < 0 || state->last_attempt_at < 0 ||
        state->last_success_at < 0 ||
        state->last_success_at > state->last_attempt_at)
        return 0;
    if (state->last_result == IP_REP_FEED_CYCLE_NONE &&
        (state->consecutive_failures != 0 || state->retry_after != 0 ||
         state->last_attempt_at != 0 || state->last_success_at != 0))
        return 0;
    if (state->last_result == IP_REP_FEED_CYCLE_SUCCESS &&
        (state->consecutive_failures != 0 || state->retry_after != 0))
        return 0;
    if ((state->last_result == IP_REP_FEED_CYCLE_BLOCKED ||
         state->last_result == IP_REP_FEED_CYCLE_INVALID) &&
        state->retry_after != 0)
        return 0;
    return 1;
}

int
ip_rep_feed_cycle_plan(const struct ip_rep_feed_batch_entry *entries,
    const struct ip_rep_feed_cycle_state *states, size_t entry_count,
    time_t now, size_t max_dispatch, size_t start_cursor,
    size_t *selected_indexes, size_t selected_capacity,
    size_t *selected_count, size_t *next_cursor)
{
    struct ip_rep_feed_batch_entry active[IP_REP_FEED_BATCH_MAX_SOURCES];
    size_t map[IP_REP_FEED_BATCH_MAX_SOURCES];
    size_t active_count = 0, i, compact_cursor, compact_next, count = 0;
    size_t compact_selected[IP_REP_FEED_BATCH_MAX_SOURCES];

    if (!selected_count || !next_cursor)
        return -1;
    *selected_count = 0;
    *next_cursor = start_cursor;
    if (selected_indexes && selected_capacity <=
        IP_REP_FEED_BATCH_MAX_SOURCES)
        memset(selected_indexes, 0,
            selected_capacity * sizeof(*selected_indexes));
    if (!entries || !states || entry_count == 0 ||
        entry_count > IP_REP_FEED_BATCH_MAX_SOURCES || now <= 0 ||
        max_dispatch == 0 ||
        max_dispatch > IP_REP_FEED_BATCH_MAX_DISPATCH ||
        !selected_indexes || selected_capacity < max_dispatch ||
        selected_capacity > IP_REP_FEED_BATCH_MAX_SOURCES)
        return -1;

    for (i = 0; i < entry_count; i++) {
        if (!state_valid(&states[i]))
            goto invalid;
        if (states[i].last_result == IP_REP_FEED_CYCLE_BLOCKED ||
            states[i].last_result == IP_REP_FEED_CYCLE_INVALID)
            continue;
        active[active_count] = entries[i];
        if (states[i].retry_after > active[active_count].retry_after)
            active[active_count].retry_after = states[i].retry_after;
        map[active_count] = i;
        active_count++;
    }
    if (active_count == 0) {
        *next_cursor = 0;
        return 0;
    }
    compact_cursor = start_cursor % active_count;
    if (ip_rep_feed_scheduler_plan_batch_cursor(active, active_count,
        now, max_dispatch, compact_cursor, compact_selected,
        IP_REP_FEED_BATCH_MAX_SOURCES, &count, &compact_next) != 0)
        goto invalid;
    for (i = 0; i < count; i++)
        selected_indexes[i] = map[compact_selected[i]];
    *selected_count = count;
    *next_cursor = compact_next;
    return 0;

invalid:
    memset(selected_indexes, 0,
        selected_capacity * sizeof(*selected_indexes));
    *selected_count = 0;
    *next_cursor = start_cursor;
    return -1;
}

int
ip_rep_feed_cycle_record(struct ip_rep_feed_cycle_state *state,
    enum ip_rep_feed_cycle_result result, time_t now,
    unsigned base_delay_seconds, unsigned max_delay_seconds)
{
    time_t retry_after;

    if (!state || !state_valid(state) || now <= 0 ||
        now < state->last_attempt_at ||
        result < IP_REP_FEED_CYCLE_SUCCESS ||
        result > IP_REP_FEED_CYCLE_INVALID)
        return -1;

    if (result == IP_REP_FEED_CYCLE_RETRY) {
        if (state->consecutive_failures == UINT32_MAX ||
            ip_rep_feed_retry_deadline(now,
                state->consecutive_failures + 1U, base_delay_seconds,
                max_delay_seconds, &retry_after) != 0)
            return -1;
        state->consecutive_failures++;
        state->retry_after = retry_after;
    } else if (result == IP_REP_FEED_CYCLE_SUCCESS) {
        state->consecutive_failures = 0;
        state->retry_after = 0;
        state->last_success_at = now;
    } else {
        state->retry_after = 0;
    }
    state->last_result = result;
    state->last_attempt_at = now;
    return 0;
}


int
ip_rep_feed_cycle_run_batch_durable(
    const struct ip_rep_feed_batch_entry *entries,
    struct ip_rep_feed_cycle_state *states, size_t entry_count,
    time_t now, size_t max_dispatch, size_t start_cursor,
    ip_rep_feed_cycle_executor_fn executor, void *executor_context,
    ip_rep_feed_cycle_persist_fn persist, void *persist_context,
    unsigned base_delay_seconds, unsigned max_delay_seconds,
    size_t *executed_count, size_t *next_cursor)
{
    size_t selected[IP_REP_FEED_BATCH_MAX_DISPATCH];
    size_t selected_count = 0, i;

    if (!executed_count || !next_cursor)
        return -1;
    *executed_count = 0;
    *next_cursor = start_cursor;
    if (!entries || !states || !executor || !persist || now <= 0 ||
        base_delay_seconds == 0 ||
        max_delay_seconds < base_delay_seconds ||
        max_delay_seconds > IP_REP_FEED_BATCH_MAX_RETRY_SECONDS)
        return -1;

    if (ip_rep_feed_cycle_plan(entries, states, entry_count, now,
            max_dispatch, start_cursor, selected,
            IP_REP_FEED_BATCH_MAX_DISPATCH, &selected_count,
            next_cursor) != 0)
        return -1;

    for (i = 0; i < selected_count; i++) {
        size_t index = selected[i];
        struct ip_rep_feed_cycle_state previous = states[index];
        enum ip_rep_feed_cycle_result result =
            executor(index, &entries[index], now, executor_context);

        if (result < IP_REP_FEED_CYCLE_SUCCESS ||
            result > IP_REP_FEED_CYCLE_INVALID ||
            ip_rep_feed_cycle_record(&states[index], result, now,
                base_delay_seconds, max_delay_seconds) != 0) {
            states[index] = previous;
            return -1;
        }
        if (persist(entries, states, entry_count, persist_context) != 0) {
            states[index] = previous;
            return -1;
        }
        (*executed_count)++;
    }
    return 0;
}

int
ip_rep_feed_cycle_reset(struct ip_rep_feed_cycle_state *state)
{
    if (!state)
        return -1;
    memset(state, 0, sizeof(*state));
    return 0;
}

int
ip_rep_feed_cycle_run_batch(
    const struct ip_rep_feed_batch_entry *entries,
    struct ip_rep_feed_cycle_state *states, size_t entry_count,
    time_t now, size_t max_dispatch, size_t start_cursor,
    ip_rep_feed_cycle_executor_fn executor, void *context,
    unsigned base_delay_seconds, unsigned max_delay_seconds,
    size_t *executed_count, size_t *next_cursor)
{
    size_t selected[IP_REP_FEED_BATCH_MAX_DISPATCH];
    size_t selected_count = 0, i;

    if (!executed_count || !next_cursor)
        return -1;
    *executed_count = 0;
    *next_cursor = start_cursor;
    if (!entries || !states || !executor || now <= 0 ||
        base_delay_seconds == 0 ||
        max_delay_seconds < base_delay_seconds ||
        max_delay_seconds > IP_REP_FEED_BATCH_MAX_RETRY_SECONDS)
        return -1;

    if (ip_rep_feed_cycle_plan(entries, states, entry_count, now,
            max_dispatch, start_cursor, selected,
            IP_REP_FEED_BATCH_MAX_DISPATCH, &selected_count,
            next_cursor) != 0)
        return -1;

    for (i = 0; i < selected_count; i++) {
        size_t index = selected[i];
        enum ip_rep_feed_cycle_result result =
            executor(index, &entries[index], now, context);

        if (result < IP_REP_FEED_CYCLE_SUCCESS ||
            result > IP_REP_FEED_CYCLE_INVALID ||
            ip_rep_feed_cycle_record(&states[index], result, now,
                base_delay_seconds, max_delay_seconds) != 0)
            return -1;
        (*executed_count)++;
    }
    return 0;
}
