#include "ip_reputation_feed_batch.h"

#include <string.h>

int
ip_rep_feed_scheduler_plan_batch_cursor(
    const struct ip_rep_feed_batch_entry *entries, size_t entry_count,
    time_t now, size_t max_dispatch, size_t start_cursor,
    size_t *selected_indexes, size_t selected_capacity,
    size_t *selected_count, size_t *next_cursor)
{
    size_t offset, i, j, count = 0, last_selected = start_cursor;

    if (!selected_count || !next_cursor)
        return -1;
    *selected_count = 0;
    *next_cursor = start_cursor;
    /*
     * Clear a bounded output buffer even when another input is invalid.
     * Never trust an unbounded caller-supplied capacity for memset().
     */
    if (selected_indexes &&
        selected_capacity <= IP_REP_FEED_BATCH_MAX_SOURCES)
        memset(selected_indexes, 0,
            selected_capacity * sizeof(*selected_indexes));

    if (!entries || entry_count == 0 ||
        entry_count > IP_REP_FEED_BATCH_MAX_SOURCES ||
        now <= 0 || max_dispatch == 0 ||
        max_dispatch > IP_REP_FEED_BATCH_MAX_DISPATCH ||
        start_cursor >= entry_count ||
        !selected_indexes || selected_capacity < max_dispatch ||
        selected_capacity > IP_REP_FEED_BATCH_MAX_SOURCES)
        return -1;

    /* Validate the entire input before producing any partial plan. */
    for (i = 0; i < entry_count; i++) {
        struct ip_rep_feed_refresh_plan plan;

        if (!entries[i].approval ||
            entries[i].snapshot_present < 0 ||
            entries[i].snapshot_present > 1 ||
            entries[i].refresh_interval_seconds == 0 ||
            entries[i].retry_after < 0)
            goto invalid;
        if (ip_rep_feed_scheduler_plan(entries[i].approval,
            entries[i].metadata, entries[i].snapshot_present, now,
            entries[i].refresh_interval_seconds, &plan) != 0)
            goto invalid;
        for (j = 0; j < i; j++) {
            if (strcmp(entries[i].approval->source_id,
                entries[j].approval->source_id) == 0)
                goto invalid;
        }
    }

    for (offset = 0; offset < entry_count && count < max_dispatch; offset++) {
        struct ip_rep_feed_refresh_plan plan;

        i = (start_cursor + offset) % entry_count;
        if (ip_rep_feed_scheduler_plan(entries[i].approval,
            entries[i].metadata, entries[i].snapshot_present, now,
            entries[i].refresh_interval_seconds, &plan) != 0)
            goto invalid;
        if (!plan.eligible || !plan.due || entries[i].retry_after > now)
            continue;
        selected_indexes[count++] = i;
        last_selected = i;
    }
    *selected_count = count;
    if (count > 0)
        *next_cursor = (last_selected + 1U) % entry_count;
    return 0;

invalid:
    memset(selected_indexes, 0, selected_capacity * sizeof(*selected_indexes));
    *selected_count = 0;
    *next_cursor = start_cursor;
    return -1;
}

int
ip_rep_feed_scheduler_plan_batch(
    const struct ip_rep_feed_batch_entry *entries, size_t entry_count,
    time_t now, size_t max_dispatch, size_t *selected_indexes,
    size_t selected_capacity, size_t *selected_count)
{
    size_t next_cursor = 0;

    return ip_rep_feed_scheduler_plan_batch_cursor(entries, entry_count,
        now, max_dispatch, 0, selected_indexes, selected_capacity,
        selected_count, &next_cursor);
}
