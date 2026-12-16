#include "ip_reputation_feed_batch.h"

#include <string.h>

int
ip_rep_feed_scheduler_plan_batch(
    const struct ip_rep_feed_batch_entry *entries, size_t entry_count,
    time_t now, size_t max_dispatch, size_t *selected_indexes,
    size_t selected_capacity, size_t *selected_count)
{
    size_t i, j, count = 0;

    if (!selected_count)
        return -1;
    *selected_count = 0;
    if (!entries || entry_count == 0 ||
        entry_count > IP_REP_FEED_BATCH_MAX_SOURCES ||
        now <= 0 || max_dispatch == 0 ||
        max_dispatch > IP_REP_FEED_BATCH_MAX_DISPATCH ||
        !selected_indexes || selected_capacity < max_dispatch ||
        selected_capacity > IP_REP_FEED_BATCH_MAX_SOURCES)
        return -1;
    memset(selected_indexes, 0, selected_capacity * sizeof(*selected_indexes));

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
        if (!plan.eligible || !plan.due ||
            (entries[i].retry_after > now))
            continue;
        if (count < max_dispatch)
            selected_indexes[count++] = i;
    }
    *selected_count = count;
    return 0;

invalid:
    memset(selected_indexes, 0, selected_capacity * sizeof(*selected_indexes));
    *selected_count = 0;
    return -1;
}
