#include "ip_reputation_scheduler.h"
#include "ip_reputation_history.h"

#include <stdio.h>
#include <string.h>
#include <stdint.h>

int
ip_rep_scheduler_plan(const char *source_id, time_t now,
                      const char *after_ip, size_t capacity,
                      struct ip_rep_schedule_batch *batch)
{
    const struct ip_rep_source *source;
    char cursor_copy[STORAGE_IP_LEN] = "";

    if (!source_id || !batch || now <= 0 || capacity == 0 ||
        capacity > IP_REP_SCHEDULER_BATCH_MAX ||
        (after_ip && strlen(after_ip) >= STORAGE_IP_LEN))
        return -1;

    if (after_ip)
        snprintf(cursor_copy, sizeof(cursor_copy), "%s", after_ip);

    source = ip_rep_source_find(source_id);
    if (!source || !source->enabled ||
        strlen(source->id) >= sizeof(batch->source_id))
        return -1;

    memset(batch, 0, sizeof(*batch));
    snprintf(batch->source_id, sizeof(batch->source_id), "%s", source->id);
    batch->refresh_interval_seconds = source->refresh_interval_seconds;

    if (ip_rep_history_due(source->id, now,
            cursor_copy[0] ? cursor_copy : NULL, batch->ips,
            capacity, &batch->count, batch->next_cursor,
            sizeof(batch->next_cursor), &batch->has_more) != 0) {
        memset(batch, 0, sizeof(*batch));
        return -1;
    }
    return 0;
}


int
ip_rep_scheduler_can_dispatch(time_t last_dispatch, time_t now,
                              unsigned min_interval_seconds)
{
    if (now <= 0 || min_interval_seconds == 0)
        return 0;
    if (last_dispatch <= 0)
        return 1;
    if (now < last_dispatch)
        return 0;
    return (uintmax_t)(now - last_dispatch) >=
        (uintmax_t)min_interval_seconds;
}
