#include "ip_reputation_feed_scheduler.h"

#include <stdint.h>
#include <string.h>

int
ip_rep_feed_scheduler_plan(const struct ip_rep_feed_approval *approval,
    const struct ip_rep_feed_metadata *metadata, int snapshot_present,
    time_t now, unsigned refresh_interval_seconds,
    struct ip_rep_feed_refresh_plan *plan)
{
    uintmax_t snapshot_lifetime;

    if (!plan)
        return -1;
    memset(plan, 0, sizeof(*plan));
    if (!approval || now <= 0 ||
        (snapshot_present != 0 && snapshot_present != 1) ||
        refresh_interval_seconds == 0)
        return -1;
    if (!ip_rep_feed_approval_valid(approval, now))
        return -1;

    if (approval->download_approved != 1 ||
        (approval->state != IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED &&
         approval->state != IP_REP_FEED_APPROVAL_REPUTATION_APPROVED)) {
        plan->reason = IP_REP_FEED_REFRESH_BLOCKED;
        return 0;
    }

    plan->eligible = 1;
    if (!snapshot_present) {
        if (metadata)
            goto invalid;
        plan->due = 1;
        plan->reason = IP_REP_FEED_REFRESH_NO_SNAPSHOT;
        plan->due_at = now;
        return 0;
    }

    if (!metadata || !ip_rep_feed_metadata_valid(metadata) ||
        strcmp(metadata->source_id, approval->source_id) != 0 ||
        strcmp(metadata->source_url, approval->endpoint) != 0 ||
        metadata->fetched_at > now)
        goto invalid;

    plan->expires_at = metadata->expires_at;
    if (metadata->expires_at <= now) {
        plan->due = 1;
        plan->reason = IP_REP_FEED_REFRESH_EXPIRED;
        plan->due_at = now;
        return 0;
    }

    snapshot_lifetime = (uintmax_t)(metadata->expires_at -
        metadata->fetched_at);
    if ((uintmax_t)refresh_interval_seconds > snapshot_lifetime)
        goto invalid;

    plan->due_at = metadata->fetched_at +
        (time_t)refresh_interval_seconds;
    if (now >= plan->due_at) {
        plan->due = 1;
        plan->reason = IP_REP_FEED_REFRESH_DUE;
    } else {
        plan->reason = IP_REP_FEED_REFRESH_NOT_DUE;
    }
    return 0;

invalid:
    memset(plan, 0, sizeof(*plan));
    return -1;
}
