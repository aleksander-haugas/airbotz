#ifndef AIRBOTZ_IP_REPUTATION_FEED_SCHEDULER_H
#define AIRBOTZ_IP_REPUTATION_FEED_SCHEDULER_H

#include "ip_reputation_feed_approval.h"
#include "ip_reputation_feed_metadata.h"

#include <time.h>

enum ip_rep_feed_refresh_reason {
    IP_REP_FEED_REFRESH_BLOCKED = 0,
    IP_REP_FEED_REFRESH_NO_SNAPSHOT,
    IP_REP_FEED_REFRESH_NOT_DUE,
    IP_REP_FEED_REFRESH_DUE,
    IP_REP_FEED_REFRESH_EXPIRED
};

struct ip_rep_feed_refresh_plan {
    int eligible;
    int due;
    enum ip_rep_feed_refresh_reason reason;
    time_t due_at;
    time_t expires_at;
};

/*
 * Pure refresh planning. No network, storage, activation or aggregation.
 * refresh_interval_seconds is supplied by reviewed policy and must be
 * positive and no longer than the current snapshot lifetime.
 */
int ip_rep_feed_scheduler_plan(
    const struct ip_rep_feed_approval *approval,
    const struct ip_rep_feed_metadata *metadata, int snapshot_present,
    time_t now, unsigned refresh_interval_seconds,
    struct ip_rep_feed_refresh_plan *plan);

#endif
