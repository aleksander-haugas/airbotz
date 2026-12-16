#ifndef AIRBOTZ_IP_REPUTATION_SCHEDULER_H
#define AIRBOTZ_IP_REPUTATION_SCHEDULER_H

#include "ip_reputation.h"
#include "storage.h"

#include <stddef.h>
#include <time.h>

#define IP_REP_SCHEDULER_BATCH_MAX 16U
#define IP_REP_SCHEDULER_SPAMCOP_MIN_INTERVAL_SECONDS 15U
#define IP_REP_SCHEDULER_ABUSEIPDB_MIN_INTERVAL_SECONDS 300U

enum ip_rep_quota_state {
    IP_REP_QUOTA_UNKNOWN = 0,
    IP_REP_QUOTA_AVAILABLE,
    IP_REP_QUOTA_MANUAL_RESERVE,
    IP_REP_QUOTA_EXHAUSTED,
    IP_REP_QUOTA_INVALID
};

struct ip_rep_schedule_batch {
    char source_id[STORAGE_IP_REPUTATION_SOURCE_ID_LEN];
    char ips[IP_REP_SCHEDULER_BATCH_MAX][STORAGE_IP_LEN];
    size_t count;
    char next_cursor[STORAGE_IP_LEN];
    int has_more;
    unsigned refresh_interval_seconds;
};

/*
 * Build one bounded, deterministic batch of due public IPs for an enabled
 * provider. The caller owns cursor progression and submits jobs separately.
 * This planner performs no network access and changes no persistent state.
 */
int ip_rep_scheduler_plan(const char *source_id, time_t now,
                          const char *after_ip, size_t capacity,
                          struct ip_rep_schedule_batch *batch);

/* Conservative provider pacing; separate from per-IP freshness intervals. */
int ip_rep_scheduler_can_dispatch(time_t last_dispatch, time_t now,
                                  unsigned min_interval_seconds);

/* Classify only complete, valid quota snapshots; incomplete data is unknown. */
enum ip_rep_quota_state ip_rep_scheduler_quota_state(
    unsigned headers_present, long limit, long remaining,
    time_t reset_at, time_t now);

/* Refuse dispatch while a complete, valid provider quota snapshot is exhausted. */
int ip_rep_scheduler_quota_allows_dispatch(unsigned headers_present,
                                           long limit, long remaining,
                                           time_t reset_at, time_t now);

/* Pace automatic checks across the remaining quota window, reserving half. */
unsigned ip_rep_scheduler_quota_interval(long limit, long remaining,
                                         time_t reset_at, time_t now,
                                         unsigned minimum_interval_seconds);

#endif
