#ifndef AIRBOTZ_IP_REPUTATION_H
#define AIRBOTZ_IP_REPUTATION_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define IP_REPUTATION_SOURCE_MAX 32

enum ip_rep_source_kind {
    IP_REP_SOURCE_DNSBL = 1,
    IP_REP_SOURCE_HTTP_API,
    IP_REP_SOURCE_LOCAL_FEED
};

enum ip_rep_category {
    IP_REP_CATEGORY_MALICIOUS = 1,
    IP_REP_CATEGORY_REPUTATION,
    IP_REP_CATEGORY_POLICY
};

enum ip_rep_status {
    IP_REP_STATUS_UNKNOWN = 0,
    IP_REP_STATUS_LISTED,
    IP_REP_STATUS_NOT_LISTED,
    IP_REP_STATUS_ERROR,
    IP_REP_STATUS_STALE,
    IP_REP_STATUS_UNAVAILABLE,
    IP_REP_STATUS_UNSUPPORTED
};

struct ip_rep_source {
    const char *id;
    const char *name;
    const char *operator_name;
    const char *provenance;
    enum ip_rep_source_kind kind;
    enum ip_rep_category category;
    const char *independence_group;
    unsigned refresh_interval_seconds;
    int enabled;
};

struct ip_rep_observation {
    const char *source_id;
    enum ip_rep_status status;
    time_t checked_at;
    time_t fresh_until;
};

struct ip_rep_summary {
    unsigned listed_sources;
    unsigned scope_listed_sources;
    unsigned evaluated_sources;
    unsigned error_sources;
    unsigned stale_sources;
    unsigned unsupported_sources;
};

/* Static, auditable catalogue. A source is counted only when it has a
 * successful fresh observation; errors never become negative results. */
size_t ip_rep_source_count(void);
const struct ip_rep_source *ip_rep_source_at(size_t index);
const struct ip_rep_source *ip_rep_source_find(const char *source_id);

/* Aggregate one category, counting independent provenance groups once.
 * now is supplied by the caller to make freshness deterministic in tests. */
int ip_rep_aggregate(enum ip_rep_category category,
    const struct ip_rep_observation *observations, size_t observation_count,
    time_t now, struct ip_rep_summary *summary);

#endif
