#ifndef AIRBOTZ_IP_REPUTATION_FEED_APPROVAL_H
#define AIRBOTZ_IP_REPUTATION_FEED_APPROVAL_H

#include <stddef.h>
#include <time.h>

#include "ip_reputation_feed_catalog.h"
#include "ip_reputation_feed.h"

#define IP_REP_FEED_APPROVAL_REVIEWER_LEN 64U
#define IP_REP_FEED_APPROVAL_LICENSE_LEN 64U
#define IP_REP_FEED_APPROVAL_ATTRIBUTION_LEN 128U
#define IP_REP_FEED_APPROVAL_EVIDENCE_URL_LEN 256U
#define IP_REP_FEED_APPROVAL_MAX_BYTES (16U * 1024U * 1024U)
#define IP_REP_FEED_APPROVAL_MAX_TTL_SECONDS (30U * 24U * 60U * 60U)

enum ip_rep_feed_approval_state {
    IP_REP_FEED_APPROVAL_UNREVIEWED = 0,
    IP_REP_FEED_APPROVAL_REVIEWED,
    IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED,
    IP_REP_FEED_APPROVAL_REPUTATION_APPROVED,
    IP_REP_FEED_APPROVAL_SUSPENDED
};

/*
 * This is a review record, not an activation switch. Validation has no network
 * or persistence side effects. Callers must still explicitly gate future
 * downloader and reputation integration on the corresponding approval flags.
 */
struct ip_rep_feed_approval {
    char source_id[IP_REP_FEED_CATALOG_ID_LEN];
    unsigned int catalog_contract_revision;
    char endpoint[IP_REP_FEED_CATALOG_URL_LEN];
    char independence_group[IP_REP_FEED_CATALOG_GROUP_LEN];
    char license[IP_REP_FEED_APPROVAL_LICENSE_LEN];
    char attribution[IP_REP_FEED_APPROVAL_ATTRIBUTION_LEN];
    char reviewer[IP_REP_FEED_APPROVAL_REVIEWER_LEN];
    char evidence_url[IP_REP_FEED_APPROVAL_EVIDENCE_URL_LEN];
    time_t reviewed_at;
    time_t next_review_at;
    size_t max_bytes;
    size_t max_prefixes;
    unsigned int ttl_seconds;
    int download_approved;
    int reputation_approved;
    enum ip_rep_feed_approval_state state;
};

int ip_rep_feed_approval_valid(
    const struct ip_rep_feed_approval *approval, time_t now);

#endif
