#ifndef AIRBOTZ_IP_REPUTATION_FEED_METADATA_H
#define AIRBOTZ_IP_REPUTATION_FEED_METADATA_H

#include <stddef.h>
#include <time.h>

#include "ip_reputation_feed.h"

#define IP_REP_FEED_SOURCE_ID_LEN 32U
#define IP_REP_FEED_SOURCE_NAME_LEN 64U
#define IP_REP_FEED_URL_LEN 256U
#define IP_REP_FEED_LICENSE_LEN 64U
#define IP_REP_FEED_ATTRIBUTION_LEN 128U
#define IP_REP_FEED_VERSION_LEN 64U
#define IP_REP_FEED_SHA256_LEN 65U
#define IP_REP_FEED_METADATA_MAX_TTL_SECONDS (365U * 24U * 60U * 60U)

struct ip_rep_feed_metadata {
    char source_id[IP_REP_FEED_SOURCE_ID_LEN];
    char source_name[IP_REP_FEED_SOURCE_NAME_LEN];
    char source_url[IP_REP_FEED_URL_LEN];
    char license[IP_REP_FEED_LICENSE_LEN];
    char attribution[IP_REP_FEED_ATTRIBUTION_LEN];
    char version[IP_REP_FEED_VERSION_LEN];
    char sha256[IP_REP_FEED_SHA256_LEN];
    time_t fetched_at;
    time_t validated_at;
    time_t expires_at;
    size_t prefix_count;
};

/*
 * Validate provenance and freshness metadata before a feed snapshot can be
 * persisted or published. The digest is SHA-256 of the exact acquired bytes.
 * URLs must be HTTPS and must not contain userinfo, query strings or fragments.
 */
int ip_rep_feed_metadata_valid(const struct ip_rep_feed_metadata *metadata);

#endif
