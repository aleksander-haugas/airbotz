#ifndef AIRBOTZ_IP_REPUTATION_FEED_CATALOG_H
#define AIRBOTZ_IP_REPUTATION_FEED_CATALOG_H

#include <stddef.h>

#define IP_REP_FEED_CATALOG_ID_LEN 32U
#define IP_REP_FEED_CATALOG_NAME_LEN 64U
#define IP_REP_FEED_CATALOG_URL_LEN 256U
#define IP_REP_FEED_CATALOG_GROUP_LEN 48U

enum ip_rep_feed_candidate_kind {
    IP_REP_FEED_CANDIDATE_COMMUNITY = 1,
    IP_REP_FEED_CANDIDATE_ENRICHMENT,
    IP_REP_FEED_CANDIDATE_DNSBL_DIRECTORY,
    IP_REP_FEED_CANDIDATE_DNSBL_OPERATOR,
    IP_REP_FEED_CANDIDATE_MANUAL_REFERENCE
};

/*
 * Candidate references are documentation only. A catalogue entry is not an
 * approved download endpoint, active provider, or reputation observation.
 * Download and reputation activation remain explicit future review gates.
 */
struct ip_rep_feed_candidate {
    char source_id[IP_REP_FEED_CATALOG_ID_LEN];
    char name[IP_REP_FEED_CATALOG_NAME_LEN];
    char reference_url[IP_REP_FEED_CATALOG_URL_LEN];
    char independence_group[IP_REP_FEED_CATALOG_GROUP_LEN];
    unsigned int approval_contract_revision;
    enum ip_rep_feed_candidate_kind kind;
    int download_enabled;
    int reputation_enabled;
};

size_t ip_rep_feed_catalog_count(void);
const struct ip_rep_feed_candidate *
ip_rep_feed_catalog_get(size_t index);
const struct ip_rep_feed_candidate *
ip_rep_feed_catalog_find(const char *source_id);

/* Validate the immutable built-in catalogue and its non-activation defaults. */
int ip_rep_feed_catalog_valid(void);

#endif
