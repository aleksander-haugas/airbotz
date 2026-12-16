#include "ip_reputation_feed_approval.h"

#include <string.h>

static int
bounded_nonempty(const char *value, size_t capacity)
{
    size_t length;

    if (!value)
        return 0;
    length = strnlen(value, capacity);
    return length > 0 && length < capacity;
}

static int
safe_https_url(const char *url, size_t capacity)
{
    size_t i, length;

    if (!bounded_nonempty(url, capacity) ||
        strncmp(url, "https://", 8) != 0)
        return 0;
    length = strlen(url);
    if (length <= 8 || url[8] == '/' || url[8] == '.' ||
        url[length - 1] == '/' || url[length - 1] == '.')
        return 0;
    for (i = 8; i < length; i++) {
        unsigned char ch = (unsigned char)url[i];
        if (ch <= 0x20 || ch == 0x7f || ch == '@' ||
            ch == '?' || ch == '#')
            return 0;
    }
    return 1;
}

int
ip_rep_feed_approval_valid(const struct ip_rep_feed_approval *approval,
    time_t now)
{
    const struct ip_rep_feed_candidate *candidate;

    if (!approval || now <= 0 ||
        !bounded_nonempty(approval->source_id, sizeof(approval->source_id)) ||
        !bounded_nonempty(approval->independence_group,
            sizeof(approval->independence_group)) ||
        !bounded_nonempty(approval->license, sizeof(approval->license)) ||
        !bounded_nonempty(approval->attribution,
            sizeof(approval->attribution)) ||
        !bounded_nonempty(approval->reviewer, sizeof(approval->reviewer)) ||
        !safe_https_url(approval->endpoint, sizeof(approval->endpoint)) ||
        !safe_https_url(approval->evidence_url,
            sizeof(approval->evidence_url)))
        return 0;

    candidate = ip_rep_feed_catalog_find(approval->source_id);
    if (!candidate ||
        candidate->kind == IP_REP_FEED_CANDIDATE_ENRICHMENT ||
        candidate->kind == IP_REP_FEED_CANDIDATE_DNSBL_DIRECTORY ||
        candidate->kind == IP_REP_FEED_CANDIDATE_MANUAL_REFERENCE)
        return 0;

    if (strcmp(approval->independence_group, "unreviewed") == 0 ||
        approval->reviewed_at <= 0 ||
        approval->reviewed_at > now ||
        approval->next_review_at <= now ||
        approval->next_review_at <= approval->reviewed_at ||
        approval->next_review_at - approval->reviewed_at >
            (time_t)IP_REP_FEED_APPROVAL_MAX_TTL_SECONDS * 12 ||
        approval->max_bytes == 0 ||
        approval->max_bytes > IP_REP_FEED_APPROVAL_MAX_BYTES ||
        approval->max_prefixes == 0 ||
        approval->max_prefixes > IP_REP_FEED_MAX_PREFIXES ||
        approval->ttl_seconds == 0 ||
        approval->ttl_seconds > IP_REP_FEED_APPROVAL_MAX_TTL_SECONDS ||
        (approval->download_approved != 0 &&
            approval->download_approved != 1) ||
        (approval->reputation_approved != 0 &&
            approval->reputation_approved != 1) ||
        approval->state < IP_REP_FEED_APPROVAL_REVIEWED ||
        approval->state > IP_REP_FEED_APPROVAL_SUSPENDED)
        return 0;

    if (approval->state == IP_REP_FEED_APPROVAL_SUSPENDED)
        return approval->download_approved == 0 &&
            approval->reputation_approved == 0;

    if (approval->state == IP_REP_FEED_APPROVAL_REVIEWED)
        return approval->download_approved == 0 &&
            approval->reputation_approved == 0;

    if (approval->state == IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED)
        return approval->download_approved == 1 &&
            approval->reputation_approved == 0;

    if (approval->state == IP_REP_FEED_APPROVAL_REPUTATION_APPROVED)
        return approval->download_approved == 1 &&
            approval->reputation_approved == 1;

    return 0;
}
