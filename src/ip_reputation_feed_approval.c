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
    const char *authority, *authority_end, *host_end, *p;
    size_t length, host_length, label_length;
    unsigned long port = 443;
    int has_dot = 0;

    if (!bounded_nonempty(url, capacity) ||
        strncmp(url, "https://", 8) != 0)
        return 0;
    length = strlen(url);
    if (length <= 8 || url[length - 1] == '/' ||
        url[length - 1] == '.')
        return 0;

    authority = url + 8;
    authority_end = authority + strcspn(authority, "/");
    if (authority_end == authority)
        return 0;
    for (p = authority; p < url + length; p++) {
        unsigned char ch = (unsigned char)*p;
        if (ch <= 0x20 || ch >= 0x7f || ch == '@' ||
            ch == '?' || ch == '#' || ch == '\\')
            return 0;
    }

    host_end = authority_end;
    for (p = authority; p < authority_end; p++) {
        if (*p == ':') {
            const char *digit;
            if (host_end != authority_end)
                return 0;
            host_end = p;
            if (p + 1 == authority_end)
                return 0;
            port = 0;
            for (digit = p + 1; digit < authority_end; digit++) {
                if (*digit < '0' || *digit > '9')
                    return 0;
                {
                    unsigned long value =
                        (unsigned long)(*digit - '0');
                    if (port > (65535U - value) / 10U)
                        return 0;
                    port = port * 10U + value;
                }
            }
            if (port == 0)
                return 0;
            break;
        }
    }

    host_length = (size_t)(host_end - authority);
    if (host_length == 0 || host_length > 253U)
        return 0;
    label_length = 0;
    for (p = authority; p < host_end; p++) {
        unsigned char ch = (unsigned char)*p;
        if (ch == '.') {
            if (label_length == 0 || label_length > 63U ||
                p[-1] == '-')
                return 0;
            has_dot = 1;
            label_length = 0;
        } else {
            if (!((ch >= 'a' && ch <= 'z') ||
                  (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '-'))
                return 0;
            if (label_length == 0 && ch == '-')
                return 0;
            label_length++;
        }
    }
    if (label_length == 0 || label_length > 63U ||
        host_end[-1] == '-' || !has_dot)
        return 0;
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
        candidate->kind != IP_REP_FEED_CANDIDATE_COMMUNITY ||
        candidate->approval_contract_revision == 0 ||
        approval->catalog_contract_revision !=
            candidate->approval_contract_revision)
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
