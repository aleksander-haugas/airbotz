#include "ip_reputation_feed_approval_transition.h"

#include <string.h>

static int
same_review_contract(const struct ip_rep_feed_approval *a,
    const struct ip_rep_feed_approval *b)
{
    return strcmp(a->source_id, b->source_id) == 0 &&
        a->catalog_contract_revision == b->catalog_contract_revision &&
        strcmp(a->endpoint, b->endpoint) == 0 &&
        strcmp(a->independence_group, b->independence_group) == 0 &&
        strcmp(a->license, b->license) == 0 &&
        strcmp(a->attribution, b->attribution) == 0 &&
        strcmp(a->reviewer, b->reviewer) == 0 &&
        strcmp(a->evidence_url, b->evidence_url) == 0 &&
        a->reviewed_at == b->reviewed_at &&
        a->next_review_at == b->next_review_at &&
        a->max_bytes == b->max_bytes &&
        a->max_prefixes == b->max_prefixes &&
        a->ttl_seconds == b->ttl_seconds;
}

int
ip_rep_feed_approval_transition_valid(
    const struct ip_rep_feed_approval *current,
    const struct ip_rep_feed_approval *proposed, time_t now)
{
    if (!current || !proposed ||
        !ip_rep_feed_approval_valid(current, now) ||
        !ip_rep_feed_approval_valid(proposed, now) ||
        strcmp(current->source_id, proposed->source_id) != 0 ||
        current->catalog_contract_revision !=
            proposed->catalog_contract_revision ||
        current->state == proposed->state)
        return 0;

    if (current->state == IP_REP_FEED_APPROVAL_SUSPENDED) {
        return proposed->state == IP_REP_FEED_APPROVAL_REVIEWED &&
            proposed->download_approved == 0 &&
            proposed->reputation_approved == 0 &&
            proposed->reviewed_at == now;
    }

    if (proposed->state == IP_REP_FEED_APPROVAL_SUSPENDED) {
        return proposed->download_approved == 0 &&
            proposed->reputation_approved == 0 &&
            same_review_contract(current, proposed);
    }

    if (!same_review_contract(current, proposed))
        return 0;

    if (current->state == IP_REP_FEED_APPROVAL_REVIEWED)
        return proposed->state == IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED &&
            proposed->download_approved == 1 &&
            proposed->reputation_approved == 0;

    if (current->state == IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED) {
        if (proposed->state == IP_REP_FEED_APPROVAL_REPUTATION_APPROVED)
            return proposed->download_approved == 1 &&
                proposed->reputation_approved == 1;
        return proposed->state == IP_REP_FEED_APPROVAL_REVIEWED &&
            proposed->download_approved == 0 &&
            proposed->reputation_approved == 0;
    }

    if (current->state == IP_REP_FEED_APPROVAL_REPUTATION_APPROVED) {
        if (proposed->state == IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED)
            return proposed->download_approved == 1 &&
                proposed->reputation_approved == 0;
        return proposed->state == IP_REP_FEED_APPROVAL_REVIEWED &&
            proposed->download_approved == 0 &&
            proposed->reputation_approved == 0;
    }

    return 0;
}
