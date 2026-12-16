#ifndef AIRBOTZ_IP_REPUTATION_FEED_VALIDATE_H
#define AIRBOTZ_IP_REPUTATION_FEED_VALIDATE_H

#include "ip_reputation_feed_approval.h"
#include "ip_reputation_feed_metadata.h"

#include <stddef.h>
#include <time.h>

/*
 * Validate an acquired feed against a current download approval.
 * This is an offline operation: it performs no network, storage, activation,
 * scheduling, or PF actions. On success it returns canonical parsed prefixes
 * and provenance metadata for a later explicit persistence step.
 */
int ip_rep_feed_validate_acquired(
    const struct ip_rep_feed_approval *approval,
    time_t now, time_t fetched_at, const void *feed, size_t feed_length,
    struct ip_rep_feed_prefix *prefixes, size_t prefix_capacity,
    size_t *prefix_count, struct ip_rep_feed_metadata *metadata);

#endif
