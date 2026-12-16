#ifndef AIRBOTZ_IP_REPUTATION_FEED_DOWNLOAD_H
#define AIRBOTZ_IP_REPUTATION_FEED_DOWNLOAD_H

#include "ip_reputation_feed_approval.h"

#include <stddef.h>
#include <time.h>

/*
 * Performs one bounded HTTPS retrieval from the exact reviewed endpoint.
 * This module does not persist, activate, schedule, or aggregate a feed.
 */
#define IP_REP_FEED_DOWNLOAD_TIMEOUT_SECONDS 20L
#define IP_REP_FEED_DOWNLOAD_CONNECT_TIMEOUT_SECONDS 8L

int ip_rep_feed_download_append(void *output, size_t capacity,
    size_t *current_length, const void *chunk, size_t chunk_length);

int ip_rep_feed_download_https(
    const struct ip_rep_feed_approval *approval, time_t now,
    void *output, size_t output_capacity, size_t *output_length);

#endif
