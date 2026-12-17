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

enum ip_rep_feed_download_result {
    IP_REP_FEED_DOWNLOAD_SUCCESS = 0,
    IP_REP_FEED_DOWNLOAD_RETRY,
    IP_REP_FEED_DOWNLOAD_BLOCKED,
    IP_REP_FEED_DOWNLOAD_INVALID
};

int ip_rep_feed_download_append(void *output, size_t capacity,
    size_t *current_length, const void *chunk, size_t chunk_length);

/*
 * Detailed outcome for cycle coordination. Temporary transport failures and
 * HTTP 408/425/429/5xx are RETRY; missing/expired download permission is
 * BLOCKED; malformed policy, TLS trust failures and deterministic HTTP/content
 * failures are INVALID. Output is cleared unless SUCCESS is returned.
 */
enum ip_rep_feed_download_result ip_rep_feed_download_https_result(
    const struct ip_rep_feed_approval *approval, time_t now,
    void *output, size_t output_capacity, size_t *output_length);

/* Compatibility API: zero on success, nonzero for every other outcome. */
int ip_rep_feed_download_https(
    const struct ip_rep_feed_approval *approval, time_t now,
    void *output, size_t output_capacity, size_t *output_length);

#endif
