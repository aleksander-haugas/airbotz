#ifndef AIRBOTZ_IP_REPUTATION_FEED_APPROVAL_CODEC_H
#define AIRBOTZ_IP_REPUTATION_FEED_APPROVAL_CODEC_H

#include <stddef.h>
#include <time.h>

#include "ip_reputation_feed_approval.h"

#define IP_REP_FEED_APPROVAL_CODEC_MAX_RECORDS 32U
#define IP_REP_FEED_APPROVAL_CODEC_HEADER_BYTES 8U
#define IP_REP_FEED_APPROVAL_CODEC_RECORD_BYTES 892U
#define IP_REP_FEED_APPROVAL_CODEC_MAX_BYTES \
    (IP_REP_FEED_APPROVAL_CODEC_HEADER_BYTES + \
    IP_REP_FEED_APPROVAL_CODEC_MAX_RECORDS * \
    IP_REP_FEED_APPROVAL_CODEC_RECORD_BYTES)

/*
 * Versioned, canonical binary encoding. Decode is all-or-nothing and checks
 * every record against the current catalogue and review deadline.
 */
int ip_rep_feed_approval_codec_encode(
    const struct ip_rep_feed_approval *records, size_t count, time_t now,
    unsigned char *output, size_t output_capacity, size_t *output_length);

int ip_rep_feed_approval_codec_decode(
    const unsigned char *input, size_t input_length, time_t now,
    struct ip_rep_feed_approval *records, size_t records_capacity,
    size_t *record_count);

#endif
