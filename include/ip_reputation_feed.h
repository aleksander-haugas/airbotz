#ifndef AIRBOTZ_IP_REPUTATION_FEED_H
#define AIRBOTZ_IP_REPUTATION_FEED_H

#include <stddef.h>
#include <stdint.h>

#define IP_REP_FEED_MAX_BYTES (16U * 1024U * 1024U)
#define IP_REP_FEED_MAX_LINE 128U
#define IP_REP_FEED_MAX_PREFIXES 262144U

struct ip_rep_feed_prefix {
    int family;
    uint8_t prefix_length;
    unsigned char address[16];
};

/*
 * Parse a complete, already-acquired feed snapshot.
 *
 * Accepted records are one IPv4/IPv6 address or CIDR prefix per line.
 * Blank lines and lines whose first non-whitespace character is '#'
 * are ignored. Inline comments are accepted after whitespace.
 *
 * Addresses are normalized to their network prefix and duplicate
 * prefixes are removed. Hostnames, URLs and other syntax are rejected.
 *
 * Returns 0 on success and -1 on invalid input or resource limits.
 * On failure, *prefix_count is zero; callers must not publish the output.
 */
int ip_rep_feed_parse(const char *data, size_t data_length,
    struct ip_rep_feed_prefix *prefixes, size_t prefix_capacity,
    size_t *prefix_count);

/* Parse IPsum's complete IPv4 + TAB + occurrence-count format. */
int ip_rep_feed_parse_ipsum(const char *data, size_t data_length,
    struct ip_rep_feed_prefix *prefixes, size_t prefix_capacity,
    size_t *prefix_count);

/* Dispatch to the source-specific parser without changing source attribution. */
int ip_rep_feed_parse_source(const char *source_id, const char *data,
    size_t data_length, struct ip_rep_feed_prefix *prefixes,
    size_t prefix_capacity, size_t *prefix_count);

#endif
