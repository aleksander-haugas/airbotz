#include "ip_reputation_feed_validate.h"

#include "ip_reputation_feed_catalog.h"

#include <openssl/sha.h>
#include <stdint.h>
#include <string.h>

static void
write_sha256_hex(const unsigned char digest[SHA256_DIGEST_LENGTH],
    char output[IP_REP_FEED_SHA256_LEN])
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        output[i * 2U] = digits[digest[i] >> 4];
        output[i * 2U + 1U] = digits[digest[i] & 15U];
    }
    output[64] = '\0';
}


/*
 * IPsum's primary file is not the generic one-address-per-line format:
 * each data row is an IPv4 address, a TAB, and its upstream-list count.
 * The count is validated but deliberately not treated as an independent
 * AirBotz provider vote; the catalogue source remains one provider.
 */
int
ip_rep_feed_validate_acquired(
    const struct ip_rep_feed_approval *approval,
    time_t now, time_t fetched_at, const void *feed, size_t feed_length,
    struct ip_rep_feed_prefix *prefixes, size_t prefix_capacity,
    size_t *prefix_count, struct ip_rep_feed_metadata *metadata)
{
    const struct ip_rep_feed_candidate *candidate;
    struct ip_rep_feed_metadata validated;
    unsigned char digest[SHA256_DIGEST_LENGTH];
    size_t count = 0;
    uintmax_t expiry;
    size_t version_length;

    if (prefix_count)
        *prefix_count = 0;
    if (metadata)
        memset(metadata, 0, sizeof(*metadata));

    if (!approval || !feed || !prefixes || prefix_capacity == 0 ||
        !prefix_count || !metadata || now <= 0 || fetched_at <= 0 ||
        fetched_at > now || feed_length == 0 ||
        feed_length > IP_REP_FEED_MAX_BYTES ||
        feed_length > approval->max_bytes ||
        !ip_rep_feed_approval_valid(approval, now) ||
        approval->download_approved != 1 ||
        (approval->state != IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED &&
         approval->state != IP_REP_FEED_APPROVAL_REPUTATION_APPROVED) ||
        fetched_at < approval->reviewed_at)
        return -1;

    candidate = ip_rep_feed_catalog_find(approval->source_id);
    if (!candidate || candidate->kind != IP_REP_FEED_CANDIDATE_COMMUNITY)
        return -1;

    if (ip_rep_feed_parse_source(approval->source_id,
            (const char *)feed, feed_length, prefixes, prefix_capacity,
            &count) != 0 ||
        count == 0 || count > approval->max_prefixes)
        return -1;

    if ((uintmax_t)now > (uintmax_t)INT64_MAX -
            (uintmax_t)approval->ttl_seconds)
        return -1;
    expiry = (uintmax_t)now + (uintmax_t)approval->ttl_seconds;

    memset(&validated, 0, sizeof(validated));
    if (strlen(approval->source_id) >= sizeof(validated.source_id) ||
        strlen(candidate->name) >= sizeof(validated.source_name) ||
        strlen(approval->endpoint) >= sizeof(validated.source_url) ||
        strlen(approval->license) >= sizeof(validated.license) ||
        strlen(approval->attribution) >= sizeof(validated.attribution))
        return -1;

    memcpy(validated.source_id, approval->source_id,
        strlen(approval->source_id) + 1U);
    memcpy(validated.source_name, candidate->name,
        strlen(candidate->name) + 1U);
    memcpy(validated.source_url, approval->endpoint,
        strlen(approval->endpoint) + 1U);
    memcpy(validated.license, approval->license,
        strlen(approval->license) + 1U);
    memcpy(validated.attribution, approval->attribution,
        strlen(approval->attribution) + 1U);

    if (!SHA256((const unsigned char *)feed, feed_length, digest))
        return -1;
    write_sha256_hex(digest, validated.sha256);
    version_length = 7U + 16U;
    memcpy(validated.version, "sha256-", 7U);
    memcpy(validated.version + 7U, validated.sha256, 16U);
    validated.version[version_length] = '\0';

    validated.fetched_at = fetched_at;
    validated.validated_at = now;
    validated.expires_at = (time_t)expiry;
    validated.prefix_count = count;

    if (!ip_rep_feed_metadata_valid(&validated))
        return -1;

    *metadata = validated;
    *prefix_count = count;
    return 0;
}
