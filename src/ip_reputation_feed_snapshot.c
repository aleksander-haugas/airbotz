#include "ip_reputation_feed_snapshot.h"

#include "storage.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <openssl/sha.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SNAPSHOT_MAGIC "ABF1"
#define SNAPSHOT_VERSION 1U
#define FIXED_HEADER_SIZE 32U

static void put_u16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)v;
}

static uint16_t get_u16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put_u32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

static uint32_t get_u32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
        ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void put_u64(unsigned char *p, uint64_t v)
{
    unsigned i;
    for (i = 0; i < 8; i++)
        p[i] = (unsigned char)(v >> (56U - i * 8U));
}

static uint64_t get_u64(const unsigned char *p)
{
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return v;
}

static int append_field(unsigned char *out, size_t capacity, size_t *offset,
    const char *value, size_t maximum)
{
    size_t length = strnlen(value, maximum);
    if (length == 0 || length >= maximum ||
        *offset > capacity || capacity - *offset < length + 2U)
        return -1;
    put_u16(out + *offset, (uint16_t)length);
    *offset += 2U;
    memcpy(out + *offset, value, length);
    *offset += length;
    return 0;
}

static int read_field(const unsigned char *in, size_t length, size_t *offset,
    char *value, size_t capacity)
{
    uint16_t field_length;
    if (*offset > length || length - *offset < 2U)
        return -1;
    field_length = get_u16(in + *offset);
    *offset += 2U;
    if (field_length == 0 || field_length >= capacity ||
        *offset > length || length - *offset < field_length)
        return -1;
    memcpy(value, in + *offset, field_length);
    value[field_length] = '\0';
    *offset += field_length;
    return 0;
}

static int digest_matches(const char *expected, const void *data, size_t length)
{
    unsigned char digest[SHA256_DIGEST_LENGTH];
    char hex[IP_REP_FEED_SHA256_LEN];
    static const char digits[] = "0123456789abcdef";
    size_t i;

    if (!SHA256(data, length, digest))
        return 0;
    for (i = 0; i < sizeof(digest); i++) {
        hex[i * 2U] = digits[digest[i] >> 4];
        hex[i * 2U + 1U] = digits[digest[i] & 15U];
    }
    hex[64] = '\0';
    for (i = 0; i < 64U; i++) {
        if ((unsigned char)tolower((unsigned char)expected[i]) !=
            (unsigned char)hex[i])
            return 0;
    }
    return expected[64] == '\0';
}

static int prefix_count_matches(const char *source_id, const void *feed,
    size_t length, size_t expected)
{
    struct ip_rep_feed_prefix *prefixes;
    size_t count = 0;
    int result;

    prefixes = calloc(IP_REP_FEED_MAX_PREFIXES, sizeof(*prefixes));
    if (!prefixes)
        return 0;
    result = ip_rep_feed_parse_source(source_id, feed, length, prefixes,
        IP_REP_FEED_MAX_PREFIXES, &count);
    free(prefixes);
    return result == 0 && count == expected && count != 0;
}

int
ip_rep_feed_snapshot_encode(const struct ip_rep_feed_metadata *metadata,
    const void *feed, size_t feed_length, void *output, size_t output_capacity,
    size_t *output_length)
{
    unsigned char *out = output;
    size_t offset = FIXED_HEADER_SIZE;

    if (output_length)
        *output_length = 0;
    if (!metadata || !feed || !output || !output_length ||
        feed_length == 0 || feed_length > IP_REP_FEED_MAX_BYTES ||
        !ip_rep_feed_metadata_valid(metadata) ||
        !digest_matches(metadata->sha256, feed, feed_length) ||
        !prefix_count_matches(metadata->source_id, feed, feed_length,
            metadata->prefix_count) ||
        output_capacity > IP_REP_FEED_SNAPSHOT_MAX_BYTES ||
        output_capacity < FIXED_HEADER_SIZE + feed_length)
        return -1;

    memcpy(out, SNAPSHOT_MAGIC, 4);
    put_u16(out + 4, SNAPSHOT_VERSION);
    put_u16(out + 6, 0);
    put_u64(out + 8, (uint64_t)metadata->fetched_at);
    put_u64(out + 16, (uint64_t)metadata->validated_at);
    put_u64(out + 24, (uint64_t)metadata->expires_at);

    if (append_field(out, output_capacity, &offset, metadata->source_id,
            sizeof(metadata->source_id)) != 0 ||
        append_field(out, output_capacity, &offset, metadata->source_name,
            sizeof(metadata->source_name)) != 0 ||
        append_field(out, output_capacity, &offset, metadata->source_url,
            sizeof(metadata->source_url)) != 0 ||
        append_field(out, output_capacity, &offset, metadata->license,
            sizeof(metadata->license)) != 0 ||
        append_field(out, output_capacity, &offset, metadata->attribution,
            sizeof(metadata->attribution)) != 0 ||
        append_field(out, output_capacity, &offset, metadata->version,
            sizeof(metadata->version)) != 0 ||
        append_field(out, output_capacity, &offset, metadata->sha256,
            sizeof(metadata->sha256)) != 0 ||
        offset > output_capacity || output_capacity - offset < 8U ||
        feed_length > UINT32_MAX)
        return -1;

    put_u32(out + offset, (uint32_t)metadata->prefix_count);
    put_u32(out + offset + 4U, (uint32_t)feed_length);
    offset += 8U;
    if (offset > output_capacity || output_capacity - offset < feed_length)
        return -1;
    memcpy(out + offset, feed, feed_length);
    offset += feed_length;
    *output_length = offset;
    return 0;
}

int
ip_rep_feed_snapshot_decode(const void *snapshot, size_t snapshot_length,
    struct ip_rep_feed_metadata *metadata, void *feed, size_t feed_capacity,
    size_t *feed_length)
{
    const unsigned char *in = snapshot;
    struct ip_rep_feed_metadata candidate;
    size_t offset = FIXED_HEADER_SIZE;
    uint32_t prefix_count, content_length;

    if (feed_length)
        *feed_length = 0;
    if (!snapshot || !metadata || !feed || !feed_length ||
        snapshot_length < FIXED_HEADER_SIZE + 8U ||
        snapshot_length > IP_REP_FEED_SNAPSHOT_MAX_BYTES ||
        memcmp(in, SNAPSHOT_MAGIC, 4) != 0 ||
        get_u16(in + 4) != SNAPSHOT_VERSION || get_u16(in + 6) != 0)
        return -1;

    memset(&candidate, 0, sizeof(candidate));
    if (get_u64(in + 8) > (uint64_t)INT64_MAX ||
        get_u64(in + 16) > (uint64_t)INT64_MAX ||
        get_u64(in + 24) > (uint64_t)INT64_MAX)
        return -1;
    candidate.fetched_at = (time_t)get_u64(in + 8);
    candidate.validated_at = (time_t)get_u64(in + 16);
    candidate.expires_at = (time_t)get_u64(in + 24);

    if (read_field(in, snapshot_length, &offset, candidate.source_id,
            sizeof(candidate.source_id)) != 0 ||
        read_field(in, snapshot_length, &offset, candidate.source_name,
            sizeof(candidate.source_name)) != 0 ||
        read_field(in, snapshot_length, &offset, candidate.source_url,
            sizeof(candidate.source_url)) != 0 ||
        read_field(in, snapshot_length, &offset, candidate.license,
            sizeof(candidate.license)) != 0 ||
        read_field(in, snapshot_length, &offset, candidate.attribution,
            sizeof(candidate.attribution)) != 0 ||
        read_field(in, snapshot_length, &offset, candidate.version,
            sizeof(candidate.version)) != 0 ||
        read_field(in, snapshot_length, &offset, candidate.sha256,
            sizeof(candidate.sha256)) != 0 ||
        offset > snapshot_length || snapshot_length - offset < 8U)
        return -1;

    prefix_count = get_u32(in + offset);
    content_length = get_u32(in + offset + 4U);
    offset += 8U;
    if (content_length == 0 || content_length > IP_REP_FEED_MAX_BYTES ||
        content_length > feed_capacity ||
        snapshot_length - offset != content_length)
        return -1;
    candidate.prefix_count = prefix_count;
    if (!ip_rep_feed_metadata_valid(&candidate))
        return -1;
    if (!digest_matches(candidate.sha256, in + offset, content_length) ||
        !prefix_count_matches(candidate.source_id, in + offset, content_length,
            prefix_count))
        return -1;

    memcpy(feed, in + offset, content_length);
    *metadata = candidate;
    *feed_length = content_length;
    return 0;
}

int
ip_rep_feed_snapshot_save(const struct ip_rep_feed_metadata *metadata,
    const void *feed, size_t feed_length)
{
    unsigned char *snapshot;
    size_t snapshot_length = 0;
    int result;

    if (!metadata)
        return -1;
    snapshot = malloc(IP_REP_FEED_SNAPSHOT_MAX_BYTES);
    if (!snapshot)
        return -1;
    result = ip_rep_feed_snapshot_encode(metadata, feed, feed_length,
        snapshot, IP_REP_FEED_SNAPSHOT_MAX_BYTES, &snapshot_length);
    if (result == 0)
        result = storage_save_ip_reputation_feed_snapshot(metadata->source_id,
            snapshot, snapshot_length);
    free(snapshot);
    return result;
}

int
ip_rep_feed_snapshot_save_approved(
    const struct ip_rep_feed_approval *approval,
    const struct ip_rep_feed_metadata *metadata, const void *feed,
    size_t feed_length, time_t now)
{
    const struct ip_rep_feed_candidate *candidate;

    if (!approval || !metadata || !feed || now <= 0 ||
        !ip_rep_feed_approval_valid(approval, now) ||
        approval->download_approved != 1 ||
        (approval->state != IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED &&
            approval->state != IP_REP_FEED_APPROVAL_REPUTATION_APPROVED) ||
        !ip_rep_feed_metadata_valid(metadata))
        return -1;

    candidate = ip_rep_feed_catalog_find(approval->source_id);
    if (!candidate || strcmp(metadata->source_id, approval->source_id) != 0 ||
        strcmp(metadata->source_name, candidate->name) != 0 ||
        strcmp(metadata->source_url, approval->endpoint) != 0 ||
        strcmp(metadata->license, approval->license) != 0 ||
        strcmp(metadata->attribution, approval->attribution) != 0 ||
        feed_length == 0 || feed_length > approval->max_bytes ||
        metadata->prefix_count > approval->max_prefixes ||
        metadata->fetched_at < approval->reviewed_at ||
        metadata->fetched_at > now || metadata->validated_at > now ||
        metadata->expires_at <= now ||
        metadata->expires_at - metadata->validated_at >
            (time_t)approval->ttl_seconds)
        return -1;

    return ip_rep_feed_snapshot_save(metadata, feed, feed_length);
}

static int
snapshot_load_internal(const char *source_id,
    struct ip_rep_feed_metadata *metadata, void *feed, size_t feed_capacity,
    size_t *feed_length, int optional)
{
    unsigned char *snapshot, *restored;
    struct ip_rep_feed_metadata candidate;
    size_t snapshot_length = 0, restored_length = 0;
    int result = -1, storage_result;

    if (feed_length)
        *feed_length = 0;
    if (!source_id || !metadata || !feed || !feed_length ||
        feed_capacity > IP_REP_FEED_MAX_BYTES)
        return -1;

    snapshot = malloc(IP_REP_FEED_SNAPSHOT_MAX_BYTES);
    restored = malloc(IP_REP_FEED_MAX_BYTES);
    if (!snapshot || !restored)
        goto done;

    storage_result = optional ?
        storage_load_ip_reputation_feed_snapshot_optional(source_id, snapshot,
            IP_REP_FEED_SNAPSHOT_MAX_BYTES, &snapshot_length) :
        storage_load_ip_reputation_feed_snapshot(source_id, snapshot,
            IP_REP_FEED_SNAPSHOT_MAX_BYTES, &snapshot_length);
    if (storage_result != 0) {
        result = storage_result == 1 && optional ? 1 : -1;
        goto done;
    }
    if (ip_rep_feed_snapshot_decode(snapshot, snapshot_length, &candidate,
            restored, IP_REP_FEED_MAX_BYTES, &restored_length) != 0)
        goto done;
    if (strcmp(candidate.source_id, source_id) != 0 ||
        restored_length > feed_capacity)
        goto done;

    memcpy(feed, restored, restored_length);
    *metadata = candidate;
    *feed_length = restored_length;
    result = 0;

done:
    free(snapshot);
    free(restored);
    return result;
}


int
ip_rep_feed_snapshot_load(const char *source_id,
    struct ip_rep_feed_metadata *metadata, void *feed, size_t feed_capacity,
    size_t *feed_length)
{
    return snapshot_load_internal(source_id, metadata, feed, feed_capacity,
        feed_length, 0);
}

static int
snapshot_load_approved_internal(
    const struct ip_rep_feed_approval *approval, time_t now,
    struct ip_rep_feed_metadata *metadata, void *feed, size_t feed_capacity,
    size_t *feed_length, int optional)
{
    const struct ip_rep_feed_candidate *catalogue;
    struct ip_rep_feed_metadata restored_metadata;
    unsigned char *restored_feed;
    size_t restored_length = 0;
    int result = -1;

    if (feed_length)
        *feed_length = 0;
    if (metadata)
        memset(metadata, 0, sizeof(*metadata));
    if (!approval || !metadata || !feed || !feed_length || now <= 0 ||
        approval->max_bytes == 0 ||
        approval->max_bytes > IP_REP_FEED_APPROVAL_MAX_BYTES ||
        feed_capacity == 0 || feed_capacity > approval->max_bytes ||
        !ip_rep_feed_approval_valid(approval, now) ||
        approval->download_approved != 1 ||
        (approval->state != IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED &&
         approval->state != IP_REP_FEED_APPROVAL_REPUTATION_APPROVED))
        return -1;

    catalogue = ip_rep_feed_catalog_find(approval->source_id);
    if (!catalogue || catalogue->kind != IP_REP_FEED_CANDIDATE_COMMUNITY)
        return -1;

    restored_feed = malloc(approval->max_bytes);
    if (!restored_feed)
        return -1;

    result = snapshot_load_internal(approval->source_id, &restored_metadata,
        restored_feed, approval->max_bytes, &restored_length, optional);
    if (result != 0) {
        if (result != 1 || !optional)
            result = -1;
        goto done;
    }
    /* The envelope was read; approval/provenance validation is still pending. */
    result = -1;

    if (strcmp(restored_metadata.source_id, approval->source_id) != 0 ||
        strcmp(restored_metadata.source_name, catalogue->name) != 0 ||
        strcmp(restored_metadata.source_url, approval->endpoint) != 0 ||
        strcmp(restored_metadata.license, approval->license) != 0 ||
        strcmp(restored_metadata.attribution, approval->attribution) != 0 ||
        restored_length == 0 || restored_length > approval->max_bytes ||
        restored_length > feed_capacity ||
        restored_metadata.prefix_count == 0 ||
        restored_metadata.prefix_count > approval->max_prefixes ||
        restored_metadata.fetched_at < approval->reviewed_at ||
        restored_metadata.fetched_at > restored_metadata.validated_at ||
        restored_metadata.validated_at > now ||
        restored_metadata.expires_at <= now ||
        restored_metadata.expires_at <= restored_metadata.validated_at ||
        restored_metadata.expires_at - restored_metadata.validated_at >
            (time_t)approval->ttl_seconds)
        goto done;

    memcpy(feed, restored_feed, restored_length);
    *metadata = restored_metadata;
    *feed_length = restored_length;
    result = 0;

done:
    memset(restored_feed, 0, approval->max_bytes);
    free(restored_feed);
    if (result != 0) {
        if (feed_capacity > 0)
            memset(feed, 0, feed_capacity);
        memset(metadata, 0, sizeof(*metadata));
        *feed_length = 0;
    }
    return result;
}

int
ip_rep_feed_snapshot_load_approved_optional(
    const struct ip_rep_feed_approval *approval, time_t now,
    struct ip_rep_feed_metadata *metadata, void *feed, size_t feed_capacity,
    size_t *feed_length)
{
    int result;

    if (metadata)
        memset(metadata, 0, sizeof(*metadata));
    if (feed && feed_capacity > 0)
        memset(feed, 0, feed_capacity);
    if (feed_length)
        *feed_length = 0;
    result = snapshot_load_approved_internal(approval, now, metadata, feed,
        feed_capacity, feed_length, 1);
    if (result != 0) {
        if (metadata)
            memset(metadata, 0, sizeof(*metadata));
        if (feed && feed_capacity > 0)
            memset(feed, 0, feed_capacity);
        if (feed_length)
            *feed_length = 0;
    }
    return result;
}

int
ip_rep_feed_snapshot_load_approved(
    const struct ip_rep_feed_approval *approval, time_t now,
    struct ip_rep_feed_metadata *metadata, void *feed, size_t feed_capacity,
    size_t *feed_length)
{
    int result = snapshot_load_approved_internal(approval, now, metadata,
        feed, feed_capacity, feed_length, 0);
    return result == 0 ? 0 : -1;
}
