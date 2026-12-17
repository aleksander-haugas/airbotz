#include "ip_reputation_feed_approval_codec.h"

#include <stdint.h>
#include <string.h>

#define CODEC_MAGIC_0 'A'
#define CODEC_MAGIC_1 'P'
#define CODEC_MAGIC_2 'R'
#define CODEC_MAGIC_3 '1'

#define FIELD_BYTES (IP_REP_FEED_CATALOG_ID_LEN + \
    IP_REP_FEED_CATALOG_URL_LEN + IP_REP_FEED_CATALOG_GROUP_LEN + \
    IP_REP_FEED_APPROVAL_LICENSE_LEN + \
    IP_REP_FEED_APPROVAL_ATTRIBUTION_LEN + \
    IP_REP_FEED_APPROVAL_REVIEWER_LEN + \
    IP_REP_FEED_APPROVAL_EVIDENCE_URL_LEN)

_Static_assert(FIELD_BYTES == 848U, "approval codec field layout changed");
_Static_assert(IP_REP_FEED_APPROVAL_CODEC_RECORD_BYTES == 892U,
    "approval codec record layout changed");

static void
put_u32(unsigned char *p, uint32_t value)
{
    p[0] = (unsigned char)(value >> 24);
    p[1] = (unsigned char)(value >> 16);
    p[2] = (unsigned char)(value >> 8);
    p[3] = (unsigned char)value;
}

static uint32_t
get_u32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
        ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void
put_u64(unsigned char *p, uint64_t value)
{
    unsigned int i;

    for (i = 0; i < 8U; i++)
        p[i] = (unsigned char)(value >> (56U - i * 8U));
}

static uint64_t
get_u64(const unsigned char *p)
{
    uint64_t value = 0;
    unsigned int i;

    for (i = 0; i < 8U; i++)
        value = (value << 8) | p[i];
    return value;
}

static int
canonical_string(const char *value, size_t capacity)
{
    size_t i, length = strnlen(value, capacity);

    if (length == 0 || length == capacity)
        return 0;
    for (i = length + 1U; i < capacity; i++) {
        if (value[i] != '\0')
            return 0;
    }
    return 1;
}

static int
record_canonical(const struct ip_rep_feed_approval *record, time_t now)
{
    return record &&
        canonical_string(record->source_id, sizeof(record->source_id)) &&
        canonical_string(record->endpoint, sizeof(record->endpoint)) &&
        canonical_string(record->independence_group,
            sizeof(record->independence_group)) &&
        canonical_string(record->license, sizeof(record->license)) &&
        canonical_string(record->attribution, sizeof(record->attribution)) &&
        canonical_string(record->reviewer, sizeof(record->reviewer)) &&
        canonical_string(record->evidence_url,
            sizeof(record->evidence_url)) &&
        ip_rep_feed_approval_valid(record, now);
}

static int
records_unique(const struct ip_rep_feed_approval *records, size_t count)
{
    size_t i, j;

    for (i = 0; i < count; i++) {
        for (j = i + 1U; j < count; j++) {
            if (strcmp(records[i].source_id, records[j].source_id) == 0)
                return 0;
        }
    }
    return 1;
}

static void
encode_record(const struct ip_rep_feed_approval *r, unsigned char *p)
{
    size_t offset = 0;

#define COPY_FIELD(field) do { \
    memcpy(p + offset, r->field, sizeof(r->field)); \
    offset += sizeof(r->field); \
} while (0)
    COPY_FIELD(source_id);
    COPY_FIELD(endpoint);
    COPY_FIELD(independence_group);
    COPY_FIELD(license);
    COPY_FIELD(attribution);
    COPY_FIELD(reviewer);
    COPY_FIELD(evidence_url);
#undef COPY_FIELD

    put_u32(p + offset, r->catalog_contract_revision);
    offset += 4U;
    put_u64(p + offset, (uint64_t)(int64_t)r->reviewed_at);
    offset += 8U;
    put_u64(p + offset, (uint64_t)(int64_t)r->next_review_at);
    offset += 8U;
    put_u64(p + offset, (uint64_t)r->max_bytes);
    offset += 8U;
    put_u64(p + offset, (uint64_t)r->max_prefixes);
    offset += 8U;
    put_u32(p + offset, r->ttl_seconds);
    offset += 4U;
    p[offset++] = (unsigned char)r->download_approved;
    p[offset++] = (unsigned char)r->reputation_approved;
    p[offset++] = (unsigned char)r->state;
    p[offset++] = 0;
}

static int
decode_record(const unsigned char *p, struct ip_rep_feed_approval *r,
    time_t now)
{
    size_t offset = 0;
    uint64_t reviewed, next_review, max_bytes, max_prefixes;
    int64_t reviewed_signed, next_review_signed;

    memset(r, 0, sizeof(*r));
#define READ_FIELD(field) do { \
    memcpy(r->field, p + offset, sizeof(r->field)); \
    offset += sizeof(r->field); \
} while (0)
    READ_FIELD(source_id);
    READ_FIELD(endpoint);
    READ_FIELD(independence_group);
    READ_FIELD(license);
    READ_FIELD(attribution);
    READ_FIELD(reviewer);
    READ_FIELD(evidence_url);
#undef READ_FIELD

    r->catalog_contract_revision = get_u32(p + offset);
    offset += 4U;
    reviewed = get_u64(p + offset);
    offset += 8U;
    next_review = get_u64(p + offset);
    offset += 8U;
    max_bytes = get_u64(p + offset);
    offset += 8U;
    max_prefixes = get_u64(p + offset);
    offset += 8U;
    if (reviewed > (uint64_t)INT64_MAX ||
        next_review > (uint64_t)INT64_MAX)
        return 0;
    reviewed_signed = (int64_t)reviewed;
    next_review_signed = (int64_t)next_review;

    if (reviewed_signed <= 0 || next_review_signed <= 0 ||
        (uint64_t)(size_t)max_bytes != max_bytes ||
        (uint64_t)(size_t)max_prefixes != max_prefixes ||
        p[offset + 7U] != 0)
        return 0;

    r->reviewed_at = (time_t)reviewed_signed;
    r->next_review_at = (time_t)next_review_signed;
    if ((int64_t)r->reviewed_at != reviewed_signed ||
        (int64_t)r->next_review_at != next_review_signed)
        return 0;
    r->max_bytes = (size_t)max_bytes;
    r->max_prefixes = (size_t)max_prefixes;
    r->ttl_seconds = get_u32(p + offset);
    r->download_approved = p[offset + 4U];
    r->reputation_approved = p[offset + 5U];
    r->state = (enum ip_rep_feed_approval_state)p[offset + 6U];

    return record_canonical(r, now);
}

int
ip_rep_feed_approval_codec_encode(
    const struct ip_rep_feed_approval *records, size_t count, time_t now,
    unsigned char *output, size_t output_capacity, size_t *output_length)
{
    unsigned char temporary[IP_REP_FEED_APPROVAL_CODEC_MAX_BYTES];
    size_t i, required;

    if (output_length)
        *output_length = 0;
    if (!output || !output_length || (count > 0 && !records) ||
        count > IP_REP_FEED_APPROVAL_CODEC_MAX_RECORDS || now <= 0)
        return -1;
    required = IP_REP_FEED_APPROVAL_CODEC_HEADER_BYTES +
        count * IP_REP_FEED_APPROVAL_CODEC_RECORD_BYTES;
    if (output_capacity < required)
        return -1;
    for (i = 0; i < count; i++) {
        if (!record_canonical(&records[i], now))
            return -1;
    }
    if (!records_unique(records, count))
        return -1;

    memset(temporary, 0, required);
    temporary[0] = CODEC_MAGIC_0;
    temporary[1] = CODEC_MAGIC_1;
    temporary[2] = CODEC_MAGIC_2;
    temporary[3] = CODEC_MAGIC_3;
    temporary[4] = 2U;
    temporary[5] = 0U;
    temporary[6] = (unsigned char)(count >> 8);
    temporary[7] = (unsigned char)count;
    for (i = 0; i < count; i++) {
        encode_record(&records[i], temporary +
            IP_REP_FEED_APPROVAL_CODEC_HEADER_BYTES +
            i * IP_REP_FEED_APPROVAL_CODEC_RECORD_BYTES);
    }
    memcpy(output, temporary, required);
    *output_length = required;
    return 0;
}

int
ip_rep_feed_approval_codec_decode(
    const unsigned char *input, size_t input_length, time_t now,
    struct ip_rep_feed_approval *records, size_t records_capacity,
    size_t *record_count)
{
    struct ip_rep_feed_approval temporary[
        IP_REP_FEED_APPROVAL_CODEC_MAX_RECORDS];
    size_t count, expected, i;

    if (record_count)
        *record_count = 0;
    if (!input || !record_count || now <= 0 ||
        input_length < IP_REP_FEED_APPROVAL_CODEC_HEADER_BYTES ||
        input[0] != CODEC_MAGIC_0 || input[1] != CODEC_MAGIC_1 ||
        input[2] != CODEC_MAGIC_2 || input[3] != CODEC_MAGIC_3 ||
        input[4] != 2U || input[5] != 0U)
        return -1;

    count = ((size_t)input[6] << 8) | input[7];
    if (count > IP_REP_FEED_APPROVAL_CODEC_MAX_RECORDS ||
        (count > 0 && !records) || records_capacity < count)
        return -1;
    expected = IP_REP_FEED_APPROVAL_CODEC_HEADER_BYTES +
        count * IP_REP_FEED_APPROVAL_CODEC_RECORD_BYTES;
    if (input_length != expected)
        return -1;

    memset(temporary, 0, sizeof(temporary));
    for (i = 0; i < count; i++) {
        const unsigned char *p = input +
            IP_REP_FEED_APPROVAL_CODEC_HEADER_BYTES +
            i * IP_REP_FEED_APPROVAL_CODEC_RECORD_BYTES;
        if (!decode_record(p, &temporary[i], now))
            return -1;
    }
    if (!records_unique(temporary, count))
        return -1;
    if (count > 0)
        memcpy(records, temporary, count * sizeof(*records));
    *record_count = count;
    return 0;
}
