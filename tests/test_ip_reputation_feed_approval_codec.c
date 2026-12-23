#include "ip_reputation_feed_approval_codec.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\n", message); \
        return 1; \
    } \
} while (0)

static struct ip_rep_feed_approval
make_record(const char *id, const char *group)
{
    struct ip_rep_feed_approval r;

    memset(&r, 0, sizeof(r));
    snprintf(r.source_id, sizeof(r.source_id), "%s", id);
    r.catalog_contract_revision = ip_rep_feed_catalog_find(id)->approval_contract_revision;
    snprintf(r.endpoint, sizeof(r.endpoint), "%s",
        "https://example.net/community-feed.txt");
    snprintf(r.independence_group, sizeof(r.independence_group), "%s", group);
    snprintf(r.license, sizeof(r.license), "%s", "CC-BY-4.0");
    snprintf(r.attribution, sizeof(r.attribution), "%s", "feed publisher");
    snprintf(r.reviewer, sizeof(r.reviewer), "%s", "security-review");
    snprintf(r.evidence_url, sizeof(r.evidence_url), "%s",
        "https://example.net/license");
    r.reviewed_at = 1000;
    r.next_review_at = 2000;
    r.max_bytes = 65536;
    r.max_prefixes = 4096;
    r.ttl_seconds = 86400;
    r.state = IP_REP_FEED_APPROVAL_REVIEWED;
    return r;
}

int
main(void)
{
    struct ip_rep_feed_approval input[2], output[2], sentinel[2];
    unsigned char encoded[IP_REP_FEED_APPROVAL_CODEC_MAX_BYTES];
    unsigned char damaged[IP_REP_FEED_APPROVAL_CODEC_MAX_BYTES];
    size_t encoded_length = 0, count = 0;

    input[0] = make_record("stamparm_ipsum", "stamparm_original");
    input[1] = make_record("bitwire_ipblocklist", "bitwire_original");
    input[1].download_approved = 1;
    input[1].state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;

    CHECK(ip_rep_feed_approval_codec_encode(input, 2, 1500, encoded,
        sizeof(encoded), &encoded_length) == 0, "encode valid approval set");
    CHECK(encoded_length == IP_REP_FEED_APPROVAL_CODEC_HEADER_BYTES +
        2U * IP_REP_FEED_APPROVAL_CODEC_RECORD_BYTES,
        "encoded size is canonical");

    memset(output, 0, sizeof(output));
    CHECK(ip_rep_feed_approval_codec_decode(encoded, encoded_length, 1500,
        output, 2, &count) == 0, "decode valid approval set");
    CHECK(count == 2 && memcmp(input, output, sizeof(input)) == 0,
        "round-trip preserves approval records");
    input[0].catalog_contract_revision++;
    CHECK(ip_rep_feed_approval_codec_encode(input, 2, 1500, damaged,
        sizeof(damaged), &count) != 0,
        "stale catalogue contract revision cannot be encoded");
    input[0].catalog_contract_revision--;

    memcpy(damaged, encoded, encoded_length);
    damaged[4] = 3;
    count = 99;
    CHECK(ip_rep_feed_approval_codec_decode(damaged, encoded_length, 1500,
        output, 2, &count) != 0 && count == 0,
        "unsupported version rejected");

    memcpy(damaged, encoded, encoded_length);
    damaged[encoded_length - 1U] = 1;
    CHECK(ip_rep_feed_approval_codec_decode(damaged, encoded_length, 1500,
        output, 2, &count) != 0, "reserved byte rejected");

    CHECK(ip_rep_feed_approval_codec_decode(encoded, encoded_length - 1U,
        1500, output, 2, &count) != 0, "truncated record rejected");
    CHECK(ip_rep_feed_approval_codec_decode(encoded, encoded_length + 1U,
        1500, output, 2, &count) != 0, "trailing bytes rejected");
    CHECK(ip_rep_feed_approval_codec_decode(encoded, encoded_length, 2000,
        output, 2, &count) != 0, "expired approval set rejected");

    memcpy(damaged, encoded, encoded_length);
    memcpy(damaged + IP_REP_FEED_APPROVAL_CODEC_HEADER_BYTES +
        IP_REP_FEED_APPROVAL_CODEC_RECORD_BYTES,
        damaged + IP_REP_FEED_APPROVAL_CODEC_HEADER_BYTES,
        IP_REP_FEED_APPROVAL_CODEC_RECORD_BYTES);
    CHECK(ip_rep_feed_approval_codec_decode(damaged, encoded_length, 1500,
        output, 2, &count) != 0, "duplicate source IDs rejected");

    input[0] = make_record("dnsbl_directory", "not_a_feed");
    CHECK(ip_rep_feed_approval_codec_encode(input, 1, 1500, encoded,
        sizeof(encoded), &encoded_length) != 0,
        "non-feed catalogue candidate rejected");

    input[0] = make_record("stamparm_ipsum", "stamparm_original");
    input[0].endpoint[sizeof(input[0].endpoint) - 1U] = 'X';
    CHECK(ip_rep_feed_approval_codec_encode(input, 1, 1500, encoded,
        sizeof(encoded), &encoded_length) != 0,
        "noncanonical unterminated string rejected");

    input[0] = make_record("stamparm_ipsum", "stamparm_original");
    CHECK(ip_rep_feed_approval_codec_encode(input, 1, 1500, encoded,
        IP_REP_FEED_APPROVAL_CODEC_HEADER_BYTES, &encoded_length) != 0,
        "insufficient output capacity rejected");

    memset(sentinel, 0x5A, sizeof(sentinel));
    memcpy(output, sentinel, sizeof(output));
    count = 77;
    encoded_length = IP_REP_FEED_APPROVAL_CODEC_HEADER_BYTES +
        2U * IP_REP_FEED_APPROVAL_CODEC_RECORD_BYTES;
    CHECK(ip_rep_feed_approval_codec_decode(damaged, encoded_length, 1500,
        output, 2, &count) != 0 && count == 0 &&
        memcmp(output, sentinel, sizeof(output)) == 0,
        "decode failure leaves caller records unchanged");

    CHECK(ip_rep_feed_approval_codec_encode(NULL, 0, 1500, encoded,
        sizeof(encoded), &encoded_length) == 0,
        "empty first-run approval set can be encoded");
    CHECK(ip_rep_feed_approval_codec_decode(encoded, encoded_length, 1500,
        NULL, 0, &count) == 0 && count == 0,
        "empty approval set round-trip");

    puts("PASS: approval codec round-trip, versioning, bounds, catalogue gates and fail-closed decoding");
    return 0;
}
