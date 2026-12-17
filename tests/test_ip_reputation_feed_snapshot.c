#include "ip_reputation_feed_snapshot.h"

#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

static void
hex_digest(const unsigned char digest[SHA256_DIGEST_LENGTH], char output[65])
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        output[i * 2U] = digits[digest[i] >> 4];
        output[i * 2U + 1U] = digits[digest[i] & 15U];
    }
    output[64] = '\0';
}

int
main(void)
{
    const char feed[] = "# test feed\n192.0.2.0/24\n2001:db8::/32\n";
    const char ipsum_feed[] = "# IPsum\n192.0.2.10\t8\n192.0.2.11\t3\n";
    struct ip_rep_feed_metadata metadata, decoded;
    unsigned char digest[SHA256_DIGEST_LENGTH];
    unsigned char *snapshot, *restored;
    size_t snapshot_length = 0, restored_length = 0;

    memset(&metadata, 0, sizeof(metadata));
    snprintf(metadata.source_id, sizeof(metadata.source_id), "unit_test");
    snprintf(metadata.source_name, sizeof(metadata.source_name), "Unit Test Feed");
    snprintf(metadata.source_url, sizeof(metadata.source_url),
        "https://example.org/feeds/test.txt");
    snprintf(metadata.license, sizeof(metadata.license), "CC-BY-4.0");
    snprintf(metadata.attribution, sizeof(metadata.attribution), "AirBotz tests");
    snprintf(metadata.version, sizeof(metadata.version), "v1");
    SHA256((const unsigned char *)feed, sizeof(feed) - 1U, digest);
    hex_digest(digest, metadata.sha256);
    metadata.fetched_at = 1000;
    metadata.validated_at = 1001;
    metadata.expires_at = 2000;
    metadata.prefix_count = 2;

    snapshot = calloc(1, IP_REP_FEED_SNAPSHOT_MAX_BYTES);
    restored = calloc(1, IP_REP_FEED_MAX_BYTES);
    CHECK(snapshot != NULL && restored != NULL, "allocate bounded test buffers");

    CHECK(ip_rep_feed_snapshot_encode(&metadata, feed, sizeof(feed) - 1U,
        snapshot, IP_REP_FEED_SNAPSHOT_MAX_BYTES, &snapshot_length) == 0,
        "encode valid snapshot");
    CHECK(ip_rep_feed_snapshot_decode(snapshot, snapshot_length, &decoded,
        restored, IP_REP_FEED_MAX_BYTES, &restored_length) == 0,
        "decode valid snapshot");
    CHECK(restored_length == sizeof(feed) - 1U &&
        memcmp(restored, feed, restored_length) == 0, "round-trip feed bytes");
    CHECK(strcmp(decoded.source_id, metadata.source_id) == 0 &&
        strcmp(decoded.sha256, metadata.sha256) == 0 &&
        decoded.prefix_count == metadata.prefix_count &&
        decoded.expires_at == metadata.expires_at, "round-trip provenance");

    memset(&metadata, 0, sizeof(metadata));
    snprintf(metadata.source_id, sizeof(metadata.source_id), "stamparm_ipsum");
    snprintf(metadata.source_name, sizeof(metadata.source_name), "stamparm/ipsum");
    snprintf(metadata.source_url, sizeof(metadata.source_url),
        "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt");
    snprintf(metadata.license, sizeof(metadata.license), "Unlicense");
    snprintf(metadata.attribution, sizeof(metadata.attribution), "stamparm/ipsum");
    snprintf(metadata.version, sizeof(metadata.version), "v2");
    SHA256((const unsigned char *)ipsum_feed, sizeof(ipsum_feed) - 1U, digest);
    hex_digest(digest, metadata.sha256);
    metadata.fetched_at = 1000;
    metadata.validated_at = 1001;
    metadata.expires_at = 2000;
    metadata.prefix_count = 2;
    CHECK(ip_rep_feed_snapshot_encode(&metadata, ipsum_feed,
        sizeof(ipsum_feed) - 1U, snapshot, IP_REP_FEED_SNAPSHOT_MAX_BYTES,
        &snapshot_length) == 0, "encode full-format IPsum snapshot");
    CHECK(ip_rep_feed_snapshot_decode(snapshot, snapshot_length, &decoded,
        restored, IP_REP_FEED_MAX_BYTES, &restored_length) == 0 &&
        restored_length == sizeof(ipsum_feed) - 1U &&
        memcmp(restored, ipsum_feed, restored_length) == 0,
        "restore IPsum snapshot using source-specific parser");

    snapshot[snapshot_length - 1U] ^= 1U;
    CHECK(ip_rep_feed_snapshot_decode(snapshot, snapshot_length, &decoded,
        restored, IP_REP_FEED_MAX_BYTES, &restored_length) == -1,
        "reject content tampering");
    snapshot[snapshot_length - 1U] ^= 1U;

    metadata.prefix_count = 1;
    CHECK(ip_rep_feed_snapshot_encode(&metadata, feed, sizeof(feed) - 1U,
        snapshot, IP_REP_FEED_SNAPSHOT_MAX_BYTES, &snapshot_length) == -1,
        "reject incorrect parsed prefix count");
    metadata.prefix_count = 2;

    CHECK(ip_rep_feed_snapshot_decode(snapshot, snapshot_length - 1U, &decoded,
        restored, IP_REP_FEED_MAX_BYTES, &restored_length) == -1,
        "reject truncated envelope");

    free(snapshot);
    free(restored);
    puts("PASS: feed snapshot envelope round-trip, provenance, SHA-256 and tamper rejection");
    return 0;
}
