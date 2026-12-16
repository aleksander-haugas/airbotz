#include "ip_reputation_feed_snapshot.h"

#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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
    char directory[] = "/tmp/airbotz-feed-snapshot.XXXXXX";
    const char feed[] = "192.0.2.0/24\n2001:db8::/32\n";
    struct ip_rep_feed_metadata metadata, loaded;
    unsigned char digest[SHA256_DIGEST_LENGTH];
    unsigned char *raw;
    char restored[128];
    size_t raw_length = 0, restored_length = 0;

    memset(&metadata, 0, sizeof(metadata));
    snprintf(metadata.source_id, sizeof(metadata.source_id), "snapshot_test");
    snprintf(metadata.source_name, sizeof(metadata.source_name), "Snapshot Test");
    snprintf(metadata.source_url, sizeof(metadata.source_url),
        "https://example.org/feeds/snapshot.txt");
    snprintf(metadata.license, sizeof(metadata.license), "CC-BY-4.0");
    snprintf(metadata.attribution, sizeof(metadata.attribution), "AirBotz tests");
    snprintf(metadata.version, sizeof(metadata.version), "v1");
    SHA256((const unsigned char *)feed, sizeof(feed) - 1U, digest);
    hex_digest(digest, metadata.sha256);
    metadata.fetched_at = 1000;
    metadata.validated_at = 1001;
    metadata.expires_at = 2000;
    metadata.prefix_count = 2;

    CHECK(mkdtemp(directory) != NULL, "create temporary storage directory");
    CHECK(rmdir(directory) == 0, "prepare storage directory");
    CHECK(storage_init(directory) == 0, "initialize storage");

    CHECK(ip_rep_feed_snapshot_save(&metadata, feed, sizeof(feed) - 1U) == 0,
        "save validated snapshot");
    CHECK(ip_rep_feed_snapshot_load(metadata.source_id, &loaded, restored,
        sizeof(restored), &restored_length) == 0, "load validated snapshot");
    CHECK(restored_length == sizeof(feed) - 1U &&
        memcmp(restored, feed, restored_length) == 0, "restored feed bytes");
    CHECK(strcmp(loaded.source_id, metadata.source_id) == 0 &&
        strcmp(loaded.sha256, metadata.sha256) == 0 &&
        loaded.prefix_count == metadata.prefix_count, "restored metadata");

    raw = malloc(IP_REP_FEED_SNAPSHOT_MAX_BYTES);
    CHECK(raw != NULL, "allocate raw snapshot buffer");
    CHECK(ip_rep_feed_snapshot_encode(&metadata, feed, sizeof(feed) - 1U,
        raw, IP_REP_FEED_SNAPSHOT_MAX_BYTES, &raw_length) == 0,
        "encode source-bound envelope");
    CHECK(storage_save_ip_reputation_feed_snapshot("wrong_source", raw,
        raw_length) == 0, "store envelope under mismatched source key");
    CHECK(ip_rep_feed_snapshot_load("wrong_source", &loaded, restored,
        sizeof(restored), &restored_length) == -1, "reject wrong source id");
    CHECK(storage_load_ip_reputation_feed_snapshot(metadata.source_id, raw,
        IP_REP_FEED_SNAPSHOT_MAX_BYTES, &raw_length) == 0,
        "read stored envelope for tamper test");
    raw[raw_length - 1U] ^= 1U;
    CHECK(storage_save_ip_reputation_feed_snapshot(metadata.source_id,
        raw, raw_length) == 0, "write tampered envelope");
    CHECK(ip_rep_feed_snapshot_load(metadata.source_id, &loaded, restored,
        sizeof(restored), &restored_length) == -1,
        "reject tampered persisted snapshot");

    free(raw);
    CHECK(storage_shutdown() == 0, "shutdown storage");
    puts("PASS: validated feed snapshot persistence, source binding and tamper rejection");
    return 0;
}
