#include "ip_reputation_feed_snapshot.h"
#include "ip_reputation_feed_approval.h"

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
    struct ip_rep_feed_approval approval;
    unsigned char digest[SHA256_DIGEST_LENGTH];
    unsigned char *raw;
    char restored[128], approved_restored[128];
    size_t raw_length = 0, restored_length = 0, approved_length = 0;

    memset(&metadata, 0, sizeof(metadata));
    snprintf(metadata.source_id, sizeof(metadata.source_id), "stamparm_ipsum");
    snprintf(metadata.source_name, sizeof(metadata.source_name), "stamparm/ipsum");
    snprintf(metadata.source_url, sizeof(metadata.source_url),
        "https://example.net/feeds/ipsum.txt");
    snprintf(metadata.license, sizeof(metadata.license), "CC-BY-4.0");
    snprintf(metadata.attribution, sizeof(metadata.attribution), "stamparm/ipsum");
    snprintf(metadata.version, sizeof(metadata.version), "v1");
    SHA256((const unsigned char *)feed, sizeof(feed) - 1U, digest);
    hex_digest(digest, metadata.sha256);
    metadata.fetched_at = 1000;
    metadata.validated_at = 1001;
    metadata.expires_at = 2000;
    metadata.prefix_count = 2;

    memset(&approval, 0, sizeof(approval));
    snprintf(approval.source_id, sizeof(approval.source_id), "stamparm_ipsum");
    approval.catalog_contract_revision = ip_rep_feed_catalog_find("stamparm_ipsum")->approval_contract_revision;
    snprintf(approval.endpoint, sizeof(approval.endpoint),
        "https://example.net/feeds/ipsum.txt");
    snprintf(approval.independence_group, sizeof(approval.independence_group),
        "stamparm_original");
    snprintf(approval.license, sizeof(approval.license), "CC-BY-4.0");
    snprintf(approval.attribution, sizeof(approval.attribution), "stamparm/ipsum");
    snprintf(approval.reviewer, sizeof(approval.reviewer), "security-review");
    snprintf(approval.evidence_url, sizeof(approval.evidence_url),
        "https://example.net/license");
    approval.reviewed_at = 900;
    approval.next_review_at = 2000;
    approval.max_bytes = 4096;
    approval.max_prefixes = 8;
    approval.ttl_seconds = 86400;
    approval.download_approved = 1;
    approval.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;

    CHECK(mkdtemp(directory) != NULL, "create temporary storage directory");
    CHECK(rmdir(directory) == 0, "prepare storage directory");
    CHECK(storage_init(directory) == 0, "initialize storage");

    memset(&loaded, 0x7f, sizeof(loaded));
    memset(approved_restored, 0x7f, sizeof(approved_restored));
    approved_length = 99;
    CHECK(ip_rep_feed_snapshot_load_approved_optional(&approval, 1100,
        &loaded, approved_restored, sizeof(approved_restored),
        &approved_length) == 1,
        "report absent approved snapshot distinctly");
    CHECK(approved_length == 0 && loaded.source_id[0] == '\\0',
        "absent snapshot clears metadata and length");
    {
        size_t i;
        for (i = 0; i < sizeof(approved_restored); i++)
            CHECK(approved_restored[i] == 0,
                "absent snapshot clears output buffer");
    }

    approval.download_approved = 0;
    approval.state = IP_REP_FEED_APPROVAL_REVIEWED;
    CHECK(ip_rep_feed_snapshot_save_approved(&approval, &metadata, feed,
        sizeof(feed) - 1U, 1100) == -1, "reject unapproved source");
    approval.download_approved = 1;
    approval.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
    snprintf(approval.endpoint, sizeof(approval.endpoint),
        "https://example.net/feeds/other.txt");
    CHECK(ip_rep_feed_snapshot_save_approved(&approval, &metadata, feed,
        sizeof(feed) - 1U, 1100) == -1, "reject endpoint mismatch");
    snprintf(approval.endpoint, sizeof(approval.endpoint),
        "https://example.net/feeds/ipsum.txt");
    approval.max_bytes = 1;
    CHECK(ip_rep_feed_snapshot_save_approved(&approval, &metadata, feed,
        sizeof(feed) - 1U, 1100) == -1, "enforce approved byte limit");
    approval.max_bytes = 4096;
    CHECK(ip_rep_feed_snapshot_save_approved(&approval, &metadata, feed,
        sizeof(feed) - 1U, 1100) == 0, "save explicitly approved snapshot");
    CHECK(ip_rep_feed_snapshot_save_approved(&approval, &metadata, feed,
        sizeof(feed) - 1U, 2000) == -1, "reject expired approval");
    CHECK(ip_rep_feed_snapshot_load(metadata.source_id, &loaded, restored,
        sizeof(restored), &restored_length) == 0, "load validated snapshot");
    CHECK(restored_length == sizeof(feed) - 1U &&
        memcmp(restored, feed, restored_length) == 0, "restored feed bytes");
    CHECK(strcmp(loaded.source_id, metadata.source_id) == 0 &&
        strcmp(loaded.sha256, metadata.sha256) == 0 &&
        loaded.prefix_count == metadata.prefix_count, "restored metadata");
    CHECK(ip_rep_feed_snapshot_load_approved(&approval, 1100, &loaded,
        approved_restored, sizeof(approved_restored), &approved_length) == 0,
        "restore snapshot with current matching approval");
    CHECK(approved_length == sizeof(feed) - 1U &&
        memcmp(approved_restored, feed, approved_length) == 0 &&
        strcmp(loaded.source_url, approval.endpoint) == 0,
        "approved recovery returns validated bytes and provenance");
    snprintf(approval.endpoint, sizeof(approval.endpoint),
        "https://example.net/feeds/other.txt");
    CHECK(ip_rep_feed_snapshot_load_approved(&approval, 1100, &loaded,
        approved_restored, sizeof(approved_restored), &approved_length) == -1 &&
        approved_length == 0, "reject recovery after endpoint approval changes");
    snprintf(approval.endpoint, sizeof(approval.endpoint),
        "https://example.net/feeds/ipsum.txt");
    CHECK(ip_rep_feed_snapshot_load_approved(&approval, 2000, &loaded,
        approved_restored, sizeof(approved_restored), &approved_length) == -1 &&
        approved_length == 0, "reject recovery after approval expires");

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
    memset(&loaded, 0x7f, sizeof(loaded));
    memset(approved_restored, 0x7f, sizeof(approved_restored));
    approved_length = 99;
    CHECK(ip_rep_feed_snapshot_load_approved_optional(&approval, 1100,
        &loaded, approved_restored, sizeof(approved_restored),
        &approved_length) == -1,
        "report tampered snapshot as an error, not absence");
    CHECK(approved_length == 0 && loaded.source_id[0] == '\\0' &&
        approved_restored[0] == 0,
        "corrupt snapshot clears optional restore outputs");

    free(raw);
    CHECK(storage_shutdown() == 0, "shutdown storage");
    puts("PASS: feed snapshot persistence, approval-gated recovery, provenance, expiry and tamper rejection");
    return 0;
}
