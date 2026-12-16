#include "ip_reputation_feed_ingest.h"
#include "ip_reputation_feed_snapshot.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

static void
make_approval(struct ip_rep_feed_approval *a)
{
    memset(a, 0, sizeof(*a));
    snprintf(a->source_id, sizeof(a->source_id), "stamparm_ipsum");
    snprintf(a->endpoint, sizeof(a->endpoint), "https://example.net/ipsum.txt");
    snprintf(a->independence_group, sizeof(a->independence_group), "stamparm_original");
    snprintf(a->license, sizeof(a->license), "CC-BY-4.0");
    snprintf(a->attribution, sizeof(a->attribution), "stamparm/ipsum");
    snprintf(a->reviewer, sizeof(a->reviewer), "reviewer");
    snprintf(a->evidence_url, sizeof(a->evidence_url), "https://example.net/license");
    a->reviewed_at = 900;
    a->next_review_at = 5000;
    a->max_bytes = 4096;
    a->max_prefixes = 8;
    a->ttl_seconds = 86400;
    a->download_approved = 1;
    a->state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
}

int
main(void)
{
    char directory[] = "/tmp/airbotz-feed-ingest.XXXXXX";
    const char valid[] = "192.0.2.0/24\n2001:db8::/32\n";
    const char invalid[] = "192.0.2.1\nhttps://invalid.example/feed\n";
    struct ip_rep_feed_approval approval;
    struct ip_rep_feed_metadata metadata, loaded;
    char restored[128];
    size_t count = 0, restored_length = 0;

    make_approval(&approval);
    CHECK(mkdtemp(directory) != NULL, "create temporary storage directory");
    CHECK(rmdir(directory) == 0, "prepare storage directory");
    CHECK(storage_init(directory) == 0, "initialize storage");

    CHECK(ip_rep_feed_ingest_approved(&approval, 1100, 1050, valid,
        sizeof(valid) - 1U, &metadata, &count) == 0,
        "validate and persist approved feed");
    CHECK(count == 2 && metadata.prefix_count == 2,
        "return validated prefix count");
    CHECK(ip_rep_feed_snapshot_load(approval.source_id, &loaded, restored,
        sizeof(restored), &restored_length) == 0,
        "load ingested snapshot");
    CHECK(restored_length == sizeof(valid) - 1U &&
        memcmp(restored, valid, restored_length) == 0,
        "snapshot contains exact acquired bytes");
    CHECK(strcmp(loaded.sha256, metadata.sha256) == 0,
        "snapshot metadata digest matches");

    CHECK(ip_rep_feed_ingest_approved(&approval, 1100, 1050, invalid,
        sizeof(invalid) - 1U, &metadata, &count) == -1,
        "reject invalid feed without replacing snapshot");
    CHECK(count == 0 && metadata.source_id[0] == '\0',
        "clear output on rejected ingestion");
    CHECK(ip_rep_feed_snapshot_load(approval.source_id, &loaded, restored,
        sizeof(restored), &restored_length) == 0 &&
        restored_length == sizeof(valid) - 1U &&
        memcmp(restored, valid, restored_length) == 0,
        "preserve previous snapshot after invalid feed");

    approval.download_approved = 0;
    approval.state = IP_REP_FEED_APPROVAL_REVIEWED;
    CHECK(ip_rep_feed_ingest_approved(&approval, 1100, 1050, valid,
        sizeof(valid) - 1U, &metadata, &count) == -1,
        "reject ingestion without download approval");

    CHECK(storage_shutdown() == 0, "shutdown storage");
    puts("PASS: approved feed ingestion, validation, atomic snapshot persistence and rejection preservation");
    return 0;
}
