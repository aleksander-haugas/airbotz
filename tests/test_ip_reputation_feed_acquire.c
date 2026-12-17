#include "ip_reputation_feed_ingest.h"
#include "ip_reputation_feed_snapshot.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

int
main(void)
{
    char directory[] = "/tmp/airbotz-feed-acquire.XXXXXX";
    const char *base = getenv("AIRBOTZ_TEST_HTTPS_BASE");
    const char *ca = getenv("AIRBOTZ_TEST_CAINFO");
    struct ip_rep_feed_approval approval;
    struct ip_rep_feed_metadata metadata, loaded;
    struct ip_rep_feed_batch_entry entry;
    char endpoint[IP_REP_FEED_CATALOG_URL_LEN];
    char restored[256];
    size_t count = 0, restored_length = 0;
    time_t now = time(NULL);

    CHECK(base && base[0] != '\0', "local HTTPS base provided");
    CHECK(ca && ca[0] != '\0', "trusted fixture CA provided");
    CHECK(snprintf(endpoint, sizeof(endpoint), "%s/ok", base) <
        (int)sizeof(endpoint), "build fixture endpoint");

    memset(&approval, 0, sizeof(approval));
    snprintf(approval.source_id, sizeof(approval.source_id), "stamparm_ipsum");
    approval.catalog_contract_revision = ip_rep_feed_catalog_find("stamparm_ipsum")->approval_contract_revision;
    snprintf(approval.endpoint, sizeof(approval.endpoint), "%s", endpoint);
    snprintf(approval.independence_group, sizeof(approval.independence_group),
        "stamparm_original");
    snprintf(approval.license, sizeof(approval.license), "CC-BY-4.0");
    snprintf(approval.attribution, sizeof(approval.attribution), "stamparm/ipsum");
    snprintf(approval.reviewer, sizeof(approval.reviewer), "test-reviewer");
    snprintf(approval.evidence_url, sizeof(approval.evidence_url),
        "https://example.net/license");
    approval.reviewed_at = now - 60;
    approval.next_review_at = now + 3600;
    approval.max_bytes = 4096;
    approval.max_prefixes = 8;
    approval.ttl_seconds = 3600;
    approval.download_approved = 1;
    approval.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;

    CHECK(mkdtemp(directory) != NULL, "create temporary storage directory");
    CHECK(rmdir(directory) == 0, "prepare storage directory");
    CHECK(storage_init(directory) == 0, "initialize storage");

    CHECK(ip_rep_feed_acquire_approved(&approval, now, &metadata, &count) == 0,
        "download, validate and persist approved feed");
    CHECK(count == 2 && metadata.prefix_count == 2,
        "return validated prefix count");
    CHECK(ip_rep_feed_snapshot_load(approval.source_id, &loaded, restored,
        sizeof(restored), &restored_length) == 0,
        "load acquired snapshot");
    CHECK(restored_length == strlen("192.0.2.10\n198.51.100.0/24\n") &&
        memcmp(restored, "192.0.2.10\n198.51.100.0/24\n",
            restored_length) == 0, "persist exact HTTPS response");
    CHECK(strcmp(metadata.sha256, loaded.sha256) == 0,
        "persisted digest matches acquired metadata");

    memset(&entry, 0, sizeof(entry));
    entry.approval = &approval;
    entry.metadata = &metadata;
    entry.snapshot_present = 1;
    entry.refresh_interval_seconds = 3600;
    CHECK(ip_rep_feed_acquire_cycle_executor(0, &entry, now, NULL) ==
        IP_REP_FEED_CYCLE_SUCCESS,
        "cycle executor maps successful acquisition and persistence");

    CHECK(snprintf(approval.endpoint, sizeof(approval.endpoint), "%s/retry",
        base) < (int)sizeof(approval.endpoint), "build retry endpoint");
    CHECK(ip_rep_feed_acquire_cycle_executor(0, &entry, now + 1, NULL) ==
        IP_REP_FEED_CYCLE_RETRY,
        "cycle executor maps transient HTTP failure to retry");

    CHECK(snprintf(approval.endpoint, sizeof(approval.endpoint), "%s/notfound",
        base) < (int)sizeof(approval.endpoint), "build invalid endpoint");
    CHECK(ip_rep_feed_acquire_cycle_executor(0, &entry, now + 2, NULL) ==
        IP_REP_FEED_CYCLE_INVALID,
        "cycle executor maps deterministic HTTP failure to invalid");

    approval.download_approved = 0;
    approval.state = IP_REP_FEED_APPROVAL_REVIEWED;
    CHECK(ip_rep_feed_acquire_cycle_executor(0, &entry, now + 3, NULL) ==
        IP_REP_FEED_CYCLE_BLOCKED,
        "cycle executor blocks missing download approval");
    CHECK(ip_rep_feed_acquire_approved(&approval, now, &metadata, &count) == -1,
        "legacy acquisition rejects missing download approval");

    CHECK(storage_shutdown() == 0, "shutdown storage");
    puts("PASS: approved HTTPS acquisition, validation, persistence and cycle outcome mapping");
    return 0;
}
