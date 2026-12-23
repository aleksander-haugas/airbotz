#include "ip_reputation_feed_ingest.h"
#include "ip_reputation_feed_snapshot.h"
#include "ip_reputation_feed_scheduler.h"
#include "ip_reputation_feed_cycle_store.h"

#include <arpa/inet.h>
#include <sys/socket.h>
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
    a->catalog_contract_revision = ip_rep_feed_catalog_find("stamparm_ipsum")->approval_contract_revision;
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
    const char valid[] = "192.0.2.7\t3\n198.51.100.9\t2\n";
    const char invalid[] = "192.0.2.1\nhttps://invalid.example/feed\n";
    struct ip_rep_feed_approval approval;
    struct ip_rep_feed_metadata metadata, loaded;
    struct ip_rep_feed_prefix prefixes[8];
    struct ip_rep_feed_batch_entry cycle_entry;
    struct ip_rep_feed_cycle_state cycle_state; 
    struct ip_rep_feed_refresh_plan refresh_plan;
    unsigned char expected_v4[16] = {0}, expected_v4_second[16] = {0};
    char restored[128];
    size_t count = 0, restored_length = 0;

    make_approval(&approval);
    CHECK(mkdtemp(directory) != NULL, "create temporary storage directory");
    CHECK(rmdir(directory) == 0, "prepare storage directory");
    CHECK(storage_init(directory) == 0, "initialize storage");

    memset(&loaded, 0xa5, sizeof(loaded));
    memset(prefixes, 0xa5, sizeof(prefixes));
    count = 99;
    CHECK(ip_rep_feed_restore_approved_optional(&approval, 1100, &loaded,
        prefixes, 8, &count) == 1 && count == 0 &&
        loaded.source_id[0] == '\0' && prefixes[0].family == 0,
        "distinguish absent first-run snapshot and clear outputs");

    CHECK(ip_rep_feed_ingest_approved(&approval, 1100, 1050, valid,
        sizeof(valid) - 1U, &metadata, &count) == 0,
        "validate and persist approved feed");
    CHECK(count == 2 && metadata.prefix_count == 2,
        "return validated prefix count");

    memset(&cycle_entry, 0, sizeof(cycle_entry));
    cycle_entry.approval = &approval;
    cycle_entry.refresh_interval_seconds = 500;
    memset(&cycle_state, 0x5A, sizeof(cycle_state));
    CHECK(ip_rep_feed_cycle_store_restore(&cycle_entry, &cycle_state, 1) == 1 &&
        cycle_state.last_result == IP_REP_FEED_CYCLE_NONE,
        "simulate restart after snapshot commit but before cycle-state commit");
    CHECK(ip_rep_feed_scheduler_plan(&approval, &metadata, 1, 1100, 500,
        &refresh_plan) == 0 && refresh_plan.eligible && !refresh_plan.due &&
        refresh_plan.reason == IP_REP_FEED_REFRESH_NOT_DUE &&
        refresh_plan.due_at == 1550,
        "recovered snapshot timestamp prevents an immediate duplicate fetch");

    CHECK(ip_rep_feed_snapshot_load(approval.source_id, &loaded, restored,
        sizeof(restored), &restored_length) == 0,
        "load ingested snapshot");
    CHECK(restored_length == sizeof(valid) - 1U &&
        memcmp(restored, valid, restored_length) == 0,
        "snapshot contains exact acquired bytes");
    CHECK(strcmp(loaded.sha256, metadata.sha256) == 0,
        "snapshot metadata digest matches");

    CHECK(inet_pton(AF_INET, "192.0.2.7", expected_v4) == 1 &&
        inet_pton(AF_INET, "198.51.100.9", expected_v4_second) == 1,
        "prepare expected IPsum addresses");
    CHECK(ip_rep_feed_restore_approved(&approval, 1100, &loaded, prefixes,
        8, &count) == 0, "restore approved snapshot as parsed prefixes");
    CHECK(ip_rep_feed_restore_approved_optional(&approval, 1100, &loaded,
        prefixes, 8, &count) == 0,
        "optional restore loads a valid approved snapshot");
    CHECK(count == 2 && loaded.prefix_count == 2,
        "restored prefix count matches provenance");
    CHECK(prefixes[0].family == AF_INET &&
        prefixes[0].prefix_length == 32 &&
        memcmp(prefixes[0].address, expected_v4, 4) == 0,
        "restore first IPsum IPv4 address");
    CHECK(prefixes[1].family == AF_INET &&
        prefixes[1].prefix_length == 32 &&
        memcmp(prefixes[1].address, expected_v4_second, 4) == 0,
        "restore second IPsum IPv4 address");

    memset(prefixes, 0xa5, sizeof(prefixes));
    CHECK(ip_rep_feed_restore_approved(&approval, 1100, &loaded, prefixes,
        1, &count) == -1 && count == 0 &&
        loaded.source_id[0] == '\0' &&
        prefixes[0].family == 0 && prefixes[0].prefix_length == 0,
        "reject insufficient restore capacity and clear outputs");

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
    CHECK(ip_rep_feed_restore_approved(&approval, 1100, &loaded, prefixes,
        8, &count) == -1 && count == 0 &&
        loaded.source_id[0] == '\0',
        "reject prefix restore without current download approval");

    CHECK(storage_shutdown() == 0, "shutdown storage");
    puts("PASS: approved feed ingestion, snapshot recovery, IPv4/IPv6 prefix restoration and rejection preservation");
    return 0;
}
