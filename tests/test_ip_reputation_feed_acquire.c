#include "ip_reputation_feed_ingest.h"
#include "ip_reputation_feed_snapshot.h"
#include "ip_reputation_feed_recovery.h"
#include "ip_reputation_feed_catalog.h"
#include "storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

static void
batch_approval_init(struct ip_rep_feed_approval *approval,
    const char *source_id, const char *endpoint, time_t now)
{
    const struct ip_rep_feed_candidate *candidate =
        ip_rep_feed_catalog_find(source_id);

    memset(approval, 0, sizeof(*approval));
    snprintf(approval->source_id, sizeof(approval->source_id), "%s", source_id);
    approval->catalog_contract_revision =
        candidate ? candidate->approval_contract_revision : 0;
    snprintf(approval->endpoint, sizeof(approval->endpoint), "%s", endpoint);
    snprintf(approval->independence_group, sizeof(approval->independence_group),
        "%s", source_id);
    snprintf(approval->license, sizeof(approval->license), "CC-BY-4.0");
    snprintf(approval->attribution, sizeof(approval->attribution), "test feed");
    snprintf(approval->reviewer, sizeof(approval->reviewer), "test-reviewer");
    snprintf(approval->evidence_url, sizeof(approval->evidence_url),
        "https://example.net/license");
    approval->reviewed_at = now - 60;
    approval->next_review_at = now + 3600;
    approval->max_bytes = 65536;
    approval->max_prefixes = 4096;
    approval->ttl_seconds = 3600;
    approval->download_approved = 1;
    approval->state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
}

int
main(void)
{
    char directory[] = "/tmp/airbotz-feed-acquire.XXXXXX";
    const char *base = getenv("AIRBOTZ_TEST_HTTPS_BASE");
    const char *ca = getenv("AIRBOTZ_TEST_CAINFO");
    struct ip_rep_feed_approval approval;
    struct ip_rep_feed_metadata metadata, loaded;
    struct ip_rep_feed_batch_entry entry;
    struct ip_rep_feed_recovery recovery;
    struct ip_rep_feed_cycle_state persisted_cycle[1];
    struct ip_rep_feed_approval batch_approvals[3];
    struct ip_rep_feed_cycle_state batch_persisted[3];
    char batch_feed[256];
    size_t batch_feed_length = 0;
    size_t executed = 0, cursor = 0;
    int batch_result, third_snapshot_result;
    char endpoint[IP_REP_FEED_CATALOG_URL_LEN];
    char restored[256];
    size_t count = 0, restored_length = 0;
    time_t now = time(NULL);

    CHECK(base && base[0] != '\0', "local HTTPS base provided");
    CHECK(ca && ca[0] != '\0', "trusted fixture CA provided");
    CHECK(snprintf(endpoint, sizeof(endpoint), "%s/ipsum", base) <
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
    approval.max_bytes = 65536;
    approval.max_prefixes = 4096;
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
    CHECK(restored_length == strlen("192.0.2.10\t3\n198.51.100.0\t2\n") &&
        memcmp(restored, "192.0.2.10\t3\n198.51.100.0\t2\n",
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

    memset(approval.endpoint, 0, sizeof(approval.endpoint));
    CHECK(snprintf(approval.endpoint, sizeof(approval.endpoint), "%s/ipsum",
        base) < (int)sizeof(approval.endpoint), "restore approved endpoint");
    approval.download_approved = 1;
    approval.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
    approval.next_review_at = now + 3600;
    CHECK(ip_rep_feed_approval_valid(&approval, now + 1),
        "approval policy remains valid before persistence");
    CHECK(ip_rep_feed_approval_store_save(&approval, 1, now + 1) == 0,
        "persist explicit approval policy");

    ip_rep_feed_recovery_init(&recovery);
    CHECK(ip_rep_feed_recovery_restore(&recovery, now + 1, 1) == 0,
        "restore approval, cycle and snapshot state before execution");
    CHECK(recovery.approval_count == 1 &&
        recovery.snapshot_states[0] == IP_REP_FEED_RECOVERY_SNAPSHOT_VALID,
        "recovery binds approved source and existing snapshot");

    CHECK(ip_rep_feed_recovery_run_batch_durable(&recovery, now + 2, 1, 0,
        30, 3600, &executed, &cursor) == 0,
        "run approved acquisition through durable recovery batch");
    CHECK(executed == 1 &&
        recovery.cycle_states[0].last_result == IP_REP_FEED_CYCLE_SUCCESS,
        "durable batch records successful acquisition");
    CHECK(recovery.entries[0].snapshot_present == 1 &&
        recovery.entries[0].metadata == &recovery.metadata[0],
        "successful acquisition updates in-memory snapshot freshness");

    memset(persisted_cycle, 0, sizeof(persisted_cycle));
    CHECK(ip_rep_feed_cycle_store_restore(recovery.entries, persisted_cycle,
        1) == 0 &&
        persisted_cycle[0].last_result == IP_REP_FEED_CYCLE_SUCCESS,
        "cycle outcome persisted by source ID before batch completion");
    ip_rep_feed_recovery_destroy(&recovery);

    /*
     * Approval restore normalizes sources to catalogue order:
     * bitwire_ipblocklist, iamshab_malicious_ips, criminalip_c2_daily.
     * Use generic-format sources so this durable-batch fixture is independent
     * of the IPsum-specific TSV parser and earlier IPsum cycle state.
     */
    CHECK(snprintf(endpoint, sizeof(endpoint), "%s/ok", base) <
        (int)sizeof(endpoint), "build generic batch fixture endpoint");
    batch_approval_init(&batch_approvals[0], "criminalip_c2_daily",
        endpoint, now + 5);
    batch_approval_init(&batch_approvals[1], "bitwire_ipblocklist",
        endpoint, now + 5);
    batch_approval_init(&batch_approvals[2], "iamshab_malicious_ips",
        endpoint, now + 5);
    CHECK(ip_rep_feed_approval_store_save(batch_approvals, 3, now + 5) == 0,
        "persist three explicitly approved batch sources");
    ip_rep_feed_recovery_init(&recovery);
    CHECK(ip_rep_feed_recovery_restore(&recovery, now + 5, 1) == 0 &&
        recovery.approval_count == 3,
        "restore three-source batch policy and prior cycle state");

    storage_test_fail_stage_after(STORAGE_TEST_FAIL_RENAME, 3);
    executed = 0;
    cursor = 0;
    batch_result = ip_rep_feed_recovery_run_batch_durable(&recovery,
        now + 10, 3, 0, 30, 3600, &executed, &cursor);
    if (batch_result != -1 || executed != 1)
        fprintf(stderr, "feed batch diagnostic: result=%d executed=%zu cursor=%zu states=%d,%d,%d snapshots=%d,%d,%d\n",
            batch_result, executed, cursor,
            recovery.cycle_states[0].last_result,
            recovery.cycle_states[1].last_result,
            recovery.cycle_states[2].last_result,
            recovery.snapshot_states[0], recovery.snapshot_states[1],
            recovery.snapshot_states[2]);
    CHECK(batch_result == -1 && executed == 1,
        "durable recovery batch stops after second cycle-state persistence failure");
    CHECK(recovery.cycle_states[0].last_result == IP_REP_FEED_CYCLE_SUCCESS &&
        recovery.cycle_states[1].last_result == IP_REP_FEED_CYCLE_NONE &&
        recovery.cycle_states[2].last_result == IP_REP_FEED_CYCLE_NONE,
        "failed outcome rolls back in memory and later source remains untouched");
    CHECK(ip_rep_feed_snapshot_load("iamshab_malicious_ips", &loaded,
        batch_feed, sizeof(batch_feed), &batch_feed_length) == 0 &&
        batch_feed_length > 0,
        "second dispatched source snapshot remains recoverable despite cycle-state commit failure");
    third_snapshot_result = ip_rep_feed_snapshot_load(
        "criminalip_c2_daily", &loaded, batch_feed, sizeof(batch_feed),
        &batch_feed_length);
    if (third_snapshot_result != -1)
        fprintf(stderr, "feed batch diagnostic: third_snapshot_result=%d length=%zu source=%s\n",
            third_snapshot_result, batch_feed_length, loaded.source_id);
    CHECK(third_snapshot_result == -1,
        "third source was not dispatched after persistence failure");
    memset(batch_persisted, 0, sizeof(batch_persisted));
    CHECK(ip_rep_feed_cycle_store_restore(recovery.entries, batch_persisted,
        3) == 0 &&
        batch_persisted[0].last_result == IP_REP_FEED_CYCLE_SUCCESS &&
        batch_persisted[1].last_result == IP_REP_FEED_CYCLE_NONE &&
        batch_persisted[2].last_result == IP_REP_FEED_CYCLE_NONE,
        "durable cycle state contains only the first committed outcome");
    ip_rep_feed_recovery_destroy(&recovery);

    {
        struct ip_rep_feed_refresh_plan restart_plan;

        ip_rep_feed_recovery_init(&recovery);
        CHECK(ip_rep_feed_recovery_restore(&recovery, now + 11, 3600) == 0 &&
        recovery.approval_count == 3,
        "restart recovery succeeds after partial durable batch failure");
    CHECK(recovery.cycle_states[0].last_result == IP_REP_FEED_CYCLE_SUCCESS &&
        recovery.cycle_states[1].last_result == IP_REP_FEED_CYCLE_NONE &&
        recovery.cycle_states[2].last_result == IP_REP_FEED_CYCLE_NONE,
        "restart restores only the first durably committed cycle outcome");
    CHECK(recovery.snapshot_states[0] ==
            IP_REP_FEED_RECOVERY_SNAPSHOT_VALID &&
        recovery.snapshot_states[1] ==
            IP_REP_FEED_RECOVERY_SNAPSHOT_VALID &&
        recovery.snapshot_states[2] ==
            IP_REP_FEED_RECOVERY_SNAPSHOT_ABSENT,
        "restart independently recovers the second snapshot and leaves third absent");
    CHECK(recovery.entries[1].snapshot_present == 1 &&
        recovery.entries[1].metadata != NULL &&
        ip_rep_feed_scheduler_plan(recovery.entries[1].approval,
            recovery.entries[1].metadata, 1, now + 11, 3600,
            &restart_plan) == 0 &&
        restart_plan.due == 0 &&
        restart_plan.reason == IP_REP_FEED_REFRESH_NOT_DUE,
        "restart does not immediately redownload snapshot saved before cycle-state failure");
    CHECK(recovery.entries[2].snapshot_present == 0 &&
        recovery.entries[2].metadata == NULL,
        "source not dispatched before failure remains a first-run absence");
        ip_rep_feed_recovery_destroy(&recovery);
    }

    CHECK(storage_shutdown() == 0, "shutdown storage");
    puts("PASS: approved HTTPS acquisition, validation, persistence and cycle outcome mapping");
    return 0;
}
