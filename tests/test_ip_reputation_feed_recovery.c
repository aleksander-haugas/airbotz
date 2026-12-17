#include "ip_reputation_feed_recovery.h"
#include "ip_reputation_feed_ingest.h"
#include "ip_reputation_feed_scheduler.h"
#include "ip_reputation_feed_catalog.h"
#include "storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

static void
approval_init(struct ip_rep_feed_approval *approval, const char *source_id,
    const char *group, int reputation_approved)
{
    const struct ip_rep_feed_candidate *candidate =
        ip_rep_feed_catalog_find(source_id);

    memset(approval, 0, sizeof(*approval));
    snprintf(approval->source_id, sizeof(approval->source_id), "%s", source_id);
    approval->catalog_contract_revision = candidate ?
        candidate->approval_contract_revision : 0;
    snprintf(approval->endpoint, sizeof(approval->endpoint),
        "https://example.net/%s.txt", source_id);
    snprintf(approval->independence_group, sizeof(approval->independence_group),
        "%s", group);
    strcpy(approval->license, "CC-BY-4.0");
    strcpy(approval->attribution, "test feed attribution");
    strcpy(approval->reviewer, "test reviewer");
    strcpy(approval->evidence_url, "https://example.net/license");
    approval->reviewed_at = 1000;
    approval->next_review_at = 9000;
    approval->max_bytes = 4096;
    approval->max_prefixes = 128;
    approval->ttl_seconds = 3600;
    approval->download_approved = 1;
    approval->reputation_approved = reputation_approved;
    approval->state = reputation_approved ?
        IP_REP_FEED_APPROVAL_REPUTATION_APPROVED :
        IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
}

int
main(void)
{
    char directory[] = "/tmp/airbotz-feed-recovery.XXXXXX";
    char approval_path[256], cycle_path[256];
    static const char feed[] = "192.0.2.7\t3\n198.51.100.9\t2\n";
    static const char corrupt[] = "not-a-valid-snapshot";
    struct ip_rep_feed_approval approvals[2];
    struct ip_rep_feed_batch_entry entries[2];
    struct ip_rep_feed_cycle_state states[2];
    struct ip_rep_feed_recovery recovery, blocked_recovery;
    struct ip_rep_feed_refresh_plan plan;
    size_t blocked_executed = 0, blocked_cursor = 0;
    struct ip_rep_feed_metadata metadata;
    size_t prefixes = 0, groups = 0;
    int result;

    CHECK(mkdtemp(directory) != NULL, "create temporary directory");
    CHECK(rmdir(directory) == 0, "prepare storage directory");
    CHECK(storage_init(directory) == 0, "initialize private storage");
    CHECK(snprintf(approval_path, sizeof(approval_path),
        "%s/ip_feed_approvals.snapshot", directory) <
        (int)sizeof(approval_path), "build approval path");
    CHECK(snprintf(cycle_path, sizeof(cycle_path),
        "%s/ip_feed_cycle_state.snapshot", directory) <
        (int)sizeof(cycle_path), "build cycle path");

    approval_init(&approvals[0], "stamparm_ipsum", "ipsum", 1);
    approval_init(&approvals[1], "bitwire_ipblocklist", "bitwire", 0);
    CHECK(ip_rep_feed_approval_store_save(approvals, 2, 2000) == 0,
        "persist current approval policy");
    CHECK(ip_rep_feed_ingest_approved(&approvals[0], 2000, 2000, feed,
        sizeof(feed) - 1U, &metadata, &prefixes) == 0 && prefixes == 2,
        "persist approved reputation snapshot");

    memset(entries, 0, sizeof(entries));
    entries[0].approval = &approvals[0];
    entries[1].approval = &approvals[1];
    memset(states, 0, sizeof(states));
    states[0].last_result = IP_REP_FEED_CYCLE_RETRY;
    states[0].consecutive_failures = 2;
    states[0].last_attempt_at = 1990;
    states[0].retry_after = 2050;
    states[0].last_success_at = 1900;
    states[1].last_result = IP_REP_FEED_CYCLE_SUCCESS;
    states[1].last_attempt_at = 1980;
    states[1].last_success_at = 1980;
    CHECK(ip_rep_feed_cycle_store_save_for_entries(entries, states, 2) == 0,
        "persist source-keyed cycle state");

    ip_rep_feed_recovery_init(&recovery);
    result = ip_rep_feed_recovery_restore(&recovery, 2001, 1800);
    CHECK(result == 0 && recovery.approval_count == 2 &&
        recovery.cycle_state_result == 0,
        "restore approval policy and cycle state before snapshots");
    CHECK(recovery.cycle_states[0].last_result == IP_REP_FEED_CYCLE_RETRY &&
        recovery.entries[0].retry_after == 2050 &&
        recovery.cycle_states[1].last_result == IP_REP_FEED_CYCLE_SUCCESS,
        "cycle state is mapped by source ID");
    CHECK(recovery.snapshot_states[0] ==
        IP_REP_FEED_RECOVERY_SNAPSHOT_VALID &&
        recovery.prefix_restore_results[0] == 0 &&
        recovery.snapshot_states[1] ==
        IP_REP_FEED_RECOVERY_SNAPSHOT_ABSENT &&
        recovery.entries[1].snapshot_present == 0,
        "valid reputation snapshot restored and missing download-only snapshot distinguished");
    CHECK(recovery.entries[0].approval == &recovery.approvals[0] &&
        recovery.entries[0].metadata == &recovery.metadata[0],
        "recovered entry pointers reference caller-owned aggregate");
    CHECK(ip_rep_feed_store_contains(&recovery.reputation_store,
        "192.0.2.7", 2001, &groups) == 0 && groups == 1,
        "only reputation-approved snapshot enters memory store");
    CHECK(ip_rep_feed_scheduler_plan(recovery.entries[1].approval, NULL, 0,
        2001, 1800, &plan) == 0 && plan.due == 1 &&
        plan.reason == IP_REP_FEED_REFRESH_NO_SNAPSHOT,
        "missing snapshot is eligible for a later explicit scheduler decision");

    approvals[0].download_approved = 0;
    approvals[0].reputation_approved = 0;
    approvals[0].state = IP_REP_FEED_APPROVAL_REVIEWED;
    CHECK(ip_rep_feed_approval_store_save(approvals, 2, 2002) == 0,
        "persist explicit withdrawal of download and reputation approval");
    CHECK(ip_rep_feed_recovery_restore(&recovery, 2002, 1800) == 0 &&
        recovery.snapshot_states[0] == IP_REP_FEED_RECOVERY_NOT_AUTHORIZED &&
        recovery.prefix_restore_results[0] == 1 &&
        ip_rep_feed_store_source_count(&recovery.reputation_store) == 0,
        "withdrawn approval prevents persisted snapshot from activating");

    approval_init(&approvals[0], "stamparm_ipsum", "ipsum", 1);
    approval_init(&approvals[1], "bitwire_ipblocklist", "bitwire", 0);
    approvals[0].next_review_at = 2100;
    approvals[1].next_review_at = 2100;
    CHECK(ip_rep_feed_approval_store_save(approvals, 2, 2003) == 0,
        "persist approval policy with future review deadline");
    CHECK(ip_rep_feed_recovery_restore(&recovery, 2100, 1800) == -1 &&
        recovery.approval_count == 2 &&
        recovery.snapshot_states[0] == IP_REP_FEED_RECOVERY_NOT_AUTHORIZED,
        "expired review deadline rejects recovery and preserves prior result");

    approval_init(&approvals[0], "stamparm_ipsum", "ipsum", 1);
    approval_init(&approvals[1], "bitwire_ipblocklist", "bitwire", 0);
    CHECK(ip_rep_feed_approval_store_save(approvals, 2, 2101) == 0,
        "restore current approval policy for remaining recovery cases");
    CHECK(ip_rep_feed_recovery_restore(&recovery, 2101, 1800) == 0,
        "restore valid policy after review renewal");

    {
        struct ip_rep_feed_approval duplicate_approvals[2];

        duplicate_approvals[0] = approvals[0];
        duplicate_approvals[1] = approvals[0];
        CHECK(ip_rep_feed_approval_store_save(duplicate_approvals, 2,
            2101) == -1,
            "duplicate source IDs are rejected before policy persistence");
        CHECK(ip_rep_feed_recovery_restore(&recovery, 2101, 1800) == 0 &&
            recovery.approval_count == 2 &&
            strcmp(recovery.approvals[0].source_id, "stamparm_ipsum") == 0 &&
            strcmp(recovery.approvals[1].source_id,
                "bitwire_ipblocklist") == 0,
            "duplicate approval attempt preserves the prior durable policy");
    }

    CHECK(storage_save_ip_reputation_feed_snapshot("stamparm_ipsum",
        corrupt, sizeof(corrupt) - 1U) == 0,
        "replace feed snapshot with corrupt data");
    CHECK(ip_rep_feed_recovery_restore(&recovery, 2102, 1800) == 0 &&
        recovery.snapshot_states[0] ==
            IP_REP_FEED_RECOVERY_SNAPSHOT_INVALID &&
        recovery.prefix_restore_results[0] == 1 &&
        ip_rep_feed_store_source_count(&recovery.reputation_store) == 0,
        "corrupt snapshot is not treated as absent and cannot activate prefixes");
    CHECK(recovery.entries[0].snapshot_present == 1 &&
        recovery.entries[0].metadata == NULL &&
        ip_rep_feed_scheduler_plan(recovery.entries[0].approval, NULL, 1,
            2002, 1800, &plan) == -1,
        "corrupt snapshot cannot be scheduled as first-run download");

    CHECK(storage_save_ip_reputation_feed_snapshot("cycle_state",
        corrupt, sizeof(corrupt) - 1U) == 0,
        "corrupt persisted cycle state");
    CHECK(ip_rep_feed_recovery_restore(&recovery, 2103, 1800) == -1 &&
        recovery.approval_count == 2 &&
        recovery.snapshot_states[0] ==
            IP_REP_FEED_RECOVERY_SNAPSHOT_INVALID,
        "corrupt cycle state aborts recovery without replacing prior result");

    ip_rep_feed_recovery_init(&blocked_recovery);
    CHECK(ip_rep_feed_recovery_restore(&blocked_recovery, 2103, 1800) == -1 &&
        blocked_recovery.approval_count == 0,
        "fresh recovery rejects corrupt cycle state before batch setup");
    CHECK(ip_rep_feed_recovery_run_batch_durable(&blocked_recovery, 2103,
        2, 0, 30, 3600, &blocked_executed, &blocked_cursor) == -1 &&
        blocked_executed == 0 && blocked_cursor == 0,
        "corrupt cycle state cannot dispatch acquisition after restart");
    ip_rep_feed_recovery_destroy(&blocked_recovery);

    CHECK(storage_save_ip_reputation_feed_snapshot("approvals",
        corrupt, sizeof(corrupt) - 1U) == 0,
        "corrupt persisted approval policy");
    CHECK(ip_rep_feed_recovery_restore(&recovery, 2104, 1800) == -1 &&
        recovery.approval_count == 2,
        "corrupt approval policy aborts recovery without replacing prior result");

    ip_rep_feed_recovery_init(&blocked_recovery);
    CHECK(ip_rep_feed_recovery_restore(&blocked_recovery, 2104, 1800) == -1 &&
        blocked_recovery.approval_count == 0,
        "fresh recovery rejects corrupt approval policy before batch setup");
    CHECK(ip_rep_feed_recovery_run_batch_durable(&blocked_recovery, 2104,
        2, 0, 30, 3600, &blocked_executed, &blocked_cursor) == -1 &&
        blocked_executed == 0 && blocked_cursor == 0,
        "corrupt approval policy cannot dispatch acquisition after restart");
    ip_rep_feed_recovery_destroy(&blocked_recovery);

    CHECK(unlink(approval_path) == 0, "remove approval file for first-run case");
    CHECK(ip_rep_feed_recovery_restore(&recovery, 2105, 1800) == 1 &&
        recovery.approval_count == 2,
        "absent approval policy is distinct and leaves previous result untouched");

    ip_rep_feed_recovery_destroy(&recovery);
    CHECK(storage_shutdown() == 0, "shutdown storage");
    puts("PASS: ordered feed recovery, approval and cycle fail-closed gates, snapshot state distinction and reputation activation");
    return 0;
}
