#include "ip_reputation_feed_cycle_store.h"
#include "storage.h"
#include "ip_reputation_feed_approval.h"
#include "ip_reputation_feed_approval_store.h"
#include "ip_reputation_feed_ingest.h"
#include "ip_reputation_feed_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\\n", m); return 1; } } while (0)

static enum ip_rep_feed_cycle_result
integration_executor(size_t index, const struct ip_rep_feed_batch_entry *entry,
    time_t now, void *context)
{
    size_t *calls = context;
    (void)entry;
    (void)now;
    if (index != 0 || !calls)
        return IP_REP_FEED_CYCLE_INVALID;
    (*calls)++;
    return IP_REP_FEED_CYCLE_SUCCESS;
}

static int
integration_persist_failure(const struct ip_rep_feed_batch_entry *entries,
    const struct ip_rep_feed_cycle_state *states, size_t count, void *context)
{
    (void)entries;
    (void)states;
    (void)count;
    (void)context;
    return -1;
}

int
main(void)
{
    char directory[] = "/tmp/airbotz-feed-cycle-store.XXXXXX";
    char snapshot_path[256];
    struct ip_rep_feed_cycle_persisted_state input[2], output[2], bad[2];
    static const char malformed[] = "ABFC1\t1\nmalformed\n";
    struct ip_rep_feed_approval approvals[3], restored_approvals[2];
    struct ip_rep_feed_approval expired_approval;
    struct ip_rep_feed_batch_entry entries[3], restored_entries[2], reordered_entries[2];
    struct ip_rep_feed_cycle_state states[3], states_before[3], restored_states[2];
    size_t count = 0, executed = 0, next_cursor = 0, executor_calls = 0;
    size_t restored_approval_count = 0, reputation_groups = 0;
    struct ip_rep_feed_metadata feed_metadata;
    struct ip_rep_feed_store reputation_store;
    const char recovered_feed[] = "192.0.2.0/24\n2001:db8::/32\n";
    const char withdrawn_feed[] = "198.51.100.0/24\n";

    memset(input, 0, sizeof(input));
    strcpy(input[0].source_id, "ipsum_daily");
    input[0].state.last_result = IP_REP_FEED_CYCLE_RETRY;
    input[0].state.consecutive_failures = 3;
    input[0].state.last_attempt_at = 1000;
    input[0].state.retry_after = 1600;
    input[0].state.last_success_at = 900;
    strcpy(input[1].source_id, "evil_feed01");
    input[1].state.last_result = IP_REP_FEED_CYCLE_SUCCESS;
    input[1].state.last_attempt_at = 1200;
    input[1].state.last_success_at = 1200;

    CHECK(mkdtemp(directory) != NULL, "create temporary directory");
    CHECK(rmdir(directory) == 0, "prepare private storage directory");
    CHECK(storage_init(directory) == 0, "initialize storage");
    CHECK(snprintf(snapshot_path, sizeof(snapshot_path),
        "%s/ip_feed_cycle_state.snapshot", directory) <
        (int)sizeof(snapshot_path), "build cycle snapshot path");
    CHECK(ip_rep_feed_cycle_store_load(output, 2, &count) != 0 && count == 0,
        "missing state rejected without partial output");
    CHECK(ip_rep_feed_cycle_store_save(input, 2) == 0, "save cycle state");
    memset(output, 0, sizeof(output));
    CHECK(ip_rep_feed_cycle_store_load(output, 2, &count) == 0 && count == 2,
        "load cycle state");
    CHECK(!strcmp(output[0].source_id, input[0].source_id) &&
        output[0].state.retry_after == 1600 &&
        output[0].state.consecutive_failures == 3 &&
        !strcmp(output[1].source_id, input[1].source_id) &&
        output[1].state.last_success_at == 1200,
        "persisted fields round trip");

    memcpy(bad, input, sizeof(input));
    strcpy(bad[1].source_id, "ipsum_daily");
    CHECK(ip_rep_feed_cycle_store_save(bad, 2) != 0,
        "reject duplicate IDs before replacing snapshot");
    memset(output, 0, sizeof(output));
    CHECK(ip_rep_feed_cycle_store_load(output, 2, &count) == 0 && count == 2 &&
        !strcmp(output[0].source_id, "ipsum_daily") &&
        !strcmp(output[1].source_id, "evil_feed01"),
        "failed save preserves previous snapshot");

    memset(approvals, 0, sizeof(approvals));
    strcpy(approvals[0].source_id, "evil_feed01");
    strcpy(approvals[1].source_id, "ipsum_daily");
    strcpy(approvals[2].source_id, "new_feed001");
    memset(entries, 0, sizeof(entries));
    entries[0].approval = &approvals[0];
    entries[1].approval = &approvals[1];
    entries[2].approval = &approvals[2];
    memset(states, 0x5A, sizeof(states));
    CHECK(ip_rep_feed_cycle_store_restore(entries, states, 3) == 0,
        "restore source-keyed state after catalogue reorder");
    CHECK(states[0].last_result == IP_REP_FEED_CYCLE_SUCCESS &&
        states[0].last_success_at == 1200 &&
        states[1].last_result == IP_REP_FEED_CYCLE_RETRY &&
        states[1].retry_after == 1600 &&
        states[2].last_result == IP_REP_FEED_CYCLE_NONE &&
        states[2].last_attempt_at == 0,
        "match existing sources by ID and initialize new source");
    states[2].last_result = IP_REP_FEED_CYCLE_SUCCESS;
    states[2].last_attempt_at = 1300;
    states[2].last_success_at = 1300;
    CHECK(ip_rep_feed_cycle_store_save_for_entries(entries, states, 3) == 0,
        "save states associated with current source IDs");
    CHECK(ip_rep_feed_cycle_store_restore(entries, states, 3) == 0 &&
        states[2].last_result == IP_REP_FEED_CYCLE_SUCCESS &&
        states[2].last_success_at == 1300,
        "source-keyed state round trip");

    states[0].last_result = IP_REP_FEED_CYCLE_RETRY;
    states[0].consecutive_failures = 1;
    states[0].last_attempt_at = 1400;
    states[0].retry_after = 1460;
    CHECK(ip_rep_feed_cycle_store_persist_callback(entries, states, 3,
        NULL) == 0,
        "durable runner adapter saves full cycle state through atomic store");
    memset(states, 0, sizeof(states));
    CHECK(ip_rep_feed_cycle_store_restore(entries, states, 3) == 0 &&
        states[0].last_result == IP_REP_FEED_CYCLE_RETRY &&
        states[0].retry_after == 1460 &&
        states[2].last_result == IP_REP_FEED_CYCLE_SUCCESS,
        "durable runner adapter state survives store restore");

    CHECK(unlink(snapshot_path) == 0, "remove cycle state for first-run test");
    memset(states, 0x5A, sizeof(states));
    CHECK(ip_rep_feed_cycle_store_restore(entries, states, 3) == 1 &&
        states[0].last_result == IP_REP_FEED_CYCLE_NONE &&
        states[1].retry_after == 0 && states[2].last_success_at == 0,
        "missing cycle state initializes clean first-run state");

    memcpy(states_before, states, sizeof(states));
    strcpy(approvals[1].source_id, "evil_feed01");
    CHECK(ip_rep_feed_cycle_store_restore(entries, states, 3) != 0 &&
        memcmp(states, states_before, sizeof(states)) == 0,
        "duplicate catalogue IDs rejected without modifying caller state");
    strcpy(approvals[1].source_id, "ipsum_daily");

    CHECK(storage_save_ip_reputation_feed_snapshot("cycle_state",
        malformed, sizeof(malformed) - 1U) == 0, "write malformed stored state");
    memcpy(states_before, states, sizeof(states));
    CHECK(ip_rep_feed_cycle_store_restore(entries, states, 3) != 0 &&
        memcmp(states, states_before, sizeof(states)) == 0,
        "corrupt snapshot rejected without modifying caller state");
    CHECK(unlink(snapshot_path) == 0, "remove corrupt snapshot fixture");
    CHECK(symlink("/etc/passwd", snapshot_path) == 0,
        "create symlinked snapshot fixture");
    CHECK(ip_rep_feed_cycle_store_restore(entries, states, 3) == -1 &&
        memcmp(states, states_before, sizeof(states)) == 0,
        "inaccessible symlink snapshot is not treated as first run");
    CHECK(unlink(snapshot_path) == 0, "remove symlinked snapshot fixture");
    memset(output, 0xA5, sizeof(output));
    CHECK(ip_rep_feed_cycle_store_load(output, 2, &count) != 0 && count == 0,
        "corrupt state rejected");

    memset(&approvals[0], 0, sizeof(approvals[0]));
    strcpy(approvals[0].source_id, "stamparm_ipsum");
    approvals[0].catalog_contract_revision =
        ip_rep_feed_catalog_find("stamparm_ipsum")->approval_contract_revision;
    strcpy(approvals[0].endpoint, "https://example.net/feed.txt");
    strcpy(approvals[0].independence_group, "ipsum");
    strcpy(approvals[0].license, "CC-BY-4.0");
    strcpy(approvals[0].attribution, "feed attribution");
    strcpy(approvals[0].reviewer, "test reviewer");
    strcpy(approvals[0].evidence_url, "https://example.net/license");
    approvals[0].reviewed_at = 1000;
    approvals[0].next_review_at = 9000;
    approvals[0].max_bytes = 4096;
    approvals[0].max_prefixes = 128;
    approvals[0].ttl_seconds = 3600;
    approvals[0].download_approved = 1;
    approvals[0].reputation_approved = 1;
    approvals[0].state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;
    approvals[1] = approvals[0];
    strcpy(approvals[1].source_id, "bitwire_ipblocklist");
    approvals[1].catalog_contract_revision =
        ip_rep_feed_catalog_find("bitwire_ipblocklist")->approval_contract_revision;
    strcpy(approvals[1].independence_group, "bitwire");
    memset(&entries[0], 0, sizeof(entries[0]));
    memset(&entries[1], 0, sizeof(entries[1]));
    entries[0].approval = &approvals[0];
    entries[0].refresh_interval_seconds = 1800;
    entries[1].approval = &approvals[1];
    entries[1].refresh_interval_seconds = 1800;
    CHECK(ip_rep_feed_approval_store_save(approvals, 2, 2000) == 0,
        "persist two reviewed approvals before recovery integration test");
    memset(&states[0], 0, sizeof(states[0]));
    CHECK(ip_rep_feed_cycle_run_batch_durable(&entries[0], &states[0], 1,
        2000, 1, 0, integration_executor, &executor_calls,
        ip_rep_feed_cycle_store_persist_callback, NULL, 60, 3600,
        &executed, &next_cursor) == 0 &&
        executed == 1 && executor_calls == 1 &&
        states[0].last_result == IP_REP_FEED_CYCLE_SUCCESS,
        "durable runner commits executor outcome through production store adapter");
    memset(&states[0], 0, sizeof(states[0]));
    CHECK(ip_rep_feed_cycle_store_restore(&entries[0], &states[0], 1) == 0 &&
        states[0].last_result == IP_REP_FEED_CYCLE_SUCCESS &&
        states[0].last_success_at == 2000,
        "durable runner outcome survives a fresh source-keyed restore");

    memset(states, 0, sizeof(states));
    executor_calls = 0;
    executed = 99;
    CHECK(ip_rep_feed_cycle_run_batch_durable(entries, states, 2,
        2000, 2, 0, integration_executor, &executor_calls,
        integration_persist_failure, NULL, 60, 3600,
        &executed, &next_cursor) == -1 &&
        executed == 0 && executor_calls == 1 &&
        states[0].last_result == IP_REP_FEED_CYCLE_NONE &&
        states[1].last_result == IP_REP_FEED_CYCLE_NONE,
        "persistence failure rolls back current state and stops before next source");

    memset(restored_approvals, 0, sizeof(restored_approvals));
    CHECK(ip_rep_feed_approval_store_restore(restored_approvals, 2,
        &restored_approval_count, 2001) == 0 &&
        restored_approval_count == 2 &&
        restored_approvals[0].download_approved == 1 &&
        restored_approvals[1].download_approved == 1,
        "restore both reviewed approvals into fresh startup memory");

    CHECK(ip_rep_feed_ingest_approved(&approvals[0], 2000, 2000,
        recovered_feed, sizeof(recovered_feed) - 1U, &feed_metadata,
        &reputation_groups) == 0 && reputation_groups == 2,
        "persist snapshot for first reputation-approved source");
    CHECK(ip_rep_feed_ingest_approved(&approvals[1], 2000, 2000,
        withdrawn_feed, sizeof(withdrawn_feed) - 1U, &feed_metadata,
        &reputation_groups) == 0 && reputation_groups == 1,
        "persist snapshot for second reputation-approved source");
    ip_rep_feed_store_init(&reputation_store);
    CHECK(ip_rep_feed_store_load_approved(&reputation_store,
        &restored_approvals[0], 2001) == 0 &&
        ip_rep_feed_store_load_approved(&reputation_store,
        &restored_approvals[1], 2001) == 0 &&
        ip_rep_feed_store_source_count(&reputation_store) == 2 &&
        ip_rep_feed_store_contains(&reputation_store, "192.0.2.7", 2001,
            &reputation_groups) == 0 && reputation_groups == 1 &&
        ip_rep_feed_store_contains(&reputation_store, "198.51.100.7", 2001,
            &reputation_groups) == 0 && reputation_groups == 1,
        "startup recovery restores both currently reputation-approved snapshots");
    ip_rep_feed_store_destroy(&reputation_store);
    memset(restored_entries, 0, sizeof(restored_entries));
    restored_entries[0].approval = &restored_approvals[0];
    restored_entries[0].refresh_interval_seconds = 1800;
    restored_entries[1].approval = &restored_approvals[1];
    restored_entries[1].refresh_interval_seconds = 1800;
    memset(restored_states, 0, sizeof(restored_states));
    restored_states[0].last_result = IP_REP_FEED_CYCLE_SUCCESS;
    restored_states[0].last_attempt_at = 2000;
    restored_states[0].last_success_at = 2000;
    restored_states[1].last_result = IP_REP_FEED_CYCLE_RETRY;
    restored_states[1].consecutive_failures = 2;
    restored_states[1].last_attempt_at = 1990;
    restored_states[1].retry_after = 2050;
    CHECK(ip_rep_feed_cycle_store_save_for_entries(restored_entries,
        restored_states, 2) == 0,
        "persist distinct cycle states for both approved sources");
    reordered_entries[0] = restored_entries[1];
    reordered_entries[1] = restored_entries[0];
    memset(restored_states, 0x5A, sizeof(restored_states));
    CHECK(ip_rep_feed_cycle_store_restore(reordered_entries, restored_states, 2) == 0 &&
        restored_states[0].last_result == IP_REP_FEED_CYCLE_RETRY &&
        restored_states[0].retry_after == 2050 &&
        restored_states[1].last_result == IP_REP_FEED_CYCLE_SUCCESS &&
        restored_states[1].last_success_at == 2000,
        "joint approval and cycle recovery remains correct after entry reorder");

    CHECK(ip_rep_feed_approval_store_save(&approvals[0], 1, 2001) == 0,
        "persist explicit withdrawal of the second feed approval");
    memset(restored_approvals, 0, sizeof(restored_approvals));
    CHECK(ip_rep_feed_approval_store_restore(restored_approvals, 2,
        &restored_approval_count, 2002) == 0 &&
        restored_approval_count == 1 &&
        !strcmp(restored_approvals[0].source_id, "stamparm_ipsum"),
        "withdrawn feed is absent from restored approval policy");
    memset(restored_entries, 0, sizeof(restored_entries));
    restored_entries[0].approval = &restored_approvals[0];
    memset(restored_states, 0x5A, sizeof(restored_states));
    CHECK(ip_rep_feed_cycle_store_restore(restored_entries, restored_states, 1) == 0 &&
        restored_states[0].last_result == IP_REP_FEED_CYCLE_SUCCESS &&
        restored_states[0].last_success_at == 2000,
        "withdrawn feed cycle state is not restored into remaining approved set");

    ip_rep_feed_store_init(&reputation_store);
    CHECK(ip_rep_feed_store_load_approved(&reputation_store,
        &restored_approvals[0], 2002) == 0 &&
        ip_rep_feed_store_source_count(&reputation_store) == 1 &&
        ip_rep_feed_store_contains(&reputation_store, "192.0.2.7", 2002,
            &reputation_groups) == 0 && reputation_groups == 1 &&
        ip_rep_feed_store_contains(&reputation_store, "198.51.100.7", 2002,
            &reputation_groups) == 0 && reputation_groups == 0,
        "withdrawn approval excludes its persisted snapshot from fresh startup store");
    ip_rep_feed_store_destroy(&reputation_store);

    memset(restored_approvals, 0x5A, sizeof(restored_approvals));
    CHECK(ip_rep_feed_approval_store_restore(restored_approvals, 2,
        &restored_approval_count, 9000) == -1 &&
        restored_approval_count == 0 &&
        (unsigned char)restored_approvals[0].source_id[0] == 0x5A,
        "expired review fails closed without exposing stale approval for cycle restore");

    memset(restored_approvals, 0, sizeof(restored_approvals));
    CHECK(ip_rep_feed_approval_store_restore(restored_approvals, 2,
        &restored_approval_count, 2002) == 0 &&
        restored_approval_count == 1,
        "restore current approval before review-expiry revocation test");
    ip_rep_feed_store_init(&reputation_store);
    CHECK(ip_rep_feed_store_load_approved(&reputation_store,
        &restored_approvals[0], 2002) == 0 &&
        ip_rep_feed_store_source_count(&reputation_store) == 1,
        "load current approval before review-expiry revocation test");
    expired_approval = restored_approvals[0];
    expired_approval.next_review_at = 2002;
    CHECK(ip_rep_feed_store_load_approved(&reputation_store,
        &expired_approval, 2002) != 0 &&
        ip_rep_feed_store_source_count(&reputation_store) == 0 &&
        ip_rep_feed_store_prefix_count(&reputation_store) == 0 &&
        ip_rep_feed_store_contains(&reputation_store, "192.0.2.7", 2002,
            &reputation_groups) == 0 && reputation_groups == 0,
        "expired approval revokes an already loaded source and blocks persisted snapshot recovery");
    ip_rep_feed_store_destroy(&reputation_store);

    CHECK(storage_save_ip_reputation_feed_snapshot("approvals",
        malformed, sizeof(malformed) - 1U) == 0,
        "replace approval store with corrupt persisted record");
    memset(restored_approvals, 0x5A, sizeof(restored_approvals));
    restored_approval_count = 99;
    CHECK(ip_rep_feed_approval_store_restore(restored_approvals, 2,
        &restored_approval_count, 2002) == -1 &&
        restored_approval_count == 0 &&
        (unsigned char)restored_approvals[0].source_id[0] == 0x5A,
        "corrupt approval store fails closed without publishing stale records");
    ip_rep_feed_store_init(&reputation_store);
    CHECK(ip_rep_feed_store_source_count(&reputation_store) == 0 &&
        ip_rep_feed_store_prefix_count(&reputation_store) == 0,
        "fresh reputation store remains inactive when approval recovery is corrupt");
    ip_rep_feed_store_destroy(&reputation_store);

    CHECK(storage_shutdown() == 0, "shutdown storage");
    puts("PASS: persistent feed cycle state, atomic replacement and corrupt-state rejection");
    return 0;
}
