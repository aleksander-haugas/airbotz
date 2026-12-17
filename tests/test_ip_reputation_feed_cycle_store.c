#include "ip_reputation_feed_cycle_store.h"
#include "storage.h"
#include "ip_reputation_feed_approval.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

int
main(void)
{
    char directory[] = "/tmp/airbotz-feed-cycle-store.XXXXXX";
    char snapshot_path[256];
    struct ip_rep_feed_cycle_persisted_state input[2], output[2], bad[2];
    static const char malformed[] = "ABFC1\t1\nmalformed\n";
    struct ip_rep_feed_approval approvals[3];
    struct ip_rep_feed_batch_entry entries[3];
    struct ip_rep_feed_cycle_state states[3], states_before[3];
    size_t count = 0;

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

    CHECK(storage_shutdown() == 0, "shutdown storage");
    puts("PASS: persistent feed cycle state, atomic replacement and corrupt-state rejection");
    return 0;
}
