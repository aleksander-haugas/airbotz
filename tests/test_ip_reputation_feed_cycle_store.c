#include "ip_reputation_feed_cycle_store.h"
#include "storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

int
main(void)
{
    char directory[] = "/tmp/airbotz-feed-cycle-store.XXXXXX";
    struct ip_rep_feed_cycle_persisted_state input[2], output[2], bad[2];
    static const char malformed[] = "ABFC1\t1\nmalformed\n";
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

    CHECK(storage_save_ip_reputation_feed_snapshot("cycle_state",
        malformed, sizeof(malformed) - 1U) == 0, "write malformed stored state");
    memset(output, 0xA5, sizeof(output));
    CHECK(ip_rep_feed_cycle_store_load(output, 2, &count) != 0 && count == 0,
        "corrupt state rejected");
    CHECK(storage_shutdown() == 0, "shutdown storage");
    puts("PASS: persistent feed cycle state, atomic replacement and corrupt-state rejection");
    return 0;
}
