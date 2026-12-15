#include "ip_reputation_history.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int
main(void)
{
    char dir[] = "/tmp/airbotz-iprep-history.XXXXXX";
    char due[8][STORAGE_IP_LEN];
    size_t count = 0;
    struct storage_ip_reputation_observation observation;

    assert(mkdtemp(dir) != NULL);
    assert(rmdir(dir) == 0);
    assert(storage_init(dir) == 0);
    assert(ip_rep_history_init() == 0);

    assert(ip_rep_history_record("8.8.8.8", "spamcop_scbl",
        "LISTED", 1000) == 0);
    assert(ip_rep_history_record("8.8.8.8", "spamcop_scbl",
        "LISTED", 1000) == 0);
    assert(ip_rep_history_latest("8.8.8.8", "spamcop_scbl",
        &observation) == 0);
    assert(observation.checked_at == 1000);
    assert(observation.fresh_until == 1900);
    assert(strcmp(observation.status, "LISTED") == 0);

    assert(ip_rep_history_due("spamcop_scbl", 1500, due, 8,
        &count) == 0);
    assert(count == 0);
    assert(ip_rep_history_due("spamcop_scbl", 1900, due, 8,
        &count) == 0);
    assert(count == 1);
    assert(strcmp(due[0], "8.8.8.8") == 0);

    /* A provider error is retained but never scheduled as a clean result. */
    assert(ip_rep_history_record("8.8.8.8", "spamcop_scbl",
        "ERROR", 2000) == 0);
    assert(ip_rep_history_latest("8.8.8.8", "spamcop_scbl",
        &observation) == 0);
    assert(strcmp(observation.status, "ERROR") == 0);
    assert(observation.fresh_until == 2300);
    assert(ip_rep_history_due("spamcop_scbl", 2299, due, 8,
        &count) == 0);
    assert(count == 0);
    assert(ip_rep_history_due("spamcop_scbl", 2300, due, 8,
        &count) == 0);
    assert(count == 1);

    ip_rep_history_shutdown();
    assert(storage_shutdown() == 0);
    assert(storage_init(dir) == 0);
    assert(ip_rep_history_init() == 0);
    assert(ip_rep_history_latest("8.8.8.8", "spamcop_scbl",
        &observation) == 0);
    assert(strcmp(observation.status, "ERROR") == 0);

    ip_rep_history_shutdown();
    assert(storage_shutdown() == 0);
    puts("PASS: IP reputation history deduplication, freshness, due selection and restore");
    return 0;
}
