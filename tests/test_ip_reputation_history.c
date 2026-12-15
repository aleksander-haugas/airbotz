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
    char cursor[STORAGE_IP_LEN];
    int has_more = 0;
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

    assert(ip_rep_history_due("spamcop_scbl", 1500, NULL, due, 8,
        &count, cursor, sizeof(cursor), &has_more) == 0);
    assert(count == 0);
    assert(ip_rep_history_due("spamcop_scbl", 1900, NULL, due, 8,
        &count, cursor, sizeof(cursor), &has_more) == 0);
    assert(count == 1);
    assert(strcmp(due[0], "8.8.8.8") == 0);

    /* A provider error is retained but never scheduled as a clean result. */
    assert(ip_rep_history_record("8.8.8.8", "spamcop_scbl",
        "ERROR", 2000) == 0);
    assert(ip_rep_history_latest("8.8.8.8", "spamcop_scbl",
        &observation) == 0);
    assert(strcmp(observation.status, "ERROR") == 0);
    assert(observation.fresh_until == 2300);
    assert(ip_rep_history_due("spamcop_scbl", 2299, NULL, due, 8,
        &count, cursor, sizeof(cursor), &has_more) == 0);
    assert(count == 0);
    assert(ip_rep_history_due("spamcop_scbl", 2300, NULL, due, 8,
        &count, cursor, sizeof(cursor), &has_more) == 0);
    assert(count == 1);

    /* AbuseIPDB is stored as a reputation assessment, not a DNSBL listing. */
    assert(ip_rep_history_record_abuseipdb("8.8.8.8", 87, 123,
        "2026-12-14T12:34:56Z", 3000) == 0);
    assert(ip_rep_history_record_abuseipdb("8.8.8.8", 87, 123,
        "2026-12-14T12:34:56Z", 3000) == 0);
    assert(ip_rep_history_latest("8.8.8.8", "abuseipdb",
        &observation) == 0);
    assert(strcmp(observation.status, "ASSESSED") == 0);
    assert(observation.abuse_metrics_present);
    assert(observation.abuse_confidence_score == 87);
    assert(observation.abuse_total_reports == 123);
    assert(strcmp(observation.abuse_last_reported_at,
        "2026-12-14T12:34:56Z") == 0);
    assert(observation.fresh_until == 2595000);
    assert(ip_rep_history_due("abuseipdb", 2594999, NULL, due, 8,
        &count, cursor, sizeof(cursor), &has_more) == 0);
    assert(count == 0);
    assert(ip_rep_history_due("abuseipdb", 2595000, NULL, due, 8,
        &count, cursor, sizeof(cursor), &has_more) == 0);
    assert(count == 1);

    /* A bounded scheduler batch must return a partial result, not fail. */
    assert(ip_rep_history_record("1.1.1.1", "spamcop_scbl",
        "NOT_LISTED", 1001) == 0);
    assert(ip_rep_history_due("spamcop_scbl", 2300, NULL, due, 1,
        &count, cursor, sizeof(cursor), &has_more) == 0);
    assert(count == 1);
    assert(strcmp(due[0], "1.1.1.1") == 0);
    assert(strcmp(cursor, "1.1.1.1") == 0);
    assert(has_more == 1);
    assert(ip_rep_history_due("spamcop_scbl", 2300, cursor, due, 1,
        &count, cursor, sizeof(cursor), &has_more) == 0);
    assert(count == 1);
    assert(strcmp(due[0], "8.8.8.8") == 0);
    assert(has_more == 0);

    /* An IP registered with one provider is eligible for another provider. */
    assert(ip_rep_history_record("9.9.9.9", "spamcop_scbl",
        "NOT_LISTED", 1000) == 0);
    assert(ip_rep_history_due("abuseipdb", 3001, NULL, due, 8,
        &count, cursor, sizeof(cursor), &has_more) == 0);
    assert(count == 2);
    assert(strcmp(due[0], "1.1.1.1") == 0);
    assert(strcmp(due[1], "9.9.9.9") == 0);

    /* Local discovery is persisted but never represented as a provider result. */
    assert(ip_rep_history_record_discovered("4.4.4.4", 4000) == 0);
    assert(ip_rep_history_record_discovered("4.4.4.4", 4000) == 0);
    /* Repeated periodic discovery must not append a new history event. */
    assert(ip_rep_history_record_discovered("4.4.4.4", 4060) == 0);
    assert(ip_rep_history_latest("4.4.4.4", "local_discovery",
        &observation) == 0);
    assert(strcmp(observation.status, "DISCOVERED") == 0);
    assert(observation.checked_at == 4000);
    assert(observation.last_seen == 4060);
    assert(observation.fresh_until == 4000);
    assert(ip_rep_history_record_discovered("192.168.1.1", 4000) == -1);
    assert(ip_rep_history_due("spamcop_scbl", 4000, NULL, due, 8,
        &count, cursor, sizeof(cursor), &has_more) == 0);
    {
        size_t i;
        int found = 0;
        for (i = 0; i < count; i++)
            if (strcmp(due[i], "4.4.4.4") == 0) found = 1;
        assert(found);
    }

    ip_rep_history_shutdown();
    assert(storage_shutdown() == 0);
    assert(storage_init(dir) == 0);
    assert(ip_rep_history_init() == 0);
    assert(ip_rep_history_latest("8.8.8.8", "spamcop_scbl",
        &observation) == 0);
    assert(strcmp(observation.status, "ERROR") == 0);
    assert(ip_rep_history_latest("8.8.8.8", "abuseipdb",
        &observation) == 0);
    assert(strcmp(observation.status, "ASSESSED") == 0);
    assert(observation.abuse_metrics_present);
    assert(observation.abuse_confidence_score == 87);
    assert(observation.abuse_total_reports == 123);
    assert(ip_rep_history_latest("4.4.4.4", "local_discovery",
        &observation) == 0);
    assert(strcmp(observation.status, "DISCOVERED") == 0);
    assert(observation.checked_at == 4000);
    assert(observation.last_seen == 4060);

    ip_rep_history_shutdown();
    assert(storage_shutdown() == 0);
    puts("PASS: IP reputation history deduplication, freshness, due selection and restore");
    return 0;
}
