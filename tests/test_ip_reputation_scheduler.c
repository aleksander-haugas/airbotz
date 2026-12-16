#include "ip_reputation_scheduler.h"
#include "ip_reputation_history.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>

int
main(void)
{
    char dir[] = "/tmp/airbotz-iprep-scheduler.XXXXXX";
    struct ip_rep_schedule_batch batch;

    assert(ip_rep_scheduler_can_dispatch(0, 1000, 15) == 1);
    assert(ip_rep_scheduler_can_dispatch(1000, 1014, 15) == 0);
    assert(ip_rep_scheduler_can_dispatch(1000, 1015, 15) == 1);
    assert(ip_rep_scheduler_can_dispatch(1000, 1300, 300) == 1);
    assert(ip_rep_scheduler_can_dispatch(1000, 1299, 300) == 0);
    assert(ip_rep_scheduler_can_dispatch(1000, 999, 15) == 0);
    assert(ip_rep_scheduler_can_dispatch(0, 1000, 0) == 0);
    assert(ip_rep_scheduler_quota_state(0, 0, 0, 0, 1000) == IP_REP_QUOTA_UNKNOWN);
    assert(ip_rep_scheduler_quota_state(7, 1000, 995, 2000, 1000) == IP_REP_QUOTA_AVAILABLE);
    assert(ip_rep_scheduler_quota_state(7, 1000, 1, 2000, 1000) == IP_REP_QUOTA_MANUAL_RESERVE);
    assert(ip_rep_scheduler_quota_state(7, 1000, 0, 2000, 1000) == IP_REP_QUOTA_EXHAUSTED);
    assert(ip_rep_scheduler_quota_state(7, 1000, 1001, 2000, 1000) == IP_REP_QUOTA_INVALID);
    assert(ip_rep_scheduler_quota_allows_dispatch(0, 0, 0, 0, 1000) == 1);
    assert(ip_rep_scheduler_quota_allows_dispatch(7, 1000, 1, 2000, 1000) == 1);
    assert(ip_rep_scheduler_quota_allows_dispatch(7, 1000, 0, 2000, 1000) == 0);
    assert(ip_rep_scheduler_quota_allows_dispatch(7, 1000, 0, 900, 1000) == 1);
    assert(ip_rep_scheduler_quota_allows_dispatch(7, 1000, 1001, 2000, 1000) == 0);
    assert(ip_rep_scheduler_quota_allows_dispatch(7, 1000, -1, 2000, 1000) == 0);
    assert(ip_rep_scheduler_quota_allows_dispatch(3, 1000, 0, 2000, 1000) == 1);
    assert(ip_rep_scheduler_quota_interval(1000, 779, 50000, 1000, 300) == 300);
    assert(ip_rep_scheduler_quota_interval(1000, 10, 4600, 1000, 300) == 720);
    assert(ip_rep_scheduler_quota_interval(1000, 1, 4600, 1000, 300) == UINT_MAX);
    assert(ip_rep_scheduler_quota_interval(1000, 10, 900, 1000, 300) == 300);
    assert(ip_rep_scheduler_quota_interval(1000, 10, 4600, 1000, 0) == 0);

    assert(mkdtemp(dir) != NULL);
    assert(rmdir(dir) == 0);
    assert(storage_init(dir) == 0);
    assert(ip_rep_history_init() == 0);

    assert(ip_rep_history_record("8.8.8.8", "spamcop_scbl",
        "LISTED", 1000) == 0);
    assert(ip_rep_history_record("1.1.1.1", "spamcop_scbl",
        "NOT_LISTED", 1000) == 0);
    assert(ip_rep_history_record_abuseipdb("8.8.8.8", 10, 2,
        "-", 1000) == 0);

    /* SpamCop uses its catalogue refresh interval (15 minutes). */
    assert(ip_rep_scheduler_plan("spamcop_scbl", 1899, NULL, 1,
        &batch) == 0);
    assert(batch.count == 0);
    assert(batch.refresh_interval_seconds == 900);
    assert(batch.has_more == 0);

    assert(ip_rep_scheduler_plan("spamcop_scbl", 1900, NULL, 1,
        &batch) == 0);
    assert(batch.count == 1);
    assert(strcmp(batch.ips[0], "1.1.1.1") == 0);
    assert(strcmp(batch.next_cursor, "1.1.1.1") == 0);
    assert(batch.has_more == 1);

    /* Cursor paging is stable and bounded; the next page has no duplicate. */
    assert(ip_rep_scheduler_plan("spamcop_scbl", 1900,
        batch.next_cursor, 1, &batch) == 0);
    assert(batch.count == 1);
    assert(strcmp(batch.ips[0], "8.8.8.8") == 0);
    assert(batch.has_more == 0);

    /* AbuseIPDB uses its catalogue refresh interval (30 days). */
    assert(ip_rep_scheduler_plan("abuseipdb", 2592999, NULL, 8,
        &batch) == 0);
    assert(batch.count == 1);
    assert(strcmp(batch.ips[0], "1.1.1.1") == 0);
    assert(batch.refresh_interval_seconds == 2592000);

    assert(ip_rep_scheduler_plan("abuseipdb", 2593000, NULL, 8,
        &batch) == 0);
    assert(batch.count == 2);
    assert(strcmp(batch.ips[0], "1.1.1.1") == 0);
    assert(strcmp(batch.ips[1], "8.8.8.8") == 0);

    assert(ip_rep_scheduler_plan("unknown_provider", 3000, NULL, 8,
        &batch) == -1);
    assert(ip_rep_scheduler_plan("spamcop_scbl", 3000, NULL, 0,
        &batch) == -1);
    assert(ip_rep_scheduler_plan("spamcop_scbl", 3000, NULL,
        IP_REP_SCHEDULER_BATCH_MAX + 1U, &batch) == -1);

    ip_rep_history_shutdown();
    assert(storage_shutdown() == 0);
    puts("PASS: IP reputation scheduler planning, provider pacing, freshness intervals, bounded batches and cursor paging");
    return 0;
}
