#include "ip_reputation_feed_batch.h"
#include "ip_reputation_feed_catalog.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\\n", m); return 1; } } while (0)

static void
make_approval(struct ip_rep_feed_approval *a, const char *id)
{
    memset(a, 0, sizeof(*a));
    snprintf(a->source_id, sizeof(a->source_id), "%s", id);
    a->catalog_contract_revision = ip_rep_feed_catalog_find(id)->approval_contract_revision;
    snprintf(a->endpoint, sizeof(a->endpoint), "https://example.net/feed.txt");
    snprintf(a->independence_group, sizeof(a->independence_group), "%s", id);
    snprintf(a->license, sizeof(a->license), "CC-BY-4.0");
    snprintf(a->attribution, sizeof(a->attribution), "feed attribution");
    snprintf(a->reviewer, sizeof(a->reviewer), "reviewer");
    snprintf(a->evidence_url, sizeof(a->evidence_url), "https://example.net/license");
    a->reviewed_at = 900;
    a->next_review_at = 5000;
    a->max_bytes = 4096;
    a->max_prefixes = 128;
    a->ttl_seconds = 86400;
    a->download_approved = 1;
    a->state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
}

int
main(void)
{
    struct ip_rep_feed_approval approvals[4];
    struct ip_rep_feed_batch_entry entries[4];
    size_t selected[3], selected_count = 99;
    time_t retry_after = 0;

    CHECK(ip_rep_feed_retry_deadline(1000, 1, 60, 3600,
        &retry_after) == 0 && retry_after == 1060,
        "first failure uses base retry delay");
    CHECK(ip_rep_feed_retry_deadline(1000, 3, 60, 3600,
        &retry_after) == 0 && retry_after == 1240,
        "repeated failures exponentially increase retry delay");
    CHECK(ip_rep_feed_retry_deadline(1000, 20, 60, 3600,
        &retry_after) == 0 && retry_after == 4600,
        "retry delay is capped at configured maximum");
    CHECK(ip_rep_feed_retry_deadline(1000, 1, 60,
        IP_REP_FEED_BATCH_MAX_RETRY_SECONDS + 1U,
        &retry_after) == -1 && retry_after == 0,
        "retry maximum above hard bound is rejected");
    CHECK(ip_rep_feed_retry_deadline((time_t)INT64_MAX - 10, 1, 60, 3600,
        &retry_after) == -1 && retry_after == 0,
        "retry deadline overflow is rejected");
    CHECK(ip_rep_feed_retry_deadline(1000, 0, 60, 3600,
        &retry_after) == -1 && retry_after == 0,
        "zero failure count is rejected");

    make_approval(&approvals[0], "stamparm_ipsum");
    make_approval(&approvals[1], "bitwire_ipblocklist");
    make_approval(&approvals[2], "iamshab_malicious_ips");
    make_approval(&approvals[3], "criminalip_c2_daily");

    memset(entries, 0, sizeof(entries));
    entries[0].approval = &approvals[0];
    entries[0].refresh_interval_seconds = 3600;
    entries[1].approval = &approvals[1];
    entries[1].refresh_interval_seconds = 3600;
    entries[1].retry_after = 1200;
    entries[2].approval = &approvals[2];
    entries[2].refresh_interval_seconds = 3600;
    entries[2].retry_after = 900;
    entries[3].approval = &approvals[3];
    entries[3].refresh_interval_seconds = 3600;

    CHECK(ip_rep_feed_scheduler_plan_batch(entries, 4, 1000, 2,
        selected, 3, &selected_count) == 0 &&
        selected_count == 2 && selected[0] == 0 && selected[1] == 2,
        "due sources selected in stable order while retry cooldown is honored");
    CHECK(ip_rep_feed_scheduler_plan_batch(entries, 4, 1000, 1,
        selected, 3, &selected_count) == 0 &&
        selected_count == 1 && selected[0] == 0,
        "dispatch batch limit bounds selected sources");

    approvals[1].download_approved = 0;
    approvals[1].state = IP_REP_FEED_APPROVAL_REVIEWED;
    CHECK(ip_rep_feed_scheduler_plan_batch(entries, 4, 1000, 3,
        selected, 3, &selected_count) == 0 &&
        selected_count == 3 && selected[0] == 0 &&
        selected[1] == 2 && selected[2] == 3,
        "unapproved source is excluded without blocking other sources");

    entries[3].retry_after = 2000;
    CHECK(ip_rep_feed_scheduler_plan_batch(entries, 4, 1000, 3,
        selected, 3, &selected_count) == 0 && selected_count == 2,
        "future retry time suppresses repeated attempts");

    entries[2].approval = &approvals[0];
    CHECK(ip_rep_feed_scheduler_plan_batch(entries, 4, 1000, 3,
        selected, 3, &selected_count) == -1 && selected_count == 0,
        "duplicate source identifiers reject the plan");
    entries[2].approval = &approvals[2];

    CHECK(ip_rep_feed_scheduler_plan_batch(entries, 4, 1000, 9,
        selected, 3, &selected_count) == -1 && selected_count == 0,
        "dispatch limit above hard maximum is rejected");
    CHECK(ip_rep_feed_scheduler_plan_batch(entries, 4, 1000, 3,
        selected, 2, &selected_count) == -1 && selected_count == 0,
        "insufficient output capacity is rejected");
    CHECK(ip_rep_feed_scheduler_plan_batch(entries, 33, 1000, 3,
        selected, 3, &selected_count) == -1 && selected_count == 0,
        "source count above hard maximum is rejected");

    approvals[1].download_approved = 1;
    approvals[1].state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
    entries[1].retry_after = 0;
    entries[2].retry_after = 0;
    entries[3].retry_after = 0;
    {
        size_t next_cursor = 99;

        CHECK(ip_rep_feed_scheduler_plan_batch_cursor(entries, 4, 1000, 2,
            2, selected, 3, &selected_count, &next_cursor) == 0 &&
            selected_count == 2 && selected[0] == 2 && selected[1] == 3 &&
            next_cursor == 0, "round-robin cursor wraps");
        CHECK(ip_rep_feed_scheduler_plan_batch_cursor(entries, 4, 1000, 2,
            next_cursor, selected, 3, &selected_count, &next_cursor) == 0 &&
            selected_count == 2 && selected[0] == 0 && selected[1] == 1 &&
            next_cursor == 2, "successive batches rotate fairly");

        selected[0] = 77; selected[1] = 88; selected[2] = 99;
        CHECK(ip_rep_feed_scheduler_plan_batch_cursor(entries, 4, 1000, 2,
            4, selected, 3, &selected_count, &next_cursor) == -1 &&
            selected_count == 0 && next_cursor == 4 &&
            selected[0] == 0 && selected[1] == 0 && selected[2] == 0,
            "invalid cursor clears output and does not advance");

        selected[0] = 77; selected[1] = 88; selected[2] = 99;
        CHECK(ip_rep_feed_scheduler_plan_batch_cursor(entries, 4, 0, 2,
            2, selected, 3, &selected_count, &next_cursor) == -1 &&
            selected_count == 0 && next_cursor == 2 &&
            selected[0] == 0 && selected[1] == 0 && selected[2] == 0,
            "invalid time clears output and preserves cursor");

        entries[3].retry_after = -1;
        selected[0] = 77; selected[1] = 88; selected[2] = 99;
        CHECK(ip_rep_feed_scheduler_plan_batch_cursor(entries, 4, 1000, 2,
            2, selected, 3, &selected_count, &next_cursor) == -1 &&
            selected_count == 0 && next_cursor == 2 &&
            selected[0] == 0 && selected[1] == 0 && selected[2] == 0,
            "invalid late entry rejects whole batch without partial indexes");
    }

    puts("PASS: fair bounded feed batches, exponential retry policy and fail-closed output handling");
    return 0;
}
