#include "ip_reputation_feed_cycle.h"
#include "ip_reputation_feed_catalog.h"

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


struct executor_context {
    enum ip_rep_feed_cycle_result outcomes[4];
    size_t calls[4];
    size_t call_count;
};

static enum ip_rep_feed_cycle_result
fake_executor(size_t index, const struct ip_rep_feed_batch_entry *entry,
    time_t now, void *opaque)
{
    struct executor_context *ctx = opaque;
    (void)entry;
    (void)now;
    if (!ctx || index >= 4 || ctx->call_count >= 4)
        return IP_REP_FEED_CYCLE_INVALID;
    ctx->calls[ctx->call_count++] = index;
    return ctx->outcomes[index];
}


struct persist_context {
    size_t calls;
    size_t fail_on_call;
    struct ip_rep_feed_cycle_state durable[4];
    size_t count;
};

static int
fake_persist(const struct ip_rep_feed_batch_entry *entries,
    const struct ip_rep_feed_cycle_state *states, size_t count, void *opaque)
{
    struct persist_context *ctx = opaque;
    (void)entries;
    if (!ctx || !states || count > 4)
        return -1;
    ctx->calls++;
    if (ctx->calls == ctx->fail_on_call)
        return -1;
    memcpy(ctx->durable, states, count * sizeof(states[0]));
    ctx->count = count;
    return 0;
}

int
main(void)
{
    struct ip_rep_feed_approval approvals[4];
    struct ip_rep_feed_batch_entry entries[4];
    struct ip_rep_feed_cycle_state states[4] = {{0}};
    size_t selected[3], selected_count = 99, next_cursor = 99;
    struct executor_context executor = {{0}, {0}, 0};
    struct persist_context persistence = {0};
    size_t executed = 99;

    make_approval(&approvals[0], "stamparm_ipsum");
    make_approval(&approvals[1], "bitwire_ipblocklist");
    make_approval(&approvals[2], "iamshab_malicious_ips");
    make_approval(&approvals[3], "criminalip_c2_daily");
    memset(entries, 0, sizeof(entries));
    for (size_t i = 0; i < 4; i++) {
        entries[i].approval = &approvals[i];
        entries[i].refresh_interval_seconds = 3600;
    }

    CHECK(ip_rep_feed_cycle_record(&states[1], IP_REP_FEED_CYCLE_RETRY,
        1000, 60, 3600) == 0 && states[1].consecutive_failures == 1 &&
        states[1].retry_after == 1060,
        "retry outcome records bounded first backoff");
    CHECK(ip_rep_feed_cycle_record(&states[1], IP_REP_FEED_CYCLE_RETRY,
        1100, 60, 3600) == 0 && states[1].consecutive_failures == 2 &&
        states[1].retry_after == 1220,
        "consecutive retry outcome doubles delay");
    CHECK(ip_rep_feed_cycle_record(&states[2], IP_REP_FEED_CYCLE_BLOCKED,
        1000, 60, 3600) == 0,
        "blocked result is recorded");
    CHECK(ip_rep_feed_cycle_record(&states[3], IP_REP_FEED_CYCLE_INVALID,
        1000, 60, 3600) == 0,
        "invalid result is recorded");

    CHECK(ip_rep_feed_cycle_plan(entries, states, 4, 1000, 3, 0,
        selected, 3, &selected_count, &next_cursor) == 0 &&
        selected_count == 1 && selected[0] == 0,
        "cycle excludes blocked and invalid sources and honors retry deadline");

    CHECK(ip_rep_feed_cycle_record(&states[0], IP_REP_FEED_CYCLE_SUCCESS,
        1050, 60, 3600) == 0 && states[0].last_success_at == 1050 &&
        states[0].consecutive_failures == 0 && states[0].retry_after == 0,
        "success clears retry state and records success time");
    CHECK(ip_rep_feed_cycle_reset(&states[2]) == 0 &&
        states[2].last_result == IP_REP_FEED_CYCLE_NONE,
        "explicit reset re-enables a blocked source");
    CHECK(ip_rep_feed_cycle_reset(&states[3]) == 0,
        "explicit reset re-enables an invalid source");

    CHECK(ip_rep_feed_cycle_plan(entries, states, 4, 1200, 3, 0,
        selected, 3, &selected_count, &next_cursor) == 0 &&
        selected_count == 3 && selected[0] == 0 &&
        selected[1] == 2 && selected[2] == 3,
        "reset sources return to fair bounded scheduling");

    CHECK(ip_rep_feed_cycle_record(&states[0], IP_REP_FEED_CYCLE_RETRY,
        1049, 60, 3600) == -1,
        "out-of-order result timestamp is rejected");
    CHECK(ip_rep_feed_cycle_record(&states[0], IP_REP_FEED_CYCLE_RETRY,
        1300, 0, 3600) == -1,
        "invalid retry policy is rejected without state mutation");
    CHECK(ip_rep_feed_cycle_plan(entries, states, 4, 1300, 3, 99,
        selected, 3, &selected_count, &next_cursor) == 0,
        "cursor is safely normalized to active source count");


    for (size_t i = 0; i < 4; i++)
        CHECK(ip_rep_feed_cycle_reset(&states[i]) == 0,
            "reset cycle state before executor batch");
    executor.outcomes[0] = IP_REP_FEED_CYCLE_SUCCESS;
    executor.outcomes[1] = IP_REP_FEED_CYCLE_RETRY;
    executor.outcomes[2] = IP_REP_FEED_CYCLE_BLOCKED;
    executor.outcomes[3] = IP_REP_FEED_CYCLE_SUCCESS;
    CHECK(ip_rep_feed_cycle_run_batch(entries, states, 4, 2000, 3, 0,
        fake_executor, &executor, 60, 3600, &executed, &next_cursor) == 0 &&
        executed == 3 && executor.call_count == 3 &&
        executor.calls[0] == 0 && executor.calls[1] == 1 &&
        executor.calls[2] == 2 &&
        states[0].last_result == IP_REP_FEED_CYCLE_SUCCESS &&
        states[1].last_result == IP_REP_FEED_CYCLE_RETRY &&
        states[2].last_result == IP_REP_FEED_CYCLE_BLOCKED,
        "executor runs selected sources once and records each outcome");
    CHECK(ip_rep_feed_cycle_run_batch(entries, states, 4, 2001, 1,
        1, fake_executor, &executor, 60, 3600, &executed,
        &next_cursor) == 0 && executed == 1 &&
        executor.calls[3] == 3 &&
        states[3].last_result == IP_REP_FEED_CYCLE_SUCCESS,
        "next batch skips retry cooldown and terminal source");


    for (size_t i = 0; i < 4; i++)
        CHECK(ip_rep_feed_cycle_reset(&states[i]) == 0,
            "reset cycle state before durable batch");
    executor.call_count = 0;
    persistence.fail_on_call = 2;
    executor.outcomes[0] = IP_REP_FEED_CYCLE_SUCCESS;
    executor.outcomes[1] = IP_REP_FEED_CYCLE_RETRY;
    executor.outcomes[2] = IP_REP_FEED_CYCLE_SUCCESS;
    CHECK(ip_rep_feed_cycle_run_batch_durable(entries, states, 4, 3000,
        3, 0, fake_executor, &executor, fake_persist, &persistence,
        60, 3600, &executed, &next_cursor) == -1 &&
        executed == 1 && executor.call_count == 2 &&
        persistence.calls == 2 && persistence.count == 4 &&
        persistence.durable[0].last_result == IP_REP_FEED_CYCLE_SUCCESS &&
        persistence.durable[1].last_result == IP_REP_FEED_CYCLE_NONE &&
        states[0].last_result == IP_REP_FEED_CYCLE_SUCCESS &&
        states[1].last_result == IP_REP_FEED_CYCLE_NONE &&
        states[2].last_result == IP_REP_FEED_CYCLE_NONE,
        "durable runner stops on persistence failure and rolls back uncommitted outcome");

    puts("PASS: feed cycle outcome tracking, terminal gates, bounded retry and fair planning");
    return 0;
}
