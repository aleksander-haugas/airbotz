#include "ip_reputation_feed_scheduler.h"
#include "ip_reputation_feed_catalog.h"

#include <stdio.h>
#include <string.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

static void
make_approval(struct ip_rep_feed_approval *a)
{
    memset(a, 0, sizeof(*a));
    snprintf(a->source_id, sizeof(a->source_id), "stamparm_ipsum");
    a->catalog_contract_revision = ip_rep_feed_catalog_find("stamparm_ipsum")->approval_contract_revision;
    snprintf(a->endpoint, sizeof(a->endpoint),
        "https://example.net/ipsum.txt");
    snprintf(a->independence_group, sizeof(a->independence_group),
        "stamparm_original");
    snprintf(a->license, sizeof(a->license), "CC-BY-4.0");
    snprintf(a->attribution, sizeof(a->attribution), "stamparm/ipsum");
    snprintf(a->reviewer, sizeof(a->reviewer), "reviewer");
    snprintf(a->evidence_url, sizeof(a->evidence_url),
        "https://example.net/license");
    a->reviewed_at = 900;
    a->next_review_at = 5000;
    a->max_bytes = 4096;
    a->max_prefixes = 128;
    a->ttl_seconds = 86400;
    a->download_approved = 1;
    a->state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
}

static void
make_metadata(struct ip_rep_feed_metadata *m)
{
    memset(m, 0, sizeof(*m));
    snprintf(m->source_id, sizeof(m->source_id), "stamparm_ipsum");
    snprintf(m->source_name, sizeof(m->source_name), "IPsum");
    snprintf(m->source_url, sizeof(m->source_url),
        "https://example.net/ipsum.txt");
    snprintf(m->license, sizeof(m->license), "CC-BY-4.0");
    snprintf(m->attribution, sizeof(m->attribution), "stamparm/ipsum");
    snprintf(m->version, sizeof(m->version), "2026-12-16");
    memset(m->sha256, 'a', 64);
    m->sha256[64] = '\0';
    m->fetched_at = 1000;
    m->validated_at = 1001;
    m->expires_at = 2000;
    m->prefix_count = 10;
}

int
main(void)
{
    struct ip_rep_feed_approval approval;
    struct ip_rep_feed_metadata metadata;
    struct ip_rep_feed_refresh_plan plan;

    make_approval(&approval);
    CHECK(ip_rep_feed_scheduler_plan(&approval, NULL, 0, 1100, 500,
        &plan) == 0 && plan.eligible && plan.due &&
        plan.reason == IP_REP_FEED_REFRESH_NO_SNAPSHOT && plan.due_at == 1100,
        "missing approved snapshot is due immediately");

    approval.download_approved = 0;
    approval.state = IP_REP_FEED_APPROVAL_REVIEWED;
    CHECK(ip_rep_feed_scheduler_plan(&approval, NULL, 0, 1100, 500,
        &plan) == 0 && !plan.eligible && !plan.due &&
        plan.reason == IP_REP_FEED_REFRESH_BLOCKED,
        "review-only source cannot be scheduled");
    make_approval(&approval);

    make_metadata(&metadata);
    CHECK(ip_rep_feed_scheduler_plan(&approval, &metadata, 1, 1200, 500,
        &plan) == 0 && plan.eligible && !plan.due &&
        plan.reason == IP_REP_FEED_REFRESH_NOT_DUE && plan.due_at == 1500,
        "fresh snapshot waits until reviewed refresh interval");

    CHECK(ip_rep_feed_scheduler_plan(&approval, &metadata, 1, 1500, 500,
        &plan) == 0 && plan.due &&
        plan.reason == IP_REP_FEED_REFRESH_DUE,
        "snapshot becomes due at refresh boundary");

    CHECK(ip_rep_feed_scheduler_plan(&approval, &metadata, 1, 2100, 500,
        &plan) == 0 && plan.due &&
        plan.reason == IP_REP_FEED_REFRESH_EXPIRED && plan.due_at == 2100,
        "expired snapshot is immediately due for replacement");

    snprintf(metadata.source_url, sizeof(metadata.source_url),
        "https://other.example/feed.txt");
    CHECK(ip_rep_feed_scheduler_plan(&approval, &metadata, 1, 1200, 500,
        &plan) == -1 && !plan.eligible && !plan.due,
        "snapshot endpoint mismatch fails closed");

    make_metadata(&metadata);
    CHECK(ip_rep_feed_scheduler_plan(&approval, &metadata, 1, 1200, 1001,
        &plan) == -1,
        "refresh interval longer than snapshot lifetime is rejected");
    CHECK(ip_rep_feed_scheduler_plan(&approval, NULL, 0, 1100, 0,
        &plan) == -1,
        "zero refresh interval is rejected");
    CHECK(ip_rep_feed_scheduler_plan(&approval, NULL, 0, 0, 500,
        &plan) == -1,
        "invalid clock is rejected");

    approval.next_review_at = 1100;
    CHECK(ip_rep_feed_scheduler_plan(&approval, NULL, 0, 1100, 500,
        &plan) == -1,
        "expired source review blocks refresh planning");

    puts("PASS: approved feed refresh planning, approval gates, refresh boundary, expiry and fail-closed validation");
    return 0;
}
