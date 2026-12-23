#include "ip_reputation_feed_approval_transition.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\n", message); \
        return 1; \
    } \
} while (0)

static struct ip_rep_feed_approval
valid_record(void)
{
    struct ip_rep_feed_approval a;

    memset(&a, 0, sizeof(a));
    snprintf(a.source_id, sizeof(a.source_id), "%s", "stamparm_ipsum");
    a.catalog_contract_revision =
        ip_rep_feed_catalog_find("stamparm_ipsum")->approval_contract_revision;
    snprintf(a.endpoint, sizeof(a.endpoint), "%s",
        "https://example.net/feed.txt");
    snprintf(a.independence_group, sizeof(a.independence_group), "%s",
        "stamparm_original");
    snprintf(a.license, sizeof(a.license), "%s", "CC-BY-4.0");
    snprintf(a.attribution, sizeof(a.attribution), "%s", "stamparm/ipsum");
    snprintf(a.reviewer, sizeof(a.reviewer), "%s", "security-review");
    snprintf(a.evidence_url, sizeof(a.evidence_url), "%s",
        "https://example.net/license");
    a.reviewed_at = 1000;
    a.next_review_at = 2000;
    a.max_bytes = 65536;
    a.max_prefixes = 4096;
    a.ttl_seconds = 86400;
    a.state = IP_REP_FEED_APPROVAL_REVIEWED;
    return a;
}

int
main(void)
{
    struct ip_rep_feed_approval current = valid_record();
    struct ip_rep_feed_approval proposed;

    proposed = current;
    proposed.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
    proposed.download_approved = 1;
    CHECK(ip_rep_feed_approval_transition_valid(&current, &proposed, 1500),
        "reviewed to download-approved");
    current = proposed;

    proposed = current;
    proposed.state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;
    proposed.reputation_approved = 1;
    CHECK(ip_rep_feed_approval_transition_valid(&current, &proposed, 1500),
        "download-approved to reputation-approved");
    current = proposed;

    proposed.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
    proposed.reputation_approved = 0;
    CHECK(ip_rep_feed_approval_transition_valid(&current, &proposed, 1500),
        "withdraw reputation permission");
    current = proposed;

    proposed.state = IP_REP_FEED_APPROVAL_REVIEWED;
    proposed.download_approved = 0;
    CHECK(ip_rep_feed_approval_transition_valid(&current, &proposed, 1500),
        "withdraw all permissions");
    current = proposed;

    proposed.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
    proposed.download_approved = 1;
    CHECK(ip_rep_feed_approval_transition_valid(&current, &proposed, 1500),
        "reviewed record can be explicitly approved for download");
    proposed = current;
    proposed.state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;
    proposed.download_approved = 1;
    proposed.reputation_approved = 1;
    CHECK(!ip_rep_feed_approval_transition_valid(&current, &proposed, 1500),
        "reviewed record cannot skip download approval");
    proposed = current;
    proposed.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
    proposed.download_approved = 1;
    snprintf(proposed.endpoint, sizeof(proposed.endpoint), "%s",
        "https://other.example/feed.txt");
    CHECK(!ip_rep_feed_approval_transition_valid(&current, &proposed, 1500),
        "activation cannot silently change reviewed endpoint");

    proposed = current;
    proposed.state = IP_REP_FEED_APPROVAL_SUSPENDED;
    CHECK(ip_rep_feed_approval_transition_valid(&current, &proposed, 1500),
        "suspend reviewed source");
    current = proposed;

    proposed = current;
    proposed.state = IP_REP_FEED_APPROVAL_REVIEWED;
    proposed.reviewed_at = 1500;
    proposed.next_review_at = 2500;
    snprintf(proposed.reviewer, sizeof(proposed.reviewer), "%s",
        "second-reviewer");
    CHECK(ip_rep_feed_approval_transition_valid(&current, &proposed, 1500),
        "suspended source requires fresh review");
    proposed.reviewed_at = 1499;
    CHECK(!ip_rep_feed_approval_transition_valid(&current, &proposed, 1500),
        "stale re-review timestamp rejected");

    puts("PASS: explicit feed approval transitions, permission downgrades, suspension and re-review gates");
    return 0;
}
