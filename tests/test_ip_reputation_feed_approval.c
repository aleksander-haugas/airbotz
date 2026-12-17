#include "ip_reputation_feed_approval.h"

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
    a.catalog_contract_revision = ip_rep_feed_catalog_find("stamparm_ipsum")->approval_contract_revision;
    snprintf(a.endpoint, sizeof(a.endpoint), "%s", "https://example.net/feed.txt");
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
    struct ip_rep_feed_approval a = valid_record();

    CHECK(ip_rep_feed_approval_valid(&a, 1500), "valid reviewed record");
    a.catalog_contract_revision++;
    CHECK(!ip_rep_feed_approval_valid(&a, 1500),
        "stale catalogue contract revision rejected");
    a.catalog_contract_revision--;
    CHECK(!ip_rep_feed_approval_valid(&a, 2000), "expired review");
    CHECK(!ip_rep_feed_approval_valid(NULL, 1500), "NULL record");

    a.download_approved = 1;
    CHECK(!ip_rep_feed_approval_valid(&a, 1500),
        "reviewed state cannot enable download");
    a.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
    CHECK(ip_rep_feed_approval_valid(&a, 1500),
        "download approval without reputation approval");

    a.reputation_approved = 1;
    CHECK(!ip_rep_feed_approval_valid(&a, 1500),
        "download state cannot enable reputation");
    a.state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;
    CHECK(ip_rep_feed_approval_valid(&a, 1500),
        "explicit reputation approval");

    a.state = IP_REP_FEED_APPROVAL_SUSPENDED;
    a.download_approved = 0;
    a.reputation_approved = 0;
    CHECK(ip_rep_feed_approval_valid(&a, 1500), "suspended record");
    a.download_approved = 1;
    CHECK(!ip_rep_feed_approval_valid(&a, 1500),
        "suspended record cannot remain enabled");

    a = valid_record();
    snprintf(a.source_id, sizeof(a.source_id), "%s", "dnsbl_directory");
    CHECK(!ip_rep_feed_approval_valid(&a, 1500),
        "directory cannot be approved as a feed");
    a = valid_record();
    snprintf(a.source_id, sizeof(a.source_id), "%s", "uceprotect");
    CHECK(!ip_rep_feed_approval_valid(&a, 1500),
        "DNSBL operator is not an HTTP feed");
    a = valid_record();
    snprintf(a.independence_group, sizeof(a.independence_group), "%s",
        "unreviewed");
    CHECK(!ip_rep_feed_approval_valid(&a, 1500),
        "unreviewed independence group");
    a = valid_record();
    snprintf(a.endpoint, sizeof(a.endpoint), "%s",
        "https://user@example.net/feed");
    CHECK(!ip_rep_feed_approval_valid(&a, 1500), "URL userinfo rejected");
    a = valid_record();
    snprintf(a.endpoint, sizeof(a.endpoint), "%s",
        "https://example.net/feed?token=x");
    CHECK(!ip_rep_feed_approval_valid(&a, 1500), "URL query rejected");
    a = valid_record();
    snprintf(a.endpoint, sizeof(a.endpoint), "%s",
        "https://example.net:99999/feed");
    CHECK(!ip_rep_feed_approval_valid(&a, 1500), "invalid port rejected");
    a = valid_record();
    snprintf(a.endpoint, sizeof(a.endpoint), "%s",
        "https://-example.net/feed");
    CHECK(!ip_rep_feed_approval_valid(&a, 1500), "invalid hostname label rejected");
    a = valid_record();
    snprintf(a.endpoint, sizeof(a.endpoint), "%s",
        "https://example.net\\\\feed");
    CHECK(!ip_rep_feed_approval_valid(&a, 1500), "backslash URL rejected");
    a = valid_record();
    snprintf(a.endpoint, sizeof(a.endpoint), "%s",
        "https://example..net/feed");
    CHECK(!ip_rep_feed_approval_valid(&a, 1500), "empty hostname label rejected");
    a = valid_record();
    a.max_bytes = IP_REP_FEED_APPROVAL_MAX_BYTES + 1U;
    CHECK(!ip_rep_feed_approval_valid(&a, 1500), "byte limit enforced");
    a = valid_record();
    a.max_prefixes = IP_REP_FEED_MAX_PREFIXES + 1U;
    CHECK(!ip_rep_feed_approval_valid(&a, 1500), "prefix limit enforced");
    a = valid_record();
    a.ttl_seconds = IP_REP_FEED_APPROVAL_MAX_TTL_SECONDS + 1U;
    CHECK(!ip_rep_feed_approval_valid(&a, 1500), "TTL limit enforced");
    a = valid_record();
    a.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
    CHECK(!ip_rep_feed_approval_valid(&a, 1500),
        "approval flag required for download state");

    puts("PASS: feed approval state gates, provenance, source type, URL and resource limits");
    return 0;
}
