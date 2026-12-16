#include "ip_reputation_feed_approval.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\\n", message); \
        return 1; \
    } \
} while (0)

static struct ip_rep_feed_approval
valid_record(void)
{
    struct ip_rep_feed_approval a;

    memset(&a, 0, sizeof(a));
    strlcpy(a.source_id, "stamparm_ipsum", sizeof(a.source_id));
    strlcpy(a.endpoint, "https://example.net/feed.txt", sizeof(a.endpoint));
    strlcpy(a.independence_group, "stamparm_original",
        sizeof(a.independence_group));
    strlcpy(a.license, "CC-BY-4.0", sizeof(a.license));
    strlcpy(a.attribution, "stamparm/ipsum", sizeof(a.attribution));
    strlcpy(a.reviewer, "security-review", sizeof(a.reviewer));
    strlcpy(a.evidence_url, "https://example.net/license",
        sizeof(a.evidence_url));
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
    strlcpy(a.source_id, "dnsbl_directory", sizeof(a.source_id));
    CHECK(!ip_rep_feed_approval_valid(&a, 1500),
        "directory cannot be approved as a feed");
    a = valid_record();
    strlcpy(a.independence_group, "unreviewed",
        sizeof(a.independence_group));
    CHECK(!ip_rep_feed_approval_valid(&a, 1500),
        "unreviewed independence group");
    a = valid_record();
    strlcpy(a.endpoint, "https://user@example.net/feed",
        sizeof(a.endpoint));
    CHECK(!ip_rep_feed_approval_valid(&a, 1500), "URL userinfo rejected");
    a = valid_record();
    strlcpy(a.endpoint, "https://example.net/feed?token=x",
        sizeof(a.endpoint));
    CHECK(!ip_rep_feed_approval_valid(&a, 1500), "URL query rejected");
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
