#include "ip_reputation_feed_aggregate.h"
#include "ip_reputation_feed_ingest.h"
#include "ip_reputation_feed_catalog.h"
#include "storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

int
main(void)
{
    char directory[] = "/tmp/airbotz-feed-aggregate.XXXXXX";
    const char feed[] = "192.0.2.0/24\n";
    struct ip_rep_feed_approval approval;
    struct ip_rep_feed_metadata metadata;
    struct ip_rep_feed_store store;
    struct ip_rep_observation observations[] = {
        { "spamcop_scbl", IP_REP_STATUS_LISTED, 1050, 2000 }
    };
    struct ip_rep_combined_summary summary;
    size_t prefixes = 0;

    memset(&approval, 0, sizeof(approval));
    snprintf(approval.source_id, sizeof(approval.source_id), "bitwire_ipblocklist");
    approval.catalog_contract_revision =
        ip_rep_feed_catalog_find("bitwire_ipblocklist")->approval_contract_revision;
    snprintf(approval.endpoint, sizeof(approval.endpoint),
        "https://example.net/bitwire.txt");
    snprintf(approval.independence_group, sizeof(approval.independence_group),
        "bitwire_original");
    snprintf(approval.license, sizeof(approval.license), "CC-BY-4.0");
    snprintf(approval.attribution, sizeof(approval.attribution), "bitwire-it/ipblocklist");
    snprintf(approval.reviewer, sizeof(approval.reviewer), "test-reviewer");
    snprintf(approval.evidence_url, sizeof(approval.evidence_url),
        "https://example.net/license");
    approval.reviewed_at = 900;
    approval.next_review_at = 5000;
    approval.max_bytes = 4096;
    approval.max_prefixes = 8;
    approval.ttl_seconds = 86400;
    approval.download_approved = 1;
    approval.reputation_approved = 1;
    approval.state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;

    CHECK(mkdtemp(directory) != NULL, "create temporary storage directory");
    CHECK(rmdir(directory) == 0, "prepare storage directory");
    CHECK(storage_init(directory) == 0, "initialize feed snapshot storage");
    CHECK(ip_rep_feed_ingest_approved(&approval, 1100, 1050, feed,
        sizeof(feed) - 1U, &metadata, &prefixes) == 0 && prefixes == 1,
        "persist approved test feed");

    ip_rep_feed_store_init(&store);
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == 0,
        "load reputation-approved feed");

    CHECK(ip_rep_aggregate_with_feeds(IP_REP_CATEGORY_MALICIOUS,
        observations, 1, &store, "192.0.2.77", 1100, &summary) == 0,
        "aggregate provider and feed observations");
    CHECK(summary.providers.listed_sources == 1 &&
        summary.providers.evaluated_sources == 1 &&
        summary.feed_listed_groups == 1,
        "feed match is reported separately from provider denominator");

    CHECK(ip_rep_aggregate_with_feeds(IP_REP_CATEGORY_MALICIOUS,
        observations, 1, &store, "192.0.3.77", 1100, &summary) == 0,
        "aggregate address absent from feed");
    CHECK(summary.providers.listed_sources == 1 &&
        summary.providers.evaluated_sources == 1 &&
        summary.feed_listed_groups == 0,
        "feed non-match does not become a clean provider result");

    CHECK(ip_rep_aggregate_with_feeds(IP_REP_CATEGORY_REPUTATION,
        observations, 1, &store, "192.0.2.77", 1100, &summary) == 0,
        "aggregate non-malicious category");
    CHECK(summary.feed_listed_groups == 0,
        "malicious feeds do not leak into reputation category");

    CHECK(ip_rep_aggregate_with_feeds(IP_REP_CATEGORY_MALICIOUS,
        observations, 1, &store, "192.0.2.77",
        metadata.expires_at, &summary) == 0 &&
        summary.feed_listed_groups == 0,
        "expired feed cannot contribute a listing");

    CHECK(ip_rep_aggregate_with_feeds(IP_REP_CATEGORY_MALICIOUS,
        observations, 1, &store, "invalid-address", 1100, &summary) == -1 &&
        summary.feed_listed_groups == 0,
        "invalid address fails closed and clears combined summary");

    ip_rep_feed_store_destroy(&store);
    CHECK(storage_shutdown() == 0, "shutdown feed snapshot storage");
    puts("PASS: approved feed aggregation keeps positive matches separate from provider denominators");
    return 0;
}
