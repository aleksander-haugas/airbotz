#include "ip_reputation_feed_store.h"
#include "ip_reputation_feed_ingest.h"
#include "storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

static void
make_approval(struct ip_rep_feed_approval *approval)
{
    memset(approval, 0, sizeof(*approval));
    snprintf(approval->source_id, sizeof(approval->source_id), "stamparm_ipsum");
    snprintf(approval->endpoint, sizeof(approval->endpoint),
        "https://example.net/ipsum.txt");
    snprintf(approval->independence_group,
        sizeof(approval->independence_group), "stamparm_original");
    snprintf(approval->license, sizeof(approval->license), "CC-BY-4.0");
    snprintf(approval->attribution, sizeof(approval->attribution),
        "stamparm/ipsum");
    snprintf(approval->reviewer, sizeof(approval->reviewer), "reviewer");
    snprintf(approval->evidence_url, sizeof(approval->evidence_url),
        "https://example.net/license");
    approval->reviewed_at = 900;
    approval->next_review_at = 5000;
    approval->max_bytes = 4096;
    approval->max_prefixes = 8;
    approval->ttl_seconds = 86400;
    approval->download_approved = 1;
    approval->state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
}

int
main(void)
{
    char directory[] = "/tmp/airbotz-feed-memory.XXXXXX";
    const char feed[] = "192.0.2.0/24\n2001:db8::/32\n";
    struct ip_rep_feed_approval approval;
    struct ip_rep_feed_metadata metadata;
    struct ip_rep_feed_store store;
    size_t matches = 0;

    make_approval(&approval);
    CHECK(mkdtemp(directory) != NULL, "create temporary storage directory");
    CHECK(rmdir(directory) == 0, "prepare storage directory");
    CHECK(storage_init(directory) == 0, "initialize snapshot storage");

    CHECK(ip_rep_feed_ingest_approved(&approval, 1100, 1050, feed,
        sizeof(feed) - 1U, &metadata, &matches) == 0 && matches == 2,
        "persist validated download-approved feed");

    ip_rep_feed_store_init(&store);
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == -1,
        "download approval alone must not load a reputation feed");
    CHECK(ip_rep_feed_store_source_count(&store) == 0 &&
        ip_rep_feed_store_prefix_count(&store) == 0,
        "download-only source leaves memory store empty");

    approval.reputation_approved = 1;
    approval.state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == 0,
        "load snapshot after explicit reputation approval");
    CHECK(ip_rep_feed_store_source_count(&store) == 1 &&
        ip_rep_feed_store_prefix_count(&store) == 2,
        "track loaded source and bounded prefix total");

    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77", 1100,
        &matches) == 0 && matches == 1,
        "match IPv4 address within approved CIDR");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.3.77", 1100,
        &matches) == 0 && matches == 0,
        "do not match IPv4 address outside approved CIDR");
    CHECK(ip_rep_feed_store_contains(&store, "2001:db8::1234", 1100,
        &matches) == 0 && matches == 1,
        "match IPv6 address within approved CIDR");
    CHECK(ip_rep_feed_store_contains(&store, "2001:db9::1", 1100,
        &matches) == 0 && matches == 0,
        "do not match IPv6 address outside approved CIDR");
    CHECK(ip_rep_feed_store_contains(&store, "not-an-address", 1100,
        &matches) == -1 && matches == 0,
        "reject malformed lookup address");

    snprintf(approval.endpoint, sizeof(approval.endpoint),
        "https://other.example/ipsum.txt");
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == -1,
        "reject snapshot whose endpoint no longer matches approval");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77", 1100,
        &matches) == 0 && matches == 1 &&
        ip_rep_feed_store_prefix_count(&store) == 2,
        "failed replacement preserves previous source atomically");

    snprintf(approval.endpoint, sizeof(approval.endpoint),
        "https://example.net/ipsum.txt");
    approval.reputation_approved = 0;
    approval.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == -1,
        "withdrawn reputation approval rejects reload");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77", 1100,
        &matches) == 0 && matches == 0 &&
        ip_rep_feed_store_source_count(&store) == 0 &&
        ip_rep_feed_store_prefix_count(&store) == 0,
        "withdrawn reputation approval immediately removes active source");

    approval.reputation_approved = 1;
    approval.state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == 0,
        "reload approved source before expiry checks");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77",
        metadata.expires_at, &matches) == 0 && matches == 0,
        "expired feed is ignored during lookup");
    CHECK(ip_rep_feed_store_expire(&store, metadata.expires_at) == 1 &&
        ip_rep_feed_store_source_count(&store) == 0 &&
        ip_rep_feed_store_prefix_count(&store) == 0,
        "expiry releases source and prefix memory");

    approval.reputation_approved = 1;
    approval.state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == 0,
        "reload current approved snapshot for removal test");
    CHECK(ip_rep_feed_store_remove(&store, approval.source_id) == 0 &&
        ip_rep_feed_store_source_count(&store) == 0 &&
        ip_rep_feed_store_prefix_count(&store) == 0,
        "explicit source removal releases memory");
    CHECK(ip_rep_feed_store_remove(&store, approval.source_id) == -1,
        "removing absent source is reported");

    ip_rep_feed_store_destroy(&store);
    CHECK(storage_shutdown() == 0, "shutdown snapshot storage");
    puts("PASS: reputation-approved in-memory feed store, CIDR lookup, atomic replacement, expiry and removal");
    return 0;
}
