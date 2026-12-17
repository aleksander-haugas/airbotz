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
    snprintf(approval->source_id, sizeof(approval->source_id), "bitwire_ipblocklist");
    approval->catalog_contract_revision = ip_rep_feed_catalog_find("bitwire_ipblocklist")->approval_contract_revision;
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
    char feed_snapshot_path[256];
    static const char malformed_snapshot[] = "ABF1\\ncorrupt";
    const char feed[] = "192.0.2.0/24\n2001:db8::/32\n";
    const char replacement_feed[] = "203.0.113.0/24\n";
    struct ip_rep_feed_approval approval, second_approval;
    struct ip_rep_feed_metadata metadata;
    struct ip_rep_feed_store store;
    size_t prefixes = 0, groups = 0;

    make_approval(&approval);
    second_approval = approval;
    snprintf(second_approval.source_id, sizeof(second_approval.source_id),
        "iamshab_malicious_ips");
    snprintf(second_approval.endpoint, sizeof(second_approval.endpoint),
        "https://example.net/iamshab.txt");
    snprintf(second_approval.attribution, sizeof(second_approval.attribution),
        "iamshab/malicious-ips");

    CHECK(mkdtemp(directory) != NULL, "create temporary storage directory");
    CHECK(rmdir(directory) == 0, "prepare storage directory");
    CHECK(storage_init(directory) == 0, "initialize snapshot storage");
    CHECK(snprintf(feed_snapshot_path, sizeof(feed_snapshot_path),
        "%s/ip_feed_bitwire_ipblocklist.snapshot", directory) <
        (int)sizeof(feed_snapshot_path), "build feed snapshot path");

    ip_rep_feed_store_init(&store);
    CHECK(ip_rep_feed_store_restore_approved_optional(&store, &approval,
        1100) == -1,
        "download-only approval cannot enter optional reputation recovery");
    approval.reputation_approved = 1;
    approval.state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;
    CHECK(ip_rep_feed_store_restore_approved_optional(&store, &approval,
        1100) == 1 &&
        ip_rep_feed_store_source_count(&store) == 0 &&
        ip_rep_feed_store_prefix_count(&store) == 0,
        "absent snapshot is a clean first-run result without activation");
    approval.reputation_approved = 0;
    approval.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;

    CHECK(ip_rep_feed_ingest_approved(&approval, 1100, 1050, feed,
        sizeof(feed) - 1U, &metadata, &prefixes) == 0 && prefixes == 2,
        "persist validated first feed");
    CHECK(ip_rep_feed_ingest_approved(&second_approval, 1100, 1050, feed,
        sizeof(feed) - 1U, &metadata, &prefixes) == 0 && prefixes == 2,
        "persist second feed with shared provenance");

    ip_rep_feed_store_init(&store);
    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77", 1100,
        &groups) == 0 && groups == 0,
        "empty store returns a valid no-match result");
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == -1,
        "download approval alone must not load a reputation feed");
    CHECK(ip_rep_feed_store_source_count(&store) == 0 &&
        ip_rep_feed_store_prefix_count(&store) == 0,
        "download-only source leaves memory store empty");

    approval.reputation_approved = 1;
    approval.state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;
    second_approval.reputation_approved = 1;
    second_approval.state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == 0,
        "load first snapshot after explicit reputation approval");
    CHECK(ip_rep_feed_store_load_approved(&store, &second_approval, 1100) == 0,
        "load second snapshot after explicit reputation approval");
    CHECK(ip_rep_feed_store_restore_approved_optional(&store, &approval,
        1100) == 0,
        "optional recovery restores an existing approved snapshot");
    CHECK(ip_rep_feed_store_source_count(&store) == 2 &&
        ip_rep_feed_store_prefix_count(&store) == 4,
        "track loaded sources and bounded prefix total");

    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77", 1100,
        &groups) == 0 && groups == 1,
        "same-provenance feeds count as one independent group");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.3.77", 1100,
        &groups) == 0 && groups == 0,
        "do not match IPv4 address outside approved CIDR");
    CHECK(ip_rep_feed_store_contains(&store, "2001:db8::1234", 1100,
        &groups) == 0 && groups == 1,
        "match IPv6 prefix and deduplicate shared provenance");
    CHECK(ip_rep_feed_store_contains(&store, "2001:db9::1", 1100,
        &groups) == 0 && groups == 0,
        "do not match IPv6 address outside approved CIDR");
    CHECK(ip_rep_feed_store_contains(&store, "not-an-address", 1100,
        &groups) == -1 && groups == 0,
        "reject malformed lookup address");

    snprintf(second_approval.independence_group,
        sizeof(second_approval.independence_group), "bitwire_independent");
    CHECK(ip_rep_feed_store_load_approved(&store, &second_approval, 1100) == 0,
        "reload second feed with separately reviewed provenance");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77", 1100,
        &groups) == 0 && groups == 2,
        "separately attributed feeds count as independent groups");

    snprintf(approval.endpoint, sizeof(approval.endpoint),
        "https://other.example/ipsum.txt");
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == -1,
        "reject snapshot whose endpoint no longer matches approval");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77", 1100,
        &groups) == 0 && groups == 2 &&
        ip_rep_feed_store_prefix_count(&store) == 4,
        "failed replacement preserves previous source atomically");

    snprintf(approval.endpoint, sizeof(approval.endpoint),
        "https://example.net/ipsum.txt");
    approval.reputation_approved = 0;
    approval.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == -1,
        "withdrawn reputation approval rejects reload");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77", 1100,
        &groups) == 0 && groups == 1 &&
        ip_rep_feed_store_source_count(&store) == 1 &&
        ip_rep_feed_store_prefix_count(&store) == 2,
        "withdrawn reputation approval immediately removes its source");

    approval.reputation_approved = 1;
    approval.state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == 0,
        "reload approved source before expiry checks");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77",
        metadata.expires_at, &groups) == 0 && groups == 0,
        "expired feeds are ignored during lookup");
    CHECK(ip_rep_feed_store_expire(&store, metadata.expires_at) == 2 &&
        ip_rep_feed_store_source_count(&store) == 0 &&
        ip_rep_feed_store_prefix_count(&store) == 0,
        "expiry releases all source and prefix memory");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77",
        metadata.expires_at, &groups) == 0 && groups == 0,
        "expired index no longer reports removed prefixes");

    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == 0,
        "reload first current approved snapshot for removal test");
    CHECK(ip_rep_feed_store_load_approved(&store, &second_approval, 1100) == 0,
        "reload second current approved snapshot for removal test");

    approval.next_review_at = 1150;
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1100) == 0,
        "load source with a near-term approval review deadline");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77", 1150,
        &groups) == 0 && groups == 1,
        "expired approval is excluded from lookups even before cleanup");
    CHECK(ip_rep_feed_store_expire(&store, 1150) == 1 &&
        ip_rep_feed_store_source_count(&store) == 1 &&
        ip_rep_feed_store_prefix_count(&store) == 2,
        "approval expiry removes its source and releases its prefixes");
    approval.next_review_at = 5000;
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1150) == 0,
        "reload source after explicit approval renewal");
    CHECK(ip_rep_feed_store_remove(&store, approval.source_id) == 0 &&
        ip_rep_feed_store_source_count(&store) == 1 &&
        ip_rep_feed_store_prefix_count(&store) == 2,
        "explicit source removal releases only its memory");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77", 1100,
        &groups) == 0 && groups == 1,
        "index retains matching prefixes from the remaining source");
    CHECK(ip_rep_feed_ingest_approved(&approval, 1200, 1150,
        replacement_feed, sizeof(replacement_feed) - 1U,
        &metadata, &prefixes) == 0 && prefixes == 1,
        "persist replacement feed for a reused source slot");
    CHECK(ip_rep_feed_store_load_approved(&store, &approval, 1200) == 0,
        "load replacement source into the slot freed by revocation");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77", 1200,
        &groups) == 0 && groups == 1,
        "reused trie slot does not retain the revoked source bit");
    CHECK(ip_rep_feed_store_contains(&store, "203.0.113.77", 1200,
        &groups) == 0 && groups == 1,
        "reused trie slot matches only the replacement source prefix");
    CHECK(ip_rep_feed_store_remove(&store, second_approval.source_id) == 0,
        "remove remaining original source after trie slot reuse");
    CHECK(ip_rep_feed_store_source_count(&store) == 1 &&
        ip_rep_feed_store_prefix_count(&store) == 1,
        "replacement source remains active after original source removal");
    CHECK(ip_rep_feed_store_remove(&store, approval.source_id) == 0,
        "remove replacement source after trie slot reuse");
    CHECK(ip_rep_feed_store_source_count(&store) == 0,
        "final source removal clears active source count");
    CHECK(ip_rep_feed_store_prefix_count(&store) == 0,
        "final source removal clears prefix count");
    CHECK(ip_rep_feed_store_contains(&store, "192.0.2.77", 1200,
        &groups) == 0 && groups == 0,
        "empty index no longer reports revoked prefixes");
    CHECK(ip_rep_feed_store_contains(&store, "203.0.113.77", 1200,
        &groups) == 0 && groups == 0,
        "empty index no longer reports replacement prefixes");
    CHECK(ip_rep_feed_store_remove(&store, approval.source_id) == -1,
        "removing absent source is reported");

    CHECK(ip_rep_feed_ingest_approved(&approval, 1300, 1250, feed,
        sizeof(feed) - 1U, &metadata, &prefixes) == 0 &&
        ip_rep_feed_ingest_approved(&second_approval, 1300, 1250, feed,
        sizeof(feed) - 1U, &metadata, &prefixes) == 0,
        "persist current snapshots before optional recovery failure tests");
    CHECK(ip_rep_feed_store_restore_approved_optional(&store, &approval,
        1300) == 0 &&
        ip_rep_feed_store_restore_approved_optional(&store, &second_approval,
        1300) == 0 &&
        ip_rep_feed_store_source_count(&store) == 2,
        "restore both current sources before optional failure tests");
    CHECK(storage_save_ip_reputation_feed_snapshot("bitwire_ipblocklist",
        malformed_snapshot, sizeof(malformed_snapshot) - 1U) == 0,
        "replace one source snapshot with corrupt data");
    CHECK(ip_rep_feed_store_restore_approved_optional(&store, &approval,
        1300) == -1 &&
        ip_rep_feed_store_source_count(&store) == 1 &&
        ip_rep_feed_store_contains(&store, "192.0.2.77", 1300,
            &groups) == 0 && groups == 1,
        "corrupt optional snapshot revokes only its source");
    CHECK(ip_rep_feed_ingest_approved(&approval, 1300, 1250, feed,
        sizeof(feed) - 1U, &metadata, &prefixes) == 0 &&
        ip_rep_feed_store_restore_approved_optional(&store, &approval,
        1300) == 0 &&
        ip_rep_feed_store_source_count(&store) == 2,
        "valid replacement snapshot restores explicitly approved source");
    CHECK(unlink(feed_snapshot_path) == 0,
        "remove one source snapshot to simulate absence");
    CHECK(ip_rep_feed_store_restore_approved_optional(&store, &approval,
        1300) == 1 &&
        ip_rep_feed_store_source_count(&store) == 1 &&
        ip_rep_feed_store_contains(&store, "192.0.2.77", 1300,
            &groups) == 0 && groups == 1,
        "absent optional snapshot revokes only its stale source");

    ip_rep_feed_store_destroy(&store);
    CHECK(storage_shutdown() == 0, "shutdown snapshot storage");
    puts("PASS: reputation-approved feed store, CIDR matching, provenance deduplication, expiry and removal");
    return 0;
}
