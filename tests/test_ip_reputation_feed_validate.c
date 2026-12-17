#include "ip_reputation_feed_validate.h"

#include <sys/socket.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

static void
make_approval(struct ip_rep_feed_approval *approval)
{
    memset(approval, 0, sizeof(*approval));
    snprintf(approval->source_id, sizeof(approval->source_id), "stamparm_ipsum");
    approval->catalog_contract_revision = ip_rep_feed_catalog_find("stamparm_ipsum")->approval_contract_revision;
    snprintf(approval->endpoint, sizeof(approval->endpoint),
        "https://example.net/feeds/ipsum.txt");
    snprintf(approval->independence_group, sizeof(approval->independence_group),
        "stamparm_original");
    snprintf(approval->license, sizeof(approval->license), "CC-BY-4.0");
    snprintf(approval->attribution, sizeof(approval->attribution), "stamparm/ipsum");
    snprintf(approval->reviewer, sizeof(approval->reviewer), "security-review");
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
    const char feed[] = "# reviewed feed\n192.0.2.0/24\n2001:db8::/32\n192.0.2.1/24\n";
    const char invalid[] = "192.0.2.1\nhttps://bad.example/list\n";
    const char ipsum[] = "# IPsum Threat Intelligence Feed\n# IP\tnumber of (black)lists\n192.0.2.10\t8\n192.0.2.11\t3\n192.0.2.10\t5\n";
    const char ipsum_invalid[] = "# header\n192.0.2.10\t0\n";
    struct ip_rep_feed_approval approval;
    struct ip_rep_feed_metadata metadata;
    struct ip_rep_feed_prefix prefixes[8];
    size_t count = 0;
    char *large_feed;
    struct ip_rep_feed_prefix *large_prefixes;
    size_t large_used = 0, large_count = 0, i;
    const size_t large_entries = 200000U;
    const size_t large_capacity = 4U * 1024U * 1024U;

    make_approval(&approval);
    snprintf(approval.source_id, sizeof(approval.source_id),
        "bitwire_ipblocklist");
    approval.catalog_contract_revision =
        ip_rep_feed_catalog_find("bitwire_ipblocklist")->approval_contract_revision;
    memset(&metadata, 0xa5, sizeof(metadata));
    CHECK(ip_rep_feed_validate_acquired(&approval, 1100, 1050, feed,
        sizeof(feed) - 1U, prefixes, 8, &count, &metadata) == 0,
        "validate approved IPv4/IPv6 feed");
    CHECK(count == 2 && metadata.prefix_count == 2,
        "canonical prefix count and deduplication");
    CHECK(prefixes[0].family == AF_INET &&
        prefixes[1].family == AF_INET6, "parsed address families");
    CHECK(strcmp(metadata.source_id, "bitwire_ipblocklist") == 0 &&
        strcmp(metadata.source_name, "bitwire-it/ipblocklist") == 0,
        "catalogue provenance");
    CHECK(strcmp(metadata.source_url, approval.endpoint) == 0 &&
        strcmp(metadata.license, approval.license) == 0 &&
        strcmp(metadata.attribution, approval.attribution) == 0,
        "approved provenance copied");
    CHECK(metadata.fetched_at == 1050 && metadata.validated_at == 1100 &&
        metadata.expires_at == 1100 + 86400,
        "bounded metadata freshness");
    CHECK(strlen(metadata.sha256) == 64 &&
        strncmp(metadata.version, "sha256-", 7) == 0,
        "content digest and derived version");


    make_approval(&approval);
    CHECK(ip_rep_feed_validate_acquired(&approval, 1100, 1050, ipsum,
        sizeof(ipsum) - 1U, prefixes, 8, &count, &metadata) == 0,
        "validate IPsum address plus tab-separated occurrence count");
    CHECK(count == 2 && prefixes[0].family == AF_INET &&
        prefixes[0].prefix_length == 32,
        "IPsum rows normalize to deduplicated IPv4 host prefixes");
    CHECK(ip_rep_feed_validate_acquired(&approval, 1100, 1050,
        ipsum_invalid, sizeof(ipsum_invalid) - 1U, prefixes, 8,
        &count, &metadata) == -1 && count == 0,
        "reject IPsum rows with zero occurrence count");

    CHECK(ip_rep_feed_validate_acquired(&approval, 1100, 1050, invalid,
        sizeof(invalid) - 1U, prefixes, 8, &count, &metadata) == -1,
        "reject URL and hostname feed records");
    CHECK(count == 0 && metadata.source_id[0] == '\0',
        "clear outputs on rejected feed");

    CHECK(ip_rep_feed_validate_acquired(&approval, 1100, 1050, feed,
        sizeof(feed) - 1U, prefixes, 1, &count, &metadata) == -1,
        "enforce caller prefix capacity");
    approval.max_bytes = 1;
    CHECK(ip_rep_feed_validate_acquired(&approval, 1100, 1050, feed,
        sizeof(feed) - 1U, prefixes, 8, &count, &metadata) == -1,
        "enforce approved byte limit");
    make_approval(&approval);
    approval.max_prefixes = 1;
    CHECK(ip_rep_feed_validate_acquired(&approval, 1100, 1050, feed,
        sizeof(feed) - 1U, prefixes, 8, &count, &metadata) == -1,
        "enforce approved prefix limit");
    large_feed = malloc(large_capacity);
    large_prefixes = calloc(large_entries, sizeof(*large_prefixes));
    CHECK(large_feed != NULL && large_prefixes != NULL,
        "allocate large IPsum parser test");
    for (i = 0; i < large_entries; i++) {
        int written = snprintf(large_feed + large_used,
            large_capacity - large_used, "10.%u.%u.%u\\t3\\n",
            (unsigned)((i >> 16) & 255U),
            (unsigned)((i >> 8) & 255U), (unsigned)(i & 255U));
        CHECK(written > 0 && (size_t)written < large_capacity - large_used,
            "build large IPsum parser fixture");
        large_used += (size_t)written;
    }
    CHECK(ip_rep_feed_parse_ipsum(large_feed, large_used, large_prefixes,
        large_entries, &large_count) == 0 && large_count == large_entries,
        "parse 200000 unique IPsum rows with bounded hash deduplication");
    free(large_feed);
    free(large_prefixes);

    make_approval(&approval);
    approval.download_approved = 0;
    approval.state = IP_REP_FEED_APPROVAL_REVIEWED;
    CHECK(ip_rep_feed_validate_acquired(&approval, 1100, 1050, feed,
        sizeof(feed) - 1U, prefixes, 8, &count, &metadata) == -1,
        "reject source without download approval");
    make_approval(&approval);
    CHECK(ip_rep_feed_validate_acquired(&approval, 1100, 800, feed,
        sizeof(feed) - 1U, prefixes, 8, &count, &metadata) == -1,
        "reject content fetched before review");
    puts("PASS: approved feed validation, IPv4/IPv6 parsing, deduplication, provenance, SHA-256, TTL and resource gates");
    return 0;
}
