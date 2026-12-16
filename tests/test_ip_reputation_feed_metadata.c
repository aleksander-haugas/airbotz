#include "ip_reputation_feed_metadata.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\n", message); \
        return 1; \
    } \
} while (0)

static struct ip_rep_feed_metadata
valid_metadata(void)
{
    struct ip_rep_feed_metadata metadata;

    memset(&metadata, 0, sizeof(metadata));
    snprintf(metadata.source_id, sizeof(metadata.source_id), "community_feed");
    snprintf(metadata.source_name, sizeof(metadata.source_name), "Community IP Feed");
    snprintf(metadata.source_url, sizeof(metadata.source_url),
        "https://example.org/feeds/ips.txt");
    snprintf(metadata.license, sizeof(metadata.license), "CC-BY-4.0");
    snprintf(metadata.attribution, sizeof(metadata.attribution),
        "Example security research project");
    snprintf(metadata.version, sizeof(metadata.version), "2026-12-16");
    memset(metadata.sha256, 'a', 64);
    metadata.sha256[64] = '\0';
    metadata.fetched_at = 1000;
    metadata.validated_at = 1001;
    metadata.expires_at = 2000;
    metadata.prefix_count = 12;
    return metadata;
}

int
main(void)
{
    struct ip_rep_feed_metadata metadata = valid_metadata();

    CHECK(ip_rep_feed_metadata_valid(&metadata), "accept complete HTTPS metadata");

    snprintf(metadata.source_url, sizeof(metadata.source_url),
        "https://127.0.0.1:8443/feed.txt");
    CHECK(ip_rep_feed_metadata_valid(&metadata),
        "accept HTTPS URL with a valid explicit port");
    snprintf(metadata.source_url, sizeof(metadata.source_url),
        "https://example.org:65536/feed.txt");
    CHECK(!ip_rep_feed_metadata_valid(&metadata), "reject port above 65535");
    snprintf(metadata.source_url, sizeof(metadata.source_url),
        "https://example.org:0/feed.txt");
    CHECK(!ip_rep_feed_metadata_valid(&metadata), "reject zero port");
    snprintf(metadata.source_url, sizeof(metadata.source_url),
        "https://example.org:abc/feed.txt");
    CHECK(!ip_rep_feed_metadata_valid(&metadata),
        "reject nonnumeric port");

    metadata = valid_metadata();
    metadata.source_id[0] = 'A';
    CHECK(!ip_rep_feed_metadata_valid(&metadata), "reject noncanonical source id");
    metadata = valid_metadata();
    snprintf(metadata.source_url, sizeof(metadata.source_url),
        "http://example.org/feed.txt");
    CHECK(!ip_rep_feed_metadata_valid(&metadata), "reject cleartext HTTP");
    metadata = valid_metadata();
    snprintf(metadata.source_url, sizeof(metadata.source_url),
        "https://user:pass@example.org/feed.txt");
    CHECK(!ip_rep_feed_metadata_valid(&metadata), "reject URL userinfo");
    metadata = valid_metadata();
    snprintf(metadata.source_url, sizeof(metadata.source_url),
        "https://example.org/feed.txt?token=secret");
    CHECK(!ip_rep_feed_metadata_valid(&metadata), "reject query strings and embedded tokens");
    metadata = valid_metadata();
    metadata.expires_at = metadata.validated_at;
    CHECK(!ip_rep_feed_metadata_valid(&metadata), "reject already expired snapshot");
    metadata = valid_metadata();
    metadata.expires_at = metadata.validated_at +
        (time_t)IP_REP_FEED_METADATA_MAX_TTL_SECONDS + 1;
    CHECK(!ip_rep_feed_metadata_valid(&metadata), "reject excessive TTL");
    metadata = valid_metadata();
    metadata.prefix_count = 0;
    CHECK(!ip_rep_feed_metadata_valid(&metadata), "reject empty feed snapshot");
    metadata = valid_metadata();
    metadata.prefix_count = IP_REP_FEED_MAX_PREFIXES + 1U;
    CHECK(!ip_rep_feed_metadata_valid(&metadata), "reject excessive prefix count");
    metadata = valid_metadata();
    metadata.sha256[12] = 'z';
    CHECK(!ip_rep_feed_metadata_valid(&metadata), "reject malformed SHA-256 digest");
    metadata = valid_metadata();
    metadata.attribution[0] = '\n';
    CHECK(!ip_rep_feed_metadata_valid(&metadata), "reject control characters in attribution");
    metadata = valid_metadata();
    metadata.validated_at = metadata.fetched_at - 1;
    CHECK(!ip_rep_feed_metadata_valid(&metadata), "reject inconsistent timestamps");

    puts("PASS: feed provenance, HTTPS URL, SHA-256, nonempty snapshot and TTL validation");
    return 0;
}
