#include "ip_reputation_feed_download.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\\n", message); \
        return 1; \
    } \
} while (0)

static struct ip_rep_feed_approval
valid_approval(void)
{
    struct ip_rep_feed_approval a;

    memset(&a, 0, sizeof(a));
    snprintf(a.source_id, sizeof(a.source_id), "%s", "stamparm_ipsum");
    snprintf(a.endpoint, sizeof(a.endpoint), "%s",
        "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt");
    snprintf(a.independence_group, sizeof(a.independence_group), "%s",
        "stamparm_original");
    snprintf(a.license, sizeof(a.license), "%s", "CC-BY-4.0");
    snprintf(a.attribution, sizeof(a.attribution), "%s", "stamparm/ipsum");
    snprintf(a.reviewer, sizeof(a.reviewer), "%s", "security-review");
    snprintf(a.evidence_url, sizeof(a.evidence_url), "%s",
        "https://github.com/stamparm/ipsum");
    a.reviewed_at = 1000;
    a.next_review_at = 2000;
    a.max_bytes = 4096;
    a.max_prefixes = 4096;
    a.ttl_seconds = 86400;
    a.state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
    a.download_approved = 1;
    return a;
}

int
main(void)
{
    unsigned char output[8] = {0};
    size_t length = 0;
    struct ip_rep_feed_approval approval = valid_approval();

    CHECK(ip_rep_feed_download_append(output, sizeof(output), &length,
        "abc", 3) == 0, "append initial chunk");
    CHECK(length == 3 && memcmp(output, "abc", 3) == 0,
        "initial chunk content");
    CHECK(ip_rep_feed_download_append(output, sizeof(output), &length,
        "defgh", 5) != 0, "reject chunk beyond capacity");
    CHECK(length == 3 && memcmp(output, "abc", 3) == 0,
        "overflow preserves prior content and length");
    CHECK(ip_rep_feed_download_append(output, sizeof(output), &length,
        "defgh", 5) == 0, "append exact remaining capacity");
    CHECK(length == sizeof(output) && memcmp(output, "abcdefgh", 8) == 0,
        "exact capacity content");
    CHECK(ip_rep_feed_download_append(output, sizeof(output), &length,
        "x", 1) != 0, "reject append at full capacity");
    CHECK(ip_rep_feed_download_append(output, sizeof(output), &length,
        NULL, 0) == 0, "allow empty chunk");
    CHECK(ip_rep_feed_download_append(NULL, 0, &length, "x", 1) != 0,
        "reject NULL output");

    approval.max_bytes = 4;
    length = 99;
    CHECK(ip_rep_feed_download_https(&approval, 1500, output,
        sizeof(output), &length) != 0,
        "reject caller buffer above approved byte limit");
    CHECK(length == 0, "failed request clears output length");

    approval.max_bytes = sizeof(output);
    approval.download_approved = 0;
    length = 99;
    CHECK(ip_rep_feed_download_https(&approval, 1500, output,
        sizeof(output), &length) != 0,
        "reject download without explicit flag");
    CHECK(length == 0, "unauthorized request clears output length");

    approval.download_approved = 1;
    approval.state = IP_REP_FEED_APPROVAL_SUSPENDED;
    length = 99;
    CHECK(ip_rep_feed_download_https(&approval, 1500, output,
        sizeof(output), &length) != 0,
        "reject suspended source");
    CHECK(length == 0, "suspended request clears output length");

    puts("PASS: bounded feed download chunks, approval preflight and failure handling");
    return 0;
}
