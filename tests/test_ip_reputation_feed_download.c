#include "ip_reputation_feed_download.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\n", message); \
        return 1; \
    } \
} while (0)

static struct ip_rep_feed_approval
valid_approval(void)
{
    struct ip_rep_feed_approval a;

    memset(&a, 0, sizeof(a));
    snprintf(a.source_id, sizeof(a.source_id), "%s", "stamparm_ipsum");
    a.catalog_contract_revision = ip_rep_feed_catalog_find("stamparm_ipsum")->approval_contract_revision;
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

static int
run_https_case(struct ip_rep_feed_approval *approval, const char *base,
    const char *path, size_t capacity, int expect_success)
{
    unsigned char output[4096];
    size_t length = 99;
    int n, rc;
    enum ip_rep_feed_download_result detailed;

    if (capacity > sizeof(output))
        return 1;
    n = snprintf(approval->endpoint, sizeof(approval->endpoint),
        "%s%s", base, path);
    if (n < 0 || (size_t)n >= sizeof(approval->endpoint))
        return 1;
    approval->max_bytes = capacity;
    memset(output, 0xa5, sizeof(output));
    detailed = ip_rep_feed_download_https_result(approval, 1500,
        output, capacity, &length);
    if (expect_success) {
        static const char expected[] =
            "192.0.2.10\n198.51.100.0/24\n";
        if (detailed != IP_REP_FEED_DOWNLOAD_SUCCESS ||
            length != sizeof(expected) - 1 ||
            memcmp(output, expected, sizeof(expected) - 1) != 0)
            return 1;
    } else if (detailed != IP_REP_FEED_DOWNLOAD_INVALID || length != 0) {
        return 1;
    }
    length = 99;
    rc = ip_rep_feed_download_https(approval, 1500, output, capacity,
        &length);
    if ((expect_success && rc != 0) || (!expect_success && rc == 0) ||
        (!expect_success && length != 0))
        return 1;
    return 0;
}

static int
run_https_integration(void)
{
    const char *base = getenv("AIRBOTZ_TEST_HTTPS_BASE");
    const char *reject_tls = getenv("AIRBOTZ_TEST_TLS_REJECT");
    struct ip_rep_feed_approval approval = valid_approval();

    if (!base || base[0] == '\0')
        return 0;
    if (reject_tls && strcmp(reject_tls, "1") == 0) {
        snprintf(approval.endpoint, sizeof(approval.endpoint), "%s/ok",
            base);
        if (ip_rep_feed_download_https_result(&approval, 1500,
                (unsigned char[4096]){0}, 4096, &(size_t){0}) !=
                IP_REP_FEED_DOWNLOAD_INVALID) {
            fprintf(stderr, "FAIL: TLS trust failure classification\n");
            return 1;
        }
        if (run_https_case(&approval, base, "/ok", 4096, 0) != 0) {
            fprintf(stderr, "FAIL: reject untrusted HTTPS certificate\n");
            return 1;
        }
        puts("PASS: HTTPS rejects an untrusted certificate");
        return 0;
    }
    if (run_https_case(&approval, base, "/ok", 4096, 1) != 0) {
        fprintf(stderr, "FAIL: trusted local HTTPS response\n");
        return 1;
    }
    if (run_https_case(&approval, base, "/notfound", 4096, 0) != 0) {
        fprintf(stderr, "FAIL: reject HTTP 404\n");
        return 1;
    }
    if (run_https_case(&approval, base, "/redirect", 4096, 0) != 0) {
        fprintf(stderr, "FAIL: reject HTTP redirect\n");
        return 1;
    }
    {
        unsigned char output[4096];
        size_t length = 99;
        snprintf(approval.endpoint, sizeof(approval.endpoint), "%s/retry",
            base);
        if (ip_rep_feed_download_https_result(&approval, 1500, output,
                sizeof(output), &length) != IP_REP_FEED_DOWNLOAD_RETRY ||
            length != 0) {
            fprintf(stderr, "FAIL: classify HTTP 503 as retry\n");
            return 1;
        }
        snprintf(approval.endpoint, sizeof(approval.endpoint),
            "%s/rate-limit", base);
        if (ip_rep_feed_download_https_result(&approval, 1500, output,
                sizeof(output), &length) != IP_REP_FEED_DOWNLOAD_RETRY ||
            length != 0) {
            fprintf(stderr, "FAIL: classify HTTP 429 as retry\n");
            return 1;
        }
    }
    if (run_https_case(&approval, base, "/large", 64, 0) != 0) {
        fprintf(stderr, "FAIL: reject response above approved byte limit\n");
        return 1;
    }
    puts("PASS: local HTTPS 200, HTTP status, redirect and response-size enforcement");
    return 0;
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
        "defghi", 6) != 0, "reject chunk beyond capacity");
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
    CHECK(ip_rep_feed_download_https_result(&approval, 1500, output,
        sizeof(output), &length) == IP_REP_FEED_DOWNLOAD_BLOCKED,
        "classify missing download approval as blocked");
    CHECK(ip_rep_feed_download_https(&approval, 1500, output,
        sizeof(output), &length) != 0,
        "reject download without explicit flag");
    CHECK(length == 0, "unauthorized request clears output length");

    approval.download_approved = 1;
    approval.state = IP_REP_FEED_APPROVAL_SUSPENDED;
    length = 99;
    CHECK(ip_rep_feed_download_https_result(&approval, 1500, output,
        sizeof(output), &length) == IP_REP_FEED_DOWNLOAD_BLOCKED,
        "classify suspended source as blocked");
    CHECK(ip_rep_feed_download_https(&approval, 1500, output,
        sizeof(output), &length) != 0,
        "reject suspended source");
    CHECK(length == 0, "suspended request clears output length");

    if (run_https_integration() != 0)
        return 1;
    puts("PASS: bounded feed download chunks, approval preflight and failure handling");
    return 0;
}
