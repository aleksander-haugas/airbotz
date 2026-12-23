#include "ip_reputation_feed_approval_store.h"
#include "ip_reputation_feed_catalog.h"
#include "storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)

static struct ip_rep_feed_approval
make_record(const char *id, const char *group, const char *endpoint)
{
    struct ip_rep_feed_approval r;

    memset(&r, 0, sizeof(r));
    snprintf(r.source_id, sizeof(r.source_id), "%s", id);
    r.catalog_contract_revision = ip_rep_feed_catalog_find(id)->approval_contract_revision;
    snprintf(r.endpoint, sizeof(r.endpoint), "%s", endpoint);
    snprintf(r.independence_group, sizeof(r.independence_group), "%s", group);
    snprintf(r.license, sizeof(r.license), "%s", "CC-BY-4.0");
    snprintf(r.attribution, sizeof(r.attribution), "%s", "feed publisher");
    snprintf(r.reviewer, sizeof(r.reviewer), "%s", "security-review");
    snprintf(r.evidence_url, sizeof(r.evidence_url), "%s",
        "https://example.net/license");
    r.reviewed_at = 1000;
    r.next_review_at = 3000;
    r.max_bytes = 65536;
    r.max_prefixes = 4096;
    r.ttl_seconds = 86400;
    r.state = IP_REP_FEED_APPROVAL_REVIEWED;
    return r;
}

int
main(void)
{
    char directory[] = "/tmp/airbotz-feed-approval-store.XXXXXX";
    char snapshot_path[256];
    struct ip_rep_feed_approval input[2], output[4], before[4], invalid;
    struct stat st;
    size_t count = 0;

    CHECK(mkdtemp(directory) != NULL, "create temporary directory");
    CHECK(rmdir(directory) == 0, "prepare private storage directory");
    CHECK(storage_init(directory) == 0, "initialize storage");
    CHECK(snprintf(snapshot_path, sizeof(snapshot_path),
        "%s/ip_feed_approvals.snapshot", directory) <
        (int)sizeof(snapshot_path), "build approval snapshot path");

    memset(output, 0x5A, sizeof(output));
    memcpy(before, output, sizeof(output));
    CHECK(ip_rep_feed_approval_store_restore(output, 4, &count, 1500) == 1 &&
        count == 0 && memcmp(output, before, sizeof(output)) == 0,
        "missing approval store is a clean first run");

    /* Deliberately save in reverse catalogue order. */
    input[0] = make_record("bitwire_ipblocklist", "bitwire-reviewed",
        "https://feeds.example.net/bitwire.txt");
    input[0].download_approved = 1;
    input[0].state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
    input[1] = make_record("stamparm_ipsum", "stamparm-reviewed",
        "https://feeds.example.net/ipsum.txt");
    input[1].reputation_approved = 1;
    input[1].download_approved = 1;
    input[1].state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;

    CHECK(ip_rep_feed_approval_store_save(input, 2, 1500) == 0,
        "save complete approval set");
    CHECK(stat(snapshot_path, &st) == 0 && (st.st_mode & 0777) == 0600,
        "approval snapshot has private file permissions");

    memset(output, 0, sizeof(output));
    CHECK(ip_rep_feed_approval_store_restore(output, 4, &count, 1500) == 0 &&
        count == 2, "restore approval set");
    CHECK(strcmp(output[0].source_id, "stamparm_ipsum") == 0 &&
        output[0].reputation_approved == 1 &&
        strcmp(output[1].source_id, "bitwire_ipblocklist") == 0 &&
        output[1].download_approved == 1,
        "restore by stable source ID in current catalogue order");
    CHECK(output[0].independence_group[0] != '\0' &&
        output[1].independence_group[0] != '\0',
        "reviewed independence groups survive restore");

    invalid = input[0];
    snprintf(invalid.source_id, sizeof(invalid.source_id), "%s",
        "dnsbl_directory");
    CHECK(ip_rep_feed_approval_store_save(&invalid, 1, 1500) != 0,
        "reject non-community candidate without replacing previous set");
    memset(output, 0, sizeof(output));
    CHECK(ip_rep_feed_approval_store_restore(output, 4, &count, 1500) == 0 &&
        count == 2 && strcmp(output[0].source_id, "stamparm_ipsum") == 0,
        "failed save preserves prior approval set");

    CHECK(ip_rep_feed_approval_store_restore(output, 1, &count, 1500) == -1 &&
        count == 0 && strcmp(output[0].source_id, "stamparm_ipsum") == 0,
        "insufficient restore capacity fails without partial output");

    storage_test_fail_stage(STORAGE_TEST_FAIL_RENAME);
    CHECK(ip_rep_feed_approval_store_save(input, 2, 1500) == -1,
        "atomic rename failure reported");
    storage_test_fail_stage(STORAGE_TEST_FAIL_NONE);
    CHECK(ip_rep_feed_approval_store_restore(output, 4, &count, 1500) == 0 &&
        count == 2 && strcmp(output[0].source_id, "stamparm_ipsum") == 0,
        "failed atomic replacement preserves previous approval set");

    CHECK(storage_save_ip_reputation_feed_snapshot("approvals",
        "broken", 6) == 0, "write malformed approval snapshot");
    memcpy(before, output, sizeof(output));
    CHECK(ip_rep_feed_approval_store_restore(output, 4, &count, 1500) == -1 &&
        count == 0 && memcmp(output, before, sizeof(output)) == 0,
        "corrupt approval state fails closed without partial restore");

    CHECK(unlink(snapshot_path) == 0, "remove corrupt approval fixture");
    CHECK(symlink("/etc/passwd", snapshot_path) == 0,
        "create symlinked approval fixture");
    memcpy(before, output, sizeof(output));
    CHECK(ip_rep_feed_approval_store_restore(output, 4, &count, 1500) == -1 &&
        count == 0 && memcmp(output, before, sizeof(output)) == 0,
        "symlinked approval state is not treated as first run");
    CHECK(unlink(snapshot_path) == 0, "remove symlinked approval fixture");

    CHECK(storage_shutdown() == 0, "shutdown storage");
    puts("PASS: durable feed approval store, source-keyed restore, atomic replacement and fail-closed recovery");
    return 0;
}
