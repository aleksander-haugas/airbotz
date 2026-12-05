#include "integrity_baseline.h"
#include "integrity_db.h"
#include <errno.h>
#include <string.h>
#include <stdio.h>

static int
capture(const struct integrity_root_candidate *candidates, size_t candidate_count,
        uint32_t policy_version, struct integrity_db_profile *profile,
        struct integrity_entry **entries, size_t *entry_count,
        struct integrity_profile_resolution *resolution,
        struct integrity_scan_stats *stats)
{
    struct integrity_scan_root *roots = NULL;
    if (!profile || !entries || !entry_count || !resolution || !stats) {
        errno = EINVAL;
        return -1;
    }
    memset(profile, 0, sizeof(*profile));
    if (integrity_profile_fingerprint(candidates, candidate_count, policy_version,
                                      profile->policy_sha256) != 0)
        return -1;
    profile->policy_version = policy_version;
    profile->root_count = (uint32_t)candidate_count;
    if (integrity_profile_resolve(candidates, candidate_count, &roots, resolution) != 0)
        return -1;
    if (integrity_scan_roots(roots, resolution->selected_roots,
                             entries, entry_count, stats) != 0) {
        integrity_profile_roots_free(roots, resolution->selected_roots);
        return -1;
    }
    integrity_profile_roots_free(roots, resolution->selected_roots);
    return 0;
}

static int
store(int dirfd, const char *name, uid_t owner,
      const struct integrity_root_candidate *candidates, size_t candidate_count,
      uint32_t policy_version, int replace, struct integrity_baseline_result *result)
{
    struct integrity_db_profile profile;
    struct integrity_profile_resolution resolution;
    struct integrity_entry *entries = NULL;
    size_t count = 0;
    int rc, saved;
    if (!result) { errno = EINVAL; return -1; }
    memset(result, 0, sizeof(*result));
    if (capture(candidates, candidate_count, policy_version, &profile,
                &entries, &count, &resolution, &result->scan) != 0)
        return -1;
    result->missing_optional_roots = resolution.missing_optional_roots;
    rc = replace ? integrity_db_write_at(dirfd, name, owner, &profile, entries, count) :
                   integrity_db_create_at(dirfd, name, owner, &profile, entries, count);
    saved = errno;
    integrity_db_free(entries);
    errno = saved;
    return rc;
}

int
integrity_baseline_init_at(int dirfd, const char *name, uid_t owner,
    const struct integrity_root_candidate *candidates, size_t candidate_count,
    uint32_t policy_version, struct integrity_baseline_result *result)
{
    return store(dirfd, name, owner, candidates, candidate_count, policy_version, 0, result);
}

int
integrity_baseline_update_at(int dirfd, const char *name, uid_t owner,
    const struct integrity_root_candidate *candidates, size_t candidate_count,
    uint32_t policy_version, struct integrity_baseline_result *result)
{
    struct integrity_db_profile existing_profile;
    struct integrity_entry *existing_entries = NULL;
    size_t existing_count = 0;
    int rc, saved;

    /*
     * "update" must never turn a missing or corrupt baseline into a trusted
     * one. Require a readable, authenticated existing manifest first.
     */
    if (integrity_db_read_at(dirfd, name, owner, &existing_profile,
                             &existing_entries, &existing_count) != 0)
        return -1;
    integrity_db_free(existing_entries);
    rc = store(dirfd, name, owner, candidates, candidate_count,
               policy_version, 1, result);
    saved = errno;
    errno = saved;
    return rc;
}

int
integrity_baseline_verify_at(int dirfd, const char *name, uid_t owner,
    const struct integrity_root_candidate *candidates, size_t candidate_count,
    uint32_t policy_version, struct integrity_change **changes,
    size_t *change_count, struct integrity_baseline_result *result)
{
    struct integrity_db_profile stored, expected;
    struct integrity_profile_resolution resolution;
    struct integrity_entry *baseline = NULL, *current = NULL;
    struct integrity_scan_root *roots = NULL;
    size_t baseline_count = 0, current_count = 0;
    int saved;
    if (!changes || !change_count || !result) { errno = EINVAL; return -1; }
    *changes = NULL; *change_count = 0;
    memset(result, 0, sizeof(*result));
    if (integrity_db_read_at(dirfd, name, owner, &stored, &baseline, &baseline_count) != 0) {
        int db_errno = errno;
        (void)fprintf(stderr, "AirBotz integrity baseline read failed: %s\\n",
                      strerror(db_errno));
        errno = db_errno;
        return -1;
    }
    memset(&expected, 0, sizeof(expected));
    if (integrity_profile_fingerprint(candidates, candidate_count, policy_version,
                                      expected.policy_sha256) != 0) {
        int fingerprint_errno = errno;
        (void)fprintf(stderr, "AirBotz integrity policy fingerprint failed: %s\\n",
                      strerror(fingerprint_errno));
        errno = fingerprint_errno;
        goto fail;
    }
    expected.policy_version = policy_version;
    expected.root_count = (uint32_t)candidate_count;
    if (stored.policy_version != expected.policy_version ||
        stored.root_count != expected.root_count ||
        memcmp(stored.policy_sha256, expected.policy_sha256, 32) != 0) {
        size_t i;
        (void)fprintf(stderr,
            "AirBotz integrity policy mismatch: stored_version=%u expected_version=%u stored_roots=%u expected_roots=%u stored_sha256=",
            stored.policy_version, expected.policy_version,
            stored.root_count, expected.root_count);
        for (i = 0; i < 32; i++)
            (void)fprintf(stderr, "%02x", stored.policy_sha256[i]);
        (void)fprintf(stderr, " expected_sha256=");
        for (i = 0; i < 32; i++)
            (void)fprintf(stderr, "%02x", expected.policy_sha256[i]);
        (void)fprintf(stderr, "\\n");
        errno = ESTALE;
        goto fail;
    }
    if (integrity_profile_resolve(candidates, candidate_count, &roots, &resolution) != 0) {
        int resolve_errno = errno;
        (void)fprintf(stderr, "AirBotz integrity profile resolution failed: %s\\n",
                      strerror(resolve_errno));
        errno = resolve_errno;
        goto fail;
    }
    if (integrity_scan_roots(roots, resolution.selected_roots,
                             &current, &current_count, &result->scan) != 0) {
        int scan_errno = errno;
        (void)fprintf(stderr, "AirBotz integrity profile scan failed: %s\\n",
                      strerror(scan_errno));
        errno = scan_errno;
        goto fail;
    }
    result->missing_optional_roots = resolution.missing_optional_roots;
    if (integrity_compare(baseline, baseline_count, current, current_count,
                          changes, change_count, &result->changes) != 0) {
        int compare_errno = errno;
        (void)fprintf(stderr, "AirBotz integrity comparison failed: %s\\n",
                      strerror(compare_errno));
        errno = compare_errno;
        goto fail;
    }
    integrity_profile_roots_free(roots, resolution.selected_roots);
    integrity_db_free(baseline); integrity_db_free(current);
    return 0;
fail:
    saved = errno;
    if (roots) integrity_profile_roots_free(roots, resolution.selected_roots);
    integrity_db_free(baseline); integrity_db_free(current);
    integrity_changes_free(*changes);
    *changes = NULL; *change_count = 0;
    errno = saved;
    return -1;
}
