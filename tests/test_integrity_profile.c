#include "integrity_profile.h"
#include "integrity_baseline.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>

static const struct integrity_entry *
find_path(const struct integrity_entry *entries, size_t count, const char *path)
{
    size_t i;
    for (i = 0; i < count; i++)
        if (strcmp(entries[i].path, path) == 0)
            return &entries[i];
    return NULL;
}

int
main(void)
{
    char base[] = "/tmp/airbotz-profile.XXXXXX";
    char *dir = mkdtemp(base);
    char a[1024], b[1024], f[1024], linkpath[1024];
    char moved[1024], replacement[1024];
    struct integrity_scan_root roots[2];
    struct integrity_scan_root *resolved = NULL;
    struct integrity_root_candidate candidates[2];
    struct integrity_profile_resolution resolution;
    struct integrity_entry *entries = NULL;
    const struct integrity_entry *entry;
    struct integrity_scan_stats stats;
    size_t count = 0;
    int fd;
    const struct integrity_root_candidate *defaults;
    size_t default_count, di;
    unsigned char policy_digest[INTEGRITY_DB_DIGEST_SIZE];
    unsigned char policy_digest_again[INTEGRITY_DB_DIGEST_SIZE];

    assert(INTEGRITY_BASELINE_POLICY_VERSION == 2U);
    defaults = integrity_profile_default_candidates(&default_count);
    assert(defaults != NULL && default_count == 16);
    for (di = 0; di < default_count; di++) {
        assert(defaults[di].required == 1);
        assert(defaults[di].path[0] == '/');
        assert(defaults[di].prefix[0] != '\0');
    }
    assert(integrity_profile_fingerprint(defaults, default_count, 1,
                                         policy_digest) == 0);
    assert(integrity_profile_fingerprint(defaults, default_count, 1,
                                         policy_digest_again) == 0);
    assert(memcmp(policy_digest, policy_digest_again,
                  sizeof(policy_digest)) == 0);
    assert(integrity_profile_fingerprint(defaults, default_count, 2,
                                         policy_digest_again) == 0);
    assert(memcmp(policy_digest, policy_digest_again,
                  sizeof(policy_digest)) != 0);

    assert(dir != NULL);
    assert(snprintf(a, sizeof(a), "%s/a", dir) > 0);
    assert(snprintf(b, sizeof(b), "%s/b", dir) > 0);
    assert(mkdir(a, 0700) == 0 && mkdir(b, 0700) == 0);
    assert(snprintf(f, sizeof(f), "%s/file", a) > 0);
    fd = open(f, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0 && write(fd, "one", 3) == 3 && close(fd) == 0);
    assert(snprintf(f, sizeof(f), "%s/file", b) > 0);
    fd = open(f, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0 && write(fd, "two", 3) == 3 && close(fd) == 0);

    roots[0].path = a; roots[0].prefix = "etc"; roots[0].fd = -1;
    roots[1].path = b; roots[1].prefix = "usr/local/etc"; roots[1].fd = -1;
    assert(integrity_scan_roots(roots, 2, &entries, &count, &stats) == 0);
    assert(count == 4 && stats.entries == 4 && stats.regular_files == 2);
    assert(stats.directories == 2);
    assert(find_path(entries, count, "etc") != NULL);
    entry = find_path(entries, count, "etc");
    assert(entry->type == INTEGRITY_OBJECT_DIRECTORY);
    assert(entry->uid == (uint64_t)getuid());
    assert(find_path(entries, count, "etc/file") != NULL);
    assert(find_path(entries, count, "usr/local/etc") != NULL);
    assert(find_path(entries, count, "usr/local/etc/file") != NULL);
    integrity_db_free(entries);
    entries = NULL;

    candidates[0].path = a; candidates[0].prefix = "etc"; candidates[0].required = 1;
    assert(snprintf(linkpath, sizeof(linkpath), "%s/absent", dir) > 0);
    candidates[1].path = linkpath;
    candidates[1].prefix = "var"; candidates[1].required = 0;
    assert(integrity_profile_resolve(candidates, 2, &resolved, &resolution) == 0);
    assert(resolution.selected_roots == 1 && resolution.missing_optional_roots == 1);
    assert(strcmp(resolved[0].path, a) == 0 && resolved[0].fd >= 0);

    /*
     * Replacing the selected pathname must not redirect a resolved profile:
     * its descriptor continues to reference the original directory object.
     */
    assert(snprintf(moved, sizeof(moved), "%s/a-original", dir) > 0);
    assert(snprintf(replacement, sizeof(replacement), "%s/replacement", a) > 0);
    assert(rename(a, moved) == 0);
    assert(mkdir(a, 0700) == 0);
    fd = open(replacement, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0 && write(fd, "new", 3) == 3 && close(fd) == 0);
    assert(integrity_scan_roots(resolved, 1, &entries, &count, &stats) == 0);
    assert(find_path(entries, count, "etc/file") != NULL);
    assert(find_path(entries, count, "etc/replacement") == NULL);
    integrity_db_free(entries);
    entries = NULL;
    assert(unlink(replacement) == 0 && rmdir(a) == 0);
    assert(rename(moved, a) == 0);

    integrity_profile_roots_free(resolved, resolution.selected_roots);
    resolved = NULL;
    candidates[1].required = 1;
    errno = 0;
    assert(integrity_profile_resolve(candidates, 2, &resolved, &resolution) == -1);
    assert(errno == ENOENT && resolved == NULL);
    assert(snprintf(linkpath, sizeof(linkpath), "%s/link", dir) > 0);
    candidates[1].path = linkpath; candidates[1].prefix = "opt";
    assert(symlink(a, linkpath) == 0);
    errno = 0;
    assert(integrity_profile_resolve(&candidates[1], 1, &resolved, &resolution) == -1);
    assert(errno == ELOOP);
    assert(unlink(linkpath) == 0);

    /* A real final directory must also be rejected through a symlink parent. */
    assert(snprintf(linkpath, sizeof(linkpath), "%s/alias", dir) > 0);
    assert(symlink(dir, linkpath) == 0);
    assert(snprintf(f, sizeof(f), "%s/alias/a", dir) > 0);
    candidates[1].path = f;
    errno = 0;
    assert(integrity_profile_resolve(&candidates[1], 1, &resolved, &resolution) == -1);
    assert(errno == ELOOP);
    assert(unlink(linkpath) == 0);

    roots[1].prefix = "etc";
    errno = 0;
    assert(integrity_scan_roots(roots, 2, &entries, &count, &stats) == -1);
    assert(errno == EEXIST);
    roots[1].prefix = "etc/sub";
    errno = 0;
    assert(integrity_scan_roots(roots, 2, &entries, &count, &stats) == -1);
    assert(errno == EEXIST);

    assert(snprintf(linkpath, sizeof(linkpath), "%s/link", dir) > 0);
    assert(symlink(a, linkpath) == 0);
    roots[1].path = linkpath; roots[1].prefix = "opt";
    errno = 0;
    assert(integrity_scan_roots(&roots[1], 1, &entries, &count, &stats) == -1);
    assert(errno == ELOOP);
    assert(unlink(linkpath) == 0);

    assert(snprintf(f, sizeof(f), "%s/file", b) > 0);
    assert(unlink(f) == 0);
    assert(snprintf(f, sizeof(f), "%s/file", a) > 0);
    assert(unlink(f) == 0);
    assert(rmdir(a) == 0 && rmdir(b) == 0 && rmdir(dir) == 0);
    puts("PASS: integrity profile records root metadata and rejects overlapping roots");
    return 0;
}
