#include "integrity_profile.h"

#include <sys/types.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <openssl/evp.h>

static int valid_prefix(const char *s);
static int prefixes_overlap(const char *a, const char *b);
static int open_absolute_directory_nofollow(const char *path, struct stat *st);

/*
 * Initial host profile. All roots are mandatory so a missing directory cannot
 * silently disappear from a persisted baseline. /boot/efi is separate because
 * it is a distinct filesystem and the scanner does not cross mount boundaries.
 */
static const struct integrity_root_candidate default_candidates[] = {
    { "/etc", "etc", 1 },
    { "/boot", "boot", 1 },
    { "/boot/efi", "boot-efi", 1 },
    { "/bin", "bin", 1 },
    { "/sbin", "sbin", 1 },
    { "/lib", "lib", 1 },
    { "/libexec", "libexec", 1 },
    { "/usr/bin", "usr/bin", 1 },
    { "/usr/sbin", "usr/sbin", 1 },
    { "/usr/lib", "usr/lib", 1 },
    { "/usr/libexec", "usr/libexec", 1 },
    { "/usr/local/bin", "usr/local/bin", 1 },
    { "/usr/local/sbin", "usr/local/sbin", 1 },
    { "/usr/local/etc", "usr/local/etc", 1 },
    { "/usr/local/lib", "usr/local/lib", 1 },
    { "/usr/local/libexec", "usr/local/libexec", 1 }
};

const struct integrity_root_candidate *
integrity_profile_default_candidates(size_t *count)
{
    if (!count) {
        errno = EINVAL;
        return NULL;
    }
    *count = sizeof(default_candidates) / sizeof(default_candidates[0]);
    return default_candidates;
}

int
integrity_profile_fingerprint(const struct integrity_root_candidate *candidates,
                              size_t candidate_count, uint32_t policy_version,
                              unsigned char digest[INTEGRITY_DB_DIGEST_SIZE])
{
    EVP_MD_CTX *ctx;
    unsigned char version[8], required;
    unsigned int digest_len = 0;
    size_t i, j;

    if (!candidates || candidate_count == 0 ||
        candidate_count > INTEGRITY_PROFILE_MAX_ROOTS ||
        policy_version == 0 || !digest) {
        errno = EINVAL;
        return -1;
    }
    version[0] = (unsigned char)(policy_version >> 24);
    version[1] = (unsigned char)(policy_version >> 16);
    version[2] = (unsigned char)(policy_version >> 8);
    version[3] = (unsigned char)policy_version;
    version[4] = (unsigned char)(candidate_count >> 24);
    version[5] = (unsigned char)(candidate_count >> 16);
    version[6] = (unsigned char)(candidate_count >> 8);
    version[7] = (unsigned char)candidate_count;

    ctx = EVP_MD_CTX_new();
    if (!ctx) {
        errno = ENOMEM;
        return -1;
    }
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, version, sizeof(version)) != 1)
        goto crypto_fail;

    for (i = 0; i < candidate_count; i++) {
        size_t path_len, prefix_len;
        if (!candidates[i].path || candidates[i].path[0] != '/' ||
            candidates[i].path[1] == '\0' ||
            candidates[i].path[strlen(candidates[i].path) - 1] == '/' ||
            !valid_prefix(candidates[i].prefix) ||
            (candidates[i].required != 0 && candidates[i].required != 1)) {
            errno = EINVAL;
            EVP_MD_CTX_free(ctx);
            return -1;
        }
        for (j = 0; j < i; j++) {
            if (prefixes_overlap(candidates[i].prefix, candidates[j].prefix)) {
                errno = EEXIST;
                EVP_MD_CTX_free(ctx);
                return -1;
            }
        }
        path_len = strlen(candidates[i].path);
        prefix_len = strlen(candidates[i].prefix);
        if (path_len > UINT32_MAX || prefix_len > UINT32_MAX) {
            errno = EOVERFLOW;
            EVP_MD_CTX_free(ctx);
            return -1;
        }
        {
            unsigned char lengths[8];
            lengths[0]=(unsigned char)(path_len>>24);
            lengths[1]=(unsigned char)(path_len>>16);
            lengths[2]=(unsigned char)(path_len>>8);
            lengths[3]=(unsigned char)path_len;
            lengths[4]=(unsigned char)(prefix_len>>24);
            lengths[5]=(unsigned char)(prefix_len>>16);
            lengths[6]=(unsigned char)(prefix_len>>8);
            lengths[7]=(unsigned char)prefix_len;
            required = (unsigned char)candidates[i].required;
            if (EVP_DigestUpdate(ctx, lengths, sizeof(lengths)) != 1 ||
                EVP_DigestUpdate(ctx, candidates[i].path, path_len) != 1 ||
                EVP_DigestUpdate(ctx, candidates[i].prefix, prefix_len) != 1 ||
                EVP_DigestUpdate(ctx, &required, sizeof(required)) != 1)
                goto crypto_fail;
        }
    }
    if (EVP_DigestFinal_ex(ctx, digest, &digest_len) != 1 || digest_len != 32)
        goto crypto_fail;
    EVP_MD_CTX_free(ctx);
    return 0;

crypto_fail:
    EVP_MD_CTX_free(ctx);
    errno = EIO;
    return -1;
}

/*
 * Resolve every path component from a pinned root descriptor. O_NOFOLLOW is
 * applied to each component, not merely the final directory, so an
 * intermediate symlink cannot redirect the selected root.
 */
static int
open_absolute_directory_nofollow(const char *path, struct stat *st)
{
    int fd, next_fd, saved_errno;
    const char *p;

    if (!path || path[0] != '/' || path[1] == '\0' ||
        path[strlen(path) - 1] == '/') {
        errno = EINVAL;
        return -1;
    }

    fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return -1;

    p = path + 1;
    while (*p) {
        const char *start = p;
        size_t length;
        char component[NAME_MAX + 1];

        while (*p && *p != '/')
            p++;
        length = (size_t)(p - start);
        if (length == 0 || length > NAME_MAX ||
            (length == 1 && start[0] == '.') ||
            (length == 2 && start[0] == '.' && start[1] == '.')) {
            close(fd);
            errno = EINVAL;
            return -1;
        }
        memcpy(component, start, length);
        component[length] = '\0';

        {
            struct stat component_st, opened_st;
            if (fstatat(fd, component, &component_st,
                        AT_SYMLINK_NOFOLLOW) != 0) {
                saved_errno = errno;
                close(fd);
                errno = saved_errno;
                return -1;
            }
            if (S_ISLNK(component_st.st_mode)) {
                close(fd);
                errno = ELOOP;
                return -1;
            }
            next_fd = openat(fd, component,
                             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (next_fd < 0) {
                saved_errno = errno;
                close(fd);
                errno = saved_errno;
                return -1;
            }
            if (fstat(next_fd, &opened_st) != 0) {
                saved_errno = errno;
                close(next_fd);
                close(fd);
                errno = saved_errno;
                return -1;
            }
            if (component_st.st_dev != opened_st.st_dev ||
                component_st.st_ino != opened_st.st_ino ||
                !S_ISDIR(opened_st.st_mode)) {
                close(next_fd);
                close(fd);
                errno = ESTALE;
                return -1;
            }
        }
        close(fd);
        fd = next_fd;

        if (*p == '/') {
            p++;
            if (*p == '\0' || *p == '/') {
                close(fd);
                errno = EINVAL;
                return -1;
            }
        }
    }

    if (fstat(fd, st) != 0 || !S_ISDIR(st->st_mode)) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno ? saved_errno : ENOTDIR;
        return -1;
    }
    return fd;
}

int
integrity_profile_resolve(const struct integrity_root_candidate *candidates,
                          size_t candidate_count,
                          struct integrity_scan_root **roots,
                          struct integrity_profile_resolution *resolution)
{
    struct integrity_scan_root *selected;
    struct integrity_profile_resolution result;
    size_t i, used = 0, j;

    if (!candidates || candidate_count == 0 ||
        candidate_count > INTEGRITY_PROFILE_MAX_ROOTS || !roots || !resolution) {
        errno = EINVAL;
        return -1;
    }
    *roots = NULL;
    memset(&result, 0, sizeof(result));
    selected = calloc(candidate_count, sizeof(*selected));
    if (!selected)
        return -1;

    for (i = 0; i < candidate_count; i++) {
        struct stat st;
        int root_fd;
        if (!candidates[i].path || candidates[i].path[0] != '/' ||
            candidates[i].path[1] == '\0' ||
            candidates[i].path[strlen(candidates[i].path) - 1] == '/' ||
            !valid_prefix(candidates[i].prefix) ||
            (candidates[i].required != 0 && candidates[i].required != 1)) {
            errno = EINVAL;
            goto resolve_fail;
        }
        for (j = 0; j < i; j++) {
            if (prefixes_overlap(candidates[i].prefix, candidates[j].prefix)) {
                errno = EEXIST;
                goto resolve_fail;
            }
        }
        root_fd = open_absolute_directory_nofollow(candidates[i].path, &st);
        if (root_fd < 0) {
            int root_errno = errno;
            (void)fprintf(stderr, "AirBotz integrity root '%s' could not be opened: %s\n",
                          candidates[i].path, strerror(root_errno));
            errno = root_errno;
            if (errno == ENOENT && !candidates[i].required) {
                result.missing_optional_roots++;
                continue;
            }
            goto resolve_fail;
        }
        selected[used].path = candidates[i].path;
        selected[used].prefix = candidates[i].prefix;
        selected[used].fd = root_fd;
        used++;
    }
    if (used == 0) {
        errno = ENOENT;
        goto resolve_fail;
    }
    result.selected_roots = used;
    *roots = selected;
    *resolution = result;
    return 0;

resolve_fail:
    for (j = 0; j < used; j++) {
        if (selected[j].fd >= 0)
            close(selected[j].fd);
    }
    free(selected);
    return -1;
}

void
integrity_profile_roots_free(struct integrity_scan_root *roots,
                             size_t root_count)
{
    size_t i;
    if (!roots)
        return;
    for (i = 0; i < root_count; i++) {
        if (roots[i].fd >= 0)
            close(roots[i].fd);
    }
    free(roots);
}


static int
valid_prefix(const char *s)
{
    size_t i, component = 0, n;
    if (!s || !(n = strlen(s)) || n >= INTEGRITY_DB_PATH_SIZE ||
        s[0] == '/' || s[n - 1] == '/')
        return 0;
    for (i = 0; i <= n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == '/' || ch == '\0') {
            if (component == 0 ||
                (component == 1 && s[i - 1] == '.') ||
                (component == 2 && s[i - 2] == '.' && s[i - 1] == '.'))
                return 0;
            component = 0;
        } else {
            if (ch < 0x20 || ch == 0x7f || ch == '\\')
                return 0;
            component++;
        }
    }
    return 1;
}

static int
prefixes_overlap(const char *a, const char *b)
{
    size_t alen = strlen(a), blen = strlen(b);
    return (alen <= blen && memcmp(a, b, alen) == 0 &&
            (alen == blen || b[alen] == '/')) ||
           (blen <= alen && memcmp(a, b, blen) == 0 &&
            (blen == alen || a[blen] == '/'));
}

static int
same_root_stat(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_uid == b->st_uid && a->st_gid == b->st_gid &&
           a->st_mode == b->st_mode && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static int
entry_path_cmp(const void *a, const void *b)
{
    const struct integrity_entry *ea = a;
    const struct integrity_entry *eb = b;
    return strcmp(ea->path, eb->path);
}

int
integrity_scan_roots(const struct integrity_scan_root *roots,
                     size_t root_count, struct integrity_entry **entries,
                     size_t *count, struct integrity_scan_stats *stats)
{
    struct integrity_entry *all = NULL;
    struct integrity_scan_stats total;
    size_t used = 0, capacity = 0, r;

    if (!roots || root_count == 0 || root_count > INTEGRITY_PROFILE_MAX_ROOTS ||
        !entries || !count || !stats) {
        errno = EINVAL;
        return -1;
    }
    *entries = NULL;
    *count = 0;
    memset(&total, 0, sizeof(total));

    for (r = 0; r < root_count; r++) {
        struct integrity_entry *part = NULL;
        struct integrity_scan_stats one;
        struct stat before, after;
        size_t part_count = 0, i, prefix_len, needed;

        if (!roots[r].path || roots[r].path[0] != '/' ||
            roots[r].path[1] == '\0' ||
            roots[r].path[strlen(roots[r].path) - 1] == '/' ||
            !valid_prefix(roots[r].prefix)) {
            errno = EINVAL;
            goto fail;
        }
        for (i = 0; i < r; i++) {
            if (prefixes_overlap(roots[i].prefix, roots[r].prefix)) {
                errno = EEXIST;
                goto fail;
            }
        }
        if (roots[r].fd >= 0) {
            if (fstat(roots[r].fd, &before) != 0)
                goto fail;
        } else if (lstat(roots[r].path, &before) != 0) {
            goto fail;
        }
        if (S_ISLNK(before.st_mode)) {
            errno = ELOOP;
            goto fail;
        }
        if (!S_ISDIR(before.st_mode)) {
            errno = ENOTDIR;
            goto fail;
        }

        prefix_len = strlen(roots[r].prefix);
        if ((roots[r].fd >= 0 ?
             integrity_scan_root_fd_excluding_root_entry(roots[r].fd,
                 strcmp(roots[r].path, "/boot") == 0 ? "entropy" : NULL,
                 &part, &part_count, &one) :
             integrity_scan_root(roots[r].path, &part, &part_count, &one)) != 0) {
            int scan_errno = errno;
            (void)fprintf(stderr, "AirBotz integrity scan root '%s' failed: %s\n",
                          roots[r].path, strerror(scan_errno));
            errno = scan_errno;
            goto fail;
        }
        if (roots[r].fd >= 0) {
            if (fstat(roots[r].fd, &after) != 0) {
                int stat_errno = errno;
                (void)fprintf(stderr,
                    "AirBotz integrity root '%s' post-scan fstat failed: %s\\n",
                    roots[r].path, strerror(stat_errno));
                free(part);
                errno = stat_errno;
                goto fail;
            }
            if (!same_root_stat(&before, &after)) {
                (void)fprintf(stderr,
                    "AirBotz integrity root '%s' metadata changed during scan "
                    "(dev=%ju/%ju ino=%ju/%ju size=%jd/%jd mtime=%jd.%09ld/%jd.%09ld ctime=%jd.%09ld/%jd.%09ld)\\n",
                    roots[r].path,
                    (uintmax_t)before.st_dev, (uintmax_t)after.st_dev,
                    (uintmax_t)before.st_ino, (uintmax_t)after.st_ino,
                    (intmax_t)before.st_size, (intmax_t)after.st_size,
                    (intmax_t)before.st_mtim.tv_sec, before.st_mtim.tv_nsec,
                    (intmax_t)after.st_mtim.tv_sec, after.st_mtim.tv_nsec,
                    (intmax_t)before.st_ctim.tv_sec, before.st_ctim.tv_nsec,
                    (intmax_t)after.st_ctim.tv_sec, after.st_ctim.tv_nsec);
                free(part);
                errno = ESTALE;
                goto fail;
            }
        } else {
            if (lstat(roots[r].path, &after) != 0) {
                int stat_errno = errno;
                (void)fprintf(stderr,
                    "AirBotz integrity root '%s' post-scan lstat failed: %s\\n",
                    roots[r].path, strerror(stat_errno));
                free(part);
                errno = stat_errno;
                goto fail;
            }
            if (!S_ISDIR(after.st_mode) || !same_root_stat(&before, &after)) {
                (void)fprintf(stderr,
                    "AirBotz integrity root '%s' path metadata changed during scan\\n",
                    roots[r].path);
                free(part);
                errno = ESTALE;
                goto fail;
            }
        }

        if (part_count >= INTEGRITY_DB_MAX_ENTRIES - used) {
            free(part);
            errno = E2BIG;
            goto fail;
        }
        needed = used + part_count + 1;
        if (needed > capacity) {
            size_t next = capacity ? capacity : 256;
            struct integrity_entry *grown;
            while (next < needed) {
                if (next > INTEGRITY_DB_MAX_ENTRIES / 2) {
                    next = INTEGRITY_DB_MAX_ENTRIES;
                    break;
                }
                next *= 2;
            }
            grown = realloc(all, next * sizeof(*all));
            if (!grown) {
                free(part);
                goto fail;
            }
            all = grown;
            capacity = next;
        }

        memset(&all[used], 0, sizeof(all[used]));
        memcpy(all[used].path, roots[r].prefix, prefix_len + 1);
        all[used].type = INTEGRITY_OBJECT_DIRECTORY;
        all[used].uid = (uint64_t)before.st_uid;
        all[used].gid = (uint64_t)before.st_gid;
        all[used].mode = (uint32_t)before.st_mode;
        all[used].size = (uint64_t)before.st_size;
        used++;

        for (i = 0; i < part_count; i++) {
            size_t path_len = strlen(part[i].path);
            if (prefix_len + 1 + path_len >= sizeof(part[i].path)) {
                free(part);
                errno = ENAMETOOLONG;
                goto fail;
            }
            memmove(part[i].path + prefix_len + 1, part[i].path,
                    path_len + 1);
            memcpy(part[i].path, roots[r].prefix, prefix_len);
            part[i].path[prefix_len] = '/';
            all[used++] = part[i];
        }
        free(part);
        total.entries += one.entries + 1;
        total.directories += one.directories + 1;
        total.regular_files += one.regular_files;
        total.symlinks += one.symlinks;
        total.other_objects += one.other_objects;
        if (UINT64_MAX - total.bytes_hashed < one.bytes_hashed) {
            errno = EOVERFLOW;
            goto fail;
        }
        total.bytes_hashed += one.bytes_hashed;
    }

    qsort(all, used, sizeof(*all), entry_path_cmp);
    for (r = 1; r < used; r++) {
        if (strcmp(all[r - 1].path, all[r].path) == 0) {
            errno = EEXIST;
            goto fail;
        }
    }
    *entries = all;
    *count = used;
    *stats = total;
    return 0;

fail:
    free(all);
    return -1;
}
