#include "integrity_scan.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <limits.h>
#include <openssl/evp.h>

#define SCAN_CHUNK (64U * 1024U)
#define SCAN_MAX_DEPTH 256U

struct scan_context {
    struct integrity_entry *items;
    size_t used;
    size_t capacity;
    uint64_t bytes_hashed;
    dev_t root_device;
    struct integrity_scan_stats stats;
};

static int
same_object_stat(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_mode == b->st_mode && a->st_uid == b->st_uid &&
           a->st_gid == b->st_gid && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static int
open_root_nofollow(const char *path, struct stat *st)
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
        char component[NAME_MAX + 1];
        const char *start = p;
        size_t length;
        struct stat component_st;

        while (*p && *p != '/')
            p++;
        length = (size_t)(p - start);
        if (!length || length > NAME_MAX ||
            (length == 1 && start[0] == '.') ||
            (length == 2 && start[0] == '.' && start[1] == '.')) {
            close(fd);
            errno = EINVAL;
            return -1;
        }
        memcpy(component, start, length);
        component[length] = '\0';
        if (fstatat(fd, component, &component_st, AT_SYMLINK_NOFOLLOW) != 0) {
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
        {
            struct stat opened_st;
            if (fstat(next_fd, &opened_st) != 0) {
                saved_errno = errno;
                close(next_fd);
                close(fd);
                errno = saved_errno;
                return -1;
            }
            if (!same_object_stat(&component_st, &opened_st)) {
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
            if (!*p || *p == '/') {
                close(fd);
                errno = EINVAL;
                return -1;
            }
        }
    }
    if (fstat(fd, st) != 0) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }
    if (!S_ISDIR(st->st_mode)) {
        close(fd);
        errno = ENOTDIR;
        return -1;
    }
    return fd;
}

static int
append_entry(struct scan_context *ctx, const char *path,
             const struct stat *st, uint32_t type,
             const unsigned char *digest)
{
    struct integrity_entry *grown;
    struct integrity_entry *item;
    size_t length = strlen(path);

    if (!length || length >= INTEGRITY_DB_PATH_SIZE) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (ctx->used >= INTEGRITY_DB_MAX_ENTRIES) {
        errno = E2BIG;
        return -1;
    }
    if (ctx->used == ctx->capacity) {
        size_t next = ctx->capacity ? ctx->capacity * 2 : 256;
        if (next > INTEGRITY_DB_MAX_ENTRIES)
            next = INTEGRITY_DB_MAX_ENTRIES;
        grown = realloc(ctx->items, next * sizeof(*ctx->items));
        if (!grown)
            return -1;
        ctx->items = grown;
        ctx->capacity = next;
    }
    item = &ctx->items[ctx->used++];
    memset(item, 0, sizeof(*item));
    memcpy(item->path, path, length + 1);
    item->type = type;
    item->uid = (uint64_t)st->st_uid;
    item->gid = (uint64_t)st->st_gid;
    item->mode = (uint32_t)st->st_mode;
    item->size = st->st_size < 0 ? 0 : (uint64_t)st->st_size;
    if (digest)
        memcpy(item->sha256, digest, INTEGRITY_DB_DIGEST_SIZE);

    ctx->stats.entries++;
    if (type == INTEGRITY_OBJECT_DIRECTORY)
        ctx->stats.directories++;
    else if (type == INTEGRITY_OBJECT_REGULAR)
        ctx->stats.regular_files++;
    else if (type == INTEGRITY_OBJECT_SYMLINK)
        ctx->stats.symlinks++;
    else
        ctx->stats.other_objects++;
    return 0;
}

static int
hash_regular_fd(int fd, const struct stat *expected,
                unsigned char digest[INTEGRITY_DB_DIGEST_SIZE],
                uint64_t *bytes)
{
    unsigned char buffer[SCAN_CHUNK];
    EVP_MD_CTX *ctx = NULL;
    unsigned int digest_len = 0;
    struct stat before, after;
    uint64_t total = 0;
    int saved, rc = -1;

    if (fstat(fd, &before) != 0)
        return -1;
    if (!S_ISREG(before.st_mode) || before.st_dev != expected->st_dev ||
        before.st_ino != expected->st_ino ||
        !same_object_stat(&before, expected)) {
        errno = ESTALE;
        return -1;
    }
    ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) {
        errno = EIO;
        goto out;
    }
    for (;;) {
        ssize_t n = read(fd, buffer, sizeof(buffer));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            goto out;
        }
        if (n == 0)
            break;
        if (total > INTEGRITY_SCAN_MAX_BYTES - (uint64_t)n) {
            errno = EFBIG;
            goto out;
        }
        total += (uint64_t)n;
        if (EVP_DigestUpdate(ctx, buffer, (size_t)n) != 1) {
            errno = EIO;
            goto out;
        }
    }
    if (fstat(fd, &after) != 0)
        goto out;
    if (!same_object_stat(&before, &after) ||
        total != (uint64_t)after.st_size) {
        errno = ESTALE;
        goto out;
    }
    if (EVP_DigestFinal_ex(ctx, digest, &digest_len) != 1 ||
        digest_len != INTEGRITY_DB_DIGEST_SIZE) {
        errno = EIO;
        goto out;
    }
    *bytes = total;
    rc = 0;
out:
    saved = errno;
    EVP_MD_CTX_free(ctx);
    errno = saved;
    return rc;
}

static int
hash_symlink_at(int dirfd, const char *name, const struct stat *expected,
                unsigned char digest[INTEGRITY_DB_DIGEST_SIZE])
{
    char target[PATH_MAX + 1];
    struct stat before, after;
    ssize_t n;
    unsigned int digest_len = 0;

    if (fstatat(dirfd, name, &before, AT_SYMLINK_NOFOLLOW) != 0)
        return -1;
    if (!S_ISLNK(before.st_mode) || !same_object_stat(&before, expected)) {
        errno = ESTALE;
        return -1;
    }
    n = readlinkat(dirfd, name, target, sizeof(target));
    if (n < 0)
        return -1;
    if ((size_t)n >= sizeof(target)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (fstatat(dirfd, name, &after, AT_SYMLINK_NOFOLLOW) != 0)
        return -1;
    if (!same_object_stat(&before, &after)) {
        errno = ESTALE;
        return -1;
    }
    if (EVP_Digest(target, (size_t)n, digest, &digest_len,
                   EVP_sha256(), NULL) != 1 ||
        digest_len != INTEGRITY_DB_DIGEST_SIZE) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static int
scan_directory(struct scan_context *ctx, int dirfd,
               const char *relative_parent, unsigned int depth,
               const char *excluded_root_entry)
{
    int duplicate_fd = -1, rc = -1, saved_errno = 0;
    DIR *directory = NULL;
    struct dirent *de;
    struct stat directory_before, directory_after;
    char failure_path[INTEGRITY_DB_PATH_SIZE];

    (void)snprintf(failure_path, sizeof(failure_path), "%s",
                   relative_parent[0] ? relative_parent : ".");

    if (depth > SCAN_MAX_DEPTH) {
        errno = ELOOP;
        return -1;
    }
    if (fstat(dirfd, &directory_before) != 0)
        return -1;
    if (!S_ISDIR(directory_before.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    duplicate_fd = dup(dirfd);
    if (duplicate_fd < 0)
        return -1;
    directory = fdopendir(duplicate_fd);
    if (!directory) {
        saved_errno = errno;
        close(duplicate_fd);
        errno = saved_errno;
        return -1;
    }
    duplicate_fd = -1;

    for (;;) {
        struct stat entry_st, after_st;
        char relative[INTEGRITY_DB_PATH_SIZE];
        size_t parent_len, name_len;
        uint64_t file_bytes = 0;
        uint32_t type;
        unsigned char digest[INTEGRITY_DB_DIGEST_SIZE];
        const unsigned char *digest_ptr = NULL;

        errno = 0;
        de = readdir(directory);
        if (!de) {
            if (errno != 0)
                goto out;
            break;
        }
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;

        parent_len = strlen(relative_parent);
        name_len = strlen(de->d_name);
        if (parent_len + (parent_len ? 1 : 0) + name_len >= sizeof(relative)) {
            errno = ENAMETOOLONG;
            goto out;
        }
        if (parent_len) {
            memcpy(relative, relative_parent, parent_len);
            relative[parent_len] = '/';
            memcpy(relative + parent_len + 1, de->d_name, name_len + 1);
        } else {
            memcpy(relative, de->d_name, name_len + 1);
        }
        (void)snprintf(failure_path, sizeof(failure_path), "%s", relative);

        /* Exclusions apply only to an exact direct child of this root. */
        if (excluded_root_entry && relative_parent[0] == '\0' &&
            strcmp(de->d_name, excluded_root_entry) == 0)
            continue;

        if (fstatat(dirfd, de->d_name, &entry_st, AT_SYMLINK_NOFOLLOW) != 0)
            goto out;

        if (S_ISDIR(entry_st.st_mode)) {
            int child_fd;
            struct stat opened_st;

            type = INTEGRITY_OBJECT_DIRECTORY;
            if (append_entry(ctx, relative, &entry_st, type, NULL) != 0)
                goto out;
            /* FTS_XDEV records the mount point but does not descend into it. */
            if (entry_st.st_dev != ctx->root_device)
                continue;
            child_fd = openat(dirfd, de->d_name,
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (child_fd < 0)
                goto out;
            if (fstat(child_fd, &opened_st) != 0) {
                saved_errno = errno;
                close(child_fd);
                errno = saved_errno;
                goto out;
            }
            if (!same_object_stat(&entry_st, &opened_st)) {
                close(child_fd);
                errno = ESTALE;
                goto out;
            }
            if (scan_directory(ctx, child_fd, relative, depth + 1, excluded_root_entry) != 0) {
                saved_errno = errno;
                close(child_fd);
                errno = saved_errno;
                goto out;
            }
            close(child_fd);
            if (fstatat(dirfd, de->d_name, &after_st,
                        AT_SYMLINK_NOFOLLOW) != 0)
                goto out;
            if (!same_object_stat(&entry_st, &after_st)) {
                errno = ESTALE;
                goto out;
            }
            continue;
        }

        if (S_ISREG(entry_st.st_mode)) {
            int file_fd;
            struct stat opened_st;

            type = INTEGRITY_OBJECT_REGULAR;
            file_fd = openat(dirfd, de->d_name,
                             O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
            if (file_fd < 0)
                goto out;
            if (fstat(file_fd, &opened_st) != 0) {
                saved_errno = errno;
                close(file_fd);
                errno = saved_errno;
                goto out;
            }
            if (!same_object_stat(&entry_st, &opened_st)) {
                close(file_fd);
                errno = ESTALE;
                goto out;
            }
            if (hash_regular_fd(file_fd, &entry_st, digest, &file_bytes) != 0) {
                saved_errno = errno;
                close(file_fd);
                errno = saved_errno;
                goto out;
            }
            close(file_fd);
            if (fstatat(dirfd, de->d_name, &after_st,
                        AT_SYMLINK_NOFOLLOW) != 0)
                goto out;
            if (!same_object_stat(&entry_st, &after_st)) {
                errno = ESTALE;
                goto out;
            }
            if (ctx->bytes_hashed > INTEGRITY_SCAN_MAX_BYTES - file_bytes) {
                errno = EFBIG;
                goto out;
            }
            ctx->bytes_hashed += file_bytes;
            digest_ptr = digest;
        } else if (S_ISLNK(entry_st.st_mode)) {
            type = INTEGRITY_OBJECT_SYMLINK;
            if (hash_symlink_at(dirfd, de->d_name, &entry_st, digest) != 0)
                goto out;
            digest_ptr = digest;
        } else {
            type = INTEGRITY_OBJECT_OTHER;
            if (fstatat(dirfd, de->d_name, &after_st,
                        AT_SYMLINK_NOFOLLOW) != 0)
                goto out;
            if (!same_object_stat(&entry_st, &after_st)) {
                errno = ESTALE;
                goto out;
            }
        }

        if (append_entry(ctx, relative, &entry_st, type, digest_ptr) != 0)
            goto out;
    }

    if (fstat(dirfd, &directory_after) != 0)
        goto out;
    if (!same_object_stat(&directory_before, &directory_after)) {
        errno = ESTALE;
        goto out;
    }
    rc = 0;
out:
    saved_errno = errno;
    if (rc != 0)
        (void)fprintf(stderr, "AirBotz integrity scan failed at '%s': %s\\n",
                      failure_path, strerror(saved_errno));
    if (directory && closedir(directory) != 0 && rc == 0) {
        saved_errno = errno;
        rc = -1;
        (void)fprintf(stderr, "AirBotz integrity scan: closedir '%s': %s\\n",
                      failure_path, strerror(saved_errno));
    }
    errno = saved_errno;
    return rc;
}

int
integrity_scan_root_fd_excluding_root_entry(int root_fd, const char *entry_name,
                       struct integrity_entry **entries, size_t *count,
                       struct integrity_scan_stats *stats)
{
    struct scan_context ctx;
    struct stat root_before, root_after;
    int saved_errno, rc = -1;

    if (root_fd < 0 || !entries || !count || !stats ||
        (entry_name && (!entry_name[0] || strchr(entry_name, '/') ||
         strcmp(entry_name, ".") == 0 || strcmp(entry_name, "..") == 0 ||
         strlen(entry_name) >= INTEGRITY_DB_PATH_SIZE))) {
        errno = EINVAL;
        return -1;
    }
    *entries = NULL;
    *count = 0;
    memset(stats, 0, sizeof(*stats));
    memset(&ctx, 0, sizeof(ctx));

    if (fstat(root_fd, &root_before) != 0)
        return -1;
    if (!S_ISDIR(root_before.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    ctx.root_device = root_before.st_dev;
    if (scan_directory(&ctx, root_fd, "", 0, entry_name) != 0)
        goto out;
    if (fstat(root_fd, &root_after) != 0)
        goto out;
    if (!same_object_stat(&root_before, &root_after)) {
        errno = ESTALE;
        goto out;
    }
    ctx.stats.bytes_hashed = ctx.bytes_hashed;
    *entries = ctx.items;
    *count = ctx.used;
    *stats = ctx.stats;
    ctx.items = NULL;
    rc = 0;
out:
    saved_errno = errno;
    free(ctx.items);
    errno = saved_errno;
    return rc;
}

int
integrity_scan_root_fd(int root_fd, struct integrity_entry **entries,
                       size_t *count, struct integrity_scan_stats *stats)
{
    return integrity_scan_root_fd_excluding_root_entry(root_fd, NULL,
                                                        entries, count, stats);
}

int
integrity_scan_root(const char *root, struct integrity_entry **entries,
                    size_t *count, struct integrity_scan_stats *stats)
{
    struct stat root_st;
    int root_fd, saved_errno, rc;

    if (!root || !entries || !count || !stats) {
        errno = EINVAL;
        return -1;
    }
    root_fd = open_root_nofollow(root, &root_st);
    if (root_fd < 0) {
        *entries = NULL;
        *count = 0;
        memset(stats, 0, sizeof(*stats));
        return -1;
    }
    rc = integrity_scan_root_fd(root_fd, entries, count, stats);
    saved_errno = errno;
    close(root_fd);
    errno = saved_errno;
    return rc;
}
