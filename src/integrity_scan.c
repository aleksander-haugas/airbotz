#include "integrity_scan.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <fts.h>
#include <unistd.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <openssl/evp.h>

#define SCAN_CHUNK (64U * 1024U)

static int
hash_regular(const char *path, const struct stat *expected,
             unsigned char digest[INTEGRITY_DB_DIGEST_SIZE], uint64_t *bytes)
{
    unsigned char buffer[SCAN_CHUNK];
    EVP_MD_CTX *ctx = NULL;
    unsigned int digest_len = 0;
    struct stat before, after;
    uint64_t total = 0;
    int fd = -1, saved, rc = -1;

    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return -1;
    if (fstat(fd, &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_dev != expected->st_dev || before.st_ino != expected->st_ino ||
        before.st_size != expected->st_size) {
        errno = ESTALE;
        goto out;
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
    if (before.st_dev != after.st_dev || before.st_ino != after.st_ino ||
        before.st_size != after.st_size ||
        before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
        before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
        before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
        before.st_ctim.tv_nsec != after.st_ctim.tv_nsec ||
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
    if (fd >= 0)
        close(fd);
    errno = saved;
    return rc;
}

static int
hash_symlink(const char *path, const struct stat *expected,
             unsigned char digest[INTEGRITY_DB_DIGEST_SIZE])
{
    char target[PATH_MAX + 1];
    struct stat before, after;
    ssize_t n;
    unsigned int digest_len = 0;
    if (lstat(path, &before) != 0)
        return -1;
    if (!S_ISLNK(before.st_mode) || before.st_dev != expected->st_dev ||
        before.st_ino != expected->st_ino) {
        errno = ESTALE;
        return -1;
    }
    n = readlink(path, target, sizeof(target));
    if (n < 0)
        return -1;
    if ((size_t)n >= sizeof(target)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (lstat(path, &after) != 0)
        return -1;
    if (before.st_dev != after.st_dev || before.st_ino != after.st_ino ||
        before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
        before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) {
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

int
integrity_scan_root(const char *root, struct integrity_entry **entries,
                    size_t *count, struct integrity_scan_stats *stats)
{
    FTS *tree = NULL;
    FTSENT *node;
    char *paths[2];
    char *root_copy = NULL;
    size_t root_len, used = 0, capacity = 0;
    uint64_t total_bytes = 0;
    struct integrity_entry *items = NULL;
    struct integrity_scan_stats local;
    int saved = 0, rc = -1;

    if (!root || root[0] != '/' || !entries || !count || !stats) {
        errno = EINVAL;
        return -1;
    }
    *entries = NULL;
    *count = 0;
    memset(&local, 0, sizeof(local));
    root_copy = strdup(root);
    if (!root_copy)
        return -1;
    root_len = strlen(root_copy);
    while (root_len > 1 && root_copy[root_len - 1] == '/')
        root_copy[--root_len] = '\0';
    paths[0] = root_copy;
    paths[1] = NULL;
    tree = fts_open(paths, FTS_PHYSICAL | FTS_XDEV | FTS_NOCHDIR, NULL);
    if (!tree)
        goto out;

    for (;;) {
        struct integrity_entry item;
        const char *relative;
        size_t path_len;
        uint64_t file_bytes = 0;

        errno = 0;
        node = fts_read(tree);
        if (!node) {
            if (errno != 0)
                goto out;
            break;
        }
        if (node->fts_info == FTS_DP)
            continue;
        if (node->fts_info == FTS_DNR || node->fts_info == FTS_ERR ||
            node->fts_info == FTS_NS || node->fts_info == FTS_DC) {
            errno = node->fts_errno ? node->fts_errno : EIO;
            goto out;
        }
        if (node->fts_level == 0) {
            if (node->fts_info != FTS_D) {
                errno = ENOTDIR;
                goto out;
            }
            continue;
        }
        if (node->fts_info != FTS_D && node->fts_info != FTS_F &&
            node->fts_info != FTS_SL && node->fts_info != FTS_DEFAULT)
            continue;
        if (!node->fts_statp) {
            errno = EIO;
            goto out;
        }
        if (used >= INTEGRITY_DB_MAX_ENTRIES) {
            errno = E2BIG;
            goto out;
        }
        if (root_len == 1)
            relative = node->fts_path + 1;
        else {
            if (strncmp(node->fts_path, root_copy, root_len) != 0 ||
                node->fts_path[root_len] != '/') {
                errno = EINVAL;
                goto out;
            }
            relative = node->fts_path + root_len + 1;
        }
        path_len = strlen(relative);
        if (!path_len || path_len >= INTEGRITY_DB_PATH_SIZE) {
            errno = ENAMETOOLONG;
            goto out;
        }
        memset(&item, 0, sizeof(item));
        memcpy(item.path, relative, path_len + 1);
        item.uid = (uint64_t)node->fts_statp->st_uid;
        item.gid = (uint64_t)node->fts_statp->st_gid;
        item.mode = (uint32_t)node->fts_statp->st_mode;
        item.size = node->fts_statp->st_size < 0 ? 0 :
                    (uint64_t)node->fts_statp->st_size;
        if (node->fts_info == FTS_D) {
            item.type = INTEGRITY_OBJECT_DIRECTORY;
            local.directories++;
        } else if (node->fts_info == FTS_F) {
            item.type = INTEGRITY_OBJECT_REGULAR;
            if (hash_regular(node->fts_accpath, node->fts_statp,
                             item.sha256, &file_bytes) != 0)
                goto out;
            if (total_bytes > INTEGRITY_SCAN_MAX_BYTES - file_bytes) {
                errno = EFBIG;
                goto out;
            }
            total_bytes += file_bytes;
            local.regular_files++;
        } else if (node->fts_info == FTS_SL) {
            item.type = INTEGRITY_OBJECT_SYMLINK;
            if (hash_symlink(node->fts_accpath, node->fts_statp, item.sha256) != 0)
                goto out;
            local.symlinks++;
        } else {
            item.type = INTEGRITY_OBJECT_OTHER;
            local.other_objects++;
        }
        if (used == capacity) {
            size_t next = capacity ? capacity * 2 : 256;
            struct integrity_entry *grown;
            if (next > INTEGRITY_DB_MAX_ENTRIES)
                next = INTEGRITY_DB_MAX_ENTRIES;
            grown = realloc(items, next * sizeof(*items));
            if (!grown)
                goto out;
            items = grown;
            capacity = next;
        }
        items[used++] = item;
    }
    local.entries = used;
    local.bytes_hashed = total_bytes;
    *entries = items;
    *count = used;
    *stats = local;
    items = NULL;
    rc = 0;
out:
    saved = errno;
    if (tree && fts_close(tree) != 0 && rc == 0) {
        saved = errno;
        rc = -1;
        free(*entries);
        *entries = NULL;
        *count = 0;
    }
    free(items);
    free(root_copy);
    errno = saved;
    return rc;
}
