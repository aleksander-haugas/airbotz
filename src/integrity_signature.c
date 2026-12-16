#define _POSIX_C_SOURCE 200809L

#include "integrity_signature.h"
#include "path_security.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#define SIGNATURE_SIZE 64U
#define MANIFEST_MAX_SIZE (128U * 1024U * 1024U)
#define PUBLIC_KEY_MAX_SIZE (1024U * 1024U)

static int
valid_name(const char *name)
{
    size_t i, n;

    if (!name || !(n = strlen(name)) || n > 100 ||
        strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)name[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' ||
              ch == '-'))
            return 0;
    }
    return 1;
}

static int
read_fd(int fd, unsigned char *buffer, size_t length)
{
    size_t offset = 0;

    while (offset < length) {
        ssize_t n = read(fd, buffer + offset, length - offset);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        offset += (size_t)n;
    }
    return 0;
}

static int
read_state_file(int dirfd, const char *name, uid_t owner, size_t max_size,
                size_t exact_size, unsigned char **data, size_t *length)
{
    struct stat st;
    unsigned char *buffer;
    int fd, saved;

    if (!valid_name(name) || !data || !length) {
        errno = EINVAL;
        return -1;
    }
    *data = NULL;
    *length = 0;
    fd = openat(dirfd, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0)
        goto fail;
    if (!S_ISREG(st.st_mode) || st.st_uid != owner || st.st_nlink != 1 ||
        (st.st_mode & 0077) != 0 || st.st_size < 0 ||
        (uintmax_t)st.st_size > max_size ||
        (exact_size != 0 && (uintmax_t)st.st_size != exact_size)) {
        errno = EPERM;
        goto fail;
    }
    buffer = malloc(st.st_size ? (size_t)st.st_size : 1);
    if (!buffer)
        goto fail;
    if (read_fd(fd, buffer, (size_t)st.st_size) != 0) {
        saved = errno;
        free(buffer);
        errno = saved;
        goto fail;
    }
    {
        unsigned char extra;
        ssize_t n;
        do {
            n = read(fd, &extra, 1);
        } while (n < 0 && errno == EINTR);
        if (n != 0) {
            saved = n < 0 ? errno : EIO;
            free(buffer);
            errno = saved;
            goto fail;
        }
    }
    if (close(fd) != 0) {
        saved = errno;
        free(buffer);
        errno = saved;
        return -1;
    }
    *data = buffer;
    *length = (size_t)st.st_size;
    return 0;

fail:
    saved = errno;
    close(fd);
    errno = saved;
    return -1;
}

static EVP_PKEY *
load_public_key(const char *path, uid_t owner)
{
    struct stat st;
    unsigned char *contents = NULL;
    size_t length;
    unsigned char extra;
    ssize_t extra_read;
    BIO *bio = NULL;
    EVP_PKEY *key = NULL;
    int fd = -1, saved;

    if (!path || path[0] != '/') {
        errno = EINVAL;
        return NULL;
    }
    /* Walk every parent component without following symlinks. */
    fd = path_open_file(path, O_RDONLY | O_NONBLOCK, 0);
    if (fd < 0)
        return NULL;
    if (fstat(fd, &st) != 0)
        goto fail;
    if (!S_ISREG(st.st_mode) || st.st_uid != owner || st.st_nlink != 1 ||
        (st.st_mode & 0022) != 0 || st.st_size <= 0 ||
        (uintmax_t)st.st_size > PUBLIC_KEY_MAX_SIZE) {
        errno = EPERM;
        goto fail;
    }
    length = (size_t)st.st_size;
    contents = malloc(length);
    if (!contents)
        goto fail;
    if (read_fd(fd, contents, length) != 0)
        goto fail;
    do {
        extra_read = read(fd, &extra, 1);
    } while (extra_read < 0 && errno == EINTR);
    if (extra_read != 0) {
        if (extra_read > 0)
            errno = EIO;
        goto fail;
    }
    if (close(fd) != 0) {
        fd = -1;
        goto fail;
    }
    fd = -1;
    bio = BIO_new_mem_buf(contents, (int)length);
    if (!bio)
        goto fail;
    key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    if (!key || EVP_PKEY_base_id(key) != EVP_PKEY_ED25519) {
        EVP_PKEY_free(key);
        key = NULL;
        errno = EINVAL;
    }

fail:
    saved = errno;
    if (fd >= 0)
        close(fd);
    BIO_free(bio);
    free(contents);
    if (!key)
        errno = saved ? saved : EINVAL;
    return key;
}

int
integrity_signature_verify_at(int dirfd, const char *manifest_name,
    const char *signature_name, const char *public_key_path, uid_t owner)
{
    struct stat dir_st;
    unsigned char *manifest = NULL, *signature = NULL;
    size_t manifest_length = 0, signature_length = 0;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *ctx = NULL;
    int rc = -1, saved;

    if (dirfd < 0 || !manifest_name || !signature_name || !public_key_path) {
        errno = EINVAL;
        return -1;
    }
    if (fstat(dirfd, &dir_st) != 0)
        return -1;
    if (!S_ISDIR(dir_st.st_mode) || dir_st.st_uid != owner ||
        (dir_st.st_mode & 0077) != 0) {
        errno = EPERM;
        return -1;
    }
    if (read_state_file(dirfd, manifest_name, owner, MANIFEST_MAX_SIZE, 0,
                        &manifest, &manifest_length) != 0)
        goto out;
    if (read_state_file(dirfd, signature_name, owner, SIGNATURE_SIZE,
                        SIGNATURE_SIZE, &signature, &signature_length) != 0)
        goto out;
    key = load_public_key(public_key_path, owner);
    if (!key)
        goto out;
    ctx = EVP_MD_CTX_new();
    if (!ctx) {
        errno = ENOMEM;
        goto out;
    }
    if (EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, key) != 1) {
        errno = EIO;
        goto out;
    }
    if (EVP_DigestVerify(ctx, signature, signature_length,
                         manifest, manifest_length) != 1) {
        errno = EACCES;
        goto out;
    }
    rc = 0;

out:
    saved = errno;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    free(signature);
    free(manifest);
    if (rc != 0)
        errno = saved ? saved : EACCES;
    return rc;
}
