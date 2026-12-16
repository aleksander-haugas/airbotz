#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define INPUT_MAX (128U * 1024U * 1024U)
#define ED25519_SIGNATURE_SIZE 64U

static int
read_file(const char *path, unsigned char **data, size_t *length,
          mode_t private_mode)
{
    struct stat st;
    unsigned char *buffer;
    size_t used = 0;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (uint64_t)st.st_size > INPUT_MAX ||
        (private_mode && (st.st_mode & 0077) != 0)) {
        close(fd); errno = EPERM; return -1;
    }
    buffer = malloc((size_t)st.st_size + 1);
    if (!buffer) { close(fd); return -1; }
    while (used < (size_t)st.st_size) {
        ssize_t n = read(fd, buffer + used, (size_t)st.st_size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { int e = n == 0 ? EIO : errno; free(buffer); close(fd); errno=e; return -1; }
        used += (size_t)n;
    }
    close(fd);
    *data = buffer; *length = used;
    return 0;
}

static EVP_PKEY *
read_key(const char *path, int private_key)
{
    struct stat st;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    FILE *stream;
    EVP_PKEY *key;
    if (fd < 0) return NULL;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
        st.st_size <= 0 || st.st_size > 1024 * 1024 ||
        (private_key && (st.st_mode & 0077) != 0)) {
        close(fd); errno = EPERM; return NULL;
    }
    stream = fdopen(fd, "r");
    if (!stream) { close(fd); return NULL; }
    key = private_key ? PEM_read_PrivateKey(stream, NULL, NULL, NULL) :
                        PEM_read_PUBKEY(stream, NULL, NULL, NULL);
    fclose(stream);
    if (key && EVP_PKEY_id(key) != EVP_PKEY_ED25519) {
        EVP_PKEY_free(key); errno = EINVAL; return NULL;
    }
    return key;
}

static int
write_exclusive(const char *path, const unsigned char *data, size_t length,
                mode_t mode)
{
    size_t done = 0;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
    if (fd < 0) return -1;
    if (fchmod(fd, mode) != 0) goto fail;
    while (done < length) {
        ssize_t n = write(fd, data + done, length - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { if (n == 0) errno = EIO; goto fail; }
        done += (size_t)n;
    }
    if (fsync(fd) != 0) goto fail;
    if (close(fd) != 0) { int e = errno; unlink(path); errno = e; return -1; }
    return 0;
fail:
    {
        int e = errno; close(fd); unlink(path); errno = e; return -1;
    }
}

static int
keygen(const char *private_path, const char *public_path)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY *key = NULL;
    BIO *priv = NULL, *pub = NULL;
    int pfd = -1, ufd = -1, rc = 1, private_created = 0, public_created = 0;
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_keygen(ctx, &key) <= 0) goto out;
    pfd = open(private_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (pfd < 0) goto out;
    private_created = 1;
    if (fchmod(pfd, 0600) != 0 || !(priv = BIO_new_fd(pfd, BIO_NOCLOSE)) ||
        PEM_write_bio_PrivateKey(priv, key, NULL, NULL, 0, NULL, NULL) != 1 ||
        BIO_flush(priv) != 1 || fsync(pfd) != 0) goto out;
    close(pfd); pfd = -1;
    ufd = open(public_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
    if (ufd < 0) goto out;
    public_created = 1;
    if (fchmod(ufd, 0644) != 0 || !(pub = BIO_new_fd(ufd, BIO_NOCLOSE)) ||
        PEM_write_bio_PUBKEY(pub, key) != 1 || BIO_flush(pub) != 1 ||
        fsync(ufd) != 0) goto out;
    close(ufd); ufd = -1;
    rc = 0;
out:
    if (pfd >= 0) close(pfd);
    if (ufd >= 0) close(ufd);
    BIO_free(priv); BIO_free(pub); EVP_PKEY_free(key); EVP_PKEY_CTX_free(ctx);
    if (rc != 0) {
        if (private_created) unlink(private_path);
        if (public_created) unlink(public_path);
    }
    return rc;
}

static int
sign_manifest(const char *manifest, const char *private_path,
              const char *signature_path)
{
    unsigned char *data = NULL, signature[ED25519_SIGNATURE_SIZE];
    size_t length = 0, signature_length = sizeof(signature);
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *ctx = NULL;
    int rc = 1;
    if (read_file(manifest, &data, &length, 0) != 0 ||
        !(key = read_key(private_path, 1)) ||
        !(ctx = EVP_MD_CTX_new()) ||
        EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) != 1 ||
        EVP_DigestSign(ctx, signature, &signature_length, data, length) != 1 ||
        signature_length != sizeof(signature) ||
        write_exclusive(signature_path, signature, signature_length, 0600) != 0)
        goto out;
    rc = 0;
out:
    free(data); EVP_MD_CTX_free(ctx); EVP_PKEY_free(key);
    return rc;
}

static int
verify_manifest(const char *manifest, const char *public_path,
                const char *signature_path)
{
    unsigned char *data = NULL, *signature = NULL;
    size_t length = 0, signature_length = 0;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *ctx = NULL;
    int rc = 1;
    if (read_file(manifest, &data, &length, 0) != 0 ||
        read_file(signature_path, &signature, &signature_length, 0) != 0 ||
        signature_length != ED25519_SIGNATURE_SIZE ||
        !(key = read_key(public_path, 0)) ||
        !(ctx = EVP_MD_CTX_new()) ||
        EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, key) != 1)
        goto out;
    rc = EVP_DigestVerify(ctx, signature, signature_length, data, length) == 1 ? 0 : 1;
out:
    free(data); free(signature); EVP_MD_CTX_free(ctx); EVP_PKEY_free(key);
    return rc;
}

int
main(int argc, char **argv)
{
    int rc;
    umask(077);
    if (argc == 4 && strcmp(argv[1], "keygen") == 0) {
        rc = keygen(argv[2], argv[3]);
        if (rc == 0) puts("ed25519_keypair=created");
    } else if (argc == 5 && strcmp(argv[1], "sign") == 0) {
        rc = sign_manifest(argv[2], argv[3], argv[4]);
        if (rc == 0) puts("signature=created algorithm=Ed25519");
    } else if (argc == 5 && strcmp(argv[1], "verify") == 0) {
        rc = verify_manifest(argv[2], argv[3], argv[4]);
        if (rc == 0) puts("signature=valid algorithm=Ed25519");
        else puts("signature=INVALID algorithm=Ed25519");
    } else {
        fprintf(stderr,
            "Usage:\n"
            "  %s keygen <private.pem> <public.pem>\n"
            "  %s sign <manifest.db> <private.pem> <signature.bin>\n"
            "  %s verify <manifest.db> <public.pem> <signature.bin>\n",
            argv[0], argv[0], argv[0]);
        return 2;
    }
    if (rc != 0 && errno != 0) perror("airbotz-integrity-sign");
    return rc;
}
