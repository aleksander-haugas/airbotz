#define _POSIX_C_SOURCE 200809L

#include "integrity_signature.h"

#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>
#include <sys/stat.h>
#include <string.h>

int
main(int argc, char **argv)
{
    int dirfd;
    char fifo_key[1024];

    assert(argc == 4);
    dirfd = open(argv[1], O_RDONLY | O_DIRECTORY);
    assert(dirfd >= 0);
    assert(integrity_signature_verify_at(dirfd, "manifest.db",
        "signature.bin", argv[2], getuid()) == 0);
    errno = 0;
    assert(integrity_signature_verify_at(dirfd, "tampered.db",
        "signature.bin", argv[2], getuid()) == -1);
    assert(errno == EACCES);
    /*
     * FreeBSD may report EACCES, ENOTDIR or ELOOP for O_NOFOLLOW on an
     * intermediate symlink depending on the filesystem and kernel version.
     * The security contract is rejection, not a particular errno value.
     */
    assert(integrity_signature_verify_at(dirfd, "manifest.db",
        "signature.bin", argv[3], getuid()) == -1);

    /* Non-regular inputs must be rejected without blocking on FIFO open(). */
    assert(mkfifoat(dirfd, "fifo-manifest.db", 0600) == 0);
    assert(integrity_signature_verify_at(dirfd, "fifo-manifest.db",
        "signature.bin", argv[2], getuid()) == -1);
    assert(unlinkat(dirfd, "fifo-manifest.db", 0) == 0);
    assert(mkfifoat(dirfd, "fifo-signature.bin", 0600) == 0);
    assert(integrity_signature_verify_at(dirfd, "manifest.db",
        "fifo-signature.bin", argv[2], getuid()) == -1);
    assert(unlinkat(dirfd, "fifo-signature.bin", 0) == 0);
    assert(snprintf(fifo_key, sizeof(fifo_key), "%s/fifo-public.pem", argv[1]) > 0);
    assert(mkfifoat(dirfd, "fifo-public.pem", 0600) == 0);
    assert(integrity_signature_verify_at(dirfd, "manifest.db",
        "signature.bin", fifo_key, getuid()) == -1);
    assert(unlinkat(dirfd, "fifo-public.pem", 0) == 0);
    close(dirfd);
    puts("PASS: Ed25519 verification accepts valid signature, rejects tampering and symlinked key path");
    return 0;
}
