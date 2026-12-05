#define _POSIX_C_SOURCE 200809L

#include "integrity_signature.h"

#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>

int
main(int argc, char **argv)
{
    int dirfd;

    assert(argc == 3);
    dirfd = open(argv[1], O_RDONLY | O_DIRECTORY);
    assert(dirfd >= 0);
    assert(integrity_signature_verify_at(dirfd, "manifest.db",
        "signature.bin", argv[2], getuid()) == 0);
    errno = 0;
    assert(integrity_signature_verify_at(dirfd, "tampered.db",
        "signature.bin", argv[2], getuid()) == -1);
    assert(errno == EACCES);
    close(dirfd);
    puts("PASS: in-process Ed25519 verification accepts valid signature and rejects tampering");
    return 0;
}
