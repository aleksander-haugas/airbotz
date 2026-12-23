#include "cleanup_identity.h"

#include <stdio.h>
#include <string.h>

static int
expect_mismatch(const char *field, struct stat *changed,
                const struct stat *original)
{
    if (airbotz_cleanup_identity_matches(changed, original)) {
        fprintf(stderr, "FAIL: changed %s was accepted\n", field);
        return -1;
    }
    return 0;
}

int
main(void)
{
    struct stat original, changed;

    memset(&original, 0, sizeof(original));
    original.st_dev = 1;
    original.st_ino = 2;
    original.st_size = 4096;
    original.st_uid = 1000;
    original.st_mtim.tv_sec = 1700000000;
    original.st_mtim.tv_nsec = 123;
    original.st_ctim.tv_sec = 1700000001;
    original.st_ctim.tv_nsec = 456;

    if (!airbotz_cleanup_identity_matches(&original, &original)) {
        fprintf(stderr, "FAIL: identical identity was rejected\n");
        return 1;
    }

#define CHECK_FIELD(name, statement) do { \
    changed = original; \
    statement; \
    if (expect_mismatch(name, &changed, &original) != 0) return 1; \
} while (0)

    CHECK_FIELD("device", changed.st_dev++);
    CHECK_FIELD("inode", changed.st_ino++);
    CHECK_FIELD("size", changed.st_size++);
    CHECK_FIELD("owner", changed.st_uid++);
    CHECK_FIELD("mtime seconds", changed.st_mtim.tv_sec++);
    CHECK_FIELD("mtime nanoseconds", changed.st_mtim.tv_nsec++);
    CHECK_FIELD("ctime seconds", changed.st_ctim.tv_sec++);
    CHECK_FIELD("ctime nanoseconds", changed.st_ctim.tv_nsec++);

#undef CHECK_FIELD

    puts("PASS: cleanup identity accepts exact snapshots and rejects changes to every identity field");
    return 0;
}
