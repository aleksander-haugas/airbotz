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


    if (airbotz_cleanup_fstat_output_state(
            "USER     CMD          PID FD MOUNT INUM MODE\n") != 0) {
        fprintf(stderr, "FAIL: valid fstat header was not classified free\n");
        return 1;
    }
    if (airbotz_cleanup_fstat_output_state(
            "USER     CMD          PID FD MOUNT INUM MODE\n"
            "root     pkg          123 wd /usr 456 drwx\n") != 1) {
        fprintf(stderr, "FAIL: fstat row was not classified busy\n");
        return 1;
    }
    if (!airbotz_cleanup_path_beneath_root(
            "/tmp/distfiles/pkg.txz", "/tmp/distfiles") ||
        !airbotz_cleanup_path_beneath_root(
            "/tmp/distfiles/category/pkg.txz", "/tmp/distfiles") ||
        airbotz_cleanup_path_beneath_root(
            "/tmp/distfiles", "/tmp/distfiles") ||
        airbotz_cleanup_path_beneath_root(
            "/tmp/distfiles-old/pkg.txz", "/tmp/distfiles") ||
        airbotz_cleanup_path_beneath_root(
            "/tmp/distfiles/pkg.txz", "/tmp/distfiles-old") ||
        airbotz_cleanup_path_beneath_root(
            "tmp/distfiles/pkg.txz", "/tmp/distfiles") ||
        airbotz_cleanup_path_beneath_root(NULL, "/tmp/distfiles")) {
        fprintf(stderr, "FAIL: approved-root path boundary validation failed\\n");
        return 1;
    }

    if (airbotz_cleanup_fstat_output_state("") != -1 ||
        airbotz_cleanup_fstat_output_state("permission denied\n") != -1 ||
        airbotz_cleanup_fstat_output_state("USER CMD PID\n") != -1) {
        fprintf(stderr, "FAIL: ambiguous fstat output was not rejected\n");
        return 1;
    }

    puts("PASS: cleanup identity, approved-root boundaries and fstat output classification reject unsafe or ambiguous snapshots");
    return 0;
}
