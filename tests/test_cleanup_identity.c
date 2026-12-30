#include "cleanup_identity.h"
#include "cleanup_quarantine.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int
test_quarantine_move(void)
{
    char directory[] = "/tmp/airbotz-cleanup-quarantine.XXXXXX";
    char source_path[512], quarantine_path[512];
    int sourcefd = -1, quarantinefd = -1, filefd = -1, rc = -1;
    struct stat expected, original_expected, changed, moved, moved_again;
    const char payload[] = "temporary cleanup test data";

    if (!mkdtemp(directory))
        return -1;
    (void)snprintf(source_path, sizeof(source_path), "%s/source", directory);
    (void)snprintf(quarantine_path, sizeof(quarantine_path),
                   "%s/quarantine", directory);
    if (mkdir(source_path, 0700) != 0 ||
        mkdir(quarantine_path, 0700) != 0)
        goto out;
    sourcefd = open(source_path, O_RDONLY | O_DIRECTORY);
    quarantinefd = open(quarantine_path, O_RDONLY | O_DIRECTORY);
    if (sourcefd < 0 || quarantinefd < 0)
        goto out;
    filefd = openat(sourcefd, "candidate", O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (filefd < 0 || write(filefd, payload, sizeof(payload)) !=
            (ssize_t)sizeof(payload) || fstat(filefd, &expected) != 0)
        goto out;
    close(filefd);
    filefd = -1;
    original_expected = expected;

    changed = expected;
    changed.st_size++;
    if (airbotz_cleanup_quarantine_move_at(sourcefd, "candidate",
            quarantinefd, "stale", &changed, NULL) == 0) {
        fprintf(stderr, "FAIL: stale cleanup identity entered quarantine\n");
        goto out;
    }
    if (unlinkat(sourcefd, "candidate", 0) != 0)
        goto out;
    filefd = openat(sourcefd, "candidate", O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (filefd < 0 || write(filefd, payload, sizeof(payload)) !=
            (ssize_t)sizeof(payload) || fstat(filefd, &changed) != 0)
        goto out;
    close(filefd);
    filefd = -1;
    if (airbotz_cleanup_quarantine_move_at(sourcefd, "candidate",
            quarantinefd, "replaced", &original_expected, NULL) == 0) {
        fprintf(stderr, "FAIL: replaced source inode entered quarantine\n");
        goto out;
    }
    if (fstatat(sourcefd, "candidate", &expected, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(expected.st_mode) ||
        airbotz_cleanup_identity_matches(&expected, &original_expected)) {
        fprintf(stderr, "FAIL: replacement source was not preserved\n");
        goto out;
    }
    if (fstatat(quarantinefd, "replaced", &changed,
                AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        fprintf(stderr, "FAIL: stale snapshot created a quarantine entry\n");
        goto out;
    }

    if (airbotz_cleanup_quarantine_move_at(sourcefd, "candidate",
            quarantinefd, "bad/name", &expected, NULL) == 0) {
        fprintf(stderr, "FAIL: quarantine accepted a path instead of a name\n");
        goto out;
    }
    filefd = openat(quarantinefd, "collision",
                    O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (filefd < 0)
        goto out;
    close(filefd);
    filefd = -1;
    if (airbotz_cleanup_quarantine_move_at(sourcefd, "candidate",
            quarantinefd, "collision", &expected, NULL) == 0) {
        fprintf(stderr, "FAIL: quarantine overwrote an existing entry\n");
        goto out;
    }
    if (unlinkat(quarantinefd, "collision", 0) != 0)
        goto out;

    if (symlinkat("candidate", sourcefd, "source-link") != 0)
        goto out;
    if (airbotz_cleanup_quarantine_move_at(sourcefd, "source-link",
            quarantinefd, "source-link-copy", &expected, NULL) == 0) {
        fprintf(stderr, "FAIL: quarantine move followed a source symlink\n");
        goto out;
    }
    if (fstatat(sourcefd, "source-link", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISLNK(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected source symlink was altered\n");
        goto out;
    }
    if (fstatat(quarantinefd, "source-link-copy", &changed,
                AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        fprintf(stderr, "FAIL: source symlink created a quarantine entry\n");
        goto out;
    }
    if (unlinkat(sourcefd, "source-link", 0) != 0)
        goto out;

    if (mkdirat(sourcefd, "source-directory", 0700) != 0)
        goto out;
    if (airbotz_cleanup_quarantine_move_at(sourcefd, "source-directory",
            quarantinefd, "directory-copy", &expected, NULL) == 0) {
        fprintf(stderr, "FAIL: quarantine move accepted a source directory\n");
        goto out;
    }
    if (fstatat(sourcefd, "source-directory", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected source directory was altered\n");
        goto out;
    }
    if (fstatat(quarantinefd, "directory-copy", &changed,
                AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        fprintf(stderr, "FAIL: source directory created a quarantine entry\n");
        goto out;
    }
    if (unlinkat(sourcefd, "source-directory", AT_REMOVEDIR) != 0)
        goto out;

    if (mkfifoat(sourcefd, "source-fifo", 0600) != 0)
        goto out;
    if (airbotz_cleanup_quarantine_move_at(sourcefd, "source-fifo",
            quarantinefd, "fifo-copy", &expected, NULL) == 0) {
        fprintf(stderr, "FAIL: quarantine move accepted a FIFO\n");
        goto out;
    }
    if (fstatat(sourcefd, "source-fifo", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISFIFO(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected source FIFO was altered\n");
        goto out;
    }
    if (fstatat(quarantinefd, "fifo-copy", &changed,
                AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        fprintf(stderr, "FAIL: source FIFO created a quarantine entry\n");
        goto out;
    }
    if (unlinkat(sourcefd, "source-fifo", 0) != 0)
        goto out;

    if (airbotz_cleanup_quarantine_move_at(sourcefd, "candidate",
            quarantinefd, "verified", &expected, &moved) != 0 ||
        !airbotz_cleanup_identity_matches_after_rename(&moved, &expected)) {
        fprintf(stderr, "FAIL: verified file was not moved into quarantine\n");
        goto out;
    }
    if (fstatat(sourcefd, "candidate", &changed, AT_SYMLINK_NOFOLLOW) == 0 ||
        errno != ENOENT) {
        fprintf(stderr, "FAIL: source remained after quarantine move\n");
        goto out;
    }
    if (fstatat(quarantinefd, "verified", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 ||
        !airbotz_cleanup_identity_matches_after_rename(&changed, &expected)) {
        fprintf(stderr, "FAIL: quarantined file identity changed\n");
        goto out;
    }
    changed = moved;
    changed.st_size++;
    if (airbotz_cleanup_quarantine_restore_at(quarantinefd, "verified",
            sourcefd, "candidate", &changed, NULL) == 0) {
        fprintf(stderr, "FAIL: altered quarantine identity was restored\n");
        goto out;
    }
    filefd = openat(sourcefd, "candidate",
                    O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (filefd < 0)
        goto out;
    close(filefd);
    filefd = -1;
    if (airbotz_cleanup_quarantine_restore_at(quarantinefd, "verified",
            sourcefd, "candidate", &moved, NULL) == 0) {
        fprintf(stderr, "FAIL: restore overwrote an existing original name\n");
        goto out;
    }
    if (unlinkat(sourcefd, "candidate", 0) != 0)
        goto out;

    /*
     * Replacing the quarantine name must not let an old snapshot restore
     * the replacement inode into the source directory.
     */
    if (renameat(quarantinefd, "verified", quarantinefd,
            "saved-original") != 0)
        goto out;
    filefd = openat(quarantinefd, "verified",
                    O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (filefd < 0 || write(filefd, payload, sizeof(payload)) !=
            (ssize_t)sizeof(payload))
        goto out;
    close(filefd);
    filefd = -1;
    if (airbotz_cleanup_quarantine_restore_at(quarantinefd, "verified",
            sourcefd, "replaced-restore", &moved, NULL) == 0) {
        fprintf(stderr, "FAIL: restore accepted a replaced quarantine inode\n");
        goto out;
    }
    if (fstatat(quarantinefd, "verified", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(changed.st_mode) ||
        airbotz_cleanup_identity_matches_after_rename(&changed, &moved)) {
        fprintf(stderr, "FAIL: rejected restore altered replacement inode\n");
        goto out;
    }
    if (fstatat(sourcefd, "replaced-restore", &changed,
                AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        fprintf(stderr, "FAIL: stale restore snapshot created source entry\n");
        goto out;
    }
    if (unlinkat(quarantinefd, "verified", 0) != 0 ||
        renameat(quarantinefd, "saved-original", quarantinefd,
                 "verified") != 0)
        goto out;

    if (symlinkat("missing-target", sourcefd, "restore-symlink-target") != 0)
        goto out;
    if (airbotz_cleanup_quarantine_restore_at(quarantinefd, "verified",
            sourcefd, "restore-symlink-target", &moved, NULL) == 0) {
        fprintf(stderr, "FAIL: restore overwrote an existing symlink\n");
        goto out;
    }
    if (fstatat(sourcefd, "restore-symlink-target", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISLNK(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected restore destination symlink was altered\n");
        goto out;
    }
    if (unlinkat(sourcefd, "restore-symlink-target", 0) != 0)
        goto out;

    if (mkdirat(sourcefd, "restore-directory-target", 0700) != 0)
        goto out;
    if (airbotz_cleanup_quarantine_restore_at(quarantinefd, "verified",
            sourcefd, "restore-directory-target", &moved, NULL) == 0) {
        fprintf(stderr, "FAIL: restore replaced an existing directory\n");
        goto out;
    }
    if (fstatat(sourcefd, "restore-directory-target", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected restore destination directory was altered\n");
        goto out;
    }
    if (unlinkat(sourcefd, "restore-directory-target", AT_REMOVEDIR) != 0)
        goto out;

    if (airbotz_cleanup_quarantine_restore_at(quarantinefd, "verified",
            sourcefd, "candidate", &moved, &changed) != 0 ||
        !airbotz_cleanup_identity_matches_after_rename(&changed, &expected)) {
        fprintf(stderr, "FAIL: verified quarantine file was not safely restored\n");
        goto out;
    }
    if (fstatat(quarantinefd, "verified", &changed,
                AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        fprintf(stderr, "FAIL: quarantine entry remained after restore\n");
        goto out;
    }
    if (airbotz_cleanup_quarantine_move_at(sourcefd, "candidate",
            quarantinefd, "delete-me", &changed, &moved_again) != 0) {
        fprintf(stderr, "FAIL: could not prepare verified quarantine unlink\n");
        goto out;
    }
    expected = moved_again;
    expected.st_size++;
    if (airbotz_cleanup_quarantine_unlink_at(quarantinefd, "delete-me",
            &expected) == 0) {
        fprintf(stderr, "FAIL: quarantine unlink accepted a stale identity\n");
        goto out;
    }
    /*
     * A stale snapshot must not unlink a new inode installed at the same
     * quarantine name.
     */
    if (renameat(quarantinefd, "delete-me", quarantinefd,
            "saved-delete-original") != 0)
        goto out;
    filefd = openat(quarantinefd, "delete-me",
                    O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (filefd < 0 || write(filefd, payload, sizeof(payload)) !=
            (ssize_t)sizeof(payload))
        goto out;
    close(filefd);
    filefd = -1;
    if (airbotz_cleanup_quarantine_unlink_at(quarantinefd, "delete-me",
            &moved_again) == 0) {
        fprintf(stderr, "FAIL: unlink accepted a replaced quarantine inode\n");
        goto out;
    }
    if (fstatat(quarantinefd, "delete-me", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(changed.st_mode) ||
        airbotz_cleanup_identity_matches_after_rename(&changed, &moved_again)) {
        fprintf(stderr, "FAIL: rejected unlink altered replacement inode\n");
        goto out;
    }
    if (unlinkat(quarantinefd, "delete-me", 0) != 0 ||
        renameat(quarantinefd, "saved-delete-original", quarantinefd,
                 "delete-me") != 0)
        goto out;

    if (airbotz_cleanup_quarantine_unlink_at(quarantinefd, "delete-me",
            &moved_again) != 0) {
        fprintf(stderr, "FAIL: verified quarantine file was not safely unlinked\n");
        goto out;
    }
    if (fstatat(quarantinefd, "delete-me", &changed,
                AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        fprintf(stderr, "FAIL: verified quarantine unlink left the entry\n");
        goto out;
    }
    if (symlinkat("../source/candidate", quarantinefd, "symlink-entry") != 0)
        goto out;
    if (airbotz_cleanup_quarantine_unlink_at(quarantinefd, "symlink-entry",
            &moved_again) == 0) {
        fprintf(stderr, "FAIL: quarantine unlink followed a symbolic link\n");
        goto out;
    }
    if (fstatat(quarantinefd, "symlink-entry", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISLNK(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected quarantine symlink was altered\n");
        goto out;
    }
    if (mkfifoat(quarantinefd, "unlink-fifo", 0600) != 0)
        goto out;
    if (airbotz_cleanup_quarantine_unlink_at(quarantinefd, "unlink-fifo",
            &moved_again) == 0) {
        fprintf(stderr, "FAIL: quarantine unlink accepted a FIFO\n");
        goto out;
    }
    if (fstatat(quarantinefd, "unlink-fifo", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISFIFO(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected unlink FIFO was altered\n");
        goto out;
    }
    if (mkdirat(quarantinefd, "directory-entry", 0700) != 0)
        goto out;
    if (airbotz_cleanup_quarantine_unlink_at(quarantinefd, "directory-entry",
            &moved_again) == 0) {
        fprintf(stderr, "FAIL: quarantine unlink accepted a directory\n");
        goto out;
    }
    if (fstatat(quarantinefd, "directory-entry", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected quarantine directory was altered\n");
        goto out;
    }

    if (symlinkat("../source/candidate", quarantinefd,
            "restore-symlink") != 0)
        goto out;
    if (airbotz_cleanup_quarantine_restore_at(quarantinefd,
            "restore-symlink", sourcefd, "restored-link", &moved_again,
            NULL) == 0) {
        fprintf(stderr, "FAIL: quarantine restore followed a symlink\n");
        goto out;
    }
    if (fstatat(quarantinefd, "restore-symlink", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISLNK(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected restore symlink was altered\n");
        goto out;
    }
    if (fstatat(sourcefd, "restored-link", &changed,
                AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        fprintf(stderr, "FAIL: restore symlink created a source entry\n");
        goto out;
    }

    if (mkfifoat(quarantinefd, "restore-fifo", 0600) != 0)
        goto out;
    if (airbotz_cleanup_quarantine_restore_at(quarantinefd,
            "restore-fifo", sourcefd, "restored-fifo", &moved_again,
            NULL) == 0) {
        fprintf(stderr, "FAIL: quarantine restore accepted a FIFO\n");
        goto out;
    }
    if (fstatat(quarantinefd, "restore-fifo", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISFIFO(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected restore FIFO was altered\n");
        goto out;
    }
    if (fstatat(sourcefd, "restored-fifo", &changed,
                AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        fprintf(stderr, "FAIL: restore FIFO created a source entry\n");
        goto out;
    }

    if (mkdirat(quarantinefd, "restore-directory", 0700) != 0)
        goto out;
    if (airbotz_cleanup_quarantine_restore_at(quarantinefd,
            "restore-directory", sourcefd, "restored-directory",
            &moved_again, NULL) == 0) {
        fprintf(stderr, "FAIL: quarantine restore accepted a directory\n");
        goto out;
    }
    if (fstatat(quarantinefd, "restore-directory", &changed,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected restore directory was altered\n");
        goto out;
    }
    if (fstatat(sourcefd, "restored-directory", &changed,
                AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        fprintf(stderr, "FAIL: restore directory created a source entry\n");
        goto out;
    }
    rc = 0;
out:
    if (filefd >= 0) close(filefd);
    if (sourcefd >= 0) {
        (void)unlinkat(sourcefd, "candidate", 0);
        (void)unlinkat(sourcefd, "source-link", 0);
        (void)unlinkat(sourcefd, "source-fifo", 0);
        (void)unlinkat(sourcefd, "source-directory", AT_REMOVEDIR);
        (void)unlinkat(sourcefd, "restore-symlink-target", 0);
        (void)unlinkat(sourcefd, "restore-directory-target", AT_REMOVEDIR);
        close(sourcefd);
    }
    if (quarantinefd >= 0) {
        (void)unlinkat(quarantinefd, "verified", 0);
        (void)unlinkat(quarantinefd, "fifo-copy", 0);
        (void)unlinkat(quarantinefd, "saved-original", 0);
        (void)unlinkat(quarantinefd, "delete-me", 0);
        (void)unlinkat(quarantinefd, "saved-delete-original", 0);
        (void)unlinkat(quarantinefd, "symlink-entry", 0);
        (void)unlinkat(quarantinefd, "restore-fifo", 0);
        (void)unlinkat(quarantinefd, "unlink-fifo", 0);
        (void)unlinkat(quarantinefd, "directory-entry", AT_REMOVEDIR);
        (void)unlinkat(quarantinefd, "restore-symlink", 0);
        (void)unlinkat(quarantinefd, "restore-directory", AT_REMOVEDIR);
        (void)unlinkat(quarantinefd, "collision", 0);
        close(quarantinefd);
    }
    (void)rmdir(source_path);
    (void)rmdir(quarantine_path);
    (void)rmdir(directory);
    return rc;
}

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


static int
test_empty_directory_unlink(void)
{
    char root[] = "/tmp/airbotz-empty-dir.XXXXXX";
    int parentfd = -1, childfd = -1, rc = -1;
    struct stat expected, changed;

    if (!mkdtemp(root))
        return -1;
    parentfd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (parentfd < 0)
        goto out;

    if (mkdirat(parentfd, "empty", 0700) != 0 ||
        fstatat(parentfd, "empty", &expected, AT_SYMLINK_NOFOLLOW) != 0)
        goto out;
    if (airbotz_cleanup_unlink_empty_directory_at(parentfd, "empty",
            &expected) != 0) {
        fprintf(stderr, "FAIL: verified empty directory was not removed (errno=%d: %s)\n",
                errno, strerror(errno));
        goto out;
    }
    if (fstatat(parentfd, "empty", &changed, AT_SYMLINK_NOFOLLOW) == 0 ||
        errno != ENOENT) {
        fprintf(stderr, "FAIL: empty directory remained after removal\n");
        goto out;
    }

    if (mkdirat(parentfd, "nonempty", 0700) != 0 ||
        fstatat(parentfd, "nonempty", &expected, AT_SYMLINK_NOFOLLOW) != 0)
        goto out;
    childfd = openat(parentfd, "nonempty/child",
                     O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (childfd < 0)
        goto out;
    close(childfd);
    childfd = -1;
    if (fstatat(parentfd, "nonempty", &expected, AT_SYMLINK_NOFOLLOW) != 0)
        goto out;
    if (airbotz_cleanup_unlink_empty_directory_at(parentfd, "nonempty",
            &expected) == 0) {
        fprintf(stderr, "FAIL: non-empty directory was removed\n");
        goto out;
    }
    if (fstatat(parentfd, "nonempty", &changed, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISDIR(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected non-empty directory was altered\n");
        goto out;
    }
    if (unlinkat(parentfd, "nonempty/child", 0) != 0 ||
        unlinkat(parentfd, "nonempty", AT_REMOVEDIR) != 0)
        goto out;

    if (mkdirat(parentfd, "stale", 0700) != 0 ||
        fstatat(parentfd, "stale", &expected, AT_SYMLINK_NOFOLLOW) != 0 ||
        renameat(parentfd, "stale", parentfd, "stale-original") != 0 ||
        mkdirat(parentfd, "stale", 0700) != 0)
        goto out;
    if (airbotz_cleanup_unlink_empty_directory_at(parentfd, "stale",
            &expected) == 0) {
        fprintf(stderr, "FAIL: replaced directory identity was accepted\n");
        goto out;
    }
    if (fstatat(parentfd, "stale", &changed, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISDIR(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected replacement directory was altered\n");
        goto out;
    }
    if (unlinkat(parentfd, "stale", AT_REMOVEDIR) != 0)
        goto out;

    if (symlinkat("missing", parentfd, "link") != 0)
        goto out;
    if (airbotz_cleanup_unlink_empty_directory_at(parentfd, "link",
            &expected) == 0) {
        fprintf(stderr, "FAIL: directory removal followed a symlink\n");
        goto out;
    }
    if (fstatat(parentfd, "link", &changed, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISLNK(changed.st_mode)) {
        fprintf(stderr, "FAIL: rejected directory symlink was altered\n");
        goto out;
    }
    rc = 0;
out:
    if (childfd >= 0) close(childfd);
    if (parentfd >= 0) {
        (void)unlinkat(parentfd, "nonempty/child", 0);
        (void)unlinkat(parentfd, "nonempty", AT_REMOVEDIR);
        (void)unlinkat(parentfd, "stale", AT_REMOVEDIR);
        (void)unlinkat(parentfd, "stale-original", AT_REMOVEDIR);
        (void)unlinkat(parentfd, "empty", AT_REMOVEDIR);
        (void)unlinkat(parentfd, "link", 0);
        close(parentfd);
    }
    (void)rmdir(root);
    return rc;
}

int
main(void)
{
    struct stat original, changed;

    if (test_empty_directory_unlink() != 0)
        return 1;

    memset(&original, 0, sizeof(original));
    original.st_dev = 1;
    original.st_ino = 2;
    original.st_size = 4096;
    original.st_uid = 1000;
    original.st_mtim.tv_sec = 1700000000;
    original.st_mtim.tv_nsec = 123;
    original.st_ctim.tv_sec = 1700000001;
    original.st_ctim.tv_nsec = 456;

    if (!airbotz_cleanup_request_uid_matches(1001, 1001) ||
        airbotz_cleanup_request_uid_matches(0, 1001) ||
        airbotz_cleanup_request_uid_matches(1000, 1001) ||
        airbotz_cleanup_request_uid_matches(1001, 0)) {
        fprintf(stderr, "FAIL: cleanup request UID authorization mismatch\n");
        return 1;
    }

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


    if (stat(".", &original) != 0 || !S_ISDIR(original.st_mode)) {
        fprintf(stderr, "FAIL: could not obtain directory identity fixture\n");
        return 1;
    }
    changed = original;
    if (!airbotz_cleanup_directory_identity_matches_after_move(&changed,
            &original)) {
        fprintf(stderr, "FAIL: identical quarantined directory identity was rejected\n");
        return 1;
    }
    changed.st_ino++;
    if (airbotz_cleanup_directory_identity_matches_after_move(&changed,
            &original)) {
        fprintf(stderr, "FAIL: replaced quarantined directory identity was accepted\n");
        return 1;
    }
    if (stat("Makefile", &changed) != 0 || S_ISDIR(changed.st_mode)) {
        fprintf(stderr, "FAIL: could not obtain regular-file identity fixture\n");
        return 1;
    }
    if (airbotz_cleanup_directory_identity_matches_after_move(&changed,
            &original)) {
        fprintf(stderr, "FAIL: non-directory quarantine object was accepted\n");
        return 1;
    }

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
        fprintf(stderr, "FAIL: approved-root path boundary validation failed\n");
        return 1;
    }

    if (airbotz_cleanup_fstat_output_state("") != -1 ||
        airbotz_cleanup_fstat_output_state("permission denied\n") != -1 ||
        airbotz_cleanup_fstat_output_state("USER CMD PID\n") != -1) {
        fprintf(stderr, "FAIL: ambiguous fstat output was not rejected\n");
        return 1;
    }

    if (test_quarantine_move() != 0) {
        fprintf(stderr, "FAIL: isolated quarantine move tests failed\n");
        return 1;
    }

    puts("PASS: cleanup identity, approved-root boundaries, fstat classification and isolated quarantine move, restore and unlink checks reject unsafe file types without blocking");
    return 0;
}
