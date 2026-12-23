#ifndef AIRBOTZ_CLEANUP_QUARANTINE_H
#define AIRBOTZ_CLEANUP_QUARANTINE_H

#include "cleanup_identity.h"

#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * funlinkat(2) is a FreeBSD extension hidden when the project requests
 * the POSIX.1-2008 namespace. Keep its public libc prototype explicit.
 */
extern int funlinkat(int, const char *, int, int);

/* A rename may update ctime; verify the stable identity fields afterwards. */
static inline int
airbotz_cleanup_identity_matches_after_rename(const struct stat *current,
    const struct stat *expected)
{
    return current && expected &&
        current->st_dev == expected->st_dev &&
        current->st_ino == expected->st_ino &&
        current->st_size == expected->st_size &&
        current->st_uid == expected->st_uid &&
        current->st_mtim.tv_sec == expected->st_mtim.tv_sec &&
        current->st_mtim.tv_nsec == expected->st_mtim.tv_nsec;
}

/*
 * Move one regular file between already-open directory descriptors.
 * Return 0 when moved and verified, -1 when not moved/restored, and 1
 * when verification failed and the file could not safely be restored.
 */
static inline int
airbotz_cleanup_quarantine_move_at(int sourcefd, const char *source_name,
    int quarantinefd, const char *quarantine_name,
    const struct stat *expected, struct stat *moved_stat)
{
    struct stat current;
    int source_file = -1, rc = -1;

    if (sourcefd < 0 || quarantinefd < 0 || !source_name ||
        !*source_name || !quarantine_name || !*quarantine_name ||
        !expected || source_name[0] == '/' || quarantine_name[0] == '/' ||
        strchr(source_name, '/') || strchr(quarantine_name, '/') ||
        strcmp(source_name, ".") == 0 || strcmp(source_name, "..") == 0 ||
        strcmp(quarantine_name, ".") == 0 ||
        strcmp(quarantine_name, "..") == 0)
        return -1;

    source_file = openat(sourcefd, source_name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (source_file < 0 || fstat(source_file, &current) != 0 ||
        !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches(&current, expected))
        goto out;

    /*
     * linkat creates the quarantine name atomically and fails with EEXIST.
     * funlinkat removes a name only while it still refers to source_file.
     */
    if (linkat(sourcefd, source_name, quarantinefd, quarantine_name, 0) != 0)
        goto out;
    if (fstatat(quarantinefd, quarantine_name, &current,
                AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected)) {
        if (funlinkat(quarantinefd, quarantine_name, source_file, 0) != 0)
            rc = 1;
        goto out;
    }

    if (funlinkat(sourcefd, source_name, source_file, 0) != 0) {
        if (funlinkat(quarantinefd, quarantine_name, source_file, 0) != 0)
            rc = 1;
        goto out;
    }

    if (fstatat(quarantinefd, quarantine_name, &current,
                AT_SYMLINK_NOFOLLOW) != 0 ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected)) {
        rc = 1;
        goto out;
    }
    if (moved_stat)
        *moved_stat = current;
    rc = 0;
out:
    if (source_file >= 0)
        close(source_file);
    return rc;
}


/*
 * Restore a quarantined file only when its identity still matches the
 * post-rename snapshot and the original name is absent.
 */
static inline int
airbotz_cleanup_quarantine_restore_at(int quarantinefd,
    const char *quarantine_name, int sourcefd, const char *source_name,
    const struct stat *expected, struct stat *restored_stat)
{
    struct stat current;
    int quarantine_file = -1, rc = -1;

    if (quarantinefd < 0 || sourcefd < 0 || !quarantine_name ||
        !*quarantine_name || !source_name || !*source_name || !expected ||
        quarantine_name[0] == '/' || source_name[0] == '/' ||
        strchr(quarantine_name, '/') || strchr(source_name, '/') ||
        strcmp(quarantine_name, ".") == 0 ||
        strcmp(quarantine_name, "..") == 0 ||
        strcmp(source_name, ".") == 0 || strcmp(source_name, "..") == 0)
        return -1;

    quarantine_file = openat(quarantinefd, quarantine_name,
        O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (quarantine_file < 0 || fstat(quarantine_file, &current) != 0 ||
        !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected))
        goto out;

    /* linkat refuses to replace an existing source name. */
    if (linkat(quarantinefd, quarantine_name, sourcefd, source_name, 0) != 0)
        goto out;
    if (fstatat(sourcefd, source_name, &current, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected)) {
        if (funlinkat(sourcefd, source_name, quarantine_file, 0) != 0)
            rc = 1;
        goto out;
    }

    if (funlinkat(quarantinefd, quarantine_name, quarantine_file, 0) != 0) {
        if (funlinkat(sourcefd, source_name, quarantine_file, 0) != 0)
            rc = 1;
        goto out;
    }

    if (fstatat(sourcefd, source_name, &current, AT_SYMLINK_NOFOLLOW) != 0 ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected)) {
        rc = 1;
        goto out;
    }
    if (restored_stat)
        *restored_stat = current;
    rc = 0;
out:
    if (quarantine_file >= 0)
        close(quarantine_file);
    return rc;
}


/*
 * Unlink only the regular file represented by the expected snapshot.
 * Opening it with O_PATH and using funlinkat prevents deleting a replacement
 * installed at the same quarantine name after validation.
 */
static inline int
airbotz_cleanup_quarantine_unlink_at(int quarantinefd,
    const char *quarantine_name, const struct stat *expected)
{
    struct stat current, after;
    int filefd = -1, rc = -1;

    if (quarantinefd < 0 || !quarantine_name || !*quarantine_name ||
        !expected || quarantine_name[0] == '/' ||
        strchr(quarantine_name, '/') || strcmp(quarantine_name, ".") == 0 ||
        strcmp(quarantine_name, "..") == 0)
        return -1;

    filefd = openat(quarantinefd, quarantine_name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (filefd < 0 || fstat(filefd, &current) != 0 ||
        !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected))
        goto out;

    if (funlinkat(quarantinefd, quarantine_name, filefd, 0) != 0)
        goto out;
    if (fstatat(quarantinefd, quarantine_name, &after,
                AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        rc = 1;
        goto out;
    }
    rc = 0;
out:
    if (filefd >= 0)
        close(filefd);
    return rc;
}


/*
 * Remove an empty directory only if its name still refers to the opened
 * directory. funlinkat(..., AT_REMOVEDIR) provides the identity check and
 * avoids a check-then-rmdir race or a rename-based quarantine restore.
 */
static inline int
airbotz_cleanup_unlink_empty_directory_at(int parentfd, const char *name,
    const struct stat *expected)
{
    struct stat current, after;
    DIR *entries = NULL;
    struct dirent *entry;
    int pathfd = -1, readfd = -1, scanfd = -1;
    int empty = 1, read_error = 0, rc = -1;

    if (parentfd < 0 || !name || !*name || !expected || name[0] == '/' ||
        strchr(name, '/') || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return -1;

    pathfd = openat(parentfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (pathfd < 0 || fstat(pathfd, &current) != 0 ||
        !S_ISDIR(current.st_mode) ||
        !airbotz_cleanup_identity_matches(&current, expected))
        goto out;

    readfd = openat(pathfd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (readfd < 0 || (scanfd = dup(readfd)) < 0 ||
        (entries = fdopendir(scanfd)) == NULL)
        goto out;
    scanfd = -1;
    errno = 0;
    while ((entry = readdir(entries)) != NULL) {
        if (strcmp(entry->d_name, ".") != 0 &&
            strcmp(entry->d_name, "..") != 0) {
            empty = 0;
            break;
        }
    }
    if (entry == NULL && errno != 0)
        read_error = errno;
    closedir(entries);
    entries = NULL;
    if (read_error != 0 || !empty)
        goto out;

    if (funlinkat(parentfd, name, readfd, AT_REMOVEDIR) != 0)
        goto out;
    if (fstatat(parentfd, name, &after, AT_SYMLINK_NOFOLLOW) == 0 ||
        errno != ENOENT) {
        rc = 1;
        goto out;
    }
    rc = 0;
out:
    if (entries)
        closedir(entries);
    if (scanfd >= 0)
        close(scanfd);
    if (readfd >= 0)
        close(readfd);
    if (pathfd >= 0)
        close(pathfd);
    return rc;
}

#endif
