#ifndef AIRBOTZ_CLEANUP_QUARANTINE_H
#define AIRBOTZ_CLEANUP_QUARANTINE_H

#include "cleanup_identity.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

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
    int source_file = -1, quarantine_file = -1, rc = -1;

    if (sourcefd < 0 || quarantinefd < 0 || !source_name ||
        !*source_name || !quarantine_name || !*quarantine_name ||
        !expected || source_name[0] == '/' || quarantine_name[0] == '/' ||
        strchr(source_name, '/') || strchr(quarantine_name, '/') ||
        strcmp(source_name, ".") == 0 || strcmp(source_name, "..") == 0 ||
        strcmp(quarantine_name, ".") == 0 ||
        strcmp(quarantine_name, "..") == 0)
        return -1;

    source_file = openat(sourcefd, source_name, O_RDONLY | O_NOFOLLOW);
    if (source_file < 0 || fstat(source_file, &current) != 0 ||
        !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches(&current, expected))
        goto out;

    /*
     * linkat creates the quarantine name atomically and fails with EEXIST;
     * funlinkat later removes the source only if it still names source_file.
     */
    if (linkat(sourcefd, source_name, quarantinefd, quarantine_name, 0) != 0)
        goto out;
    quarantine_file = openat(quarantinefd, quarantine_name,
        O_RDONLY | O_NOFOLLOW);
    if (quarantine_file < 0 || fstat(quarantine_file, &current) != 0 ||
        !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected)) {
        if (quarantine_file >= 0)
            (void)funlinkat(quarantinefd, quarantine_name, quarantine_file, 0);
        else
            (void)unlinkat(quarantinefd, quarantine_name, 0);
        goto out;
    }

    if (funlinkat(sourcefd, source_name, source_file, 0) != 0) {
        if (funlinkat(quarantinefd, quarantine_name, quarantine_file, 0) != 0)
            rc = 1;
        goto out;
    }

    if (fstat(quarantine_file, &current) != 0 ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected)) {
        rc = 1;
        goto out;
    }
    if (moved_stat)
        *moved_stat = current;
    rc = 0;
out:
    if (quarantine_file >= 0)
        close(quarantine_file);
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
    int quarantine_file = -1, source_file = -1, rc = -1;

    if (quarantinefd < 0 || sourcefd < 0 || !quarantine_name ||
        !*quarantine_name || !source_name || !*source_name || !expected ||
        quarantine_name[0] == '/' || source_name[0] == '/' ||
        strchr(quarantine_name, '/') || strchr(source_name, '/') ||
        strcmp(quarantine_name, ".") == 0 ||
        strcmp(quarantine_name, "..") == 0 ||
        strcmp(source_name, ".") == 0 || strcmp(source_name, "..") == 0)
        return -1;

    quarantine_file = openat(quarantinefd, quarantine_name,
        O_RDONLY | O_NOFOLLOW);
    if (quarantine_file < 0 || fstat(quarantine_file, &current) != 0 ||
        !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected))
        goto out;

    /* linkat refuses to replace an existing source name. */
    if (linkat(quarantinefd, quarantine_name, sourcefd, source_name, 0) != 0)
        goto out;
    source_file = openat(sourcefd, source_name, O_RDONLY | O_NOFOLLOW);
    if (source_file < 0 || fstat(source_file, &current) != 0 ||
        !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected)) {
        if (source_file >= 0)
            (void)funlinkat(sourcefd, source_name, source_file, 0);
        else
            (void)unlinkat(sourcefd, source_name, 0);
        goto out;
    }

    if (funlinkat(quarantinefd, quarantine_name, quarantine_file, 0) != 0) {
        if (funlinkat(sourcefd, source_name, source_file, 0) != 0)
            rc = 1;
        goto out;
    }

    if (fstat(source_file, &current) != 0 ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected)) {
        rc = 1;
        goto out;
    }
    if (restored_stat)
        *restored_stat = current;
    rc = 0;
out:
    if (source_file >= 0)
        close(source_file);
    if (quarantine_file >= 0)
        close(quarantine_file);
    return rc;
}

#endif
