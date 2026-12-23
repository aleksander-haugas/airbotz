#ifndef AIRBOTZ_CLEANUP_QUARANTINE_H
#define AIRBOTZ_CLEANUP_QUARANTINE_H

#include "cleanup_identity.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * FreeBSD renameat2 with AT_RENAME_NOREPLACE makes destination absence
 * atomic. Never fall back to renameat: it may replace an existing entry.
 */
static inline int
airbotz_cleanup_rename_noreplace_at(int fromfd, const char *from,
    int tofd, const char *to)
{
    return renameat2(fromfd, from, tofd, to, AT_RENAME_NOREPLACE);
}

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
    struct stat current, destination;

    if (sourcefd < 0 || quarantinefd < 0 || !source_name ||
        !*source_name || !quarantine_name || !*quarantine_name ||
        !expected || source_name[0] == '/' || quarantine_name[0] == '/' ||
        strchr(source_name, '/') || strchr(quarantine_name, '/') ||
        strcmp(source_name, ".") == 0 || strcmp(source_name, "..") == 0 ||
        strcmp(quarantine_name, ".") == 0 ||
        strcmp(quarantine_name, "..") == 0)
        return -1;

    if (fstatat(sourcefd, source_name, &current, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches(&current, expected))
        return -1;

    if (fstatat(quarantinefd, quarantine_name, &destination,
                AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT)
        return -1;

    if (airbotz_cleanup_rename_noreplace_at(sourcefd, source_name, quarantinefd, quarantine_name) != 0)
        return -1;

    if (fstatat(quarantinefd, quarantine_name, &current,
                AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected)) {
        if (fstatat(sourcefd, source_name, &destination,
                    AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT &&
            airbotz_cleanup_rename_noreplace_at(quarantinefd, quarantine_name,
                     sourcefd, source_name) == 0)
            return -1;
        return 1;
    }

    if (moved_stat)
        *moved_stat = current;
    return 0;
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
    struct stat current, destination;

    if (quarantinefd < 0 || sourcefd < 0 || !quarantine_name ||
        !*quarantine_name || !source_name || !*source_name || !expected ||
        quarantine_name[0] == '/' || source_name[0] == '/' ||
        strchr(quarantine_name, '/') || strchr(source_name, '/') ||
        strcmp(quarantine_name, ".") == 0 ||
        strcmp(quarantine_name, "..") == 0 ||
        strcmp(source_name, ".") == 0 || strcmp(source_name, "..") == 0)
        return -1;

    if (fstatat(quarantinefd, quarantine_name, &current,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected))
        return -1;
    if (fstatat(sourcefd, source_name, &destination,
                AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT)
        return -1;
    if (airbotz_cleanup_rename_noreplace_at(quarantinefd, quarantine_name, sourcefd, source_name) != 0)
        return -1;

    if (fstatat(sourcefd, source_name, &current, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches_after_rename(&current, expected)) {
        if (fstatat(quarantinefd, quarantine_name, &destination,
                    AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT)
            (void)airbotz_cleanup_rename_noreplace_at(sourcefd, source_name,
                           quarantinefd, quarantine_name);
        return -1;
    }
    if (restored_stat)
        *restored_stat = current;
    return 0;
}

#endif
