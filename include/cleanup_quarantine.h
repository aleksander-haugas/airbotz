#ifndef AIRBOTZ_CLEANUP_QUARANTINE_H
#define AIRBOTZ_CLEANUP_QUARANTINE_H

#include "cleanup_identity.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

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

    if (renameat(sourcefd, source_name, quarantinefd, quarantine_name) != 0)
        return -1;

    if (fstatat(quarantinefd, quarantine_name, &current,
                AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(current.st_mode) ||
        !airbotz_cleanup_identity_matches(&current, expected)) {
        if (fstatat(sourcefd, source_name, &destination,
                    AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT &&
            renameat(quarantinefd, quarantine_name,
                     sourcefd, source_name) == 0)
            return -1;
        return 1;
    }

    if (moved_stat)
        *moved_stat = current;
    return 0;
}

#endif
