#ifndef AIRBOTZ_CLEANUP_IDENTITY_H
#define AIRBOTZ_CLEANUP_IDENTITY_H

#include <sys/stat.h>

/*
 * Match the complete file identity captured during cleanup analysis.
 * ctime is included because content/metadata changes can leave size and
 * mtime unchanged on filesystems with coarse timestamp resolution.
 */
static inline int
airbotz_cleanup_identity_matches(const struct stat *current,
                                 const struct stat *expected)
{
    return current && expected &&
        current->st_dev == expected->st_dev &&
        current->st_ino == expected->st_ino &&
        current->st_size == expected->st_size &&
        current->st_uid == expected->st_uid &&
        current->st_mtim.tv_sec == expected->st_mtim.tv_sec &&
        current->st_mtim.tv_nsec == expected->st_mtim.tv_nsec &&
        current->st_ctim.tv_sec == expected->st_ctim.tv_sec &&
        current->st_ctim.tv_nsec == expected->st_ctim.tv_nsec;
}

#endif
