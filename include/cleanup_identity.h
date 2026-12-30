#ifndef AIRBOTZ_CLEANUP_IDENTITY_H
#define AIRBOTZ_CLEANUP_IDENTITY_H

#include <sys/stat.h>
#include <string.h>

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


/*
 * Directory identity after quarantine rename. ctime is intentionally omitted:
 * rename may update it, while dev/inode/size/owner/mtime bind the moved object.
 */
static inline int
airbotz_cleanup_directory_identity_matches_after_move(
    const struct stat *current, const struct stat *expected)
{
    return current && expected && S_ISDIR(current->st_mode) &&
        current->st_dev == expected->st_dev &&
        current->st_ino == expected->st_ino &&
        current->st_size == expected->st_size &&
        current->st_uid == expected->st_uid &&
        current->st_mtim.tv_sec == expected->st_mtim.tv_sec &&
        current->st_mtim.tv_nsec == expected->st_mtim.tv_nsec;
}

/*
 * A cleanup request may only act on behalf of the configured dashboard UID.
 * The caller still verifies peer credentials at the IPC boundary.
 */
static inline int
airbotz_cleanup_request_uid_matches(unsigned long long requested_uid,
                                    unsigned configured_uid)
{
    return requested_uid == (unsigned long long)configured_uid;
}

/* Accept only strict descendants of an approved canonical directory. */
static inline int
airbotz_cleanup_path_beneath_root(const char *path, const char *root)
{
    size_t root_len;

    if (!path || !root || path[0] != '/' || root[0] != '/')
        return 0;
    root_len = strlen(root);
    if (root_len == 0 || strlen(path) <= root_len || path[root_len] != '/')
        return 0;
    return strncmp(path, root, root_len) == 0;
}


/*
 * Classify fstat(8) output conservatively:
 *  1 = at least one open-file row (busy), 0 = header only (free),
 * -1 = empty or unrecognized output (fail closed).
 */
static inline int
airbotz_cleanup_fstat_output_state(const char *output)
{
    static const char *const columns[] = {
        "USER", "CMD", "PID", "FD", "MOUNT", "INUM", "MODE"
    };
    size_t i;
    int lines = 0;

    if (!output || !*output || strncmp(output, "USER", 4) != 0)
        return -1;
    for (i = 0; i < sizeof(columns) / sizeof(columns[0]); i++)
        if (!strstr(output, columns[i]))
            return -1;
    for (i = 0; output[i]; i++)
        if (output[i] == '\n')
            lines++;
    if (output[i - 1] != '\n')
        lines++;
    if (lines == 1)
        return 0;
    if (lines > 1)
        return 1;
    return -1;
}

#endif
