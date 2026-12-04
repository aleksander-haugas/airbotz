#include "path_security.h"

#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#ifndef S_ISVTX
#ifdef S_ISTXT
#define S_ISVTX S_ISTXT
#else
#define S_ISVTX 01000
#endif
#endif

/* Walk and validate parents while retaining each directory descriptor.
 * Root-owned sticky ancestors (notably /tmp) are permitted. */
static int
open_trusted_parent(char *path, char basename[NAME_MAX + 1])
{
    char *slash, *p;
    size_t basename_length;
    int current;
    struct stat root_st;

    if (!path || path[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    slash = strrchr(path, '/');
    if (!slash || slash[1] == '\0' ||
        (strcmp(slash + 1, ".") == 0) ||
        (strcmp(slash + 1, "..") == 0)) {
        errno = EINVAL;
        return -1;
    }
    basename_length = strlen(slash + 1);
    if (basename_length == 0 || basename_length > NAME_MAX) {
        errno = EINVAL;
        return -1;
    }
    memcpy(basename, slash + 1, basename_length + 1);
    if (slash == path)
        slash[1] = '\0';
    else
        *slash = '\0';

    current = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (current < 0)
        return -1;
    if (fstat(current, &root_st) != 0) {
        int saved = errno;
        close(current);
        errno = saved;
        return -1;
    }
    if (!S_ISDIR(root_st.st_mode) || root_st.st_uid != 0 ||
        (root_st.st_mode & 0022) != 0) {
        close(current);
        errno = EPERM;
        return -1;
    }

    p = path + 1;
    while (*p) {
        char component[NAME_MAX + 1];
        char *start;
        size_t length;
        int next;
        struct stat st;

        while (*p == '/')
            p++;
        if (*p == '\0')
            break;
        start = p;
        while (*p && *p != '/')
            p++;
        length = (size_t)(p - start);
        if (length == 0 || length > NAME_MAX ||
            (length == 1 && start[0] == '.') ||
            (length == 2 && start[0] == '.' && start[1] == '.')) {
            close(current);
            errno = EINVAL;
            return -1;
        }
        memcpy(component, start, length);
        component[length] = '\0';
        next = openat(current, component,
                      O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            int saved = errno;
            close(current);
            errno = saved;
            return -1;
        }
        if (fstat(next, &st) != 0) {
            int saved = errno;
            close(next);
            close(current);
            errno = saved;
            return -1;
        }
        if (!S_ISDIR(st.st_mode) ||
            (st.st_uid != 0 && st.st_uid != geteuid()) ||
            ((st.st_mode & 0022) != 0 &&
             !(st.st_uid == 0 && (st.st_mode & S_ISVTX) != 0))) {
            close(next);
            close(current);
            errno = EPERM;
            return -1;
        }
        close(current);
        current = next;
        if (*p == '/')
            p++;
    }
    return current;
}

int
path_open_file(const char *path, int flags, mode_t mode)
{
    char *copy;
    char basename[NAME_MAX + 1];
    int parent_fd, fd, saved;

    if (!path) {
        errno = EINVAL;
        return -1;
    }
    copy = strdup(path);
    if (!copy)
        return -1;
    parent_fd = open_trusted_parent(copy, basename);
    if (parent_fd < 0) {
        free(copy);
        return -1;
    }
    fd = openat(parent_fd, basename,
                flags | O_NOFOLLOW | O_CLOEXEC, mode);
    saved = errno;
    close(parent_fd);
    free(copy);
    errno = saved;
    return fd;
}

int
path_parent_is_trusted(const char *path)
{
    char *copy;
    char basename[NAME_MAX + 1];
    int parent_fd, saved;

    if (!path) {
        errno = EINVAL;
        return -1;
    }
    copy = strdup(path);
    if (!copy)
        return -1;
    parent_fd = open_trusted_parent(copy, basename);
    saved = errno;
    if (parent_fd >= 0)
        close(parent_fd);
    free(copy);
    errno = saved;
    return parent_fd < 0 ? -1 : 0;
}

int
path_lstat(const char *path, struct stat *st)
{
    char *copy;
    char basename[NAME_MAX + 1];
    int parent_fd, rc, saved;

    if (!path || !st) {
        errno = EINVAL;
        return -1;
    }
    copy = strdup(path);
    if (!copy)
        return -1;
    parent_fd = open_trusted_parent(copy, basename);
    if (parent_fd < 0) {
        saved = errno;
        free(copy);
        errno = saved;
        return -1;
    }
    rc = fstatat(parent_fd, basename, st, AT_SYMLINK_NOFOLLOW);
    saved = errno;
    close(parent_fd);
    free(copy);
    errno = saved;
    return rc;
}
