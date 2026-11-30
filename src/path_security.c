#include "path_security.h"

#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <string.h>

#ifndef S_ISVTX
#ifdef S_ISTXT
#define S_ISVTX S_ISTXT
#else
#define S_ISVTX 01000
#endif
#endif

/* Validate every directory leading to a file path without following symlinks.
 * Root-owned sticky ancestors (notably /tmp) are permitted; all other
 * ancestors must be owned by root or the effective UID and not writable by
 * group/other. The final file is validated by its caller after open(). */
int
path_parent_is_trusted(const char *path)
{
    const char *p;
    int current;
    struct stat st;

    if (!path || path[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    current = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (current < 0)
        return -1;
    p = path + 1;

    for (;;) {
        char component[NAME_MAX + 1];
        const char *start, *remaining;
        size_t length;
        int next;

        while (*p == '/')
            p++;
        if (*p == '\0') {
            close(current);
            errno = EINVAL;
            return -1;
        }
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
        remaining = p;
        while (*remaining == '/')
            remaining++;
        if (*remaining == '\0') {
            close(current);
            return 0; /* Final file component is checked by its caller. */
        }

        next = openat(current, component,
                      O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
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
        p = remaining;
    }
}
