#include "notify_publisher.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <time.h>
#include <limits.h>
#include <stdint.h>

#ifndef O_NOFOLLOW
#error "AirBotz notification publisher requires O_NOFOLLOW support"
#endif

#define NOTIFY_RECORD_MAX 512
#define NOTIFY_DEDUPE_SLOTS 128
#define NOTIFY_DEDUPE_SECONDS 30

struct notify_dedupe_entry {
    char record[NOTIFY_RECORD_MAX + 1];
    struct timespec sent_at;
    int used;
};

static struct notify_dedupe_entry dedupe[NOTIFY_DEDUPE_SLOTS];
static unsigned dedupe_next;

static int
valid_token(const char *value)
{
    const unsigned char *p = (const unsigned char *)value;

    if (!*p)
        return 0;
    for (; *p; p++) {
        if (!((*p >= 'A' && *p <= 'Z') ||
              (*p >= 'a' && *p <= 'z') ||
              (*p >= '0' && *p <= '9') ||
              *p == '_' || *p == '.' || *p == '-'))
            return 0;
    }
    return 1;
}

static int
valid_address(const char *value)
{
    const unsigned char *p = (const unsigned char *)value;

    if (strcmp(value, "unknown") == 0)
        return 1;
    if (!*p)
        return 0;
    for (; *p; p++) {
        if (!((*p >= '0' && *p <= '9') ||
              (*p >= 'a' && *p <= 'f') ||
              (*p >= 'A' && *p <= 'F') ||
              *p == ':' || *p == '.'))
            return 0;
    }
    return 1;
}

static int
valid_record(const char *record, size_t *length)
{
    char copy[NOTIFY_RECORD_MAX + 1];
    char *fields[8];
    char *cursor, *separator;
    size_t n, i;
    unsigned long port = 0;

    if (!record)
        return 0;
    n = strnlen(record, NOTIFY_RECORD_MAX + 1);
    if (n == 0 || n > NOTIFY_RECORD_MAX || strchr(record, '\n') ||
        strchr(record, '\r'))
        return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)record[i];
        if (c < 0x20 || c > 0x7e)
            return 0;
    }

    memcpy(copy, record, n + 1);
    cursor = copy;
    for (i = 0; i < 7; i++) {
        separator = strchr(cursor, '|');
        if (!separator)
            return 0;
        *separator = '\0';
        fields[i] = cursor;
        cursor = separator + 1;
    }
    if (strchr(cursor, '|'))
        return 0;
    fields[7] = cursor;

    if (strcmp(fields[0], "SCAN_ALERT") != 0 ||
        !valid_token(fields[1]) ||
        (strcmp(fields[2], "medium") != 0 &&
         strcmp(fields[2], "high") != 0) ||
        !valid_address(fields[3]) || !valid_address(fields[4]) ||
        !*fields[5] || strlen(fields[5]) > 5 ||
        (strcmp(fields[6], "tcp") != 0 &&
         strcmp(fields[6], "udp") != 0 &&
         strcmp(fields[6], "icmp") != 0 &&
         strcmp(fields[6], "icmp6") != 0) ||
        !valid_token(fields[7]))
        return 0;
    for (cursor = fields[5]; *cursor; cursor++) {
        if (*cursor < '0' || *cursor > '9')
            return 0;
        port = port * 10UL + (unsigned long)(*cursor - '0');
        if (port > 65535UL)
            return 0;
    }
    *length = n;
    return 1;
}

static int
dedupe_seen(const char *record, const struct timespec *now)
{
    size_t i;

    for (i = 0; i < NOTIFY_DEDUPE_SLOTS; i++) {
        struct notify_dedupe_entry *entry = &dedupe[i];
        time_t age;
        if (!entry->used || strcmp(entry->record, record) != 0)
            continue;
        age = now->tv_sec - entry->sent_at.tv_sec;
        if (age >= 0 && age < NOTIFY_DEDUPE_SECONDS)
            return 1;
        /*
         * An expired older slot must not hide a newer successful delivery
         * of the same record elsewhere in the ring.
         */
        entry->used = 0;
    }
    return 0;
}

static void
dedupe_remember(const char *record, const struct timespec *now)
{
    struct notify_dedupe_entry *entry = &dedupe[dedupe_next];
    dedupe_next = (dedupe_next + 1) % NOTIFY_DEDUPE_SLOTS;
    memcpy(entry->record, record, strlen(record) + 1);
    entry->sent_at = *now;
    entry->used = 1;
}

int
notify_publisher_send(const char *fifo_path, uid_t target_uid,
                      const char *record)
{
    char parent[PATH_MAX], *slash;
    const char *base;
    struct stat dir_st, before_st, after_st;
    struct timespec now;
    size_t length;
    int dirfd = -1, fd = -1, result = -1, saved_errno = 0;
    ssize_t written;

    if (!fifo_path || fifo_path[0] != '/' ||
        !valid_record(record, &length)) {
        errno = EINVAL;
        return -1;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return -1;
    if (dedupe_seen(record, &now))
        return 0;

    if (strlen(fifo_path) >= sizeof(parent)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(parent, fifo_path, strlen(fifo_path) + 1);
    slash = strrchr(parent, '/');
    if (!slash || slash[1] == '\0') {
        errno = EINVAL;
        return -1;
    }
    base = slash + 1;
    if (slash == parent)
        slash[1] = '\0';
    else
        *slash = '\0';

    dirfd = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0)
        goto out;
    if (fstat(dirfd, &dir_st) != 0 || !S_ISDIR(dir_st.st_mode) ||
        dir_st.st_uid != target_uid || (dir_st.st_mode & 0777) != 0700) {
        errno = EPERM;
        goto out;
    }
    if (fstatat(dirfd, base, &before_st, AT_SYMLINK_NOFOLLOW) != 0)
        goto out;
    if (!S_ISFIFO(before_st.st_mode) || before_st.st_uid != target_uid ||
        (before_st.st_mode & 0777) != 0600) {
        errno = EPERM;
        goto out;
    }
    fd = openat(dirfd, base, O_WRONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        goto out;
    if (fstat(fd, &after_st) != 0)
        goto out;
    if (!S_ISFIFO(after_st.st_mode) || after_st.st_uid != target_uid ||
        (after_st.st_mode & 0777) != 0600 ||
        before_st.st_dev != after_st.st_dev ||
        before_st.st_ino != after_st.st_ino) {
        errno = EPERM;
        goto out;
    }
    if (length + 1 > PIPE_BUF) {
        errno = EMSGSIZE;
        goto out;
    }
    {
        char line[NOTIFY_RECORD_MAX + 1];
        memcpy(line, record, length);
        line[length] = '\n';
        written = write(fd, line, length + 1);
    }
    if (written != (ssize_t)(length + 1)) {
        if (written >= 0)
            errno = EIO;
        goto out;
    }
    dedupe_remember(record, &now);
    result = 1;
out:
    saved_errno = errno;
    if (fd >= 0)
        (void)close(fd);
    if (dirfd >= 0)
        (void)close(dirfd);
    errno = saved_errno;
    return result;
}
