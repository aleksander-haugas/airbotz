#define _XOPEN_SOURCE 700
#include "storage.h"
#include "pf.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <limits.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <ctype.h>

#if defined(__FreeBSD__)
uint32_t arc4random(void);
#endif

static int db_dir_fd = -1;

#ifdef AIRBOTZ_STORAGE_TESTING
static int test_fail_stage;
static unsigned test_fail_stage_skip;
static int test_crash_stage;
void storage_test_fail_stage(int stage)
{
    test_fail_stage = stage;
    test_fail_stage_skip = 0;
}
void storage_test_fail_stage_after(int stage, unsigned occurrences)
{
    test_fail_stage = stage;
    test_fail_stage_skip = occurrences;
}
void storage_test_crash_stage(int stage)
{
    test_crash_stage = stage;
}
static void storage_test_maybe_crash(int stage)
{
    if (test_crash_stage == stage)
        _exit(86);
}
static int storage_test_should_fail(int stage)
{
    if (test_fail_stage != stage)
        return 0;
    if (test_fail_stage_skip > 0) {
        test_fail_stage_skip--;
        return 0;
    }
    test_fail_stage = STORAGE_TEST_FAIL_NONE;
    return 1;
}
#else
static void storage_test_maybe_crash(int stage)
{
    (void)stage;
}
static int storage_test_should_fail(int stage)
{
    (void)stage;
    return 0;
}
#endif

static int storage_close_fd(int fd, int stage)
{
    int rc = close(fd);
#ifdef AIRBOTZ_STORAGE_TESTING
    if (storage_test_should_fail(stage)) {
        errno = EIO;
        return -1;
    }
#else
    (void)stage;
#endif
    return rc;
}

static int storage_close_stream(FILE *stream, int stage)
{
    int rc = fclose(stream);
#ifdef AIRBOTZ_STORAGE_TESTING
    if (storage_test_should_fail(stage)) {
        errno = EIO;
        return -1;
    }
#else
    (void)stage;
#endif
    return rc;
}

static void storage_cleanup_fd(int fd)
{
    int saved = errno;
    (void)close(fd);
    errno = saved;
}

static void storage_cleanup_stream(FILE *stream)
{
    int saved = errno;
    (void)fclose(stream);
    errno = saved;
}

struct permanent_data { const char (*ips)[STORAGE_IP_LEN]; size_t count; };
struct temporary_data { const struct storage_temporary *entries; size_t count; };
struct blocking_data { const struct storage_blocking_state *entries; size_t count; };
static const char *permanent_name = "permanent.list";
static const char *temporary_name = "temporary.list";
static const char *blocking_name = "ssh_blocking.list";
static const char *arp_gateway_name = "arp_gateway.baseline";
static const char *network_devices_name = "network_devices.list";
static const char *ipv6_devices_name = "ipv6_devices.list";

static int storage_parse_u64_decimal(const char *text, uint64_t *value);
static int storage_parse_positive_time(const char *text, time_t *value);
static int storage_parse_mac(const char *text, unsigned char mac[6]);
static int storage_mac_is_unicast(const unsigned char mac[6]);

/*
 * Resolve an absolute storage path one component at a time. Every lookup is
 * relative to an already-open directory descriptor, and O_NOFOLLOW prevents
 * symlink traversal at every component. Writable ancestors are accepted only
 * when they are root-owned sticky directories (for example, /tmp).
 */
static int open_storage_directory(const char *path)
{
    const char *p;
    int current, next;
    int saw_component = 0;
    struct stat st;

    if (!path || path[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    current = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (current < 0)
        return -1;
    if (fstat(current, &st) != 0) {
        int saved = errno;
        close(current);
        errno = saved;
        return -1;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != 0 ||
        (st.st_mode & 0022) != 0) {
        close(current);
        errno = EPERM;
        return -1;
    }

    p = path + 1;
    while (*p) {
        char component[NAME_MAX + 1];
        const char *start;
        size_t length;
        int final_component;

        while (*p == '/')
            p++;
        if (*p == '\0')
            break;
        start = p;
        while (*p && *p != '/')
            p++;
        length = (size_t)(p - start);
        if (length == 1 && start[0] == '.') {
            close(current);
            errno = EINVAL;
            return -1;
        }
        if (length == 2 && start[0] == '.' && start[1] == '.') {
            close(current);
            errno = EINVAL;
            return -1;
        }
        if (length == 0 || length > NAME_MAX) {
            close(current);
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(component, start, length);
        component[length] = '\0';

        {
            const char *q = p;
            while (*q == '/')
                q++;
            final_component = (*q == '\0');
        }

        next = openat(current, component,
                      O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0 && errno == ENOENT && final_component) {
            if (mkdirat(current, component, 0700) != 0 && errno != EEXIST) {
                int saved = errno;
                close(current);
                errno = saved;
                return -1;
            }
            next = openat(current, component,
                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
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
        if (!S_ISDIR(st.st_mode)) {
            close(next);
            close(current);
            errno = ENOTDIR;
            return -1;
        }

        if (final_component) {
            /* Never reinterpret a shared sticky directory such as /tmp as
             * the private database directory, even when running as root. */
            if ((st.st_mode & S_ISVTX) != 0) {
                close(next);
                close(current);
                errno = EPERM;
                return -1;
            }
            if (st.st_uid != geteuid()) {
                close(next);
                close(current);
                errno = EPERM;
                return -1;
            }
            if (fchmod(next, 0700) != 0) {
                int saved = errno;
                close(next);
                close(current);
                errno = saved;
                return -1;
            }
        } else if ((st.st_uid != 0 && st.st_uid != geteuid()) ||
                   ((st.st_mode & 0022) != 0 &&
                    !(st.st_uid == 0 && (st.st_mode & S_ISVTX) != 0))) {
            close(next);
            close(current);
            errno = EPERM;
            return -1;
        }

        close(current);
        current = next;
        saw_component = 1;
    }

    if (!saw_component) {
        close(current);
        errno = EINVAL; /* Never use the filesystem root as the database. */
        return -1;
    }
    return current;
}

static int secure_file_at(int directory_fd, const char *name, int create)
{
    int flags = O_RDWR | O_NOFOLLOW | O_CLOEXEC;
    struct stat st;
    int fd;

    if (directory_fd < 0) {
        errno = EBADF;
        return -1;
    }
    if (create)
        flags |= O_CREAT;
    fd = openat(directory_fd, name, flags, 0600);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || fchmod(fd, 0600) != 0) {
        storage_cleanup_fd(fd);
        errno = EPERM;
        return -1;
    }
    return fd;
}

static int secure_file(const char *name, int create)
{
    return secure_file_at(db_dir_fd, name, create);
}

int storage_shutdown(void)
{
    int fd;

    if (db_dir_fd < 0)
        return 0;
    fd = db_dir_fd;
    db_dir_fd = -1;
    return close(fd);
}

int storage_init(const char *directory)
{
    int new_dir_fd, old_dir_fd, fd;

    if (!directory || directory[0] != '/' || strlen(directory) >= 512)
        return -1;

    new_dir_fd = open_storage_directory(directory);
    if (new_dir_fd < 0)
        return -1;

    /* Validate both required files before publishing the new directory fd. */
    fd = secure_file_at(new_dir_fd, permanent_name, 1);
    if (fd < 0)
        goto fail;
    if (storage_close_fd(fd, STORAGE_TEST_FAIL_INIT_CLOSE) != 0)
        goto fail;

    fd = secure_file_at(new_dir_fd, temporary_name, 1);
    if (fd < 0)
        goto fail;
    if (storage_close_fd(fd, STORAGE_TEST_FAIL_INIT_CLOSE) != 0)
        goto fail;

    old_dir_fd = db_dir_fd;
    db_dir_fd = new_dir_fd;
    if (old_dir_fd >= 0)
        close(old_dir_fd);
    return 0;

fail:
    {
        int saved = errno;
        close(new_dir_fd);
        errno = saved;
    }
    return -1;
}

/* Read one complete newline-terminated record without accepting
 * truncated, overlong, or binary (NUL-containing) input. */
static int read_record(FILE *f, char *line, size_t capacity)
{
    size_t used = 0;
    int ch, saw_data = 0;

    if (!f || !line || capacity < 2) {
        errno = EINVAL;
        return -1;
    }
    while ((ch = fgetc(f)) != EOF) {
        saw_data = 1;
        if (ch == '\0') {
            errno = EINVAL;
            return -1;
        }
        if (ch == '\n') {
            line[used] = '\0';
            return 1;
        }
        if (used + 1 >= capacity) {
            errno = EINVAL;
            return -1;
        }
        line[used++] = (char)ch;
    }
    if (ferror(f))
        return -1;
    if (saw_data) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

static int parse_expiry(const char *s, time_t *value)
{
    struct tm tmv;
    char *end;
    memset(&tmv, 0, sizeof(tmv));
    end = strptime(s, "%Y-%m-%dT%H:%M:%SZ", &tmv);
    if (!end || *end != '\0') return -1;
    {
        int year = tmv.tm_year + 1900;
        int month = tmv.tm_mon + 1;
        int day = tmv.tm_mday;
        int64_t era, yoe, doy, doe, days, seconds;
        struct tm check;

        if (month < 1 || month > 12 || day < 1 || day > 31 ||
            tmv.tm_hour > 23 || tmv.tm_min > 59 || tmv.tm_sec > 59)
            return -1;
        year -= month <= 2;
        era = (year >= 0 ? year : year - 399) / 400;
        yoe = year - era * 400;
        doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
        doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        days = era * 146097 + doe - 719468;
        seconds = days * 86400 + tmv.tm_hour * 3600 + tmv.tm_min * 60 + tmv.tm_sec;        *value = (time_t)seconds;
        if ((int64_t)*value != seconds || !gmtime_r(value, &check) ||
            check.tm_year != tmv.tm_year || check.tm_mon != tmv.tm_mon ||
            check.tm_mday != tmv.tm_mday || check.tm_hour != tmv.tm_hour ||
            check.tm_min != tmv.tm_min || check.tm_sec != tmv.tm_sec)
            return -1;
    }
    return 0;
}

int storage_load_permanent(char ips[][STORAGE_IP_LEN], size_t capacity, size_t *count)
{
    char line[STORAGE_IP_LEN];
    FILE *f;
    size_t used = 0;
    int fd, line_rc;

    if (!count || (!ips && capacity))
        return -1;
    fd = secure_file(permanent_name, 0);
    if (fd < 0) return -1;
    f = fdopen(fd, "r");
    if (!f) { storage_cleanup_fd(fd); return -1; }
    while ((line_rc = read_record(f, line, sizeof(line))) == 1) {
        size_t len = strlen(line);
        if (!len || !pf_valid_address(line) || used >= capacity) {
            errno = EINVAL;
            storage_cleanup_stream(f);
            return -1;
        }
        memcpy(ips[used++], line, len + 1);
    }
    if (line_rc < 0) {
        storage_cleanup_stream(f);
        return -1;
    }
    if (storage_close_stream(f, STORAGE_TEST_FAIL_READ_CLOSE) != 0) return -1;
    *count = used;
    return 0;
}
int storage_load_temporary(struct storage_temporary *entries, size_t capacity, size_t *count)
{
    char line[STORAGE_IP_LEN + 1 + 32], ip[STORAGE_IP_LEN], expiry[32], extra;
    FILE *f;
    size_t used = 0;
    int fd, line_rc;

    if (!count || (!entries && capacity))
        return -1;
    fd = secure_file(temporary_name, 0);
    if (fd < 0) return -1;
    f = fdopen(fd, "r");
    if (!f) { storage_cleanup_fd(fd); return -1; }
    while ((line_rc = read_record(f, line, sizeof(line))) == 1) {
        time_t when;
        if (sscanf(line, "%45s %31s %c", ip, expiry, &extra) != 2 ||
            !pf_valid_address(ip) || parse_expiry(expiry, &when) != 0 ||
            used >= capacity) {
            errno = EINVAL;
            storage_cleanup_stream(f);
            return -1;
        }
        snprintf(entries[used].ip, sizeof(entries[used].ip), "%s", ip);
        entries[used++].expires_at = when;
    }
    if (line_rc < 0) {
        storage_cleanup_stream(f);
        return -1;
    }
    if (storage_close_stream(f, STORAGE_TEST_FAIL_READ_CLOSE) != 0) return -1;
    *count = used;
    return 0;
}
/*
 * Returns 0 when the replacement and directory entry are durable, -1 when
 * the destination was not replaced, and -2 when rename succeeded but the
 * directory fsync failed (replacement visible, crash durability uncertain).
 */
int
storage_load_blocking_state(struct storage_blocking_state *entries,
                            size_t capacity, size_t *count)
{
    char line[STORAGE_IP_LEN + 64], ip[STORAGE_IP_LEN], extra;
    FILE *f;
    size_t used = 0;
    int fd, line_rc;

    if (!count || (!entries && capacity))
        return -1;
    fd = secure_file(blocking_name, 0);
    if (fd < 0 && errno == ENOENT) {
        *count = 0;
        return 0;
    }
    if (fd < 0)
        return -1;
    f = fdopen(fd, "r");
    if (!f) { storage_cleanup_fd(fd); return -1; }
    while ((line_rc = read_record(f, line, sizeof(line))) == 1) {
        char level_text[21], stamp_text[21];
        uint64_t level_value;
        unsigned level;
        time_t when;
        if (sscanf(line, "%45s %20s %20s %c", ip, level_text, stamp_text, &extra) != 3 ||
            !storage_parse_u64_decimal(level_text, &level_value) ||
            level_value == 0 || level_value > 16 ||
            !storage_parse_positive_time(stamp_text, &when) ||
            !pf_valid_address(ip) || used >= capacity) {
            errno = EINVAL;
            storage_cleanup_stream(f);
            return -1;
        }
        level = (unsigned)level_value;
        snprintf(entries[used].ip, sizeof(entries[used].ip), "%s", ip);
        entries[used].escalation_level = level;
        entries[used].last_seen = when;
        used++;
    }
    if (line_rc < 0) {
        storage_cleanup_stream(f);
        return -1;
    }
    if (storage_close_stream(f, STORAGE_TEST_FAIL_READ_CLOSE) != 0)
        return -1;
    *count = used;
    return 0;
}

static int atomic_writer(const char *name,
                         int (*write_data)(FILE *, const void *), const void *data)
{
    char temp[NAME_MAX + 1];
    int fd = -1, dirfd = -1, saved = 0, attempt, fail_rename;
    FILE *f = NULL;

    if (db_dir_fd < 0) {
        errno = EBADF;
        return -1;
    }
    dirfd = dup(db_dir_fd);
    if (dirfd < 0)
        return -1;

    /*
     * Create the temporary entry relative to the pinned directory. O_EXCL
     * prevents collisions and O_NOFOLLOW keeps the final component explicit.
     */
    for (attempt = 0; attempt < 16; attempt++) {
        unsigned int a = arc4random();
        unsigned int b = arc4random();
        if (snprintf(temp, sizeof(temp), ".%s.%08x%08x", name, a, b) >=
            (int)sizeof(temp)) {
            close(dirfd);
            errno = ENAMETOOLONG;
            return -1;
        }
        fd = openat(dirfd, temp,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                    0600);
        if (fd >= 0)
            break;
        if (errno != EEXIST) {
            saved = errno;
            close(dirfd);
            errno = saved;
            return -1;
        }
    }
    if (fd < 0) {
        close(dirfd);
        errno = EEXIST;
        return -1;
    }
    if (fchmod(fd, 0600) != 0) {
        saved = errno;
        close(fd);
        (void)unlinkat(dirfd, temp, 0);
        close(dirfd);
        errno = saved;
        return -1;
    }
    f = fdopen(fd, "w");
    if (!f) {
        saved = errno;
        close(fd);
        (void)unlinkat(dirfd, temp, 0);
        close(dirfd);
        errno = saved;
        return -1;
    }

    if (storage_test_should_fail(STORAGE_TEST_FAIL_WRITE)) {
        errno = EIO;
        saved = errno;
        (void)fclose(f);
        (void)unlinkat(dirfd, temp, 0);
        (void)close(dirfd);
        errno = saved;
        return -1;
    }
    if (write_data(f, data) != 0) {
        saved = errno ? errno : EIO;
        (void)fclose(f);
        (void)unlinkat(dirfd, temp, 0);
        (void)close(dirfd);
        errno = saved;
        return -1;
    }
    if (storage_test_should_fail(STORAGE_TEST_FAIL_FLUSH) || fflush(f) != 0) {
        if (storage_test_should_fail(STORAGE_TEST_FAIL_FLUSH)) errno = EIO;
        saved = errno ? errno : EIO;
        (void)fclose(f);
        (void)unlinkat(dirfd, temp, 0);
        (void)close(dirfd);
        errno = saved;
        return -1;
    }
    if (storage_test_should_fail(STORAGE_TEST_FAIL_FILE_FSYNC) || fsync(fd) != 0) {
        if (storage_test_should_fail(STORAGE_TEST_FAIL_FILE_FSYNC)) errno = EIO;
        saved = errno ? errno : EIO;
        (void)fclose(f);
        (void)unlinkat(dirfd, temp, 0);
        (void)close(dirfd);
        errno = saved;
        return -1;
    }
    if (storage_test_should_fail(STORAGE_TEST_FAIL_FILE_CLOSE)) {
        errno = EIO;
        saved = errno;
        (void)fclose(f);
        (void)unlinkat(dirfd, temp, 0);
        (void)close(dirfd);
        errno = saved;
        return -1;
    }
    if (fclose(f) != 0) {
        saved = errno ? errno : EIO;
        (void)unlinkat(dirfd, temp, 0);
        (void)close(dirfd);
        errno = saved;
        return -1;
    }
    f = NULL;

    /* Test-only hard stop simulates process death before replacement. */
    storage_test_maybe_crash(STORAGE_TEST_CRASH_BEFORE_RENAME);

    fail_rename = storage_test_should_fail(STORAGE_TEST_FAIL_RENAME);
    if (fail_rename || renameat(dirfd, temp, dirfd, name) != 0) {
        if (fail_rename) errno = EIO;
        saved = errno ? errno : EIO;
        (void)unlinkat(dirfd, temp, 0);
        (void)close(dirfd);
        errno = saved;
        return -1;
    }

    /* Replacement is now visible; durability uncertainty is reported as -2. */
    storage_test_maybe_crash(STORAGE_TEST_CRASH_AFTER_RENAME);
#ifdef AIRBOTZ_STORAGE_TESTING
    if (storage_test_should_fail(STORAGE_TEST_FAIL_DIRECTORY_FSYNC) ||
        fsync(dirfd) != 0) {
        if (storage_test_should_fail(STORAGE_TEST_FAIL_DIRECTORY_FSYNC)) errno = EIO;
#else
    if (fsync(dirfd) != 0) {
#endif
        saved = errno ? errno : EIO;
        (void)close(dirfd);
        errno = saved;
        return -2;
    }
#ifdef AIRBOTZ_STORAGE_TESTING
    if (storage_test_should_fail(STORAGE_TEST_FAIL_DIRECTORY_CLOSE)) {
        (void)close(dirfd);
        errno = EIO;
        return -2;
    }
#endif
    if (close(dirfd) != 0) {
        saved = errno ? errno : EIO;
        errno = saved;
        return -2;
    }
    return 0;
}

static int write_permanent(FILE *f, const void *data)
{
    const struct permanent_data *p = data;
    size_t i;
    for (i = 0; i < p->count; i++) {
        if (!pf_valid_address(p->ips[i]) || fprintf(f, "%s\n", p->ips[i]) < 0)
            return -1;
    }
    return 0;
}

static int write_temporary(FILE *f, const void *data)
{
    const struct temporary_data *p = data;
    size_t i;
    for (i = 0; i < p->count; i++) {
        struct tm tmv;
        char stamp[32];
        if (!pf_valid_address(p->entries[i].ip) ||
            !gmtime_r(&p->entries[i].expires_at, &tmv) ||
            strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &tmv) == 0 ||
            fprintf(f, "%s %s\n", p->entries[i].ip, stamp) < 0)
            return -1;
    }
    return 0;
}

static int
write_blocking_state(FILE *f, const void *data)
{
    const struct blocking_data *p = data;
    size_t i;
    for (i = 0; i < p->count; i++) {
        const struct storage_blocking_state *entry = &p->entries[i];
        if (!pf_valid_address(entry->ip) || entry->escalation_level == 0 ||
            entry->escalation_level > 16 || entry->last_seen <= 0 ||
            fprintf(f, "%s %u %lld\n", entry->ip,
                    entry->escalation_level, (long long)entry->last_seen) < 0)
            return -1;
    }
    return 0;
}

int storage_save_permanent(const char ips[][STORAGE_IP_LEN], size_t count)
{
    struct permanent_data data = {ips, count};
    if ((!ips && count) || count > STORAGE_MAX_ENTRIES) return -1;
    return atomic_writer(permanent_name, write_permanent, &data);
}

int storage_save_temporary(const struct storage_temporary *entries, size_t count)
{
    struct temporary_data data = {entries, count};
    if ((!entries && count) || count > STORAGE_MAX_ENTRIES) return -1;
    return atomic_writer(temporary_name, write_temporary, &data);
}

int storage_save_blocking_state(const struct storage_blocking_state *entries,
                                size_t count)
{
    struct blocking_data data = {entries, count};
    if ((!entries && count) || count > STORAGE_MAX_ENTRIES) return -1;
    return atomic_writer(blocking_name, write_blocking_state, &data);
}


static int
valid_arp_gateway_entry(const struct storage_arp_gateway *entry)
{
    unsigned char address[4];
    unsigned mac[6];
    char extra;
    size_t i, n;

    if (!entry ||
        !memchr(entry->interface_name, '\0', sizeof(entry->interface_name)) ||
        !memchr(entry->ipv4, '\0', sizeof(entry->ipv4)) ||
        !memchr(entry->mac, '\0', sizeof(entry->mac)) ||
        !entry->interface_name[0] || !entry->ipv4[0] || !entry->mac[0] ||
        (entry->confirmed != 0 && entry->confirmed != 1) ||
        inet_pton(AF_INET, entry->ipv4, address) != 1 ||
        sscanf(entry->mac, "%2x:%2x:%2x:%2x:%2x:%2x%c",
               &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5],
               &extra) != 6)
        return 0;
    if (strlen(entry->mac) != 17 ||
        entry->mac[2] != ':' || entry->mac[5] != ':' ||
        entry->mac[8] != ':' || entry->mac[11] != ':' ||
        entry->mac[14] != ':')
        return 0;
    n = strlen(entry->interface_name);
    if (n >= sizeof(entry->interface_name))
        return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)entry->interface_name[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.'))
            return 0;
    }
    for (i = 0; i < 6; i++)
        if (mac[i] > 255)
            return 0;
    if (address[0] == 0 || address[0] >= 224 ||
        (address[0] == 255 && address[1] == 255 &&
         address[2] == 255 && address[3] == 255) ||
        (mac[0] & 1U) != 0 ||
        !(mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]))
        return 0;
    return 1;
}

int
storage_load_arp_gateway(struct storage_arp_gateway *entry)
{
    FILE *f;
    char line[128], confirmed_text[21], extra;
    uint64_t confirmed_value;
    int fd, confirmed;

    if (!entry)
        return -1;
    memset(entry, 0, sizeof(*entry));
    fd = secure_file(arp_gateway_name, 0);
    if (fd < 0)
        return errno == ENOENT ? 1 : -1;
    f = fdopen(fd, "r");
    if (!f) {
        storage_cleanup_fd(fd);
        return -1;
    }
    if (read_record(f, line, sizeof(line)) != 1 ||
        sscanf(line, "%15s %15s %17s %20s %c",
               entry->interface_name, entry->ipv4, entry->mac,
               confirmed_text, &extra) != 4 ||
        !storage_parse_u64_decimal(confirmed_text, &confirmed_value) ||
        confirmed_value > 1) {
        storage_cleanup_stream(f);
        errno = EINVAL;
        return -1;
    }
    {
        int trailing = read_record(f, line, sizeof(line));
        if (trailing != 0) {
            storage_cleanup_stream(f);
            errno = EINVAL;
            return -1;
        }
    }
    if (storage_close_stream(f, STORAGE_TEST_FAIL_READ_CLOSE) != 0)
        return -1;
    confirmed = (int)confirmed_value;
    entry->confirmed = confirmed;
    if (!valid_arp_gateway_entry(entry)) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

static int
write_arp_gateway(FILE *f, const void *data)
{
    const struct storage_arp_gateway *entry = data;
    if (!valid_arp_gateway_entry(entry) ||
        fprintf(f, "%s %s %s %d\n", entry->interface_name,
                entry->ipv4, entry->mac, entry->confirmed) < 0)
        return -1;
    return 0;
}

int
storage_save_arp_gateway(const struct storage_arp_gateway *entry)
{
    if (!valid_arp_gateway_entry(entry))
        return -1;
    return atomic_writer(arp_gateway_name, write_arp_gateway, entry);
}

static int
valid_network_finding(const struct storage_network_finding *entry)
{
    unsigned char address[4];
    unsigned char mac[6];
    size_t i, n;
    if (!entry || entry->timestamp <= 0 || !entry->interface_name[0] ||
        !entry->ipv4[0] || !entry->mac[0] || !entry->rule[0] ||
        inet_pton(AF_INET, entry->ipv4, address) != 1)
        return 0;
    n = strlen(entry->interface_name);
    if (n >= sizeof(entry->interface_name)) return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)entry->interface_name[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.')) return 0;
    }
    if (strcmp(entry->mac, "-") != 0 &&
        !storage_parse_mac(entry->mac, mac))
        return 0;
    if (strcmp(entry->severity, "low") != 0 &&
        strcmp(entry->severity, "medium") != 0 &&
        strcmp(entry->severity, "high") != 0 &&
        strcmp(entry->severity, "critical") != 0) return 0;
    if (strcmp(entry->confidence, "low") != 0 &&
        strcmp(entry->confidence, "moderate") != 0 &&
        strcmp(entry->confidence, "strong") != 0) return 0;
    n = strlen(entry->rule);
    if (n >= sizeof(entry->rule)) return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)entry->rule[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-')) return 0;
    }
    return 1;
}

int
storage_load_network_findings(struct storage_network_finding *entries,
                              size_t capacity, size_t *count)
{
    char line[192], stamp_text[21], iface[16], ip[16], mac[18], rule[40], severity[12],
         confidence[12], extra;
    time_t stamp;
    FILE *f;
    size_t used = 0;
    int fd, line_rc;
    if (!count || (!entries && capacity)) { errno = EINVAL; return -1; }
    fd = secure_file("network_findings.list", 0);
    if (fd < 0 && errno == ENOENT) { *count = 0; return 0; }
    if (fd < 0) return -1;
    f = fdopen(fd, "r");
    if (!f) { storage_cleanup_fd(fd); return -1; }
    while ((line_rc = read_record(f, line, sizeof(line))) == 1) {
        struct storage_network_finding *e;
        if (sscanf(line, "%20s %15s %15s %17s %39s %11s %11s %c",
                   stamp_text, iface, ip, mac, rule, severity, confidence,
                   &extra) != 7 || used >= capacity ||
            !storage_parse_positive_time(stamp_text, &stamp)) {
            errno = EINVAL; storage_cleanup_stream(f); return -1;
        }
        e = &entries[used]; memset(e, 0, sizeof(*e));
        e->timestamp = stamp;
        snprintf(e->interface_name, sizeof(e->interface_name), "%s", iface);
        snprintf(e->ipv4, sizeof(e->ipv4), "%s", ip);
        snprintf(e->mac, sizeof(e->mac), "%s", mac);
        snprintf(e->rule, sizeof(e->rule), "%s", rule);
        snprintf(e->severity, sizeof(e->severity), "%s", severity);
        snprintf(e->confidence, sizeof(e->confidence), "%s", confidence);
        if ((long long)e->timestamp != stamp || !valid_network_finding(e)) {
            errno = EINVAL; storage_cleanup_stream(f); return -1;
        }
        used++;
    }
    if (line_rc < 0) { storage_cleanup_stream(f); return -1; }
    if (storage_close_stream(f, STORAGE_TEST_FAIL_READ_CLOSE) != 0) return -1;
    *count = used; return 0;
}

struct network_findings_data {
    size_t count;
    struct storage_network_finding entries[STORAGE_NETWORK_FINDING_MAX];
};

static int
write_network_findings(FILE *f, const void *data)
{
    const struct network_findings_data *snapshot = data;
    size_t i;
    for (i = 0; i < snapshot->count; i++) {
        const struct storage_network_finding *e = &snapshot->entries[i];
        if (!valid_network_finding(e) ||
            fprintf(f, "%lld %s %s %s %s %s %s\n",
                    (long long)e->timestamp, e->interface_name, e->ipv4,
                    e->mac, e->rule, e->severity, e->confidence) < 0)
            return -1;
    }
    return 0;
}

int
storage_save_network_findings(const struct storage_network_finding *entries,
                              size_t count)
{
    struct network_findings_data snapshot;
    if ((!entries && count) || count > STORAGE_NETWORK_FINDING_MAX) return -1;
    snapshot.count = count;
    if (count) memcpy(snapshot.entries, entries,
                      count * sizeof(struct storage_network_finding));
    return atomic_writer("network_findings.list", write_network_findings, &snapshot);
}

static int
valid_ipv6_network_finding(const struct storage_ipv6_network_finding *entry)
{
    struct in6_addr address;
    unsigned char mac[6];
    size_t i, n;
    if (!entry || entry->timestamp <= 0 || !entry->interface_name[0] ||
        !entry->ipv6[0] || !entry->mac[0] || !entry->rule[0] ||
        inet_pton(AF_INET6, entry->ipv6, &address) != 1)
        return 0;
    n = strlen(entry->interface_name);
    if (n >= sizeof(entry->interface_name)) return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)entry->interface_name[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.')) return 0;
    }
    if (strcmp(entry->mac, "-") != 0 &&
        (!storage_parse_mac(entry->mac, mac) ||
         !storage_mac_is_unicast(mac)))
        return 0;
    if (strcmp(entry->severity, "low") != 0 &&
        strcmp(entry->severity, "medium") != 0 &&
        strcmp(entry->severity, "high") != 0 &&
        strcmp(entry->severity, "critical") != 0) return 0;
    if (strcmp(entry->confidence, "low") != 0 &&
        strcmp(entry->confidence, "moderate") != 0 &&
        strcmp(entry->confidence, "strong") != 0) return 0;
    n = strlen(entry->rule);
    if (n >= sizeof(entry->rule)) return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)entry->rule[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-')) return 0;
    }
    return 1;
}

int
storage_load_ipv6_network_findings(struct storage_ipv6_network_finding *entries,
                                   size_t capacity, size_t *count)
{
    char line[256], stamp_text[21], iface[16], ip[INET6_ADDRSTRLEN], mac[18], rule[48],
         severity[12], confidence[12], extra;
    time_t stamp;
    FILE *f;
    size_t used = 0;
    int fd, line_rc;
    if (!count || (!entries && capacity)) { errno = EINVAL; return -1; }
    fd = secure_file("ipv6_network_findings.list", 0);
    if (fd < 0 && errno == ENOENT) { *count = 0; return 0; }
    if (fd < 0) return -1;
    f = fdopen(fd, "r");
    if (!f) { storage_cleanup_fd(fd); return -1; }
    while ((line_rc = read_record(f, line, sizeof(line))) == 1) {
        struct storage_ipv6_network_finding *e;
        if (sscanf(line, "%20s %15s %45s %17s %47s %11s %11s %c",
                   stamp_text, iface, ip, mac, rule, severity, confidence,
                   &extra) != 7 || used >= capacity ||
            !storage_parse_positive_time(stamp_text, &stamp)) {
            errno = EINVAL; storage_cleanup_stream(f); return -1;
        }
        e = &entries[used]; memset(e, 0, sizeof(*e));
        e->timestamp = stamp;
        snprintf(e->interface_name, sizeof(e->interface_name), "%s", iface);
        snprintf(e->ipv6, sizeof(e->ipv6), "%s", ip);
        snprintf(e->mac, sizeof(e->mac), "%s", mac);
        snprintf(e->rule, sizeof(e->rule), "%s", rule);
        snprintf(e->severity, sizeof(e->severity), "%s", severity);
        snprintf(e->confidence, sizeof(e->confidence), "%s", confidence);
        if ((long long)e->timestamp != stamp || !valid_ipv6_network_finding(e)) {
            errno = EINVAL; storage_cleanup_stream(f); return -1;
        }
        used++;
    }
    if (line_rc < 0) { storage_cleanup_stream(f); return -1; }
    if (storage_close_stream(f, STORAGE_TEST_FAIL_READ_CLOSE) != 0) return -1;
    *count = used; return 0;
}

struct ipv6_network_findings_data {
    size_t count;
    struct storage_ipv6_network_finding entries[STORAGE_NETWORK_FINDING_MAX];
};

static int
write_ipv6_network_findings(FILE *f, const void *data)
{
    const struct ipv6_network_findings_data *snapshot = data;
    size_t i;
    for (i = 0; i < snapshot->count; i++) {
        const struct storage_ipv6_network_finding *e = &snapshot->entries[i];
        if (!valid_ipv6_network_finding(e) ||
            fprintf(f, "%lld %s %s %s %s %s %s\n",
                    (long long)e->timestamp, e->interface_name, e->ipv6,
                    e->mac, e->rule, e->severity, e->confidence) < 0)
            return -1;
    }
    return 0;
}

int
storage_save_ipv6_network_findings(
    const struct storage_ipv6_network_finding *entries, size_t count)
{
    struct ipv6_network_findings_data snapshot;
    if ((!entries && count) || count > STORAGE_NETWORK_FINDING_MAX) return -1;
    snapshot.count = count;
    if (count) memcpy(snapshot.entries, entries,
                      count * sizeof(struct storage_ipv6_network_finding));
    return atomic_writer("ipv6_network_findings.list",
                         write_ipv6_network_findings, &snapshot);
}

static int
storage_parse_mac(const char *text, unsigned char mac[6])
{
    size_t i;
    if (!text || strnlen(text, 18) != 17) return 0;
    for (i = 0; i < 6; i++) {
        unsigned char high, low;
        unsigned char a = (unsigned char)text[i * 3];
        unsigned char b = (unsigned char)text[i * 3 + 1];
        if (i && text[i * 3 - 1] != ':') return 0;
        if (a >= '0' && a <= '9') high = (unsigned char)(a - '0');
        else if (a >= 'a' && a <= 'f') high = (unsigned char)(a - 'a' + 10);
        else if (a >= 'A' && a <= 'F') high = (unsigned char)(a - 'A' + 10);
        else return 0;
        if (b >= '0' && b <= '9') low = (unsigned char)(b - '0');
        else if (b >= 'a' && b <= 'f') low = (unsigned char)(b - 'a' + 10);
        else if (b >= 'A' && b <= 'F') low = (unsigned char)(b - 'A' + 10);
        else return 0;
        mac[i] = (unsigned char)((high << 4) | low);
    }
    return 1;
}

static int
storage_mac_is_unicast(const unsigned char mac[6])
{
    return !(mac[0] & 1U) &&
           (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0;
}

static int
storage_parse_u64_decimal(const char *text, uint64_t *value)
{
    uint64_t parsed = 0;
    const unsigned char *p = (const unsigned char *)text;

    if (!p || !*p || !value)
        return 0;
    for (; *p; p++) {
        unsigned digit;
        if (*p < '0' || *p > '9')
            return 0;
        digit = (unsigned)(*p - '0');
        if (parsed > (UINT64_MAX - digit) / 10)
            return 0;
        parsed = parsed * 10 + digit;
    }
    *value = parsed;
    return 1;
}

static int
storage_parse_positive_time(const char *text, time_t *value)
{
    uint64_t parsed;
    time_t converted;

    if (!value || !storage_parse_u64_decimal(text, &parsed) ||
        parsed == 0 || parsed > (uint64_t)LLONG_MAX)
        return 0;
    converted = (time_t)parsed;
    if (converted <= 0 || (uint64_t)converted != parsed)
        return 0;
    *value = converted;
    return 1;
}

static int
valid_network_device(const struct storage_network_device *entry)
{
    unsigned char address[4], mac[6];
    size_t i, n, ssid_length;

    if (!entry || !entry->interface_name[0] || !entry->ipv4[0] ||
        !entry->mac[0] || entry->first_seen <= 0 ||
        entry->last_seen < entry->first_seen || entry->observations == 0 ||
        inet_pton(AF_INET, entry->ipv4, address) != 1 ||
        !storage_parse_mac(entry->mac, mac) ||
        entry->network_prefix > 32 ||
        (strcmp(entry->network_source, "observed") != 0 &&
         strcmp(entry->network_source, "legacy_assumed") != 0 &&
         strcmp(entry->network_source, "unknown") != 0) ||
        (strcmp(entry->network_ipv4, "-") != 0 &&
         inet_pton(AF_INET, entry->network_ipv4, address) != 1))
        return 0;
    if (strcmp(entry->network_ipv4, "-") == 0 &&
        entry->network_prefix != 0)
        return 0;
    if (strcmp(entry->network_ssid_hex, "-") != 0) {
        ssid_length = strlen(entry->network_ssid_hex);
        if (ssid_length == 0 || ssid_length > 64 || (ssid_length % 2) != 0)
            return 0;
        for (i = 0; i < ssid_length; i++)
            if (!isxdigit((unsigned char)entry->network_ssid_hex[i]))
                return 0;
    }    n = strlen(entry->interface_name);
    if (n >= sizeof(entry->interface_name))
        return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)entry->interface_name[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.'))
            return 0;
    }
    return 1;
}

int
storage_load_network_devices(struct storage_network_device *entries,
                             size_t capacity, size_t *count)
{
    char line[256], interface_name[16], ipv4[16], mac[18], extra;
    char ssid_hex[65], network_ipv4[16], network_source[16];
    char observations_text[21], network_prefix_text[21], reappearances_text[11];
    char first_seen_text[21], last_seen_text[21];
    time_t first_seen, last_seen;
    uint64_t observations, network_prefix_value = 0;
    uint64_t reappearances_value = 0;
    unsigned network_prefix;
    FILE *f;
    size_t used = 0;
    int fd, line_rc;

    if (!count || (!entries && capacity)) {
        errno = EINVAL;
        return -1;
    }
    fd = secure_file(network_devices_name, 0);
    if (fd < 0 && errno == ENOENT) {
        *count = 0;
        return 0;
    }
    if (fd < 0)
        return -1;
    f = fdopen(fd, "r");
    if (!f) {
        storage_cleanup_fd(fd);
        return -1;
    }
    while ((line_rc = read_record(f, line, sizeof(line))) == 1) {
        struct storage_network_device *entry;
        int fields;
        ssid_hex[0] = '\0';
        network_ipv4[0] = '\0';
        network_source[0] = '\0';
        network_prefix = 0;
        network_prefix_text[0] = '\0';
        fields = sscanf(line,
            "%15s %15s %17s %20s %20s %20s %64s %15s %20s %15s %10s %c",
            interface_name, ipv4, mac, first_seen_text, last_seen_text,
            observations_text, ssid_hex, network_ipv4, network_prefix_text,
            network_source, reappearances_text, &extra);
        if ((fields != 6 && fields != 10 && fields != 11) || used >= capacity ||
            !storage_parse_positive_time(first_seen_text, &first_seen) ||
            !storage_parse_positive_time(last_seen_text, &last_seen) ||
            !storage_parse_u64_decimal(observations_text, &observations) ||
            (fields >= 10 &&
             (!storage_parse_u64_decimal(network_prefix_text, &network_prefix_value) ||
              network_prefix_value > 32)) ||
            (fields == 11 &&
             (!storage_parse_u64_decimal(reappearances_text,
                                         &reappearances_value) ||
              reappearances_value > UINT32_MAX))) {
            errno = EINVAL;
            storage_cleanup_stream(f);
            return -1;
        }
        entry = &entries[used];
        memset(entry, 0, sizeof(*entry));
        snprintf(entry->interface_name, sizeof(entry->interface_name), "%s", interface_name);
        snprintf(entry->ipv4, sizeof(entry->ipv4), "%s", ipv4);
        snprintf(entry->mac, sizeof(entry->mac), "%s", mac);
        if (fields >= 10) {
            network_prefix = (unsigned)network_prefix_value;
            snprintf(entry->network_ssid_hex, sizeof(entry->network_ssid_hex), "%s", ssid_hex);
            snprintf(entry->network_ipv4, sizeof(entry->network_ipv4), "%s", network_ipv4);
            snprintf(entry->network_source, sizeof(entry->network_source), "%s", network_source);
            entry->network_prefix = network_prefix;
            if (fields == 11)
                entry->reappearances = (uint32_t)reappearances_value;
        } else {
            snprintf(entry->network_ssid_hex, sizeof(entry->network_ssid_hex), "-");
            snprintf(entry->network_ipv4, sizeof(entry->network_ipv4), "-");
            snprintf(entry->network_source, sizeof(entry->network_source), "unknown");
            entry->network_prefix = 0;
        }
        entry->first_seen = first_seen;
        entry->last_seen = last_seen;
        entry->observations = observations;
        if (!valid_network_device(entry)) {
            errno = EINVAL;
            storage_cleanup_stream(f);
            return -1;
        }
        used++;
    }
    if (line_rc < 0) {
        storage_cleanup_stream(f);
        return -1;
    }
    if (storage_close_stream(f, STORAGE_TEST_FAIL_READ_CLOSE) != 0)
        return -1;
    *count = used;
    return 0;
}

struct network_devices_data {
    size_t count;
    struct storage_network_device entries[STORAGE_NETWORK_DEVICE_MAX];
};

static int
write_network_devices(FILE *f, const void *data)
{
    const struct network_devices_data *snapshot = data;
    size_t i;
    for (i = 0; i < snapshot->count; i++) {
        const struct storage_network_device *entry = &snapshot->entries[i];
        if (!valid_network_device(entry) ||
            fprintf(f, "%s %s %s %lld %lld %llu %s %s %u %s %u\n",
                    entry->interface_name, entry->ipv4, entry->mac,
                    (long long)entry->first_seen, (long long)entry->last_seen,
                    (unsigned long long)entry->observations,
                    entry->network_ssid_hex[0] ? entry->network_ssid_hex : "-",
                    entry->network_ipv4[0] ? entry->network_ipv4 : "-",
                    entry->network_prefix,
                    entry->network_source[0] ? entry->network_source : "unknown",
                    (unsigned)entry->reappearances) < 0)
            return -1;
    }
    return 0;
}


static int
valid_ipv6_device(const struct storage_ipv6_device *entry)
{
    struct in6_addr address;
    unsigned char mac[6];
    size_t i, n;
    if (!entry || !entry->interface_name[0] || !entry->ipv6[0] ||
        !entry->mac[0] || entry->first_seen <= 0 ||
        entry->last_seen < entry->first_seen || entry->observations == 0 ||
        inet_pton(AF_INET6, entry->ipv6, &address) != 1 ||
        IN6_IS_ADDR_UNSPECIFIED(&address) || IN6_IS_ADDR_MULTICAST(&address) ||
        !storage_parse_mac(entry->mac, mac))
        return 0;
    n = strlen(entry->interface_name);
    if (n >= sizeof(entry->interface_name)) return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)entry->interface_name[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.'))
            return 0;
    }
    return 1;
}

int
storage_load_ipv6_devices(struct storage_ipv6_device *entries,
                          size_t capacity, size_t *count)
{
    char line[192], interface_name[16], ipv6[INET6_ADDRSTRLEN], mac[18], extra;
    char first_seen_text[21], last_seen_text[21], observations_text[21];
    time_t first_seen, last_seen;
    uint64_t observations;
    FILE *f;
    size_t used = 0;
    int fd, line_rc;
    if (!count || (!entries && capacity)) { errno = EINVAL; return -1; }
    fd = secure_file(ipv6_devices_name, 0);
    if (fd < 0 && errno == ENOENT) { *count = 0; return 0; }
    if (fd < 0) return -1;
    f = fdopen(fd, "r");
    if (!f) { storage_cleanup_fd(fd); return -1; }
    while ((line_rc = read_record(f, line, sizeof(line))) == 1) {
        struct storage_ipv6_device *entry;
        if (sscanf(line, "%15s %45s %17s %20s %20s %20s %c",
                   interface_name, ipv6, mac, first_seen_text, last_seen_text,
                   observations_text, &extra) != 6 || used >= capacity ||
            !storage_parse_positive_time(first_seen_text, &first_seen) ||
            !storage_parse_positive_time(last_seen_text, &last_seen) ||
            !storage_parse_u64_decimal(observations_text, &observations)) {
            errno = EINVAL; storage_cleanup_stream(f); return -1;
        }
        entry = &entries[used];
        memset(entry, 0, sizeof(*entry));
        snprintf(entry->interface_name, sizeof(entry->interface_name), "%s", interface_name);
        snprintf(entry->ipv6, sizeof(entry->ipv6), "%s", ipv6);
        snprintf(entry->mac, sizeof(entry->mac), "%s", mac);
        entry->first_seen = first_seen;
        entry->last_seen = last_seen;
        entry->observations = observations;
        if (!valid_ipv6_device(entry)) {
            errno = EINVAL; storage_cleanup_stream(f); return -1;
        }
        used++;
    }
    if (line_rc < 0) { storage_cleanup_stream(f); return -1; }
    if (storage_close_stream(f, STORAGE_TEST_FAIL_READ_CLOSE) != 0) return -1;
    *count = used;
    return 0;
}

struct ipv6_devices_data {
    size_t count;
    struct storage_ipv6_device entries[STORAGE_IPV6_DEVICE_MAX];
};

static int
write_ipv6_devices(FILE *f, const void *data)
{
    const struct ipv6_devices_data *snapshot = data;
    size_t i;
    for (i = 0; i < snapshot->count; i++) {
        const struct storage_ipv6_device *entry = &snapshot->entries[i];
        if (!valid_ipv6_device(entry) ||
            fprintf(f, "%s %s %s %lld %lld %llu\n",
                    entry->interface_name, entry->ipv6, entry->mac,
                    (long long)entry->first_seen, (long long)entry->last_seen,
                    (unsigned long long)entry->observations) < 0)
            return -1;
    }
    return 0;
}

int
storage_save_ipv6_devices(const struct storage_ipv6_device *entries, size_t count)
{
    struct ipv6_devices_data snapshot;
    if ((!entries && count) || count > STORAGE_IPV6_DEVICE_MAX) return -1;
    snapshot.count = count;
    if (count) memcpy(snapshot.entries, entries, count * sizeof(*entries));
    return atomic_writer(ipv6_devices_name, write_ipv6_devices, &snapshot);
}

int
storage_save_network_devices(const struct storage_network_device *entries,
                             size_t count)
{
    struct network_devices_data snapshot;
    if ((!entries && count) || count > STORAGE_NETWORK_DEVICE_MAX)
        return -1;
    snapshot.count = count;
    if (count)
        memcpy(snapshot.entries, entries,
               count * sizeof(struct storage_network_device));
    return atomic_writer(network_devices_name, write_network_devices, &snapshot);
}


static int
valid_device_label(const struct storage_device_label *entry)
{
    unsigned char address[4], mac[6];
    size_t i, n;
    if (!entry || !entry->interface_name[0] || !entry->label[0] ||
        inet_pton(AF_INET, entry->ipv4, address) != 1 ||
        !storage_parse_mac(entry->mac, mac))
        return 0;
    n = strlen(entry->interface_name);
    if (n >= sizeof(entry->interface_name)) return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)entry->interface_name[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.'))
            return 0;
    }
    n = strlen(entry->label);
    if (n > 32) return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)entry->label[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.'))
            return 0;
    }
    return 1;
}

int
storage_load_device_labels(struct storage_device_label *entries,
                           size_t capacity, size_t *count)
{
    char line[128], iface[16], ip[16], mac[18], label[33], extra;
    FILE *f;
    size_t used = 0;
    int fd, line_rc;
    if (!count || (!entries && capacity)) { errno = EINVAL; return -1; }
    fd = secure_file("device_labels.list", 0);
    if (fd < 0 && errno == ENOENT) { *count = 0; return 0; }
    if (fd < 0) return -1;
    f = fdopen(fd, "r");
    if (!f) { storage_cleanup_fd(fd); return -1; }
    while ((line_rc = read_record(f, line, sizeof(line))) == 1) {
        struct storage_device_label *e;
        if (sscanf(line, "%15s %15s %17s %32s %c",
                   iface, ip, mac, label, &extra) != 4 ||
            used >= capacity) {
            errno = EINVAL; storage_cleanup_stream(f); return -1;
        }
        e = &entries[used]; memset(e, 0, sizeof(*e));
        snprintf(e->interface_name, sizeof(e->interface_name), "%s", iface);
        snprintf(e->ipv4, sizeof(e->ipv4), "%s", ip);
        snprintf(e->mac, sizeof(e->mac), "%s", mac);
        snprintf(e->label, sizeof(e->label), "%s", label);
        if (!valid_device_label(e)) {
            errno = EINVAL; storage_cleanup_stream(f); return -1;
        }
        used++;
    }
    if (line_rc < 0) { storage_cleanup_stream(f); return -1; }
    if (storage_close_stream(f, STORAGE_TEST_FAIL_READ_CLOSE) != 0) return -1;
    *count = used;
    return 0;
}

struct device_labels_data {
    size_t count;
    struct storage_device_label entries[STORAGE_DEVICE_LABEL_MAX];
};

static int
write_device_labels(FILE *f, const void *data)
{
    const struct device_labels_data *snapshot = data;
    size_t i;
    for (i = 0; i < snapshot->count; i++) {
        const struct storage_device_label *e = &snapshot->entries[i];
        if (!valid_device_label(e) ||
            fprintf(f, "%s %s %s %s\n", e->interface_name, e->ipv4,
                    e->mac, e->label) < 0)
            return -1;
    }
    return 0;
}

int
storage_save_device_labels(const struct storage_device_label *entries,
                           size_t count)
{
    struct device_labels_data snapshot;
    if ((!entries && count) || count > STORAGE_DEVICE_LABEL_MAX) return -1;
    snapshot.count = count;
    if (count) memcpy(snapshot.entries, entries,
                      count * sizeof(struct storage_device_label));
    return atomic_writer("device_labels.list", write_device_labels, &snapshot);
}



static int
valid_arp_trusted_mapping(const struct storage_arp_trusted_mapping *entry)
{
    unsigned char address[4];
    unsigned char mac[6];
    char canonical[16];
    if (!entry ||
        !memchr(entry->ipv4, '\0', sizeof(entry->ipv4)) ||
        !memchr(entry->mac, '\0', sizeof(entry->mac)) ||
        inet_pton(AF_INET, entry->ipv4, address) != 1 ||
        !inet_ntop(AF_INET, address, canonical, sizeof(canonical)) ||
        strcmp(entry->ipv4, canonical) != 0 ||
        address[0] == 0 || address[0] >= 224 ||
        (address[0] == 255 && address[1] == 255 &&
         address[2] == 255 && address[3] == 255) ||
        !storage_parse_mac(entry->mac, mac) ||
        !storage_mac_is_unicast(mac))
        return 0;
    return 1;
}

int
storage_load_arp_trusted(struct storage_arp_trusted_mapping *entries,
                         size_t capacity, size_t *count)
{
    char line[96], ip[16], mac[18], extra;
    FILE *f;
    size_t used = 0, i;
    int fd, line_rc;
    if (!count || (!entries && capacity)) { errno = EINVAL; return -1; }
    fd = secure_file("arp_trusted.list", 0);
    if (fd < 0 && errno == ENOENT) { *count = 0; return 0; }
    if (fd < 0) return -1;
    f = fdopen(fd, "r");
    if (!f) { storage_cleanup_fd(fd); return -1; }
    while ((line_rc = read_record(f, line, sizeof(line))) == 1) {
        struct storage_arp_trusted_mapping candidate;
        unsigned char address[4];
        if (sscanf(line, "%15s %17s %c", ip, mac, &extra) != 2 ||
            inet_pton(AF_INET, ip, address) != 1 || used >= capacity) {
            errno = EINVAL; storage_cleanup_stream(f); return -1;
        }
        memset(&candidate, 0, sizeof(candidate));
        snprintf(candidate.ipv4, sizeof(candidate.ipv4), "%s", ip);
        snprintf(candidate.mac, sizeof(candidate.mac), "%s", mac);
        if (!valid_arp_trusted_mapping(&candidate)) {
            errno = EINVAL; storage_cleanup_stream(f); return -1;
        }
        for (i = 0; i < used; i++) {            if (strcmp(entries[i].ipv4, candidate.ipv4) == 0) {
                errno = EINVAL; storage_cleanup_stream(f); return -1;
            }
        }
        entries[used++] = candidate;
    }
    if (line_rc < 0) { storage_cleanup_stream(f); return -1; }
    if (storage_close_stream(f, STORAGE_TEST_FAIL_READ_CLOSE) != 0) return -1;
    *count = used;
    return 0;
}

struct arp_trusted_data {
    size_t count;
    struct storage_arp_trusted_mapping entries[STORAGE_ARP_TRUSTED_MAX];
};

static int
write_arp_trusted(FILE *f, const void *data)
{
    const struct arp_trusted_data *snapshot = data;
    size_t i, j;
    for (i = 0; i < snapshot->count; i++) {
        if (!valid_arp_trusted_mapping(&snapshot->entries[i])) return -1;
        for (j = 0; j < i; j++)
            if (strcmp(snapshot->entries[i].ipv4, snapshot->entries[j].ipv4) == 0)
                return -1;
        if (fprintf(f, "%s %s\n", snapshot->entries[i].ipv4,
                    snapshot->entries[i].mac) < 0)
            return -1;
    }
    return 0;
}

int
storage_save_arp_trusted(const struct storage_arp_trusted_mapping *entries,
                         size_t count)
{
    struct arp_trusted_data snapshot;
    if ((!entries && count) || count > STORAGE_ARP_TRUSTED_MAX) return -1;
    snapshot.count = count;
    if (count) memcpy(snapshot.entries, entries,
                      count * sizeof(struct storage_arp_trusted_mapping));
    return atomic_writer("arp_trusted.list", write_arp_trusted, &snapshot);
}


static int
valid_ipv6_trusted_router(const struct storage_ipv6_trusted_router *entry)
{
    struct in6_addr address;
    unsigned char mac[6];
    if (!entry ||
        !memchr(entry->address, '\0', sizeof(entry->address)) ||
        !memchr(entry->mac, '\0', sizeof(entry->mac)) ||
        inet_pton(AF_INET6, entry->address, &address) != 1 ||
        !IN6_IS_ADDR_LINKLOCAL(&address) ||
        !storage_parse_mac(entry->mac, mac) ||
        !storage_mac_is_unicast(mac))
        return 0;
    return 1;
}

int
storage_load_ipv6_trusted_routers(struct storage_ipv6_trusted_router *entries,
                                  size_t capacity, size_t *count)
{
    char line[INET6_ADDRSTRLEN + 1 + 18], address[INET6_ADDRSTRLEN], mac[18], extra;
    FILE *f;
    size_t used = 0, i;
    int fd, line_rc;
    if (!count || (!entries && capacity)) { errno = EINVAL; return -1; }
    fd = secure_file("ipv6_trusted_routers.list", 0);
    if (fd < 0 && errno == ENOENT) { *count = 0; return 0; }
    if (fd < 0) return -1;
    f = fdopen(fd, "r");
    if (!f) { storage_cleanup_fd(fd); return -1; }
    while ((line_rc = read_record(f, line, sizeof(line))) == 1) {
        struct storage_ipv6_trusted_router candidate;
        struct in6_addr parsed;
        if (sscanf(line, "%45s %17s %c", address, mac, &extra) != 2 ||
            inet_pton(AF_INET6, address, &parsed) != 1 ||
            !inet_ntop(AF_INET6, &parsed, candidate.address, sizeof(candidate.address)) ||
            used >= capacity) {
            errno = EINVAL; storage_cleanup_stream(f); return -1;
        }
        memset(candidate.mac, 0, sizeof(candidate.mac));
        snprintf(candidate.mac, sizeof(candidate.mac), "%s", mac);
        if (!valid_ipv6_trusted_router(&candidate)) {
            errno = EINVAL; storage_cleanup_stream(f); return -1;
        }
        for (i = 0; i < used; i++)
            if (strcmp(entries[i].address, candidate.address) == 0) {
                errno = EINVAL; storage_cleanup_stream(f); return -1;
            }
        entries[used++] = candidate;
    }
    if (line_rc < 0) { storage_cleanup_stream(f); return -1; }
    if (storage_close_stream(f, STORAGE_TEST_FAIL_READ_CLOSE) != 0) return -1;
    *count = used;
    return 0;
}

struct ipv6_trusted_router_data {
    size_t count;
    struct storage_ipv6_trusted_router entries[STORAGE_IPV6_TRUSTED_ROUTER_MAX];
};

static int
write_ipv6_trusted_routers(FILE *f, const void *data)
{
    const struct ipv6_trusted_router_data *snapshot = data;
    size_t i, j;
    for (i = 0; i < snapshot->count; i++) {
        struct in6_addr current_address;
        if (!valid_ipv6_trusted_router(&snapshot->entries[i]) ||
            inet_pton(AF_INET6, snapshot->entries[i].address,
                      &current_address) != 1)
            return -1;
        for (j = 0; j < i; j++) {
            struct in6_addr previous_address;
            if (inet_pton(AF_INET6, snapshot->entries[j].address,
                          &previous_address) != 1 ||
                memcmp(&current_address, &previous_address,
                       sizeof(current_address)) == 0)
                return -1;
        }
        if (fprintf(f, "%s %s\n", snapshot->entries[i].address,
                    snapshot->entries[i].mac) < 0) return -1;
    }
    return 0;
}

int
storage_save_ipv6_trusted_routers(const struct storage_ipv6_trusted_router *entries,
                                  size_t count)
{
    struct ipv6_trusted_router_data snapshot;
    if ((!entries && count) || count > STORAGE_IPV6_TRUSTED_ROUTER_MAX) return -1;
    snapshot.count = count;
    if (count) memcpy(snapshot.entries, entries,
                      count * sizeof(struct storage_ipv6_trusted_router));
    return atomic_writer("ipv6_trusted_routers.list",
                         write_ipv6_trusted_routers, &snapshot);
}


/* IP reputation observations are stored as an append-history snapshot.
 * Each line is tokenized and validated before it is exposed to callers. */
static int
valid_ip_reputation_observation(
    const struct storage_ip_reputation_observation *entry)
{
    unsigned char address[16];
    char canonical[STORAGE_IP_LEN];
    int family = 0;
    size_t i, source_length;

    if (!entry ||
        !memchr(entry->ip, '\0', sizeof(entry->ip)) ||
        !memchr(entry->source_id, '\0', sizeof(entry->source_id)) ||
        !memchr(entry->status, '\0', sizeof(entry->status)))
        return 0;
    if (inet_pton(AF_INET, entry->ip, address) == 1)
        family = AF_INET;
    else if (inet_pton(AF_INET6, entry->ip, address) == 1)
        family = AF_INET6;
    if (!family || !inet_ntop(family, address, canonical, sizeof(canonical)) ||
        strcmp(canonical, entry->ip) != 0)
        return 0;

    source_length = strlen(entry->source_id);
    if (source_length == 0 || source_length >= sizeof(entry->source_id))
        return 0;
    for (i = 0; i < source_length; i++) {
        unsigned char ch = (unsigned char)entry->source_id[i];
        if (!((ch >= 'a' && ch <= 'z') ||
              (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.'))
            return 0;
    }

    if (strcmp(entry->status, "UNKNOWN") != 0 &&
        strcmp(entry->status, "ASSESSED") != 0 &&
        strcmp(entry->status, "LISTED") != 0 &&
        strcmp(entry->status, "NOT_LISTED") != 0 &&
        strcmp(entry->status, "ERROR") != 0 &&
        strcmp(entry->status, "STALE") != 0 &&
        strcmp(entry->status, "UNAVAILABLE") != 0 &&
        strcmp(entry->status, "UNSUPPORTED") != 0 &&
        strcmp(entry->status, "DISCOVERED") != 0)
        return 0;
    if (entry->checked_at <= 0 || entry->fresh_until < 0 ||
        entry->last_seen < entry->checked_at ||
        (entry->fresh_until > 0 && entry->fresh_until < entry->checked_at))
        return 0;
    if (entry->abuse_metrics_present) {
        size_t n, j;
        if (strcmp(entry->source_id, "abuseipdb") != 0 ||
            strcmp(entry->status, "ASSESSED") != 0 ||
            entry->abuse_confidence_score > 100 ||
            !memchr(entry->abuse_last_reported_at, '\0',
                sizeof(entry->abuse_last_reported_at)))
            return 0;
        n = strlen(entry->abuse_last_reported_at);
        if (strcmp(entry->abuse_last_reported_at, "-") != 0) {
            if (n < 20 || n >= sizeof(entry->abuse_last_reported_at))
                return 0;
            for (j = 0; j < n; j++) {
                unsigned char ch = (unsigned char)entry->abuse_last_reported_at[j];
                if (!((ch >= '0' && ch <= '9') || ch == '-' ||
                      ch == 'T' || ch == ':' || ch == '.' ||
                      ch == 'Z' || ch == '+'))
                    return 0;
            }
        }
    } else if (entry->abuse_confidence_score != 0 ||
               entry->abuse_total_reports != 0 ||
               entry->abuse_last_reported_at[0] != '\0') {
        return 0;
    }
    return 1;
}

static int
parse_ip_reputation_status(const char *text, char status[STORAGE_IP_REPUTATION_STATUS_LEN])
{
    static const char *const values[] = {
        "UNKNOWN", "ASSESSED", "LISTED", "NOT_LISTED", "ERROR", "STALE",
        "UNAVAILABLE", "UNSUPPORTED", "DISCOVERED"
    };
    size_t i;

    for (i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        if (strcmp(text, values[i]) == 0) {
            snprintf(status, STORAGE_IP_REPUTATION_STATUS_LEN, "%s", text);
            return 1;
        }
    }
    return 0;
}

int
storage_load_ip_reputation_history(
    struct storage_ip_reputation_observation *entries,
    size_t capacity, size_t *count)
{
    char line[256], ip[STORAGE_IP_LEN], source[STORAGE_IP_REPUTATION_SOURCE_ID_LEN];
    char status[STORAGE_IP_REPUTATION_STATUS_LEN], checked_text[32], fresh_text[32];
    char seen_text[32], last_reported[STORAGE_IP_REPUTATION_LAST_REPORTED_LEN];
    char score_text[32], reports_text[32], extra;
    FILE *f;
    size_t used = 0;
    int fd, line_rc;

    if (!count || (!entries && capacity) ||
        capacity > STORAGE_IP_REPUTATION_HISTORY_MAX) {
        errno = EINVAL;
        return -1;
    }
    fd = secure_file("ip_reputation_history.list", 0);
    if (fd < 0 && errno == ENOENT) {
        *count = 0;
        return 0;
    }
    if (fd < 0)
        return -1;
    f = fdopen(fd, "r");
    if (!f) {
        storage_cleanup_fd(fd);
        return -1;
    }
    while ((line_rc = read_record(f, line, sizeof(line))) == 1) {
        struct storage_ip_reputation_observation candidate;
        uint64_t checked_value, fresh_value, seen_value = 0;
        uint64_t score_value, reports_value;
        char token_copy[sizeof(line)], *saveptr = NULL, *token;
        size_t token_count = 0;
        int fields, has_seen, has_metrics;

        snprintf(token_copy, sizeof(token_copy), "%s", line);
        for (token = strtok_r(token_copy, " \t", &saveptr); token;
             token = strtok_r(NULL, " \t", &saveptr))
            token_count++;
        has_seen = token_count == 6 || token_count == 9;
        has_metrics = token_count == 8 || token_count == 9;
        if ((token_count != 5 && token_count != 6 &&
             token_count != 8 && token_count != 9) || used >= capacity) {
            errno = EINVAL;
            storage_cleanup_stream(f);
            return -1;
        }
        if (has_seen) {
            fields = sscanf(line,
                "%45s %31s %15s %31s %31s %31s %31s %31s %39s %c",
                ip, source, status, checked_text, fresh_text, seen_text,
                score_text, reports_text, last_reported, &extra);
        } else {
            fields = sscanf(line,
                "%45s %31s %15s %31s %31s %31s %31s %39s %c",
                ip, source, status, checked_text, fresh_text, score_text,
                reports_text, last_reported, &extra);
        }
        if (fields != (int)token_count ||
            !storage_parse_u64_decimal(checked_text, &checked_value) ||
            checked_value == 0 || checked_value > (uint64_t)LLONG_MAX ||
            !storage_parse_u64_decimal(fresh_text, &fresh_value) ||
            fresh_value > (uint64_t)LLONG_MAX) {
            errno = EINVAL;
            storage_cleanup_stream(f);
            return -1;
        }
        memset(&candidate, 0, sizeof(candidate));
        snprintf(candidate.ip, sizeof(candidate.ip), "%s", ip);
        snprintf(candidate.source_id, sizeof(candidate.source_id), "%s", source);
        if (!parse_ip_reputation_status(status, candidate.status)) {
            errno = EINVAL;
            storage_cleanup_stream(f);
            return -1;
        }
        candidate.checked_at = (time_t)checked_value;
        candidate.fresh_until = (time_t)fresh_value;
        if (has_seen) {
            if (!storage_parse_u64_decimal(seen_text, &seen_value) ||
                seen_value < checked_value || seen_value > (uint64_t)LLONG_MAX) {
                errno = EINVAL;
                storage_cleanup_stream(f);
                return -1;
            }
            candidate.last_seen = (time_t)seen_value;
        } else {
            candidate.last_seen = candidate.checked_at;
        }
        if ((uint64_t)candidate.checked_at != checked_value ||
            (uint64_t)candidate.fresh_until != fresh_value ||
            (has_seen && (uint64_t)candidate.last_seen != seen_value)) {
            errno = EINVAL;
            storage_cleanup_stream(f);
            return -1;
        }
        if (has_metrics) {
            const char *metric_score = has_seen ? score_text : score_text;
            const char *metric_reports = reports_text;
            if (!storage_parse_u64_decimal(metric_score, &score_value) ||
                score_value > 100 ||
                !storage_parse_u64_decimal(metric_reports, &reports_value) ||
                reports_value > UINT32_MAX) {
                errno = EINVAL;
                storage_cleanup_stream(f);
                return -1;
            }
            candidate.abuse_metrics_present = 1;
            candidate.abuse_confidence_score = (uint32_t)score_value;
            candidate.abuse_total_reports = (uint32_t)reports_value;
            snprintf(candidate.abuse_last_reported_at,
                sizeof(candidate.abuse_last_reported_at), "%s", last_reported);
        }
        if (!valid_ip_reputation_observation(&candidate)) {
            errno = EINVAL;
            storage_cleanup_stream(f);
            return -1;
        }
        entries[used++] = candidate;
    }
    if (line_rc < 0) {
        storage_cleanup_stream(f);
        return -1;
    }
    if (storage_close_stream(f, STORAGE_TEST_FAIL_READ_CLOSE) != 0)
        return -1;
    *count = used;
    return 0;
}

struct ip_reputation_history_data {
    const struct storage_ip_reputation_observation *entries;
    size_t count;
};

static int
write_ip_reputation_history(FILE *f, const void *data)
{
    const struct ip_reputation_history_data *snapshot = data;
    size_t i;

    for (i = 0; i < snapshot->count; i++) {
        const struct storage_ip_reputation_observation *entry =
            &snapshot->entries[i];
        if (!valid_ip_reputation_observation(entry))
            return -1;
        if (entry->abuse_metrics_present) {
            if (fprintf(f, "%s %s %s %lld %lld %lld %u %u %s\n",
                    entry->ip, entry->source_id, entry->status,
                    (long long)entry->checked_at, (long long)entry->fresh_until,
                    (long long)entry->last_seen, entry->abuse_confidence_score,
                    entry->abuse_total_reports, entry->abuse_last_reported_at) < 0)
                return -1;
        } else if (fprintf(f, "%s %s %s %lld %lld %lld\n", entry->ip,
                    entry->source_id, entry->status,
                    (long long)entry->checked_at,
                    (long long)entry->fresh_until,
                    (long long)entry->last_seen) < 0) {
            return -1;
        }
    }
    return 0;
}

int
storage_save_ip_reputation_history(
    const struct storage_ip_reputation_observation *entries, size_t count)
{
    struct ip_reputation_history_data snapshot;

    if ((!entries && count) || count > STORAGE_IP_REPUTATION_HISTORY_MAX)
        return -1;
    snapshot.entries = entries;
    snapshot.count = count;
    return atomic_writer("ip_reputation_history.list",
                         write_ip_reputation_history, &snapshot);
}


struct ip_reputation_feed_snapshot_data {
    const void *bytes;
    size_t length;
};

static int
ip_reputation_feed_source_id_valid(const char *source_id)
{
    size_t i, length;

    if (!source_id)
        return 0;
    length = strnlen(source_id, STORAGE_IP_REPUTATION_FEED_ID_LEN);
    if (length == 0 || length == STORAGE_IP_REPUTATION_FEED_ID_LEN)
        return 0;
    for (i = 0; i < length; i++) {
        unsigned char ch = (unsigned char)source_id[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
              ch == '_' || ch == '-'))
            return 0;
    }
    return 1;
}

static int
write_ip_reputation_feed_snapshot(FILE *f, const void *data)
{
    const struct ip_reputation_feed_snapshot_data *snapshot = data;

    if (!f || !snapshot || !snapshot->bytes || snapshot->length == 0 ||
        snapshot->length > STORAGE_IP_REPUTATION_FEED_MAX_BYTES)
        return -1;
    return fwrite(snapshot->bytes, 1, snapshot->length, f) ==
           snapshot->length ? 0 : -1;
}

int
storage_save_ip_reputation_feed_snapshot(const char *source_id,
                                         const void *data, size_t length)
{
    char name[STORAGE_IP_REPUTATION_FEED_ID_LEN + 16];
    struct ip_reputation_feed_snapshot_data snapshot;

    if (!ip_reputation_feed_source_id_valid(source_id) || !data ||
        length == 0 || length > STORAGE_IP_REPUTATION_FEED_MAX_BYTES) {
        errno = EINVAL;
        return -1;
    }
    if (snprintf(name, sizeof(name), "ip_feed_%s.snapshot", source_id) >=
        (int)sizeof(name)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    snapshot.bytes = data;
    snapshot.length = length;
    return atomic_writer(name, write_ip_reputation_feed_snapshot, &snapshot);
}


struct tor_directory_cache_data {
    const void *bytes;
    size_t length;
};

static int
write_tor_directory_cache(FILE *f, const void *data)
{
    const struct tor_directory_cache_data *cache = data;
    if (!f || !cache || !cache->bytes || cache->length == 0 ||
        cache->length > STORAGE_TOR_DIRECTORY_CACHE_MAX_BYTES)
        return -1;
    return fwrite(cache->bytes, 1, cache->length, f) == cache->length ? 0 : -1;
}

int
storage_save_tor_directory_cache(const void *data, size_t length)
{
    struct tor_directory_cache_data cache;
    if (!data || length == 0 ||
        length > STORAGE_TOR_DIRECTORY_CACHE_MAX_BYTES) {
        errno = EINVAL;
        return -1;
    }
    cache.bytes = data;
    cache.length = length;
    return atomic_writer("tor_directory.cache", write_tor_directory_cache, &cache);
}

int
storage_load_tor_directory_cache(const void *data, size_t capacity, size_t *length)
{
    struct stat st;
    unsigned char extra;
    size_t used = 0;
    int fd, saved;
    if (!data || capacity == 0 || !length) {
        errno = EINVAL;
        return -1;
    }
    *length = 0;
    fd = secure_file("tor_directory.cache", 0);
    if (fd < 0) return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uintmax_t)st.st_size > STORAGE_TOR_DIRECTORY_CACHE_MAX_BYTES ||
        (uintmax_t)st.st_size > capacity) {
        saved = errno ? errno : EINVAL;
        (void)close(fd);
        errno = saved;
        return -1;
    }
    while (used < (size_t)st.st_size) {
        ssize_t got = read(fd, (unsigned char *)data + used,
            (size_t)st.st_size - used);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) {
            saved = got == 0 ? EIO : errno;
            (void)close(fd);
            errno = saved;
            return -1;
        }
        used += (size_t)got;
    }
    if (read(fd, &extra, 1) != 0) {
        saved = errno ? errno : EIO;
        (void)close(fd);
        errno = saved;
        return -1;
    }
    if (close(fd) != 0) return -1;
    *length = used;
    return 0;
}

int
storage_load_tor_directory_cache_optional(void *data, size_t capacity, size_t *length)
{
    int rc;
    if (length) *length = 0;
    errno = 0;
    rc = storage_load_tor_directory_cache(data, capacity, length);
    if (rc == 0) return 0;
    if (errno == ENOENT) return 1;
    return -1;
}

int
storage_load_ip_reputation_feed_snapshot(const char *source_id, void *data,
                                         size_t capacity, size_t *length)
{
    char name[STORAGE_IP_REPUTATION_FEED_ID_LEN + 16];
    struct stat st;
    unsigned char extra;
    size_t used;
    int fd, saved;

    if (!ip_reputation_feed_source_id_valid(source_id) || !data ||
        capacity == 0 || !length) {
        errno = EINVAL;
        return -1;
    }
    if (snprintf(name, sizeof(name), "ip_feed_%s.snapshot", source_id) >=
        (int)sizeof(name)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    fd = secure_file(name, 0);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 ||
        (uintmax_t)st.st_size > STORAGE_IP_REPUTATION_FEED_MAX_BYTES ||
        (uintmax_t)st.st_size > capacity) {
        saved = errno ? errno : EINVAL;
        (void)close(fd);
        errno = saved;
        return -1;
    }
    used = 0;
    while (used < (size_t)st.st_size) {
        ssize_t got = read(fd, (unsigned char *)data + used,
                           (size_t)st.st_size - used);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            saved = got == 0 ? EIO : errno;
            (void)close(fd);
            errno = saved;
            return -1;
        }
        used += (size_t)got;
    }
    if (read(fd, &extra, 1) != 0) {
        saved = errno ? errno : EIO;
        (void)close(fd);
        errno = saved;
        return -1;
    }
    if (close(fd) != 0)
        return -1;
    *length = used;
    return 0;
}

int
storage_load_ip_reputation_feed_snapshot_optional(const char *source_id,
                                         void *data, size_t capacity,
                                         size_t *length)
{
    int rc;

    if (length)
        *length = 0;
    errno = 0;
    rc = storage_load_ip_reputation_feed_snapshot(source_id, data,
        capacity, length);
    if (rc == 0)
        return 0;
    if (errno == ENOENT)
        return 1;
    return -1;
}
