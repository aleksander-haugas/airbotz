#include "logger.h"
#include "path_security.h"
#include <stdio.h>
#include <stdarg.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>

static FILE *out;

int
logger_init(const char *path)
{
    int fd;
    struct stat st;
    FILE *stream;

    if (!path) {
        out = stderr;
        return 0;
    }

    /*
     * Do not follow a symlink at the final path component. Validate the
     * descriptor actually opened rather than a separate pathname stat.
     * Require ownership by the daemon's effective UID and restrict both new
     * and pre-existing log files to owner-only access.
     */
    fd = path_open_file(path, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (fd < 0) {
        out = NULL;
        return -1;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || fchmod(fd, 0600) != 0) {
        close(fd);
        out = NULL;
        return -1;
    }

    stream = fdopen(fd, "a");
    if (!stream) {
        close(fd);
        out = NULL;
        return -1;
    }

    out = stream;
    return 0;
}

void
logger_log(const char *level, const char *fmt, ...)
{
    time_t now = time(NULL);
    struct tm tmv;
    char stamp[32];
    va_list ap;

    if (!out)
        out = stderr;
    localtime_r(&now, &tmv);
    strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%S", &tmv);
    fprintf(out, "%s [%s] ", stamp, level ? level : "INFO");
    va_start(ap, fmt);
    vfprintf(out, fmt, ap);
    va_end(ap);
    fputc('\n', out);
    fflush(out);
}


#define LOGGER_RATE_LIMIT_MAX 256
#define LOGGER_RATE_LIMIT_KEY_MAX 2048
struct logger_rate_limit_entry {
    int used;
    char key[LOGGER_RATE_LIMIT_KEY_MAX];
    struct timespec last_emitted;
    unsigned suppressed;
};
static struct logger_rate_limit_entry logger_rate_limits[LOGGER_RATE_LIMIT_MAX];

void
logger_log_rate_limited(const char *level, unsigned interval_seconds,
                        const char *fmt, ...)
{
    char message[LOGGER_RATE_LIMIT_KEY_MAX];
    char output[LOGGER_RATE_LIMIT_KEY_MAX + 64];
    va_list ap;
    struct timespec now;
    struct logger_rate_limit_entry *slot = NULL, *oldest = NULL;
    size_t i;
    int written;

    if (!fmt || clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;
    va_start(ap, fmt);
    written = vsnprintf(message, sizeof(message), fmt, ap);
    va_end(ap);
    if (written < 0)
        return;
    message[sizeof(message) - 1] = '\0';

    for (i = 0; i < LOGGER_RATE_LIMIT_MAX; i++) {
        struct logger_rate_limit_entry *entry = &logger_rate_limits[i];
        if (entry->used && strcmp(entry->key, message) == 0) {
            slot = entry;
            break;
        }
        if (!entry->used) {
            if (!slot)
                slot = entry;
        } else if (!oldest ||
            entry->last_emitted.tv_sec < oldest->last_emitted.tv_sec ||
            (entry->last_emitted.tv_sec == oldest->last_emitted.tv_sec &&
             entry->last_emitted.tv_nsec < oldest->last_emitted.tv_nsec)) {
            oldest = entry;
        }
    }
    if (!slot)
        slot = oldest;
    if (!slot)
        return;
    if (slot->used && strcmp(slot->key, message) == 0) {
        time_t elapsed = now.tv_sec - slot->last_emitted.tv_sec;
        if (elapsed < (time_t)interval_seconds) {
            slot->suppressed++;
            return;
        }
        (void)snprintf(output, sizeof(output), "%s suppressed=%u",
                       message, slot->suppressed);
    } else {
        memset(slot, 0, sizeof(*slot));
        (void)snprintf(output, sizeof(output), "%s", message);
    }
    (void)snprintf(slot->key, sizeof(slot->key), "%s", message);
    slot->last_emitted = now;
    slot->used = 1;
    slot->suppressed = 0;
    logger_log(level, "%s", output);
}

void
logger_close(void)
{
    if (out && out != stderr)
        fclose(out);
    out = NULL;
}
