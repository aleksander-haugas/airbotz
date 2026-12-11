#include "logger.h"
#include "path_security.h"
#include <stdio.h>
#include <stdarg.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>

static FILE *out;
static char *out_path;

static FILE *
logger_open_stream(const char *path)
{
    int fd;
    struct stat st;
    FILE *stream;

    /*
     * Open through the shared descriptor-based path validator. The final
     * component is never followed if it is a symlink; validate the descriptor
     * actually opened, and keep the log owner-only.
     */
    fd = path_open_file(path, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (fd < 0)
        return NULL;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return NULL;
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
        close(fd);
        errno = EPERM;
        return NULL;
    }
    if (fchmod(fd, 0600) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return NULL;
    }
    stream = fdopen(fd, "a");
    if (!stream) {
        int saved = errno;
        close(fd);
        errno = saved;
        return NULL;
    }
    return stream;
}

/*
 * Reopen after rename/create rotation. For copy-truncate, detect a file whose
 * current size is behind the stream offset and resynchronize to its new end.
 * If the configured path is temporarily absent or unsafe, retain the already
 * open descriptor rather than following an untrusted replacement.
 */
static void
logger_refresh_stream(void)
{
    struct stat active_st, path_st;
    off_t position;
    FILE *replacement;

    if (!out || out == stderr || !out_path)
        return;
    if (fflush(out) != 0 || fstat(fileno(out), &active_st) != 0)
        return;

    if (lstat(out_path, &path_st) != 0)
        return;
    if (!S_ISREG(path_st.st_mode))
        return;

    if (active_st.st_dev == path_st.st_dev &&
        active_st.st_ino == path_st.st_ino) {
        position = ftello(out);
        if (position >= 0 && path_st.st_size < position) {
            clearerr(out);
            (void)fseeko(out, 0, SEEK_END);
        }
        return;
    }

    replacement = logger_open_stream(out_path);
    if (!replacement)
        return;
    {
        FILE *previous = out;
        out = replacement;
        fclose(previous);
    }
}

int
logger_init(const char *path)
{
    FILE *stream = stderr;
    FILE *previous;
    char *new_path = NULL;

    if (path) {
        stream = logger_open_stream(path);
        if (!stream)
            return -1;
        new_path = strdup(path);
        if (!new_path) {
            int saved = errno;
            fclose(stream);
            errno = saved;
            return -1;
        }
    }

    /* Keep the active logger until its replacement is fully ready. */
    previous = out;
    out = stream;
    free(out_path);
    out_path = new_path;
    if (previous && previous != stderr)
        fclose(previous);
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
    logger_refresh_stream();
    localtime_r(&now, &tmv);
    strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%S", &tmv);
    fprintf(out, "%s [%s] ", stamp, level ? level : "INFO");
    va_start(ap, fmt);
    vfprintf(out, fmt, ap);
    va_end(ap);
    fputc('\n', out);
    fflush(out);
}


/* Durable audit write for security-sensitive state transitions. */
int
logger_log_sync(const char *level, const char *fmt, ...)
{
    time_t now;
    struct tm tmv;
    char stamp[32];
    va_list ap;
    int saved;

    if (!out || out == stderr || !fmt) {
        errno = EIO;
        return -1;
    }
    logger_refresh_stream();
    if (!out || out == stderr) {
        errno = EIO;
        return -1;
    }
    now = time(NULL);
    if (localtime_r(&now, &tmv) == NULL ||
        strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%S", &tmv) == 0) {
        errno = EIO;
        return -1;
    }
    if (fprintf(out, "%s [%s] ", stamp, level ? level : "INFO") < 0) {
        saved = errno ? errno : EIO;
        clearerr(out);
        errno = saved;
        return -1;
    }
    va_start(ap, fmt);
    if (vfprintf(out, fmt, ap) < 0) {
        va_end(ap);
        saved = errno ? errno : EIO;
        clearerr(out);
        errno = saved;
        return -1;
    }
    va_end(ap);
    if (fputc('\n', out) == EOF || fflush(out) != 0) {
        saved = errno ? errno : EIO;
        clearerr(out);
        errno = saved;
        return -1;
    }
    if (fsync(fileno(out)) != 0) {
        saved = errno;
        clearerr(out);
        errno = saved;
        return -1;
    }
    return 0;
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
        time_t elapsed_seconds = now.tv_sec - slot->last_emitted.tv_sec;
        long elapsed_nanoseconds = now.tv_nsec - slot->last_emitted.tv_nsec;
        if (elapsed_nanoseconds < 0) {
            elapsed_seconds--;
            elapsed_nanoseconds += 1000000000L;
        }
        if (elapsed_seconds < (time_t)interval_seconds) {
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
    free(out_path);
    out_path = NULL;
}
