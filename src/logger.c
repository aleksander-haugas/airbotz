#include "logger.h"
#include <stdio.h>
#include <stdarg.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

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
     * Ownership and existing-file mode policy remain under SSH-10 review.
     */
    fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0600);
    if (fd < 0) {
        out = NULL;
        return -1;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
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

void
logger_close(void)
{
    if (out && out != stderr)
        fclose(out);
    out = NULL;
}
