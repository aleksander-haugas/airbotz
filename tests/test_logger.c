#include "logger.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

int
main(void)
{
    char regular[] = "/tmp/airbotz-logger.XXXXXX";
    char target[] = "/tmp/airbotz-logger-target.XXXXXX";
    char linkpath[] = "/tmp/airbotz-logger-link.XXXXXX";
    char directory[] = "/tmp/airbotz-logger-dir.XXXXXX";
    char buffer[256];
    int fd;
    struct stat st;
    ssize_t n;

    /* A regular file remains appendable and receives the log record. */
    fd = mkstemp(regular);
    assert(fd >= 0);
    assert(fchmod(fd, 0644) == 0);
    assert(close(fd) == 0);
    assert(logger_init(regular) == 0);
    assert(stat(regular, &st) == 0);
    assert((st.st_mode & 0777) == 0600);
    assert(st.st_uid == geteuid());
    logger_log("TEST", "logger hardening regression");
    logger_close();

    fd = open(regular, O_RDONLY);
    assert(fd >= 0);
    n = read(fd, buffer, sizeof(buffer) - 1);
    assert(n > 0);
    buffer[n] = '\0';
    assert(strstr(buffer, "logger hardening regression") != NULL);
    assert(close(fd) == 0);
    assert(unlink(regular) == 0);

    /* A final-component symlink must not be followed or modified. */
    fd = mkstemp(target);
    assert(fd >= 0);
    assert(close(fd) == 0);
    fd = mkstemp(linkpath);
    assert(fd >= 0);
    assert(close(fd) == 0);
    assert(unlink(linkpath) == 0);
    assert(symlink(target, linkpath) == 0);
    assert(logger_init(linkpath) == -1);
    logger_close();
    fd = open(target, O_RDONLY);
    assert(fd >= 0);
    assert(read(fd, buffer, sizeof(buffer)) == 0);
    assert(close(fd) == 0);
    assert(unlink(linkpath) == 0);
    assert(unlink(target) == 0);

    /* Directories and other non-regular objects are rejected. */
    assert(mkdtemp(directory) != NULL);
    assert(logger_init(directory) == -1);
    logger_close();
    assert(rmdir(directory) == 0);

    puts("PASS: logger regular-file append, symlink rejection and non-regular-file rejection");
    return 0;
}
