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
    char rotate_path[] = "/tmp/airbotz-logger-rotate.XXXXXX";
    char rotated_path[] = "/tmp/airbotz-logger-rotated.XXXXXX";
    char truncate_path[] = "/tmp/airbotz-logger-truncate.XXXXXX";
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
    assert(logger_log_sync("TEST", "durable logger regression") == 0);
    logger_close();

    fd = open(regular, O_RDONLY);
    assert(fd >= 0);
    n = read(fd, buffer, sizeof(buffer) - 1);
    assert(n > 0);
    buffer[n] = '\0';
    assert(strstr(buffer, "logger hardening regression") != NULL);
    assert(strstr(buffer, "durable logger regression") != NULL);
    assert(close(fd) == 0);
    assert(unlink(regular) == 0);

    /* Rename-and-create rotation switches subsequent writes to the new file. */
    fd = mkstemp(rotate_path);
    assert(fd >= 0);
    assert(close(fd) == 0);
    fd = mkstemp(rotated_path);
    assert(fd >= 0);
    assert(close(fd) == 0);
    assert(unlink(rotated_path) == 0);
    assert(logger_init(rotate_path) == 0);
    logger_log("TEST", "before rename rotation");
    assert(rename(rotate_path, rotated_path) == 0);
    fd = open(rotate_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0);
    assert(close(fd) == 0);
    logger_log("TEST", "after rename rotation");
    logger_close();

    fd = open(rotated_path, O_RDONLY);
    assert(fd >= 0);
    n = read(fd, buffer, sizeof(buffer) - 1);
    assert(n > 0);
    buffer[n] = '\0';
    assert(strstr(buffer, "before rename rotation") != NULL);
    assert(strstr(buffer, "after rename rotation") == NULL);
    assert(close(fd) == 0);
    fd = open(rotate_path, O_RDONLY);
    assert(fd >= 0);
    n = read(fd, buffer, sizeof(buffer) - 1);
    assert(n > 0);
    buffer[n] = '\0';
    assert(strstr(buffer, "after rename rotation") != NULL);
    assert(close(fd) == 0);
    assert(unlink(rotated_path) == 0);
    assert(unlink(rotate_path) == 0);

    /* Copy-truncate rotation resynchronizes the stream to the new end. */
    fd = mkstemp(truncate_path);
    assert(fd >= 0);
    assert(close(fd) == 0);
    assert(logger_init(truncate_path) == 0);
    logger_log("TEST", "before copy truncate");
    fd = open(truncate_path, O_WRONLY | O_TRUNC);
    assert(fd >= 0);
    assert(close(fd) == 0);
    logger_log("TEST", "after copy truncate");
    logger_close();
    fd = open(truncate_path, O_RDONLY);
    assert(fd >= 0);
    n = read(fd, buffer, sizeof(buffer) - 1);
    assert(n > 0);
    buffer[n] = '\0';
    assert(strstr(buffer, "after copy truncate") != NULL);
    assert(strstr(buffer, "before copy truncate") == NULL);
    assert(close(fd) == 0);
    assert(unlink(truncate_path) == 0);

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

    /* Reinitialization replaces the stream only after the new one is ready. */
    fd = mkstemp(regular);
    assert(fd >= 0);
    assert(close(fd) == 0);
    fd = mkstemp(target);
    assert(fd >= 0);
    assert(close(fd) == 0);
    fd = mkstemp(linkpath);
    assert(fd >= 0);
    assert(close(fd) == 0);
    assert(unlink(linkpath) == 0);
    assert(symlink(target, linkpath) == 0);
    assert(logger_init(regular) == 0);
    logger_log("TEST", "active logger before failed reinit");
    assert(logger_init(linkpath) == -1);
    logger_log("TEST", "active logger after failed reinit");
    assert(logger_init(target) == 0);
    logger_log("TEST", "replacement logger active");
    assert(logger_init(NULL) == 0);
    logger_close();

    fd = open(regular, O_RDONLY);
    assert(fd >= 0);
    n = read(fd, buffer, sizeof(buffer) - 1);
    assert(n > 0);
    buffer[n] = '\0';
    assert(strstr(buffer, "active logger before failed reinit") != NULL);
    assert(strstr(buffer, "active logger after failed reinit") != NULL);
    assert(strstr(buffer, "replacement logger active") == NULL);
    assert(close(fd) == 0);
    fd = open(target, O_RDONLY);
    assert(fd >= 0);
    n = read(fd, buffer, sizeof(buffer) - 1);
    assert(n > 0);
    buffer[n] = '\0';
    assert(strstr(buffer, "replacement logger active") != NULL);
    assert(close(fd) == 0);
    assert(unlink(regular) == 0);
    assert(unlink(linkpath) == 0);
    assert(unlink(target) == 0);

    /* Repeated identical messages are suppressed within their interval. */
    fd = mkstemp(regular);
    assert(fd >= 0);
    assert(close(fd) == 0);
    assert(logger_init(regular) == 0);
    logger_log_rate_limited("TEST", 1, "rate limit regression");
    logger_log_rate_limited("TEST", 1, "rate limit regression");
    sleep(2);
    logger_log_rate_limited("TEST", 1, "rate limit regression");
    logger_close();
    fd = open(regular, O_RDONLY);
    assert(fd >= 0);
    n = read(fd, buffer, sizeof(buffer) - 1);
    assert(n > 0);
    buffer[n] = '\0';
    assert(strstr(buffer, "rate limit regression") != NULL);
    assert(strstr(strstr(buffer, "rate limit regression") + 1,
                  "rate limit regression") != NULL);
    assert(strstr(buffer, "suppressed=1") != NULL);
    assert(close(fd) == 0);
    assert(unlink(regular) == 0);

    /* A stderr fallback is not an acceptable durable audit destination. */
    assert(logger_init(NULL) == 0);
    assert(logger_log_sync("TEST", "must not use stderr") == -1);
    logger_close();

    puts("PASS: logger append, durable fsync, rotation, symlink and non-regular-file rejection");
    return 0;
}
