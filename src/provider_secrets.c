#define _POSIX_C_SOURCE 200809L
#include "provider_secrets.h"
#include "path_security.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PROVIDER_SECRET_FILE_LIMIT 2048

int
provider_secrets_validate_value(const char *value)
{
    const unsigned char *p;
    size_t length;

    if (!value)
        return 0;
    length = strlen(value);
    if (length > PROVIDER_SECRET_MAX)
        return 0;
    for (p = (const unsigned char *)value; *p; p++) {
        if (*p < 0x21 || *p > 0x7e)
            return 0;
    }
    return 1;
}

int
provider_secrets_load(const char *path, struct provider_secrets *secrets)
{
    struct stat st;
    char line[PROVIDER_SECRET_FILE_LIMIT];
    FILE *stream;
    int fd, header_seen = 0, abuse_seen = 0, spamhaus_seen = 0;
    int read_error, close_error;
    int line_count = 0;

    if (!path || !secrets) {
        errno = EINVAL;
        return -1;
    }
    memset(secrets, 0, sizeof(*secrets));
    fd = path_open_file(path, O_RDONLY, 0);
    if (fd < 0) {
        if (errno == ENOENT)
            return 1;
        return -1;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0077) != 0 ||
        st.st_size < 0 || st.st_size > PROVIDER_SECRET_FILE_LIMIT) {
        close(fd);
        errno = EPERM;
        return -1;
    }
    stream = fdopen(fd, "r");
    if (!stream) {
        close(fd);
        return -1;
    }
    while (fgets(line, sizeof(line), stream)) {
        char *equals;
        size_t length = strlen(line);
        line_count++;
        if (length == 0 || line[length - 1] != '\n' ||
            memchr(line, '\0', length) != NULL) {
            fclose(stream);
            errno = EINVAL;
            return -1;
        }
        line[--length] = '\0';
        if (line_count == 1) {
            if (strcmp(line, "AIRBOTZ_PROVIDER_SECRETS 1") != 0) {
                fclose(stream);
                errno = EINVAL;
                return -1;
            }
            header_seen = 1;
            continue;
        }
        equals = strchr(line, '=');
        if (!equals) {
            fclose(stream);
            errno = EINVAL;
            return -1;
        }
        *equals++ = '\0';
        if (!provider_secrets_validate_value(equals)) {
            fclose(stream);
            errno = EINVAL;
            return -1;
        }
        if (strcmp(line, "abuseipdb") == 0 && !abuse_seen) {
            snprintf(secrets->abuseipdb, sizeof(secrets->abuseipdb), "%s", equals);
            abuse_seen = 1;
        } else if (strcmp(line, "spamhaus_dqs") == 0 && !spamhaus_seen) {
            snprintf(secrets->spamhaus_dqs, sizeof(secrets->spamhaus_dqs), "%s", equals);
            spamhaus_seen = 1;
        } else {
            fclose(stream);
            errno = EINVAL;
            return -1;
        }
    }
    read_error = ferror(stream);
    close_error = fclose(stream);
    if (read_error || close_error != 0 || !header_seen || line_count > 3) {
        memset(secrets, 0, sizeof(*secrets));
        errno = EINVAL;
        return -1;
    }
    return 0;
}

static int
write_all(int fd, const char *data, size_t length)
{
    size_t offset = 0;
    while (offset < length) {
        ssize_t count = write(fd, data + offset, length - offset);
        if (count > 0)
            offset += (size_t)count;
        else if (count < 0 && errno == EINTR)
            continue;
        else
            return -1;
    }
    return 0;
}

int
provider_secrets_save(const char *path, const struct provider_secrets *secrets)
{
    char temporary[PATH_MAX], directory[PATH_MAX];
    char contents[PROVIDER_SECRET_FILE_LIMIT];
    const char *slash;
    int fd = -1, dirfd = -1, rc = -1, length, renamed = 0;
    struct stat st;

    if (!path || !secrets ||
        !provider_secrets_validate_value(secrets->abuseipdb) ||
        !provider_secrets_validate_value(secrets->spamhaus_dqs) ||
        path_parent_is_trusted(path) != 0) {
        errno = EINVAL;
        return -1;
    }
    slash = strrchr(path, '/');
    if (!slash || slash == path || slash[1] == '\0' ||
        (size_t)(slash - path) >= sizeof(directory)) {
        errno = EINVAL;
        return -1;
    }
    memcpy(directory, path, (size_t)(slash - path));
    directory[slash - path] = '\0';
    if (snprintf(temporary, sizeof(temporary), "%s.tmp.XXXXXX", path) >=
        (int)sizeof(temporary)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    length = snprintf(contents, sizeof(contents),
        "AIRBOTZ_PROVIDER_SECRETS 1\nabuseipdb=%s\nspamhaus_dqs=%s\n",
        secrets->abuseipdb, secrets->spamhaus_dqs);
    if (length < 0 || (size_t)length >= sizeof(contents)) {
        errno = EOVERFLOW;
        return -1;
    }
    fd = mkstemp(temporary);
    if (fd < 0)
        return -1;
    if (fchmod(fd, 0600) != 0 || fstat(fd, &st) != 0 ||
        !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0077) != 0 ||
        write_all(fd, contents, (size_t)length) != 0 ||
        fsync(fd) != 0)
        goto out;
    if (close(fd) != 0) {
        fd = -1;
        goto out;
    }
    fd = -1;
    if (rename(temporary, path) != 0)
        goto out;
    renamed = 1;
    dirfd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0 || fsync(dirfd) != 0) {
        rc = -2;
        goto out;
    }
    rc = 0;
out:
    {
        int saved = errno;
        if (fd >= 0)
            close(fd);
        if (dirfd >= 0)
            close(dirfd);
        if (rc == -1 && !renamed)
            unlink(temporary);
        errno = saved;
    }
    return rc;
}

int
provider_secrets_clear(const char *path, struct provider_secrets *secrets,
                       const char *provider)
{
    if (!secrets || !provider) {
        errno = EINVAL;
        return -1;
    }
    if (strcmp(provider, "abuseipdb") == 0)
        secrets->abuseipdb[0] = '\0';
    else if (strcmp(provider, "spamhaus") == 0)
        secrets->spamhaus_dqs[0] = '\0';
    else {
        errno = EINVAL;
        return -1;
    }
    return provider_secrets_save(path, secrets);
}
