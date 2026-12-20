#include "rc_dependencies_scan.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define RC_DEPENDENCY_FILE_MAX 65536U

static int
safe_name(const char *name)
{
    size_t i, length;

    if (!name || (length = strlen(name)) == 0 ||
        length >= RC_DEPENDENCY_SERVICE_NAME_MAX)
        return 0;
    for (i = 0; i < length; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'))
            return 0;
    }
    return strcmp(name, ".") != 0 && strcmp(name, "..") != 0;
}

static int
read_script(int directory_fd, const char *name,
            char data[RC_DEPENDENCY_FILE_MAX], size_t *length)
{
    struct stat before, after;
    int fd;
    size_t used = 0;

    if (fstatat(directory_fd, name, &before, AT_SYMLINK_NOFOLLOW) != 0)
        return -1;
    if (!S_ISREG(before.st_mode) || (before.st_mode & 0111) == 0 || before.st_size < 0 ||
        (uintmax_t)before.st_size > RC_DEPENDENCY_FILE_MAX)
        return 1;

    fd = openat(directory_fd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return errno == ELOOP ? 1 : -1;
    if (fstat(fd, &after) != 0 || !S_ISREG(after.st_mode) ||
        before.st_dev != after.st_dev || before.st_ino != after.st_ino ||
        after.st_size < 0 ||
        (uintmax_t)after.st_size > RC_DEPENDENCY_FILE_MAX) {
        close(fd);
        return 1;
    }

    while (used < RC_DEPENDENCY_FILE_MAX) {
        ssize_t got = read(fd, data + used, RC_DEPENDENCY_FILE_MAX - used);
        if (got > 0) {
            used += (size_t)got;
            continue;
        }
        if (got == 0)
            break;
        if (errno == EINTR)
            continue;
        close(fd);
        return -1;
    }
    close(fd);
    if (used == RC_DEPENDENCY_FILE_MAX)
        return -1;
    *length = used;
    return 0;
}

static int
compare_services(const void *left, const void *right)
{
    const struct rc_dependency_service *a = left;
    const struct rc_dependency_service *b = right;
    int origin = strcmp(a->origin, b->origin);
    return origin != 0 ? origin : strcmp(a->name, b->name);
}

static int
scan_directory(const char *path, const char *origin,
               struct rc_dependency_service *services,
               size_t capacity, size_t *count, int optional)
{
    int directory_fd;
    DIR *directory;
    struct dirent *entry;

    directory_fd = open(path, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (directory_fd < 0) {
        if (optional && errno == ENOENT)
            return 0;
        return -1;
    }
    directory = fdopendir(directory_fd);
    if (!directory) {
        close(directory_fd);
        return -1;
    }

    errno = 0;
    while ((entry = readdir(directory)) != NULL) {
        char data[RC_DEPENDENCY_FILE_MAX];
        struct rc_dependency_metadata metadata;
        size_t length = 0;
        int rc;

        if (!safe_name(entry->d_name))
            continue;
        rc = read_script(dirfd(directory), entry->d_name, data, &length);
        if (rc == 1)
            continue;
        if (rc != 0) {
            closedir(directory);
            return -1;
        }
        if (rc_dependencies_parse(data, length, &metadata) != 0) {
            /* Malformed metadata is not silently treated as no dependencies. */
            closedir(directory);
            return -1;
        }
        if (*count >= capacity) {
            closedir(directory);
            return -1;
        }
        (void)snprintf(services[*count].name,
            sizeof(services[*count].name), "%s", entry->d_name);
        (void)snprintf(services[*count].origin,
            sizeof(services[*count].origin), "%s", origin);
        services[*count].metadata = metadata;
        (*count)++;
        errno = 0;
    }
    if (errno != 0) {
        closedir(directory);
        return -1;
    }
    return closedir(directory) == 0 ? 0 : -1;
}

int
rc_dependencies_scan(const char *system_dir, const char *local_dir,
                     struct rc_dependency_service *services,
                     size_t capacity, size_t *service_count)
{
    size_t count = 0;

    if (!system_dir || !local_dir || !services || !service_count ||
        capacity == 0 || capacity > RC_DEPENDENCY_SERVICES_MAX)
        return -1;
    memset(services, 0, capacity * sizeof(services[0]));
    *service_count = 0;
    if (scan_directory(system_dir, "system", services, capacity,
            &count, 0) != 0 ||
        scan_directory(local_dir, "third_party", services, capacity,
            &count, 1) != 0) {
        memset(services, 0, capacity * sizeof(services[0]));
        return -1;
    }
    qsort(services, count, sizeof(services[0]), compare_services);
    *service_count = count;
    return 0;
}
