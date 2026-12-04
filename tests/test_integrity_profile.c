#include "integrity_profile.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>

static int
has_path(const struct integrity_entry *entries, size_t count, const char *path)
{
    size_t i;
    for (i = 0; i < count; i++)
        if (strcmp(entries[i].path, path) == 0)
            return 1;
    return 0;
}

int
main(void)
{
    char base[] = "/tmp/airbotz-profile.XXXXXX";
    char *dir = mkdtemp(base);
    char a[1024], b[1024], f[1024];
    struct integrity_scan_root roots[2];
    struct integrity_entry *entries = NULL;
    struct integrity_scan_stats stats;
    size_t count = 0;
    int fd;

    assert(dir != NULL);
    assert(snprintf(a, sizeof(a), "%s/a", dir) > 0);
    assert(snprintf(b, sizeof(b), "%s/b", dir) > 0);
    assert(mkdir(a, 0700) == 0 && mkdir(b, 0700) == 0);
    assert(snprintf(f, sizeof(f), "%s/file", a) > 0);
    fd = open(f, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0 && write(fd, "one", 3) == 3 && close(fd) == 0);
    assert(snprintf(f, sizeof(f), "%s/file", b) > 0);
    fd = open(f, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0 && write(fd, "two", 3) == 3 && close(fd) == 0);

    roots[0].path = a; roots[0].prefix = "etc";
    roots[1].path = b; roots[1].prefix = "usr/local/etc";
    assert(integrity_scan_roots(roots, 2, &entries, &count, &stats) == 0);
    assert(count == 2 && stats.entries == 2 && stats.regular_files == 2);
    assert(has_path(entries, count, "etc/file"));
    assert(has_path(entries, count, "usr/local/etc/file"));
    integrity_db_free(entries);

    roots[1].prefix = "etc";
    errno = 0;
    assert(integrity_scan_roots(roots, 2, &entries, &count, &stats) == -1);
    assert(errno == EEXIST);

    assert(unlink(f) == 0);
    assert(snprintf(f, sizeof(f), "%s/file", a) > 0);
    assert(unlink(f) == 0);
    assert(rmdir(a) == 0 && rmdir(b) == 0 && rmdir(dir) == 0);
    puts("PASS: integrity profile combines roots with distinct manifest namespaces");
    return 0;
}
