#include "integrity_scan.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>

static struct integrity_entry *
find_entry(struct integrity_entry *entries, size_t count, const char *path)
{
    size_t i;
    for (i = 0; i < count; i++)
        if (strcmp(entries[i].path, path) == 0)
            return &entries[i];
    return NULL;
}

int
main(void)
{
    char template[] = "/tmp/airbotz-integrity-scan.XXXXXX";
    char *dir = mkdtemp(template);
    char sub[1024], file[1024], linkpath[1024], aliasroot[1024], aliassub[1024];
    char entropy[1024], nested_entropy[1024];
    struct integrity_entry *entries = NULL, *entry;
    struct integrity_scan_stats stats;
    size_t count = 0;
    int fd;

    assert(dir != NULL);
    assert(snprintf(sub, sizeof(sub), "%s/sub", dir) > 0);
    assert(mkdir(sub, 0700) == 0);
    assert(snprintf(file, sizeof(file), "%s/sub/sample", dir) > 0);
    fd = open(file, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0);
    assert(write(fd, "airbotz-integrity", 17) == 17);
    assert(close(fd) == 0);
    assert(snprintf(linkpath, sizeof(linkpath), "%s/link", dir) > 0);
    assert(symlink("sub/sample", linkpath) == 0);

    assert(integrity_scan_root(dir, &entries, &count, &stats) == 0);
    assert(count == 3 && stats.entries == 3);
    assert(stats.regular_files == 1 && stats.directories == 1);
    assert(stats.symlinks == 1 && stats.bytes_hashed == 17);
    entry = find_entry(entries, count, "sub/sample");
    assert(entry != NULL && entry->type == INTEGRITY_OBJECT_REGULAR);
    assert(entry->size == 17);
    entry = find_entry(entries, count, "link");
    assert(entry != NULL && entry->type == INTEGRITY_OBJECT_SYMLINK);
    integrity_db_free(entries);

    assert(unlink(linkpath) == 0);

    /* Exact root-entry exclusion leaves nested same-named files covered. */
    assert(snprintf(entropy, sizeof(entropy), "%s/entropy", dir) > 0);
    fd = open(entropy, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0 && write(fd, "volatile", 8) == 8 && close(fd) == 0);
    assert(snprintf(nested_entropy, sizeof(nested_entropy), "%s/sub/entropy", dir) > 0);
    fd = open(nested_entropy, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0 && write(fd, "nested", 6) == 6 && close(fd) == 0);
    fd = open(dir, O_RDONLY | O_DIRECTORY);
    assert(fd >= 0);
    assert(integrity_scan_root_fd_excluding_root_entry(fd, "entropy",
        &entries, &count, &stats) == 0);
    assert(close(fd) == 0);
    assert(count == 3 && stats.entries == 3);
    assert(stats.regular_files == 2 && stats.directories == 1);
    assert(stats.bytes_hashed == 23);
    assert(find_entry(entries, count, "entropy") == NULL);
    assert(find_entry(entries, count, "sub/entropy") != NULL);
    assert(find_entry(entries, count, "sub/sample") != NULL);
    integrity_db_free(entries);
    entries = NULL;

    /* The scanner must reject symlink roots and symlinked parent components. */
    assert(snprintf(aliasroot, sizeof(aliasroot), "%s/root-link", dir) > 0);
    assert(symlink(dir, aliasroot) == 0);
    errno = 0;
    assert(integrity_scan_root(aliasroot, &entries, &count, &stats) == -1);
    assert(errno == ELOOP);
    assert(unlink(aliasroot) == 0);

    assert(snprintf(aliasroot, sizeof(aliasroot), "%s/parent-link", dir) > 0);
    assert(symlink(dir, aliasroot) == 0);
    assert(snprintf(aliassub, sizeof(aliassub), "%s/sub", aliasroot) > 0);
    errno = 0;
    assert(integrity_scan_root(aliassub, &entries, &count, &stats) == -1);
    assert(errno == ELOOP);
    assert(unlink(aliasroot) == 0);

    assert(unlink(file) == 0);
    assert(unlink(entropy) == 0);
    assert(unlink(nested_entropy) == 0);
    assert(rmdir(sub) == 0);
    assert(rmdir(dir) == 0);
    puts("PASS: integrity scanner excludes only an exact root child");
    return 0;
}
