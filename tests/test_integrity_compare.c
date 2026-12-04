#include "integrity_compare.h"

#include <assert.h>
#include <string.h>
#include <stdio.h>

static void
set_entry(struct integrity_entry *entry, const char *path, uint64_t size,
          unsigned char digest)
{
    memset(entry, 0, sizeof(*entry));
    assert(strlen(path) < sizeof(entry->path));
    strcpy(entry->path, path);
    entry->type = INTEGRITY_OBJECT_REGULAR;
    entry->uid = 0;
    entry->gid = 0;
    entry->mode = 0100644;
    entry->size = size;
    memset(entry->sha256, digest, sizeof(entry->sha256));
}

static enum integrity_change_type
find_change(const struct integrity_change *changes, size_t count, const char *path)
{
    size_t i;
    for (i = 0; i < count; i++)
        if (strcmp(changes[i].path, path) == 0)
            return changes[i].type;
    return (enum integrity_change_type)-1;
}

int
main(void)
{
    struct integrity_entry baseline[3], current[3];
    struct integrity_change *changes = NULL;
    struct integrity_compare_stats stats;
    size_t count = 0;

    set_entry(&baseline[0], "same", 4, 1);
    set_entry(&baseline[1], "changed", 4, 2);
    set_entry(&baseline[2], "gone", 4, 3);
    set_entry(&current[0], "new", 4, 4);
    set_entry(&current[1], "changed", 5, 2);
    set_entry(&current[2], "same", 4, 1);

    assert(integrity_compare(baseline, 3, current, 3,
                             &changes, &count, &stats) == 0);
    assert(count == 4);
    assert(stats.unchanged == 1 && stats.added == 1);
    assert(stats.removed == 1 && stats.modified == 1);
    assert(find_change(changes, count, "same") == INTEGRITY_CHANGE_UNCHANGED);
    assert(find_change(changes, count, "new") == INTEGRITY_CHANGE_ADDED);
    assert(find_change(changes, count, "gone") == INTEGRITY_CHANGE_REMOVED);
    assert(find_change(changes, count, "changed") == INTEGRITY_CHANGE_MODIFIED);
    integrity_changes_free(changes);

    changes = NULL;
    count = 0;
    assert(integrity_compare(NULL, 0, current, 3,
                             &changes, &count, &stats) == 0);
    assert(count == 3 && stats.added == 3);
    integrity_changes_free(changes);
    puts("PASS: integrity manifest comparison detects additions, removals and modifications");
    return 0;
}
