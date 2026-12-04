#include "integrity_compare.h"

#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>

static int
entry_ptr_cmp(const void *a, const void *b)
{
    const struct integrity_entry *const *ea = a;
    const struct integrity_entry *const *eb = b;
    return strcmp((*ea)->path, (*eb)->path);
}

static int
same_entry(const struct integrity_entry *a, const struct integrity_entry *b)
{
    return a->type == b->type && a->uid == b->uid && a->gid == b->gid &&
           a->mode == b->mode && a->size == b->size &&
           memcmp(a->sha256, b->sha256, INTEGRITY_DB_DIGEST_SIZE) == 0;
}

static int
valid_input(const struct integrity_entry *entries, size_t count)
{
    size_t i;
    if (count > INTEGRITY_DB_MAX_ENTRIES || (count && !entries))
        return 0;
    for (i = 0; i < count; i++) {
        const char *path = entries[i].path;
        size_t n, component = 0, k;
        if (!memchr(path, '\0', sizeof(entries[i].path)) ||
            path[0] == '/' || path[0] == '\0' ||
            entries[i].type < INTEGRITY_OBJECT_REGULAR ||
            entries[i].type > INTEGRITY_OBJECT_OTHER)
            return 0;
        n = strlen(path);
        if (n >= sizeof(entries[i].path) || path[n - 1] == '/')
            return 0;
        for (k = 0; k <= n; k++) {
            unsigned char ch = (unsigned char)path[k];
            if (ch == '/' || ch == '\0') {
                if (component == 0 ||
                    (component == 1 && path[k - 1] == '.') ||
                    (component == 2 && path[k - 2] == '.' && path[k - 1] == '.'))
                    return 0;
                component = 0;
            } else {
                if (ch < 0x20 || ch == 0x7f || ch == '\\\\')
                    return 0;
                component++;
            }
        }
    }
    return 1;
}

int
integrity_compare(const struct integrity_entry *baseline, size_t baseline_count,
                  const struct integrity_entry *current, size_t current_count,
                  struct integrity_change **changes, size_t *change_count,
                  struct integrity_compare_stats *stats)
{
    struct integrity_entry const **old_sorted = NULL, **new_sorted = NULL;
    struct integrity_change *out = NULL;
    struct integrity_compare_stats totals = {0, 0, 0, 0};
    size_t i = 0, j = 0, used = 0, capacity;
    int rc = -1;

    if (!changes || !change_count || !stats ||
        !valid_input(baseline, baseline_count) ||
        !valid_input(current, current_count) ||
        baseline_count > SIZE_MAX - current_count) {
        errno = EINVAL;
        return -1;
    }
    *changes = NULL;
    *change_count = 0;
    capacity = baseline_count + current_count;
    if (baseline_count) {
        old_sorted = malloc(baseline_count * sizeof(*old_sorted));
        if (!old_sorted)
            goto out;
        for (i = 0; i < baseline_count; i++) old_sorted[i] = &baseline[i];
        qsort(old_sorted, baseline_count, sizeof(*old_sorted), entry_ptr_cmp);
    }
    if (current_count) {
        new_sorted = malloc(current_count * sizeof(*new_sorted));
        if (!new_sorted)
            goto out;
        for (j = 0; j < current_count; j++) new_sorted[j] = &current[j];
        qsort(new_sorted, current_count, sizeof(*new_sorted), entry_ptr_cmp);
    }
    for (i = 1; i < baseline_count; i++)
        if (strcmp(old_sorted[i-1]->path, old_sorted[i]->path) == 0) {
            errno = EINVAL;
            goto out;
        }
    for (j = 1; j < current_count; j++)
        if (strcmp(new_sorted[j-1]->path, new_sorted[j]->path) == 0) {
            errno = EINVAL;
            goto out;
        }
    out = calloc(capacity ? capacity : 1, sizeof(*out));
    if (!out)
        goto out;
    i = 0;
    j = 0;
    while (i < baseline_count || j < current_count) {
        const struct integrity_entry *source;
        enum integrity_change_type type;
        int cmp;
        if (i == baseline_count) {
            source = new_sorted[j++];
            type = INTEGRITY_CHANGE_ADDED;
        } else if (j == current_count) {
            source = old_sorted[i++];
            type = INTEGRITY_CHANGE_REMOVED;
        } else {
            cmp = strcmp(old_sorted[i]->path, new_sorted[j]->path);
            if (cmp < 0) {
                source = old_sorted[i++];
                type = INTEGRITY_CHANGE_REMOVED;
            } else if (cmp > 0) {
                source = new_sorted[j++];
                type = INTEGRITY_CHANGE_ADDED;
            } else {
                source = new_sorted[j];
                type = same_entry(old_sorted[i], new_sorted[j]) ?
                       INTEGRITY_CHANGE_UNCHANGED : INTEGRITY_CHANGE_MODIFIED;
                i++;
                j++;
            }
        }
        memcpy(out[used].path, source->path, sizeof(out[used].path));
        out[used].type = type;
        used++;
        switch (type) {
        case INTEGRITY_CHANGE_UNCHANGED: totals.unchanged++; break;
        case INTEGRITY_CHANGE_ADDED: totals.added++; break;
        case INTEGRITY_CHANGE_REMOVED: totals.removed++; break;
        case INTEGRITY_CHANGE_MODIFIED: totals.modified++; break;
        }
    }
    *changes = out;
    *change_count = used;
    *stats = totals;
    out = NULL;
    rc = 0;
out:
    free(old_sorted);
    free(new_sorted);
    free(out);
    return rc;
}

void
integrity_changes_free(struct integrity_change *changes)
{
    free(changes);
}
