#include "integrity_profile.h"
#include "integrity_compare.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

static int
valid_prefix(const char *s)
{
    size_t i, component = 0, n;
    if (!s || !(n = strlen(s)) || n >= INTEGRITY_DB_PATH_SIZE ||
        s[0] == '/' || s[n - 1] == '/')
        return 0;
    for (i = 0; i <= n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == '/' || ch == '\0') {
            if (component == 0 ||
                (component == 1 && s[i - 1] == '.') ||
                (component == 2 && s[i - 2] == '.' && s[i - 1] == '.'))
                return 0;
            component = 0;
        } else {
            if (ch < 0x20 || ch == 0x7f || ch == '\\')
                return 0;
            component++;
        }
    }
    return 1;
}

static int
entry_path_cmp(const void *a, const void *b)
{
    const struct integrity_entry *ea = a;
    const struct integrity_entry *eb = b;
    return strcmp(ea->path, eb->path);
}

int
integrity_scan_roots(const struct integrity_scan_root *roots,
                     size_t root_count, struct integrity_entry **entries,
                     size_t *count, struct integrity_scan_stats *stats)
{
    struct integrity_entry *all = NULL;
    struct integrity_scan_stats total;
    size_t used = 0, capacity = 0, r;

    if (!roots || root_count == 0 || root_count > INTEGRITY_PROFILE_MAX_ROOTS ||
        !entries || !count || !stats) {
        errno = EINVAL;
        return -1;
    }
    *entries = NULL;
    *count = 0;
    memset(&total, 0, sizeof(total));

    for (r = 0; r < root_count; r++) {
        struct integrity_entry *part = NULL;
        struct integrity_scan_stats one;
        size_t part_count = 0, i, prefix_len;

        if (!roots[r].path || roots[r].path[0] != '/' ||
            !valid_prefix(roots[r].prefix)) {
            errno = EINVAL;
            goto fail;
        }
        prefix_len = strlen(roots[r].prefix);
        if (integrity_scan_root(roots[r].path, &part, &part_count, &one) != 0)
            goto fail;

        if (part_count > INTEGRITY_DB_MAX_ENTRIES - used) {
            free(part);
            errno = E2BIG;
            goto fail;
        }
        if (used + part_count > capacity) {
            size_t next = capacity ? capacity : 256;
            struct integrity_entry *grown;
            while (next < used + part_count) {
                if (next > INTEGRITY_DB_MAX_ENTRIES / 2) {
                    next = INTEGRITY_DB_MAX_ENTRIES;
                    break;
                }
                next *= 2;
            }
            grown = realloc(all, next * sizeof(*all));
            if (!grown) {
                free(part);
                goto fail;
            }
            all = grown;
            capacity = next;
        }
        for (i = 0; i < part_count; i++) {
            size_t path_len = strlen(part[i].path);
            if (prefix_len + 1 + path_len >= sizeof(part[i].path)) {
                free(part);
                errno = ENAMETOOLONG;
                goto fail;
            }
            memmove(part[i].path + prefix_len + 1, part[i].path,
                    path_len + 1);
            memcpy(part[i].path, roots[r].prefix, prefix_len);
            part[i].path[prefix_len] = '/';
            all[used++] = part[i];
        }
        free(part);
        total.entries += one.entries;
        total.regular_files += one.regular_files;
        total.directories += one.directories;
        total.symlinks += one.symlinks;
        total.other_objects += one.other_objects;
        if (UINT64_MAX - total.bytes_hashed < one.bytes_hashed) {
            errno = EOVERFLOW;
            goto fail;
        }
        total.bytes_hashed += one.bytes_hashed;
    }

    qsort(all, used, sizeof(*all), entry_path_cmp);
    for (r = 1; r < used; r++) {
        if (strcmp(all[r - 1].path, all[r].path) == 0) {
            errno = EEXIST;
            goto fail;
        }
    }
    *entries = all;
    *count = used;
    *stats = total;
    return 0;

fail:
    free(all);
    return -1;
}
