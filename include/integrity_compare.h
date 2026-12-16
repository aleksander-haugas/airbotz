#ifndef AIRBOTZ_INTEGRITY_COMPARE_H
#define AIRBOTZ_INTEGRITY_COMPARE_H

#include "integrity_db.h"

#include <stddef.h>

enum integrity_change_type {
    INTEGRITY_CHANGE_UNCHANGED = 0,
    INTEGRITY_CHANGE_ADDED = 1,
    INTEGRITY_CHANGE_REMOVED = 2,
    INTEGRITY_CHANGE_MODIFIED = 3
};

struct integrity_change {
    char path[INTEGRITY_DB_PATH_SIZE];
    enum integrity_change_type type;
};

struct integrity_compare_stats {
    size_t unchanged;
    size_t added;
    size_t removed;
    size_t modified;
};

/* Compares two complete manifests by relative path. Inputs are not modified.
 * Returns a sorted change list; on error no partial list is returned. */
int integrity_compare(const struct integrity_entry *baseline, size_t baseline_count,
                      const struct integrity_entry *current, size_t current_count,
                      struct integrity_change **changes, size_t *change_count,
                      struct integrity_compare_stats *stats);
void integrity_changes_free(struct integrity_change *changes);

#endif
