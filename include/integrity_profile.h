#ifndef AIRBOTZ_INTEGRITY_PROFILE_H
#define AIRBOTZ_INTEGRITY_PROFILE_H

#include "integrity_scan.h"

#include <stddef.h>

#define INTEGRITY_PROFILE_MAX_ROOTS 32U

struct integrity_scan_root {
    const char *path;   /* Absolute physical directory to scan. */
    const char *prefix; /* Unique manifest prefix, e.g. "etc". */
};

/*
 * Scan multiple disjoint roots into one namespace. Every root must exist and
 * be a real directory, not a symlink. Prefixes must be unique and disjoint
 * (neither may be an ancestor of another). Each root itself is recorded as a
 * directory entry at exactly its prefix; descendants are prefixed below it.
 * The caller supplies the approved roots and their exclusion policy.
 */
int integrity_scan_roots(const struct integrity_scan_root *roots,
                         size_t root_count,
                         struct integrity_entry **entries, size_t *count,
                         struct integrity_scan_stats *stats);

#endif
