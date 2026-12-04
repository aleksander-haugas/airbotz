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
 * be a real directory; symlink roots are rejected by integrity_scan_root.
 * Roots must not overlap. The prefix is prepended to every descendant path.
 * Root directory metadata itself is not recorded.
 */
int integrity_scan_roots(const struct integrity_scan_root *roots,
                         size_t root_count,
                         struct integrity_entry **entries, size_t *count,
                         struct integrity_scan_stats *stats);

#endif
