#ifndef AIRBOTZ_INTEGRITY_SCAN_H
#define AIRBOTZ_INTEGRITY_SCAN_H

#include "integrity_db.h"

#include <stdint.h>
#include <stddef.h>

#define INTEGRITY_SCAN_MAX_BYTES (16ULL * 1024ULL * 1024ULL * 1024ULL)

struct integrity_scan_stats {
    size_t entries;
    uint64_t regular_files;
    uint64_t directories;
    uint64_t symlinks;
    uint64_t other_objects;
    uint64_t bytes_hashed;
};

/*
 * Physical, single-filesystem scan. Paths in results are relative to the root.
 * Any traversal, race, read, or resource-limit error aborts the complete scan;
 * partial results are never returned as success.
 */
/* Scan through a caller-owned, already-open directory descriptor. */
int integrity_scan_root_fd(int root_fd, struct integrity_entry **entries,
                           size_t *count, struct integrity_scan_stats *stats);
/* Exclude one exact direct child name of the scan root; nested names remain scanned. */
int integrity_scan_root_fd_excluding_root_entry(int root_fd, const char *entry_name,
                           struct integrity_entry **entries, size_t *count,
                           struct integrity_scan_stats *stats);
int integrity_scan_root(const char *root, struct integrity_entry **entries,
                        size_t *count, struct integrity_scan_stats *stats);

#endif
