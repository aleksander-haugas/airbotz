#ifndef AIRBOTZ_INTEGRITY_PROFILE_H
#define AIRBOTZ_INTEGRITY_PROFILE_H

#include "integrity_scan.h"
#include "integrity_db.h"
#include <stddef.h>

#define INTEGRITY_PROFILE_MAX_ROOTS 32U
struct integrity_scan_root { const char *path; const char *prefix; int fd; };
struct integrity_root_candidate { const char *path; const char *prefix; int required; };
struct integrity_profile_resolution { size_t selected_roots; size_t missing_optional_roots; };

/* Fixed initial FreeBSD 15.1 profile; caller owns neither array nor strings. */
const struct integrity_root_candidate *integrity_profile_default_candidates(size_t *count);

/* Hashes policy version and the complete ordered candidate list canonically. */
int integrity_profile_fingerprint(const struct integrity_root_candidate *candidates,
    size_t candidate_count, uint32_t policy_version,
    unsigned char digest[INTEGRITY_DB_DIGEST_SIZE]);

/*
 * Resolve pins each selected root in an open descriptor. The returned array
 * owns those descriptors; release it with integrity_profile_roots_free().
 * For caller-constructed roots, set fd to -1 to request safe path resolution.
 * Only ENOENT on optional roots is skippable; symlinks and other errors fail closed.
 */
void integrity_profile_roots_free(struct integrity_scan_root *roots, size_t root_count);
int integrity_profile_resolve(const struct integrity_root_candidate *candidates,
    size_t candidate_count, struct integrity_scan_root **roots,
    struct integrity_profile_resolution *resolution);
int integrity_scan_roots(const struct integrity_scan_root *roots, size_t root_count,
    struct integrity_entry **entries, size_t *count, struct integrity_scan_stats *stats);

#endif
