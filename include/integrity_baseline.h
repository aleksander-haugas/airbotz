#ifndef AIRBOTZ_INTEGRITY_BASELINE_H
#define AIRBOTZ_INTEGRITY_BASELINE_H
#include "integrity_profile.h"
#include "integrity_compare.h"
#include <sys/types.h>
#include <stddef.h>
#include <stdint.h>
#define INTEGRITY_BASELINE_POLICY_VERSION 2U
#define INTEGRITY_BASELINE_DEFAULT_NAME "system-baseline.db"
struct integrity_baseline_result {
    struct integrity_scan_stats scan;
    struct integrity_compare_stats changes;
    size_t missing_optional_roots;
    uint64_t generation;
};
/* dirfd must refer to an already-open trusted state directory. Init never
 * overwrites; update is the explicit replacement; verify is read-only. */
int integrity_baseline_init_at(int dirfd, const char *name, uid_t owner,
    const struct integrity_root_candidate *candidates, size_t candidate_count,
    uint32_t policy_version, struct integrity_baseline_result *result);
int integrity_baseline_update_at(int dirfd, const char *name, uid_t owner,
    const struct integrity_root_candidate *candidates, size_t candidate_count,
    uint32_t policy_version, struct integrity_baseline_result *result);
int integrity_baseline_verify_at(int dirfd, const char *name, uid_t owner,
    const struct integrity_root_candidate *candidates, size_t candidate_count,
    uint32_t policy_version, struct integrity_change **changes,
    size_t *change_count, struct integrity_baseline_result *result);
#endif
