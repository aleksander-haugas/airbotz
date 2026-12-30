#include "audit_worker_snapshot.h"

#include <stdio.h>
#include <string.h>

static int
expect_invalid(const struct airbotz_audit_worker_snapshot *snapshot,
               const char *label)
{
    if (airbotz_audit_worker_snapshot_valid(snapshot)) {
        fprintf(stderr, "FAIL: accepted invalid snapshot: %s\n", label);
        return -1;
    }
    return 0;
}

int
main(void)
{
    struct airbotz_audit_worker_snapshot snapshot;

    airbotz_audit_worker_snapshot_init(&snapshot, 1, 4, 3);
    if (!airbotz_audit_worker_snapshot_valid(&snapshot))
        return 1;

    airbotz_audit_worker_snapshot_init(&snapshot, 0, 0, 0);
    if (!airbotz_audit_worker_snapshot_valid(&snapshot))
        return 1;

    airbotz_audit_worker_snapshot_init(&snapshot, 1,
        AIRBOTZ_AUDIT_WORKER_CAPTURE_INTERFACES_MAX,
        AIRBOTZ_AUDIT_WORKER_CAPTURE_INTERFACES_MAX);
    if (!airbotz_audit_worker_snapshot_valid(&snapshot))
        return 1;

    snapshot.version++;
    if (expect_invalid(&snapshot, "unknown version") != 0)
        return 1;
    airbotz_audit_worker_snapshot_init(&snapshot, 1, 2, 1);
    snapshot.size--;
    if (expect_invalid(&snapshot, "wrong structure size") != 0)
        return 1;
    airbotz_audit_worker_snapshot_init(&snapshot, 1, 2, 1);
    snapshot.capture_enabled = 2;
    if (expect_invalid(&snapshot, "non-boolean capture flag") != 0)
        return 1;
    airbotz_audit_worker_snapshot_init(&snapshot, 1, 17, 1);
    if (expect_invalid(&snapshot, "interface count overflow") != 0)
        return 1;
    airbotz_audit_worker_snapshot_init(&snapshot, 1, 2, 3);
    if (expect_invalid(&snapshot, "active count exceeds configured count") != 0)
        return 1;
    airbotz_audit_worker_snapshot_init(&snapshot, 0, 1, 1);
    if (expect_invalid(&snapshot, "active interface while capture disabled") != 0)
        return 1;
    airbotz_audit_worker_snapshot_init(&snapshot, 1, 2, 1);
    snapshot.reserved[1] = 1;
    if (expect_invalid(&snapshot, "nonzero reserved field") != 0)
        return 1;

    puts("PASS: audit worker snapshot version, size, flags, interface bounds and reserved fields");
    return 0;
}
