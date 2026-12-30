#ifndef AIRBOTZ_AUDIT_WORKER_SNAPSHOT_H
#define AIRBOTZ_AUDIT_WORKER_SNAPSHOT_H

#include <stdint.h>
#include <string.h>

#define AIRBOTZ_AUDIT_WORKER_SNAPSHOT_VERSION 1U
#define AIRBOTZ_AUDIT_WORKER_CAPTURE_INTERFACES_MAX 16U

struct airbotz_audit_worker_snapshot {
    uint32_t version;
    uint32_t size;
    uint32_t capture_enabled;
    uint32_t configured_interfaces;
    uint32_t active_interfaces;
    uint32_t reserved[3];
};

static inline void
airbotz_audit_worker_snapshot_init(
    struct airbotz_audit_worker_snapshot *snapshot,
    int capture_enabled, uint32_t configured_interfaces,
    uint32_t active_interfaces)
{
    if (!snapshot)
        return;
    memset(snapshot, 0, sizeof(*snapshot));
    snapshot->version = AIRBOTZ_AUDIT_WORKER_SNAPSHOT_VERSION;
    snapshot->size = (uint32_t)sizeof(*snapshot);
    snapshot->capture_enabled = capture_enabled ? 1U : 0U;
    snapshot->configured_interfaces = configured_interfaces;
    snapshot->active_interfaces = active_interfaces;
}

static inline int
airbotz_audit_worker_snapshot_valid(
    const struct airbotz_audit_worker_snapshot *snapshot)
{
    size_t i;

    if (!snapshot ||
        snapshot->version != AIRBOTZ_AUDIT_WORKER_SNAPSHOT_VERSION ||
        snapshot->size != sizeof(*snapshot) ||
        snapshot->capture_enabled > 1U ||
        snapshot->configured_interfaces >
            AIRBOTZ_AUDIT_WORKER_CAPTURE_INTERFACES_MAX ||
        snapshot->active_interfaces > snapshot->configured_interfaces ||
        (!snapshot->capture_enabled && snapshot->active_interfaces != 0U))
        return 0;
    for (i = 0; i < sizeof(snapshot->reserved) /
                    sizeof(snapshot->reserved[0]); i++)
        if (snapshot->reserved[i] != 0U)
            return 0;
    return 1;
}

#endif
