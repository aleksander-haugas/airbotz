#include "ip_reputation_feed_recovery.h"

#include <stdlib.h>
#include <string.h>

void
ip_rep_feed_recovery_init(struct ip_rep_feed_recovery *recovery)
{
    if (!recovery)
        return;
    memset(recovery, 0, sizeof(*recovery));
    ip_rep_feed_store_init(&recovery->reputation_store);
}

void
ip_rep_feed_recovery_destroy(struct ip_rep_feed_recovery *recovery)
{
    if (!recovery)
        return;
    ip_rep_feed_store_destroy(&recovery->reputation_store);
    memset(recovery, 0, sizeof(*recovery));
}

int
ip_rep_feed_recovery_restore(struct ip_rep_feed_recovery *recovery,
    time_t now, unsigned refresh_interval_seconds)
{
    struct ip_rep_feed_recovery restored;
    size_t i, count = 0;
    int result;

    if (!recovery || now <= 0 || refresh_interval_seconds == 0)
        return -1;

    ip_rep_feed_recovery_init(&restored);
    result = ip_rep_feed_approval_store_restore(restored.approvals,
        IP_REP_FEED_RECOVERY_MAX_SOURCES, &count, now);
    if (result != 0) {
        ip_rep_feed_recovery_destroy(&restored);
        return result;
    }
    if (count == 0) {
        ip_rep_feed_recovery_destroy(&restored);
        return -1;
    }

    restored.approval_count = count;
    for (i = 0; i < count; i++) {
        restored.entries[i].approval = &restored.approvals[i];
        restored.entries[i].refresh_interval_seconds =
            refresh_interval_seconds;
        restored.entries[i].snapshot_present = 1;
        restored.prefix_restore_results[i] = 1;
    }

    result = ip_rep_feed_cycle_store_restore(restored.entries,
        restored.cycle_states, count);
    if (result < 0) {
        ip_rep_feed_recovery_destroy(&restored);
        return -1;
    }
    restored.cycle_state_result = result;
    for (i = 0; i < count; i++)
        restored.entries[i].retry_after = restored.cycle_states[i].retry_after;

    for (i = 0; i < count; i++) {
        const struct ip_rep_feed_approval *approval = &restored.approvals[i];
        unsigned char *feed;
        size_t feed_length = 0;
        int snapshot_result;

        if (approval->download_approved != 1) {
            restored.snapshot_states[i] =
                IP_REP_FEED_RECOVERY_NOT_AUTHORIZED;
            continue;
        }

        feed = calloc(approval->max_bytes, 1U);
        if (!feed) {
            restored.snapshot_states[i] =
                IP_REP_FEED_RECOVERY_SNAPSHOT_INVALID;
            continue;
        }
        snapshot_result = ip_rep_feed_snapshot_load_approved_optional(
            approval, now, &restored.metadata[i], feed,
            approval->max_bytes, &feed_length);
        memset(feed, 0, approval->max_bytes);
        free(feed);

        if (snapshot_result == 1) {
            restored.snapshot_states[i] =
                IP_REP_FEED_RECOVERY_SNAPSHOT_ABSENT;
            restored.entries[i].snapshot_present = 0;
            continue;
        }
        if (snapshot_result != 0) {
            restored.snapshot_states[i] =
                IP_REP_FEED_RECOVERY_SNAPSHOT_INVALID;
            if (approval->reputation_approved == 1)
                (void)ip_rep_feed_store_restore_approved_optional(
                    &restored.reputation_store, approval, now);
            continue;
        }

        restored.snapshot_states[i] =
            IP_REP_FEED_RECOVERY_SNAPSHOT_VALID;
        restored.entries[i].metadata = &restored.metadata[i];
        if (approval->reputation_approved == 1) {
            restored.prefix_restore_results[i] =
                ip_rep_feed_store_restore_approved_optional(
                    &restored.reputation_store, approval, now);
            if (restored.prefix_restore_results[i] != 0)
                restored.prefix_restore_results[i] = -1;
        }
    }

    ip_rep_feed_recovery_destroy(recovery);
    *recovery = restored;
    /*
     * The batch entries contain pointers into the temporary aggregate. Rebind
     * them after the structure copy so every pointer targets caller-owned
     * storage rather than this function's stack frame.
     */
    for (i = 0; i < recovery->approval_count; i++) {
        recovery->entries[i].approval = &recovery->approvals[i];
        recovery->entries[i].metadata =
            recovery->snapshot_states[i] ==
                IP_REP_FEED_RECOVERY_SNAPSHOT_VALID ?
            &recovery->metadata[i] : NULL;
    }
    return 0;
}
