#include "ip_reputation_feed_recovery.h"
#include "ip_reputation_feed_ingest.h"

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

static enum ip_rep_feed_cycle_result
recovery_cycle_executor(size_t source_index,
    const struct ip_rep_feed_batch_entry *entry, time_t now, void *context)
{
    struct ip_rep_feed_recovery *recovery = context;
    enum ip_rep_feed_cycle_result result;

    if (!recovery || source_index >= recovery->approval_count ||
        entry != &recovery->entries[source_index])
        return IP_REP_FEED_CYCLE_INVALID;

    result = ip_rep_feed_acquire_cycle_executor(source_index, entry, now,
        &recovery->metadata[source_index]);
    if (result == IP_REP_FEED_CYCLE_SUCCESS) {
        recovery->entries[source_index].metadata =
            &recovery->metadata[source_index];
        recovery->entries[source_index].snapshot_present = 1;
        recovery->snapshot_states[source_index] =
            IP_REP_FEED_RECOVERY_SNAPSHOT_VALID;
    }
    return result;
}


int
ip_rep_feed_recovery_refresh_source_durable(
    struct ip_rep_feed_recovery *recovery, const char *source_id, time_t now,
    enum ip_rep_feed_cycle_result *cycle_result, size_t *prefix_count)
{
    struct ip_rep_feed_cycle_state previous_state;
    struct ip_rep_feed_metadata previous_metadata;
    enum ip_rep_feed_recovery_snapshot_state previous_snapshot_state;
    int previous_prefix_result, previous_snapshot_present;
    struct ip_rep_feed_metadata refreshed_metadata;
    enum ip_rep_feed_cycle_result result;
    size_t i;
    int persist_result;

    if (cycle_result)
        *cycle_result = IP_REP_FEED_CYCLE_NONE;
    if (prefix_count)
        *prefix_count = 0;
    if (!recovery || !source_id || !*source_id || now <= 0 ||
        !cycle_result || !prefix_count || recovery->approval_count == 0 ||
        recovery->approval_count > IP_REP_FEED_RECOVERY_MAX_SOURCES ||
        (recovery->cycle_state_result != 0 &&
         recovery->cycle_state_result != 1))
        return -1;

    for (i = 0; i < recovery->approval_count; i++)
        if (strcmp(recovery->approvals[i].source_id, source_id) == 0)
            break;
    if (i == recovery->approval_count ||
        recovery->entries[i].approval != &recovery->approvals[i])
        return -1;
    if (!ip_rep_feed_approval_valid(&recovery->approvals[i], now) ||
        recovery->approvals[i].download_approved != 1 ||
        (recovery->approvals[i].state !=
            IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED &&
         recovery->approvals[i].state !=
            IP_REP_FEED_APPROVAL_REPUTATION_APPROVED))
        return -1;

    previous_state = recovery->cycle_states[i];
    previous_metadata = recovery->metadata[i];
    previous_snapshot_state = recovery->snapshot_states[i];
    previous_prefix_result = recovery->prefix_restore_results[i];
    previous_snapshot_present = recovery->entries[i].snapshot_present;

    if (ip_rep_feed_cycle_reset(&recovery->cycle_states[i]) != 0)
        return -1;
    result = recovery_cycle_executor(i, &recovery->entries[i], now,
        &refreshed_metadata);
    if (ip_rep_feed_cycle_record(&recovery->cycle_states[i], result, now,
            300U, IP_REP_FEED_BATCH_MAX_RETRY_SECONDS) != 0) {
        recovery->cycle_states[i] = previous_state;
        recovery->metadata[i] = previous_metadata;
        recovery->snapshot_states[i] = previous_snapshot_state;
        recovery->prefix_restore_results[i] = previous_prefix_result;
        recovery->entries[i].snapshot_present = previous_snapshot_present;
        recovery->entries[i].metadata =
            previous_snapshot_state == IP_REP_FEED_RECOVERY_SNAPSHOT_VALID ?
            &recovery->metadata[i] : NULL;
        return -1;
    }
    if (previous_state.last_success_at >
        recovery->cycle_states[i].last_success_at)
        recovery->cycle_states[i].last_success_at =
            previous_state.last_success_at;
    recovery->entries[i].retry_after = recovery->cycle_states[i].retry_after;

    persist_result = ip_rep_feed_cycle_store_save_for_entries(
        recovery->entries, recovery->cycle_states, recovery->approval_count);
    if (persist_result != 0) {
        recovery->cycle_states[i] = previous_state;
        recovery->metadata[i] = previous_metadata;
        recovery->snapshot_states[i] = previous_snapshot_state;
        recovery->prefix_restore_results[i] = previous_prefix_result;
        recovery->entries[i].snapshot_present = previous_snapshot_present;
        recovery->entries[i].metadata =
            previous_snapshot_state == IP_REP_FEED_RECOVERY_SNAPSHOT_VALID ?
            &recovery->metadata[i] : NULL;
        recovery->entries[i].retry_after = previous_state.retry_after;
        return -1;
    }
    recovery->cycle_state_result = 0;
    if (result == IP_REP_FEED_CYCLE_SUCCESS) {
        recovery->metadata[i] = refreshed_metadata;
        recovery->entries[i].metadata = &recovery->metadata[i];
        recovery->entries[i].snapshot_present = 1;
        recovery->snapshot_states[i] =
            IP_REP_FEED_RECOVERY_SNAPSHOT_VALID;
        recovery->prefix_restore_results[i] =
            recovery->approvals[i].reputation_approved == 1 ?
            ip_rep_feed_store_restore_approved_optional(
                &recovery->reputation_store, &recovery->approvals[i], now) : 1;
        if (recovery->approvals[i].reputation_approved == 1 &&
            recovery->prefix_restore_results[i] != 0)
            recovery->prefix_restore_results[i] = -1;
        *prefix_count = refreshed_metadata.prefix_count;
    }
    *cycle_result = result;
    return 0;
}

int
ip_rep_feed_recovery_run_batch_durable(
    struct ip_rep_feed_recovery *recovery, time_t now,
    size_t max_dispatch, size_t start_cursor,
    unsigned base_delay_seconds, unsigned max_delay_seconds,
    size_t *executed_count, size_t *next_cursor)
{
    size_t i;

    if (!recovery || now <= 0 || recovery->approval_count == 0 ||
        recovery->approval_count > IP_REP_FEED_RECOVERY_MAX_SOURCES ||
        (recovery->cycle_state_result != 0 &&
         recovery->cycle_state_result != 1) ||
        !executed_count || !next_cursor)
        return -1;

    for (i = 0; i < recovery->approval_count; i++)
        if (recovery->entries[i].approval != &recovery->approvals[i])
            return -1;

    return ip_rep_feed_cycle_run_batch_durable(recovery->entries,
        recovery->cycle_states, recovery->approval_count, now, max_dispatch,
        start_cursor, recovery_cycle_executor, recovery,
        ip_rep_feed_cycle_store_persist_callback, NULL,
        base_delay_seconds, max_delay_seconds, executed_count, next_cursor);
}
