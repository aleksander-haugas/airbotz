#ifndef AIRBOTZ_IP_REPUTATION_FEED_CYCLE_STORE_H
#define AIRBOTZ_IP_REPUTATION_FEED_CYCLE_STORE_H

#include "ip_reputation_feed_cycle_state.h"

/* Persists the complete cycle snapshot through the private atomic storage layer. */
int ip_rep_feed_cycle_store_save(
    const struct ip_rep_feed_cycle_persisted_state *entries, size_t count);
int ip_rep_feed_cycle_store_load(
    struct ip_rep_feed_cycle_persisted_state *entries,
    size_t capacity, size_t *count);

/* Maps persisted state by approved source ID, not array position. Unknown
 * stored IDs are ignored; newly configured sources start with zero state.
 * Returns 0 when restored, 1 when no state exists (first run; states zeroed),
 * and -1 for corrupt/inaccessible state (caller state remains unchanged).
 * Restore is all-or-nothing and performs no network activity. */
int ip_rep_feed_cycle_store_restore(
    const struct ip_rep_feed_batch_entry *entries,
    struct ip_rep_feed_cycle_state *states, size_t entry_count);

/* Saves a state snapshot associated with the current approved source IDs. */
int ip_rep_feed_cycle_store_save_for_entries(
    const struct ip_rep_feed_batch_entry *entries,
    const struct ip_rep_feed_cycle_state *states, size_t entry_count);

/* Adapter for ip_rep_feed_cycle_run_batch_durable(); context is unused. */
int ip_rep_feed_cycle_store_persist_callback(
    const struct ip_rep_feed_batch_entry *entries,
    const struct ip_rep_feed_cycle_state *states, size_t entry_count,
    void *context);

#endif
