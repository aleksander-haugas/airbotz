#ifndef AIRBOTZ_IP_REPUTATION_FEED_APPROVAL_STORE_H
#define AIRBOTZ_IP_REPUTATION_FEED_APPROVAL_STORE_H

#include "ip_reputation_feed_approval_codec.h"

/*
 * Persists the complete approval set in the private atomic storage layer.
 * Records are keyed by source_id and restored in current catalogue order.
 *
 * Save returns the storage atomic-writer result (0 durable, -1 not replaced,
 * -2 replaced but durability uncertain).
 * Restore returns 0 when loaded, 1 when absent (first run; count is zero),
 * and -1 for corrupt/inaccessible/incompatible state. On error, caller records
 * remain unchanged. No network, activation, or daemon side effects occur.
 */
int ip_rep_feed_approval_store_save(
    const struct ip_rep_feed_approval *records, size_t count, time_t now);

int ip_rep_feed_approval_store_restore(
    struct ip_rep_feed_approval *records, size_t capacity,
    size_t *record_count, time_t now);

#endif
