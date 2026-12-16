#ifndef AIRBOTZ_IP_REPUTATION_FEED_CYCLE_STORE_H
#define AIRBOTZ_IP_REPUTATION_FEED_CYCLE_STORE_H

#include "ip_reputation_feed_cycle_state.h"

/* Persists the complete cycle snapshot through the private atomic storage layer. */
int ip_rep_feed_cycle_store_save(
    const struct ip_rep_feed_cycle_persisted_state *entries, size_t count);
int ip_rep_feed_cycle_store_load(
    struct ip_rep_feed_cycle_persisted_state *entries,
    size_t capacity, size_t *count);

#endif
