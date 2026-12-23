#ifndef AIRBOTZ_IP_REPUTATION_FEED_CYCLE_STATE_H
#define AIRBOTZ_IP_REPUTATION_FEED_CYCLE_STATE_H
#include "ip_reputation_feed_cycle.h"
#define IP_REP_FEED_CYCLE_STATE_MAX_SOURCES IP_REP_FEED_BATCH_MAX_SOURCES
#define IP_REP_FEED_CYCLE_STATE_SOURCE_ID_LEN 32U
#define IP_REP_FEED_CYCLE_STATE_MAX_BYTES 8192U
struct ip_rep_feed_cycle_persisted_state {
    char source_id[IP_REP_FEED_CYCLE_STATE_SOURCE_ID_LEN + 1U];
    struct ip_rep_feed_cycle_state state;
};
/* Versioned bounded codec; decode is all-or-nothing. */
int ip_rep_feed_cycle_state_encode(
    const struct ip_rep_feed_cycle_persisted_state *entries, size_t count,
    char *output, size_t output_capacity, size_t *output_length);
int ip_rep_feed_cycle_state_decode(
    const void *input, size_t input_length,
    struct ip_rep_feed_cycle_persisted_state *entries,
    size_t capacity, size_t *count);
#endif
