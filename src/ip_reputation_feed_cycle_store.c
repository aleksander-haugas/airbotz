#include "ip_reputation_feed_cycle_store.h"
#include "storage.h"

#include <string.h>

#define CYCLE_STORE_KEY "cycle_state"

int
ip_rep_feed_cycle_store_save(
    const struct ip_rep_feed_cycle_persisted_state *entries, size_t count)
{
    char encoded[IP_REP_FEED_CYCLE_STATE_MAX_BYTES];
    size_t encoded_length = 0;
    int rc;

    rc = ip_rep_feed_cycle_state_encode(entries, count, encoded,
        sizeof(encoded), &encoded_length);
    if (rc != 0)
        return -1;
    return storage_save_ip_reputation_feed_snapshot(CYCLE_STORE_KEY,
        encoded, encoded_length);
}

int
ip_rep_feed_cycle_store_load(
    struct ip_rep_feed_cycle_persisted_state *entries,
    size_t capacity, size_t *count)
{
    char encoded[IP_REP_FEED_CYCLE_STATE_MAX_BYTES];
    struct ip_rep_feed_cycle_persisted_state decoded[
        IP_REP_FEED_CYCLE_STATE_MAX_SOURCES];
    size_t encoded_length = 0, decoded_count = 0;

    if (!count)
        return -1;
    *count = 0;
    if (!entries || !capacity ||
        capacity > IP_REP_FEED_CYCLE_STATE_MAX_SOURCES)
        return -1;
    if (storage_load_ip_reputation_feed_snapshot(CYCLE_STORE_KEY, encoded,
        sizeof(encoded), &encoded_length) != 0)
        return -1;
    if (ip_rep_feed_cycle_state_decode(encoded, encoded_length, decoded,
        capacity, &decoded_count) != 0)
        return -1;
    memcpy(entries, decoded, decoded_count * sizeof(decoded[0]));
    *count = decoded_count;
    return 0;
}
