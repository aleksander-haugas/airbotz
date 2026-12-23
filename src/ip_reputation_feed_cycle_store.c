#include "ip_reputation_feed_cycle_store.h"
#include "storage.h"

#include <string.h>
#include <stdio.h>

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

static int
store_source_id_valid(const char *id, size_t capacity)
{
    size_t i, length;

    if (!id || !memchr(id, '\0', capacity))
        return 0;
    length = strlen(id);
    if (!length || length > IP_REP_FEED_CYCLE_STATE_SOURCE_ID_LEN)
        return 0;
    for (i = 0; i < length; i++)
        if (!((id[i] >= 'a' && id[i] <= 'z') ||
              (id[i] >= '0' && id[i] <= '9') ||
              id[i] == '_' || id[i] == '-'))
            return 0;
    return 1;
}

static int
store_entries_valid(const struct ip_rep_feed_batch_entry *entries,
    const struct ip_rep_feed_cycle_state *states, size_t count)
{
    size_t i, j;

    if (!entries || !states || !count ||
        count > IP_REP_FEED_CYCLE_STATE_MAX_SOURCES)
        return 0;
    for (i = 0; i < count; i++) {
        if (!entries[i].approval ||
            !store_source_id_valid(entries[i].approval->source_id,
                sizeof(entries[i].approval->source_id)))
            return 0;
        for (j = 0; j < i; j++)
            if (!strcmp(entries[i].approval->source_id,
                entries[j].approval->source_id))
                return 0;
    }
    return 1;
}

int
ip_rep_feed_cycle_store_save_for_entries(
    const struct ip_rep_feed_batch_entry *entries,
    const struct ip_rep_feed_cycle_state *states, size_t entry_count)
{
    struct ip_rep_feed_cycle_persisted_state persisted[
        IP_REP_FEED_CYCLE_STATE_MAX_SOURCES];
    size_t i;

    if (!store_entries_valid(entries, states, entry_count))
        return -1;
    memset(persisted, 0, sizeof(persisted));
    for (i = 0; i < entry_count; i++) {
        if (snprintf(persisted[i].source_id,
                sizeof(persisted[i].source_id), "%s",
                entries[i].approval->source_id) >=
                (int)sizeof(persisted[i].source_id))
            return -1;
        persisted[i].state = states[i];
    }
    return ip_rep_feed_cycle_store_save(persisted, entry_count);
}

int
ip_rep_feed_cycle_store_restore(
    const struct ip_rep_feed_batch_entry *entries,
    struct ip_rep_feed_cycle_state *states, size_t entry_count)
{
    char encoded[IP_REP_FEED_CYCLE_STATE_MAX_BYTES];
    struct ip_rep_feed_cycle_persisted_state persisted[
        IP_REP_FEED_CYCLE_STATE_MAX_SOURCES];
    struct ip_rep_feed_cycle_state restored[
        IP_REP_FEED_CYCLE_STATE_MAX_SOURCES];
    size_t persisted_count = 0, encoded_length = 0, i, j;
    int load_result;

    if (!store_entries_valid(entries, states, entry_count))
        return -1;
    load_result = storage_load_ip_reputation_feed_snapshot_optional(
        CYCLE_STORE_KEY, encoded, sizeof(encoded), &encoded_length);
    if (load_result == 1) {
        memset(states, 0, entry_count * sizeof(states[0]));
        return 1;
    }
    if (load_result != 0 || ip_rep_feed_cycle_state_decode(encoded,
            encoded_length, persisted, IP_REP_FEED_CYCLE_STATE_MAX_SOURCES,
            &persisted_count) != 0)
        return -1;
    memset(restored, 0, sizeof(restored));
    for (i = 0; i < entry_count; i++) {
        for (j = 0; j < persisted_count; j++) {
            if (!strcmp(entries[i].approval->source_id,
                    persisted[j].source_id)) {
                restored[i] = persisted[j].state;
                break;
            }
        }
    }
    memcpy(states, restored, entry_count * sizeof(restored[0]));
    return 0;
}

int
ip_rep_feed_cycle_store_persist_callback(
    const struct ip_rep_feed_batch_entry *entries,
    const struct ip_rep_feed_cycle_state *states, size_t entry_count,
    void *context)
{
    (void)context;
    return ip_rep_feed_cycle_store_save_for_entries(entries, states,
        entry_count);
}
