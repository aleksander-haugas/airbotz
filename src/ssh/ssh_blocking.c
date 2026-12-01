#include "ssh_blocking.h"
#include "pf.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <limits.h>

#define NS_PER_SECOND UINT64_C(1000000000)
static unsigned blocking_threshold = SSH_BLOCKING_THRESHOLD;
static unsigned blocking_window_seconds = SSH_BLOCKING_WINDOW_SECONDS;
static unsigned blocking_temp_seconds = SSH_BLOCKING_TEMP_SECONDS;
static unsigned blocking_temp_level2_seconds = 3600U;
static unsigned blocking_temp_level3_seconds = 86400U;
static unsigned blocking_promotion_window_seconds = 604800U;
static unsigned blocking_permanent_after = 4U;

struct source_state {
    char address[STORAGE_IP_LEN];
    uint64_t window_start_ns;
    uint64_t last_seen_ns;
    time_t last_seen_wall;
    unsigned failures;
    unsigned escalation_level;
};

static struct source_state sources[SSH_BLOCKING_CAPACITY];
#define SSH_BLOCKING_EXEMPT_MAX 16U
static char exempt_addresses[SSH_BLOCKING_EXEMPT_MAX][STORAGE_IP_LEN];
static size_t exempt_count;

static int
is_exempt(const char *address)
{
    size_t i;
    for (i = 0; i < exempt_count; i++)
        if (strcmp(exempt_addresses[i], address) == 0)
            return 1;
    return 0;
}

int
ssh_blocking_set_exemptions(const char addresses[][46], size_t count)
{
    size_t i, j;
    if (count > SSH_BLOCKING_EXEMPT_MAX || (count && !addresses))
        return -1;
    memset(exempt_addresses, 0, sizeof(exempt_addresses));
    exempt_count = 0;
    for (i = 0; i < count; i++) {
        if (!pf_valid_address(addresses[i]) ||
            strlen(addresses[i]) >= STORAGE_IP_LEN)
            return -1;
        for (j = 0; j < i; j++)
            if (strcmp(addresses[i], addresses[j]) == 0)
                return -1;
        snprintf(exempt_addresses[i], sizeof(exempt_addresses[i]), "%s",
                 addresses[i]);
    }
    exempt_count = count;
    return 0;
}

static int
contains_permanent(const struct address_manager *manager, const char *address)
{
    size_t i;
    for (i = 0; i < manager->permanent_count; i++)
        if (strcmp(manager->permanent[i], address) == 0)
            return 1;
    return 0;
}

static int
has_live_temporary(const struct address_manager *manager, const char *address,
                   time_t now)
{
    size_t i;
    for (i = 0; i < manager->temporary_count; i++)
        if (strcmp(manager->temporary[i].ip, address) == 0 &&
            manager->temporary[i].expires_at > now)
            return 1;
    return 0;
}

static struct source_state *
find_source(const char *address, uint64_t now_ns,
            const struct address_manager *manager, time_t wall_time)
{
    struct source_state *free_slot = NULL;
    struct source_state *oldest = &sources[0];
    size_t i;

    for (i = 0; i < SSH_BLOCKING_CAPACITY; i++) {
        struct source_state *entry = &sources[i];
        if (entry->address[0] && entry->last_seen_wall > 0 &&
            wall_time >= entry->last_seen_wall &&
            (uint64_t)(wall_time - entry->last_seen_wall) >
                blocking_promotion_window_seconds)
            memset(entry, 0, sizeof(*entry));
        if (entry->address[0] &&
            strcmp(entry->address, address) == 0)
            return entry;
        if (!entry->address[0] && !free_slot)
            free_slot = entry;
        if (entry->last_seen_ns < oldest->last_seen_ns)
            oldest = entry;
    }

    if (!free_slot)
        free_slot = oldest;
    memset(free_slot, 0, sizeof(*free_slot));
    (void)snprintf(free_slot->address, sizeof(free_slot->address), "%s",
                   address);
    free_slot->window_start_ns = now_ns;
    free_slot->last_seen_ns = now_ns;
    free_slot->last_seen_wall = 0;
    free_slot->escalation_level =
        has_live_temporary(manager, address, wall_time) ? 1U : 0U;
    return free_slot;
}

static int
ssh_blocking_save(time_t now)
{
    struct storage_blocking_state entries[SSH_BLOCKING_CAPACITY];
    size_t i, count = 0;
    for (i = 0; i < SSH_BLOCKING_CAPACITY; i++) {
        const struct source_state *source = &sources[i];
        if (!source->address[0] || source->escalation_level == 0 ||
            source->last_seen_wall <= 0 ||
            (now >= source->last_seen_wall &&
             (uint64_t)(now - source->last_seen_wall) >
                blocking_promotion_window_seconds))
            continue;
        snprintf(entries[count].ip, sizeof(entries[count].ip), "%s",
                 source->address);
        entries[count].escalation_level = source->escalation_level;
        entries[count].last_seen = source->last_seen_wall;
        count++;
    }
    return storage_save_blocking_state(entries, count) == 0 ? 0 : -1;
}

int
ssh_blocking_restore(time_t now)
{
    struct storage_blocking_state entries[SSH_BLOCKING_CAPACITY];
    struct timespec ts;
    uint64_t monotonic_ns;
    size_t count = 0, i;
    if (now <= 0 || clock_gettime(CLOCK_MONOTONIC, &ts) != 0 ||
        storage_load_blocking_state(entries, SSH_BLOCKING_CAPACITY,
                                    &count) != 0)
        return -1;
    monotonic_ns = (uint64_t)ts.tv_sec * NS_PER_SECOND +
                   (uint64_t)ts.tv_nsec;
    memset(sources, 0, sizeof(sources));
    for (i = 0; i < count; i++) {
        struct source_state *source;
        if (now >= entries[i].last_seen &&
            (uint64_t)(now - entries[i].last_seen) >
                blocking_promotion_window_seconds)
            continue;
        source = &sources[i];
        snprintf(source->address, sizeof(source->address), "%s", entries[i].ip);
        source->escalation_level = entries[i].escalation_level;
        source->last_seen_wall = entries[i].last_seen;
        source->last_seen_ns = monotonic_ns;
        source->window_start_ns = monotonic_ns;
    }
    return 0;
}

enum ssh_blocking_action
ssh_blocking_process_at(struct address_manager *manager,
                        const struct ssh_event *event,
                        uint64_t monotonic_ns, time_t wall_time)
{
    struct source_state *source;
    unsigned weight;
    uint64_t total, crossings;

    if (!manager || !event || !manager->pf_enabled ||
        !(event->type == SSH_EVENT_FAILED_PASSWORD ||
          event->type == SSH_EVENT_FAILED_NONE ||
          event->type == SSH_EVENT_FAILED_PUBLICKEY ||
          event->type == SSH_EVENT_FAILED_KEYBOARD_INTERACTIVE ||
          event->type == SSH_EVENT_FAILED_GSSAPI ||
          event->type == SSH_EVENT_FAILED_HOSTBASED) ||
        !event->has_address || !pf_valid_address(event->address))
        return SSH_BLOCKING_NONE;

    if (is_exempt(event->address) ||
        contains_permanent(manager, event->address))
        return SSH_BLOCKING_NONE;

    source = find_source(event->address, monotonic_ns, manager, wall_time);
    if (monotonic_ns < source->window_start_ns ||
        monotonic_ns - source->window_start_ns >
            (uint64_t)blocking_window_seconds * NS_PER_SECOND) {
        source->failures = 0;
        source->window_start_ns = monotonic_ns;
    }
    source->last_seen_ns = monotonic_ns;
    source->last_seen_wall = wall_time;

    /* Syslog's repeat count represents additional copies; the original
     * record was already delivered separately and must not be counted twice. */
    weight = event->is_repetition_summary ? event->repetition_count : 1U;
    total = (uint64_t)source->failures + weight;
    crossings = total / blocking_threshold;
    source->failures = (unsigned)(total % blocking_threshold);
    if (crossings == 0)
        return SSH_BLOCKING_NONE;

    source->escalation_level += (unsigned)(crossings > UINT_MAX ? UINT_MAX : crossings);
    if (source->escalation_level >= blocking_permanent_after) {
        int rc = address_manager_add_permanent(manager, event->address);
        if (rc != 0 && rc != -3)
            return SSH_BLOCKING_ERROR;
        /* Permanent is committed first. If temporary cleanup fails,
         * both records remain and expiry can only remove the temp copy. */
        rc = address_manager_delete_temporary(manager, event->address);
        if (rc != 0 && rc != -3)
            return SSH_BLOCKING_ERROR;
        return ssh_blocking_save(wall_time) == 0 ?
            SSH_BLOCKING_PERMANENT : SSH_BLOCKING_ERROR;
    }

    {
        unsigned duration = source->escalation_level <= 1U ?
            blocking_temp_seconds :
            (source->escalation_level == 2U ?
             blocking_temp_level2_seconds : blocking_temp_level3_seconds);
        int rc = address_manager_add_temporary(
            manager, event->address, wall_time + (time_t)duration);
        if (rc != 0 && rc != -3)
            return SSH_BLOCKING_ERROR;
        return ssh_blocking_save(wall_time) == 0 ?
            SSH_BLOCKING_TEMPORARY : SSH_BLOCKING_ERROR;
    }
}

enum ssh_blocking_action
ssh_blocking_handle(struct address_manager *manager,
                    const struct ssh_event *event)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return SSH_BLOCKING_ERROR;
    return ssh_blocking_process_at(manager, event,
        (uint64_t)ts.tv_sec * NS_PER_SECOND + (uint64_t)ts.tv_nsec,
        time(NULL));
}

int
ssh_blocking_configure(unsigned threshold, unsigned window_seconds,
                       unsigned temporary_seconds, unsigned level2_seconds,
                       unsigned level3_seconds, unsigned promotion_window_seconds,
                       unsigned permanent_after)
{
    if (threshold == 0 || threshold > 1000 || window_seconds == 0 ||
        window_seconds > 86400 || temporary_seconds == 0 ||
        temporary_seconds > 31536000 || level2_seconds == 0 ||
        level2_seconds > 31536000 || level3_seconds == 0 ||
        level3_seconds > 31536000 || promotion_window_seconds == 0 ||
        promotion_window_seconds > 31536000 || permanent_after < 2 ||
        permanent_after > 16)
        return -1;
    blocking_threshold = threshold;
    blocking_window_seconds = window_seconds;
    blocking_temp_seconds = temporary_seconds;
    blocking_temp_level2_seconds = level2_seconds;
    blocking_temp_level3_seconds = level3_seconds;
    blocking_promotion_window_seconds = promotion_window_seconds;
    blocking_permanent_after = permanent_after;
    memset(sources, 0, sizeof(sources));
    return 0;
}

void
ssh_blocking_reset(void)
{
    memset(sources, 0, sizeof(sources));
    blocking_threshold = SSH_BLOCKING_THRESHOLD;
    blocking_window_seconds = SSH_BLOCKING_WINDOW_SECONDS;
    blocking_temp_seconds = SSH_BLOCKING_TEMP_SECONDS;
    blocking_temp_level2_seconds = 3600U;
    blocking_temp_level3_seconds = 86400U;
    blocking_promotion_window_seconds = 604800U;
    blocking_permanent_after = 4U;
    memset(exempt_addresses, 0, sizeof(exempt_addresses));
    exempt_count = 0;
}
