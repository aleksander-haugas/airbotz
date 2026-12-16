#include "ip_reputation_pending.h"
#include "ip_reputation.h"
#include "abuseipdb_client.h"

#include <stdio.h>
#include <string.h>

void
ip_rep_pending_init(struct ip_rep_pending *pending)
{
    if (pending)
        memset(pending, 0, sizeof(*pending));
}

int
ip_rep_pending_contains(const struct ip_rep_pending *pending,
                        const char *source_id, const char *ip)
{
    size_t i;
    if (!pending || !source_id || !ip)
        return 0;
    for (i = 0; i < pending->count; i++) {
        if (strcmp(pending->entries[i].source_id, source_id) == 0 &&
            strcmp(pending->entries[i].ip, ip) == 0)
            return 1;
    }
    return 0;
}

int
ip_rep_pending_add(struct ip_rep_pending *pending,
                   const char *source_id, const char *ip)
{
    const struct ip_rep_source *source;
    struct ip_rep_pending_entry *entry;
    if (!pending || !source_id || !ip ||
        strlen(source_id) >= STORAGE_IP_REPUTATION_SOURCE_ID_LEN ||
        strlen(ip) >= STORAGE_IP_LEN ||
        !abuseipdb_public_ip_valid(ip))
        return -1;
    source = ip_rep_source_find(source_id);
    if (!source || !source->enabled)
        return -1;
    if (ip_rep_pending_contains(pending, source_id, ip))
        return 1;
    if (pending->count >= IP_REP_PENDING_MAX)
        return -1;
    entry = &pending->entries[pending->count++];
    memset(entry, 0, sizeof(*entry));
    (void)snprintf(entry->source_id, sizeof(entry->source_id), "%s",
        source_id);
    (void)snprintf(entry->ip, sizeof(entry->ip), "%s", ip);
    return 0;
}

int
ip_rep_pending_remove(struct ip_rep_pending *pending,
                      const char *source_id, const char *ip)
{
    size_t i;
    if (!pending || !source_id || !ip)
        return -1;
    for (i = 0; i < pending->count; i++) {
        if (strcmp(pending->entries[i].source_id, source_id) == 0 &&
            strcmp(pending->entries[i].ip, ip) == 0) {
            if (i + 1U < pending->count)
                memmove(&pending->entries[i], &pending->entries[i + 1U],
                    (pending->count - i - 1U) * sizeof(pending->entries[0]));
            pending->count--;
            memset(&pending->entries[pending->count], 0,
                sizeof(pending->entries[0]));
            return 0;
        }
    }
    return 1;
}

size_t
ip_rep_pending_count(const struct ip_rep_pending *pending)
{
    return pending ? pending->count : 0;
}
