#include "ip_reputation_feed_store.h"

#include "ip_reputation_feed_catalog.h"
#include "ip_reputation_feed_ingest.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static void
entry_clear(struct ip_rep_feed_store_entry *entry)
{
    if (!entry)
        return;
    free(entry->prefixes);
    memset(entry, 0, sizeof(*entry));
}

static int
source_id_valid(const char *source_id)
{
    size_t i, length;

    if (!source_id)
        return 0;
    length = strnlen(source_id, IP_REP_FEED_CATALOG_ID_LEN);
    if (length == 0 || length >= IP_REP_FEED_CATALOG_ID_LEN)
        return 0;
    for (i = 0; i < length; i++) {
        unsigned char ch = (unsigned char)source_id[i];
        if (!((ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '_' || ch == '-'))
            return 0;
    }
    return 1;
}

void
ip_rep_feed_store_init(struct ip_rep_feed_store *store)
{
    if (store)
        memset(store, 0, sizeof(*store));
}

void
ip_rep_feed_store_destroy(struct ip_rep_feed_store *store)
{
    size_t i;

    if (!store)
        return;
    for (i = 0; i < IP_REP_FEED_STORE_MAX_SOURCES; i++)
        entry_clear(&store->entries[i]);
    memset(store, 0, sizeof(*store));
}

int
ip_rep_feed_store_load_approved(struct ip_rep_feed_store *store,
    const struct ip_rep_feed_approval *approval, time_t now)
{
    struct ip_rep_feed_store_entry replacement;
    struct ip_rep_feed_prefix *prefixes;
    struct ip_rep_feed_metadata metadata;
    size_t count = 0, i, slot = IP_REP_FEED_STORE_MAX_SOURCES;
    size_t old_count = 0, new_total;
    int result = -1;

    if (!store || !approval || now <= 0 ||
        !source_id_valid(approval->source_id))
        return -1;
    if (!ip_rep_feed_approval_valid(approval, now) ||
        approval->state != IP_REP_FEED_APPROVAL_REPUTATION_APPROVED ||
        approval->download_approved != 1 ||
        approval->reputation_approved != 1) {
        (void)ip_rep_feed_store_remove(store, approval->source_id);
        return -1;
    }
    if (approval->max_prefixes == 0 ||
        approval->max_prefixes > IP_REP_FEED_MAX_PREFIXES)
        return -1;

    memset(&replacement, 0, sizeof(replacement));
    prefixes = calloc(approval->max_prefixes, sizeof(*prefixes));
    if (!prefixes)
        return -1;

    if (ip_rep_feed_restore_approved(approval, now, &metadata, prefixes,
            approval->max_prefixes, &count) != 0 ||
        count == 0 || count != metadata.prefix_count ||
        metadata.expires_at <= now)
        goto done;

    for (i = 0; i < IP_REP_FEED_STORE_MAX_SOURCES; i++) {
        const struct ip_rep_feed_store_entry *entry = &store->entries[i];

        if (entry->active &&
            strcmp(entry->source_id, approval->source_id) == 0) {
            slot = i;
            old_count = entry->prefix_count;
            break;
        }
        if (!entry->active && slot == IP_REP_FEED_STORE_MAX_SOURCES)
            slot = i;
    }
    if (slot == IP_REP_FEED_STORE_MAX_SOURCES)
        goto done;

    if (store->total_prefixes < old_count)
        goto done;
    new_total = store->total_prefixes - old_count;
    if (new_total > IP_REP_FEED_STORE_MAX_PREFIXES ||
        count > IP_REP_FEED_STORE_MAX_PREFIXES - new_total)
        goto done;
    new_total += count;

    replacement.active = 1;
    memcpy(replacement.source_id, approval->source_id,
        strlen(approval->source_id) + 1U);
    memcpy(replacement.independence_group, approval->independence_group,
        strlen(approval->independence_group) + 1U);
    replacement.expires_at = metadata.expires_at;
    replacement.prefix_count = count;
    replacement.prefixes = prefixes;
    prefixes = NULL;

    entry_clear(&store->entries[slot]);
    store->entries[slot] = replacement;
    store->total_prefixes = new_total;
    result = 0;

done:
    if (prefixes) {
        memset(prefixes, 0, approval->max_prefixes * sizeof(*prefixes));
        free(prefixes);
    }
    return result;
}

int
ip_rep_feed_store_remove(struct ip_rep_feed_store *store,
    const char *source_id)
{
    size_t i;

    if (!store || !source_id_valid(source_id))
        return -1;
    for (i = 0; i < IP_REP_FEED_STORE_MAX_SOURCES; i++) {
        struct ip_rep_feed_store_entry *entry = &store->entries[i];

        if (entry->active && strcmp(entry->source_id, source_id) == 0) {
            if (store->total_prefixes >= entry->prefix_count)
                store->total_prefixes -= entry->prefix_count;
            else
                store->total_prefixes = 0;
            entry_clear(entry);
            return 0;
        }
    }
    return -1;
}

size_t
ip_rep_feed_store_expire(struct ip_rep_feed_store *store, time_t now)
{
    size_t i, removed = 0;

    if (!store || now <= 0)
        return 0;
    for (i = 0; i < IP_REP_FEED_STORE_MAX_SOURCES; i++) {
        struct ip_rep_feed_store_entry *entry = &store->entries[i];

        if (entry->active && entry->expires_at <= now) {
            if (store->total_prefixes >= entry->prefix_count)
                store->total_prefixes -= entry->prefix_count;
            else
                store->total_prefixes = 0;
            entry_clear(entry);
            removed++;
        }
    }
    return removed;
}

static int
address_matches_prefix(const unsigned char *address,
    const struct ip_rep_feed_prefix *prefix, size_t address_length)
{
    size_t whole_bytes = prefix->prefix_length / 8U;
    unsigned remaining_bits = prefix->prefix_length % 8U;

    if (whole_bytes > address_length)
        return 0;
    if (whole_bytes != 0 &&
        memcmp(address, prefix->address, whole_bytes) != 0)
        return 0;
    if (remaining_bits != 0) {
        unsigned char mask = (unsigned char)(0xffU << (8U - remaining_bits));
        if ((address[whole_bytes] & mask) !=
            (prefix->address[whole_bytes] & mask))
            return 0;
    }
    return 1;
}

int
ip_rep_feed_store_contains(const struct ip_rep_feed_store *store,
    const char *address, time_t now, size_t *independent_groups)
{
    unsigned char binary[16];
    const char *matched_groups[IP_REP_FEED_STORE_MAX_SOURCES];
    size_t i, j, group_count = 0;
    int family;
    size_t address_length;

    if (independent_groups)
        *independent_groups = 0;
    if (!store || !address || !independent_groups || now <= 0)
        return -1;

    if (inet_pton(AF_INET, address, binary) == 1) {
        family = AF_INET;
        address_length = 4U;
    } else if (inet_pton(AF_INET6, address, binary) == 1) {
        family = AF_INET6;
        address_length = 16U;
    } else {
        return -1;
    }

    for (i = 0; i < IP_REP_FEED_STORE_MAX_SOURCES; i++) {
        const struct ip_rep_feed_store_entry *entry = &store->entries[i];

        if (!entry->active || entry->expires_at <= now)
            continue;
        for (j = 0; j < entry->prefix_count; j++) {
            const struct ip_rep_feed_prefix *prefix = &entry->prefixes[j];

            if (prefix->family == family &&
                address_matches_prefix(binary, prefix, address_length)) {
                size_t k;
                int already_counted = 0;

                for (k = 0; k < group_count; k++) {
                    if (strcmp(matched_groups[k],
                               entry->independence_group) == 0) {
                        already_counted = 1;
                        break;
                    }
                }
                if (!already_counted)
                    matched_groups[group_count++] = entry->independence_group;
                break;
            }
        }
    }

    *independent_groups = group_count;
    return 0;
}

size_t
ip_rep_feed_store_source_count(const struct ip_rep_feed_store *store)
{
    size_t i, count = 0;

    if (!store)
        return 0;
    for (i = 0; i < IP_REP_FEED_STORE_MAX_SOURCES; i++) {
        if (store->entries[i].active)
            count++;
    }
    return count;
}

size_t
ip_rep_feed_store_prefix_count(const struct ip_rep_feed_store *store)
{
    return store ? store->total_prefixes : 0;
}
