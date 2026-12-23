#include "ip_reputation_feed_store.h"

#include "ip_reputation_feed_catalog.h"
#include "ip_reputation_feed_ingest.h"
#include "ip_reputation_feed_trie.h"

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
store_build_index(const struct ip_rep_feed_store *store,
    size_t override_slot, const struct ip_rep_feed_store_entry *override_entry,
    size_t skip_slot, time_t now, struct ip_rep_feed_trie **index_out)
{
    struct ip_rep_feed_trie_item *items;
    size_t i, j, count = 0;
    int result;

    if (index_out)
        *index_out = NULL;
    if (!store || !index_out)
        return -1;
    items = calloc(IP_REP_FEED_STORE_MAX_PREFIXES, sizeof(*items));
    if (!items)
        return -1;

    for (i = 0; i < IP_REP_FEED_STORE_MAX_SOURCES; i++) {
        const struct ip_rep_feed_store_entry *entry;
        if (i == skip_slot)
            continue;
        entry = i == override_slot ? override_entry : &store->entries[i];
        if (!entry || !entry->active ||
            (now > 0 && (entry->expires_at <= now ||
                entry->approval_expires_at <= now)))
            continue;
        if (entry->prefix_count > IP_REP_FEED_STORE_MAX_PREFIXES - count)
            goto fail;
        for (j = 0; j < entry->prefix_count; j++) {
            items[count].prefix = entry->prefixes[j];
            items[count].source_index = (uint8_t)i;
            count++;
        }
    }
    result = ip_rep_feed_trie_build(items, count, index_out);
    memset(items, 0, IP_REP_FEED_STORE_MAX_PREFIXES * sizeof(*items));
    free(items);
    return result;
fail:
    memset(items, 0, IP_REP_FEED_STORE_MAX_PREFIXES * sizeof(*items));
    free(items);
    return -1;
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
    ip_rep_feed_trie_destroy(store->index);
    memset(store, 0, sizeof(*store));
}

static int
store_load_approved_internal(struct ip_rep_feed_store *store,
    const struct ip_rep_feed_approval *approval, time_t now, int optional)
{
    struct ip_rep_feed_store_entry replacement;
    struct ip_rep_feed_prefix *prefixes;
    struct ip_rep_feed_metadata metadata;
    struct ip_rep_feed_trie *new_index = NULL;
    size_t count = 0, i, slot = IP_REP_FEED_STORE_MAX_SOURCES;
    size_t old_count = 0, new_total;
    int result = -1;
    int snapshot_result = 0;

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

    snapshot_result = optional ? ip_rep_feed_restore_approved_optional(
        approval, now, &metadata, prefixes, approval->max_prefixes, &count) :
        ip_rep_feed_restore_approved(approval, now, &metadata, prefixes,
            approval->max_prefixes, &count);
    if (optional && snapshot_result != 0) {
        (void)ip_rep_feed_store_remove(store, approval->source_id);
        result = snapshot_result;
        goto done;
    }
    if (snapshot_result != 0 || count == 0 ||
        count != metadata.prefix_count || metadata.expires_at <= now) {
        if (optional)
            (void)ip_rep_feed_store_remove(store, approval->source_id);
        result = -1;
        goto done;
    }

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
    replacement.approval_expires_at = approval->next_review_at;
    replacement.prefix_count = count;
    replacement.prefixes = prefixes;
    prefixes = NULL;

    if (store_build_index(store, slot, &replacement,
            IP_REP_FEED_STORE_MAX_SOURCES, now, &new_index) != 0)
        goto done;

    entry_clear(&store->entries[slot]);
    store->entries[slot] = replacement;
    store->total_prefixes = new_total;
    ip_rep_feed_trie_destroy(store->index);
    store->index = new_index;
    new_index = NULL;
    result = 0;

done:
    ip_rep_feed_trie_destroy(new_index);
    if (prefixes) {
        memset(prefixes, 0, approval->max_prefixes * sizeof(*prefixes));
        free(prefixes);
    }
    return result;
}


int
ip_rep_feed_store_load_approved(struct ip_rep_feed_store *store,
    const struct ip_rep_feed_approval *approval, time_t now)
{
    return store_load_approved_internal(store, approval, now, 0);
}

int
ip_rep_feed_store_restore_approved_optional(struct ip_rep_feed_store *store,
    const struct ip_rep_feed_approval *approval, time_t now)
{
    return store_load_approved_internal(store, approval, now, 1);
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
            /*
             * Invalidate the source before any optional index maintenance.
             * The trie stores slot bits; contains() also checks entry.active,
             * so stale bits are harmless until the next successful rebuild.
             * Revocation must not depend on allocating memory.
             */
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
    struct ip_rep_feed_trie *new_index = NULL;
    size_t i, removed = 0;

    if (!store || now <= 0)
        return 0;
    for (i = 0; i < IP_REP_FEED_STORE_MAX_SOURCES; i++) {
        const struct ip_rep_feed_store_entry *entry = &store->entries[i];
        if (entry->active && (entry->expires_at <= now ||
                entry->approval_expires_at <= now))
            removed++;
    }
    if (removed == 0)
        return 0;
    if (store_build_index(store, IP_REP_FEED_STORE_MAX_SOURCES,
            NULL, IP_REP_FEED_STORE_MAX_SOURCES, now, &new_index) != 0)
        return 0;

    removed = 0;
    for (i = 0; i < IP_REP_FEED_STORE_MAX_SOURCES; i++) {
        struct ip_rep_feed_store_entry *entry = &store->entries[i];
        if (entry->active && (entry->expires_at <= now ||
                entry->approval_expires_at <= now)) {
            if (store->total_prefixes >= entry->prefix_count)
                store->total_prefixes -= entry->prefix_count;
            else
                store->total_prefixes = 0;
            entry_clear(entry);
            removed++;
        }
    }
    ip_rep_feed_trie_destroy(store->index);
    store->index = new_index;
    return removed;
}

int
ip_rep_feed_store_contains(const struct ip_rep_feed_store *store,
    const char *address, time_t now, size_t *independent_groups)
{
    unsigned char binary[16];
    const char *matched_groups[IP_REP_FEED_STORE_MAX_SOURCES];
    uint16_t source_mask = 0;
    size_t i, j, group_count = 0;
    int family;

    if (independent_groups)
        *independent_groups = 0;
    if (!store || !address || !independent_groups || now <= 0)
        return -1;
    if (inet_pton(AF_INET, address, binary) == 1)
        family = AF_INET;
    else if (inet_pton(AF_INET6, address, binary) == 1)
        family = AF_INET6;
    else
        return -1;

    if (!store->index) {
        *independent_groups = 0;
        return 0;
    }
    if (ip_rep_feed_trie_lookup(store->index, family, binary,
            &source_mask) != 0)
        return -1;
    for (i = 0; i < IP_REP_FEED_STORE_MAX_SOURCES; i++) {
        const struct ip_rep_feed_store_entry *entry = &store->entries[i];
        int already_counted = 0;

        if ((source_mask & (uint16_t)(1U << i)) == 0 ||
            !entry->active || entry->expires_at <= now ||
            entry->approval_expires_at <= now)
            continue;
        for (j = 0; j < group_count; j++) {
            if (strcmp(matched_groups[j], entry->independence_group) == 0) {
                already_counted = 1;
                break;
            }
        }
        if (!already_counted)
            matched_groups[group_count++] = entry->independence_group;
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
