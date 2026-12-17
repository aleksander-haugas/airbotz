#include "ip_reputation_feed.h"

#include <arpa/inet.h>
#include <stdint.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static int
feed_space(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\v' || c == '\f';
}

static int
parse_prefix_length(const char *text, unsigned maximum, unsigned *value)
{
    unsigned result = 0;
    const unsigned char *p = (const unsigned char *)text;

    if (!text || text[0] == '\0' || !value)
        return -1;
    while (*p) {
        unsigned digit;

        if (*p < '0' || *p > '9')
            return -1;
        digit = (unsigned)(*p - '0');
        if (result > (maximum - digit) / 10U)
            return -1;
        result = result * 10U + digit;
        p++;
    }
    if (result > maximum)
        return -1;
    *value = result;
    return 0;
}

static void
normalize_prefix(unsigned char *address, size_t address_length,
    unsigned prefix_length)
{
    size_t whole_bytes = prefix_length / 8U;
    unsigned remaining_bits = prefix_length % 8U;

    if (remaining_bits != 0 && whole_bytes < address_length) {
        unsigned char mask = (unsigned char)(0xffU << (8U - remaining_bits));

        address[whole_bytes] &= mask;
        whole_bytes++;
    }
    if (whole_bytes < address_length)
        memset(address + whole_bytes, 0, address_length - whole_bytes);
}

static int
prefix_equal(const struct ip_rep_feed_prefix *left,
    const struct ip_rep_feed_prefix *right)
{
    size_t length;

    if (left->family != right->family ||
        left->prefix_length != right->prefix_length)
        return 0;
    length = left->family == AF_INET ? 4U : 16U;
    return memcmp(left->address, right->address, length) == 0;
}

static int
parse_record(char *line, struct ip_rep_feed_prefix *prefix)
{
    char *slash;
    unsigned prefix_length;
    size_t address_length;
    int family;

    slash = strchr(line, '/');
    if (slash) {
        if (strchr(slash + 1, '/') != NULL)
            return -1;
        *slash++ = '\0';
    }

    memset(prefix, 0, sizeof(*prefix));
    if (inet_pton(AF_INET, line, prefix->address) == 1) {
        family = AF_INET;
        address_length = 4U;
        prefix_length = 32U;
    } else if (inet_pton(AF_INET6, line, prefix->address) == 1) {
        family = AF_INET6;
        address_length = 16U;
        prefix_length = 128U;
    } else {
        return -1;
    }

    if (slash && parse_prefix_length(slash,
            family == AF_INET ? 32U : 128U, &prefix_length) != 0)
        return -1;

    prefix->family = family;
    prefix->prefix_length = (uint8_t)prefix_length;
    normalize_prefix(prefix->address, address_length, prefix_length);
    return 0;
}

int
ip_rep_feed_parse(const char *data, size_t data_length,
    struct ip_rep_feed_prefix *prefixes, size_t prefix_capacity,
    size_t *prefix_count)
{
    size_t offset = 0;
    size_t count = 0;

    if (!prefix_count)
        return -1;
    *prefix_count = 0;
    if ((!data && data_length != 0) ||
        data_length > IP_REP_FEED_MAX_BYTES ||
        prefix_capacity > IP_REP_FEED_MAX_PREFIXES ||
        (prefix_capacity != 0 && !prefixes))
        return -1;

    while (offset < data_length) {
        char line[IP_REP_FEED_MAX_LINE + 1U];
        size_t line_length = 0;
        size_t start;
        size_t end;
        size_t i;
        struct ip_rep_feed_prefix parsed;

        while (offset < data_length && data[offset] != '\n') {
            unsigned char c = (unsigned char)data[offset++];

            if (c == '\0' || line_length >= IP_REP_FEED_MAX_LINE)
                return -1;
            line[line_length++] = (char)c;
        }
        if (offset < data_length && data[offset] == '\n')
            offset++;
        if (line_length > 0 && line[line_length - 1U] == '\r')
            line_length--;
        line[line_length] = '\0';

        start = 0;
        while (start < line_length && feed_space((unsigned char)line[start]))
            start++;
        end = line_length;
        while (end > start && feed_space((unsigned char)line[end - 1U]))
            end--;
        if (start == end || line[start] == '#')
            continue;

        for (i = start; i < end; i++) {
            if (line[i] == '#') {
                if (i == start || !feed_space((unsigned char)line[i - 1U]))
                    return -1;
                end = i;
                while (end > start &&
                    feed_space((unsigned char)line[end - 1U]))
                    end--;
                break;
            }
        }
        if (start == end)
            continue;
        line[end] = '\0';

        if (parse_record(line + start, &parsed) != 0)
            return -1;

        for (i = 0; i < count; i++) {
            if (prefix_equal(&prefixes[i], &parsed))
                break;
        }
        if (i != count)
            continue;
        if (count >= prefix_capacity ||
            count >= IP_REP_FEED_MAX_PREFIXES)
            return -1;
        prefixes[count++] = parsed;
    }

    *prefix_count = count;
    return 0;
}


int
ip_rep_feed_parse_ipsum(const char *data, size_t data_length,
    struct ip_rep_feed_prefix *prefixes, size_t prefix_capacity,
    size_t *prefix_count)
{
    uint64_t *slots = NULL;
    size_t table_capacity = 1U, offset = 0, count = 0, mask;
    int result = -1;

    if (prefix_count)
        *prefix_count = 0;
    if (!data || !prefix_count || !prefixes || prefix_capacity == 0 ||
        prefix_capacity > IP_REP_FEED_MAX_PREFIXES ||
        data_length == 0 || data_length > IP_REP_FEED_MAX_BYTES ||
        prefix_capacity > SIZE_MAX / 2U)
        return -1;

    while (table_capacity < prefix_capacity * 2U) {
        if (table_capacity > SIZE_MAX / 2U)
            return -1;
        table_capacity *= 2U;
    }
    if (table_capacity > SIZE_MAX / sizeof(*slots))
        return -1;
    slots = calloc(table_capacity, sizeof(*slots));
    if (!slots)
        return -1;
    mask = table_capacity - 1U;

    while (offset < data_length) {
        char line[IP_REP_FEED_MAX_LINE + 1U];
        char *tab, *p;
        size_t used = 0, slot;
        uint32_t address_value;
        uint32_t score = 0;
        uint64_t key;
        struct ip_rep_feed_prefix parsed;

        while (offset < data_length && data[offset] != '\n') {
            unsigned char ch = (unsigned char)data[offset++];
            if (ch == '\0' || used >= IP_REP_FEED_MAX_LINE)
                goto done;
            line[used++] = (char)ch;
        }
        if (offset < data_length)
            offset++;
        if (used && line[used - 1U] == '\r')
            used--;
        line[used] = '\0';
        if (used == 0 || line[0] == '#')
            continue;

        tab = strchr(line, '\t');
        if (!tab || strchr(tab + 1, '\t'))
            goto done;
        *tab++ = '\0';
        if (inet_pton(AF_INET, line, parsed.address) != 1 || *tab == '\0')
            goto done;
        for (p = tab; *p; p++) {
            unsigned digit;
            if (*p < '0' || *p > '9')
                goto done;
            digit = (unsigned)(*p - '0');
            if (score > (UINT32_MAX - digit) / 10U)
                goto done;
            score = score * 10U + digit;
        }
        if (score == 0)
            goto done;

        memcpy(&address_value, parsed.address, sizeof(address_value));
        key = (uint64_t)address_value + 1U;
        slot = (size_t)(((uint64_t)address_value *
            UINT64_C(11400714819323198485)) & mask);
        while (slots[slot] != 0 && slots[slot] != key)
            slot = (slot + 1U) & mask;
        if (slots[slot] == key)
            continue;
        if (count >= prefix_capacity || count >= IP_REP_FEED_MAX_PREFIXES)
            goto done;
        slots[slot] = key;
        parsed.family = AF_INET;
        parsed.prefix_length = 32U;
        memset(parsed.address + 4U, 0, 12U);
        prefixes[count++] = parsed;
    }

    if (count == 0)
        goto done;
    *prefix_count = count;
    result = 0;

done:
    free(slots);
    if (result != 0) {
        memset(prefixes, 0, prefix_capacity * sizeof(*prefixes));
        *prefix_count = 0;
    }
    return result;
}

int
ip_rep_feed_parse_source(const char *source_id, const char *data,
    size_t data_length, struct ip_rep_feed_prefix *prefixes,
    size_t prefix_capacity, size_t *prefix_count)
{
    if (!source_id)
        return -1;
    if (strcmp(source_id, "stamparm_ipsum") == 0)
        return ip_rep_feed_parse_ipsum(data, data_length, prefixes,
            prefix_capacity, prefix_count);
    return ip_rep_feed_parse(data, data_length, prefixes, prefix_capacity,
        prefix_count);
}
