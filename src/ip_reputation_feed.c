#include "ip_reputation_feed.h"

#include <arpa/inet.h>
#include <ctype.h>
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
