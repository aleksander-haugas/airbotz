#include "ip_reputation_feed_cycle_state.h"
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int source_id_valid(const char *id)
{
    size_t i, n = 0;
    if (!id) return 0;
    while (n <= IP_REP_FEED_CYCLE_STATE_SOURCE_ID_LEN && id[n] != '\0')
        n++;
    if (n == 0 || n > IP_REP_FEED_CYCLE_STATE_SOURCE_ID_LEN) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-')) return 0;
    }
    return 1;
}

static int state_valid(const struct ip_rep_feed_cycle_state *s)
{
    if (!s || s->last_result < IP_REP_FEED_CYCLE_NONE ||
        s->last_result > IP_REP_FEED_CYCLE_INVALID || s->retry_after < 0 ||
        s->last_attempt_at < 0 || s->last_success_at < 0 ||
        s->last_success_at > s->last_attempt_at) return 0;
    if (s->last_result == IP_REP_FEED_CYCLE_NONE &&
        (s->consecutive_failures || s->retry_after || s->last_attempt_at ||
         s->last_success_at)) return 0;
    if (s->last_result == IP_REP_FEED_CYCLE_SUCCESS &&
        (s->consecutive_failures || s->retry_after ||
         s->last_success_at != s->last_attempt_at)) return 0;
    if (s->last_result == IP_REP_FEED_CYCLE_RETRY &&
        (!s->consecutive_failures || s->retry_after <= s->last_attempt_at))
        return 0;
    if ((s->last_result == IP_REP_FEED_CYCLE_BLOCKED ||
         s->last_result == IP_REP_FEED_CYCLE_INVALID) && s->retry_after)
        return 0;
    return 1;
}

static int append(char *out, size_t cap, size_t *used,
    const char *src, size_t len)
{
    if (*used > cap || len > cap - *used) return -1;
    memcpy(out + *used, src, len);
    *used += len;
    return 0;
}

static int append_u64(char *out, size_t cap, size_t *used, uint64_t value)
{
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%llu", (unsigned long long)value);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return -1;
    return append(out, cap, used, buf, (size_t)n);
}

static int parse_u64(const char *p, size_t n, uint64_t *value)
{
    uint64_t v = 0;
    size_t i;
    if (!p || !n || !value) return -1;
    for (i = 0; i < n; i++) {
        unsigned d;
        if (p[i] < '0' || p[i] > '9') return -1;
        d = (unsigned)(p[i] - '0');
        if (v > (UINT64_MAX - d) / 10U) return -1;
        v = v * 10U + d;
    }
    *value = v;
    return 0;
}

static int parse_time(const char *p, size_t n, time_t *value)
{
    uint64_t v;
    time_t t;
    if (parse_u64(p, n, &v) != 0) return -1;
    t = (time_t)v;
    if (t < 0 || (uint64_t)t != v) return -1;
    *value = t;
    return 0;
}

int ip_rep_feed_cycle_state_encode(
    const struct ip_rep_feed_cycle_persisted_state *entries, size_t count,
    char *out, size_t cap, size_t *out_length)
{
    char header[32];
    size_t used = 0, i, j;
    int n;
    if (!out_length) return -1;
    *out_length = 0;
    if (!entries || !count || count > IP_REP_FEED_CYCLE_STATE_MAX_SOURCES ||
        !out || !cap || cap > IP_REP_FEED_CYCLE_STATE_MAX_BYTES) return -1;
    n = snprintf(header, sizeof(header), "ABFC1\t%zu\n", count);
    if (n <= 0 || (size_t)n >= sizeof(header) ||
        append(out, cap, &used, header, (size_t)n) != 0) return -1;
    for (i = 0; i < count; i++) {
        const struct ip_rep_feed_cycle_state *s = &entries[i].state;
        size_t id_len;
        if (!source_id_valid(entries[i].source_id) || !state_valid(s))
            goto invalid;
        id_len = strlen(entries[i].source_id);
        for (j = 0; j < i; j++)
            if (strcmp(entries[i].source_id, entries[j].source_id) == 0)
                goto invalid;
        if (append(out, cap, &used, entries[i].source_id, id_len) ||
            append(out, cap, &used, "\t", 1) ||
            append_u64(out, cap, &used, (uint64_t)s->last_result) ||
            append(out, cap, &used, "\t", 1) ||
            append_u64(out, cap, &used, s->consecutive_failures) ||
            append(out, cap, &used, "\t", 1) ||
            append_u64(out, cap, &used, (uint64_t)s->retry_after) ||
            append(out, cap, &used, "\t", 1) ||
            append_u64(out, cap, &used, (uint64_t)s->last_attempt_at) ||
            append(out, cap, &used, "\t", 1) ||
            append_u64(out, cap, &used, (uint64_t)s->last_success_at) ||
            append(out, cap, &used, "\n", 1)) goto invalid;
    }
    *out_length = used;
    return 0;
invalid:
    memset(out, 0, cap);
    return -1;
}

int ip_rep_feed_cycle_state_decode(const void *input, size_t input_len,
    struct ip_rep_feed_cycle_persisted_state *entries,
    size_t capacity, size_t *count)
{
    const char *data = input, *nl;
    size_t pos, total, i, j;
    uint64_t declared;
    if (!count) return -1;
    *count = 0;
    if (!input || !input_len || input_len > IP_REP_FEED_CYCLE_STATE_MAX_BYTES ||
        !entries || !capacity || capacity > IP_REP_FEED_CYCLE_STATE_MAX_SOURCES ||
        memchr(input, '\0', input_len) != NULL) return -1;
    nl = memchr(data, '\n', input_len);
    if (!nl || (size_t)(nl - data) < 7 || memcmp(data, "ABFC1\t", 6) ||
        parse_u64(data + 6, (size_t)(nl - data - 6), &declared) ||
        !declared || declared > IP_REP_FEED_CYCLE_STATE_MAX_SOURCES ||
        declared > capacity) return -1;
    total = (size_t)declared;
    pos = (size_t)(nl - data) + 1U;
    for (i = 0; i < total; i++) {
        const char *end;
        const char *f[6];
        size_t len[6], field = 0, start = pos, endpos;
        uint64_t v;
        struct ip_rep_feed_cycle_persisted_state item;
        if (pos >= input_len) goto invalid;
        end = memchr(data + pos, '\n', input_len - pos);
        if (!end) goto invalid;
        endpos = (size_t)(end - data);
        for (j = pos; j <= endpos; j++) {
            if (j == endpos || data[j] == '\t') {
                if (field >= 6) goto invalid;
                f[field] = data + start;
                len[field] = j - start;
                field++;
                start = j + 1U;
            }
        }
        if (field != 6 || !len[0] ||
            len[0] > IP_REP_FEED_CYCLE_STATE_SOURCE_ID_LEN) goto invalid;
        memcpy(item.source_id, f[0], len[0]);
        item.source_id[len[0]] = '\0';
        if (!source_id_valid(item.source_id)) goto invalid;
        for (j = 0; j < i; j++)
            if (!strcmp(item.source_id, entries[j].source_id)) goto invalid;
        if (parse_u64(f[1], len[1], &v) ||
            v > IP_REP_FEED_CYCLE_INVALID) goto invalid;
        item.state.last_result = (enum ip_rep_feed_cycle_result)v;
        if (parse_u64(f[2], len[2], &v) || v > UINT_MAX) goto invalid;
        item.state.consecutive_failures = (unsigned)v;
        if (parse_time(f[3], len[3], &item.state.retry_after) ||
            parse_time(f[4], len[4], &item.state.last_attempt_at) ||
            parse_time(f[5], len[5], &item.state.last_success_at) ||
            !state_valid(&item.state)) goto invalid;
        entries[i] = item;
        pos = endpos + 1U;
    }
    if (pos != input_len) goto invalid;
    *count = total;
    return 0;
invalid:
    memset(entries, 0, capacity * sizeof(*entries));
    *count = 0;
    return -1;
}
