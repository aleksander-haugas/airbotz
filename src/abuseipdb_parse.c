#include "abuseipdb_parse.h"

#include <stdint.h>
#include <string.h>

struct json_span {
    const char *begin;
    const char *end;
};

static const char *
skip_space(const char *p, const char *end)
{
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
        p++;
    return p;
}

static int
hex_digit(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static int
string_end(const char *p, const char *end, const char **after)
{
    const char *q;
    if (p >= end || *p != '"')
        return -1;
    q = p + 1;
    while (q < end) {
        unsigned char c = (unsigned char)*q++;
        if (c == '"') {
            *after = q;
            return 0;
        }
        if (c < 0x20)
            return -1;
        if (c == '\\') {
            unsigned i;
            if (q >= end)
                return -1;
            c = (unsigned char)*q++;
            if (c == '"' || c == '\\' || c == '/' ||
                c == 'b' || c == 'f' || c == 'n' || c == 'r' || c == 't')
                continue;
            if (c != 'u' || end - q < 4)
                return -1;
            for (i = 0; i < 4; i++)
                if (!hex_digit(q[i]))
                    return -1;
            q += 4;
        }
    }
    return -1;
}

static int
value_end(const char *p, const char *end, unsigned depth,
          const char **after)
{
    const char *q;
    if (depth > 16)
        return -1;
    p = skip_space(p, end);
    if (p >= end)
        return -1;
    if (*p == '"')
        return string_end(p, end, after);
    if (*p == '{' || *p == '[') {
        char close = *p == '{' ? '}' : ']';
        int object = (*p == '{');
        q = skip_space(p + 1, end);
        if (q < end && *q == close) {
            *after = q + 1;
            return 0;
        }
        for (;;) {
            if (object) {
                if (string_end(q, end, &q) != 0)
                    return -1;
                q = skip_space(q, end);
                if (q >= end || *q++ != ':')
                    return -1;
                q = skip_space(q, end);
            }
            if (value_end(q, end, depth + 1, &q) != 0)
                return -1;
            q = skip_space(q, end);
            if (q >= end)
                return -1;
            if (*q == close) {
                *after = q + 1;
                return 0;
            }
            if (*q++ != ',')
                return -1;
            q = skip_space(q, end);
        }
    }
    q = p;
    while (q < end && *q != ',' && *q != '}' && *q != ']' &&
           *q != ' ' && *q != '\t' && *q != '\r' && *q != '\n')
        q++;
    if (q == p)
        return -1;
    *after = q;
    return 0;
}

static int
key_matches(const char *start, const char *after, const char *key)
{
    size_t length = strlen(key);
    return after > start + 1 && start[0] == '"' &&
           (size_t)(after - start - 2) == length &&
           memcmp(start + 1, key, length) == 0;
}

/* Returns 1 when found, 0 when absent, and -1 for malformed/duplicate keys. */
static int
object_member(struct json_span object, const char *key,
              struct json_span *value)
{
    const char *p = skip_space(object.begin, object.end);
    int found = 0;
    if (p >= object.end || *p++ != '{')
        return -1;
    p = skip_space(p, object.end);
    if (p < object.end && *p == '}')
        return 0;
    while (p < object.end) {
        const char *key_start = p, *key_after, *value_after;
        struct json_span candidate;
        if (string_end(p, object.end, &key_after) != 0)
            return -1;
        p = skip_space(key_after, object.end);
        if (p >= object.end || *p++ != ':')
            return -1;
        p = skip_space(p, object.end);
        candidate.begin = p;
        if (value_end(p, object.end, 0, &value_after) != 0)
            return -1;
        candidate.end = value_after;
        if (key_matches(key_start, key_after, key)) {
            if (found)
                return -1;
            *value = candidate;
            found = 1;
        }
        p = skip_space(value_after, object.end);
        if (p < object.end && *p == ',') {
            p = skip_space(p + 1, object.end);
            continue;
        }
        if (p < object.end && *p == '}')
            return found;
        return -1;
    }
    return -1;
}

static int
parse_unsigned(struct json_span value, unsigned maximum, unsigned *out)
{
    const char *p = value.begin;
    unsigned result = 0;
    if (p >= value.end || *p < '0' || *p > '9')
        return -1;
    if (*p == '0' && p + 1 < value.end)
        return -1;
    while (p < value.end) {
        unsigned digit;
        if (*p < '0' || *p > '9')
            return -1;
        digit = (unsigned)(*p++ - '0');
        if (result > (maximum - digit) / 10U)
            return -1;
        result = result * 10U + digit;
    }
    *out = result;
    return 0;
}

static int
parse_timestamp(struct json_span value, struct abuseipdb_report *report)
{
    const char *p = value.begin, *after;
    size_t length, i, zone;
    if (value.end - p == 4 && memcmp(p, "null", 4) == 0) {
        report->last_reported_at[0] = '-';
        report->last_reported_at[1] = '\0';
        report->last_reported_at_present = 0;
        return 0;
    }
    if (string_end(p, value.end, &after) != 0 || after != value.end ||
        value.end - p < 22 || value.end - p > ABUSEIPDB_LAST_REPORTED_MAX + 2)
        return -1;
    length = (size_t)(value.end - p - 2);
    p++;
    if (p[4] != '-' || p[7] != '-' || p[10] != 'T' ||
        p[13] != ':' || p[16] != ':')
        return -1;
    for (i = 0; i < 19; i++) {
        if (i == 4 || i == 7 || i == 10 || i == 13 || i == 16)
            continue;
        if (p[i] < '0' || p[i] > '9')
            return -1;
    }
    zone = 19;
    if (zone < length && p[zone] == '.') {
        zone++;
        i = zone;
        while (zone < length && p[zone] >= '0' && p[zone] <= '9')
            zone++;
        if (zone == i)
            return -1;
    }
    if (zone >= length)
        return -1;
    if (p[zone] == 'Z') {
        if (zone + 1 != length)
            return -1;
    } else if (p[zone] == '+' || p[zone] == '-') {
        if (zone + 6 != length || p[zone + 3] != ':' ||
            p[zone + 1] < '0' || p[zone + 1] > '9' ||
            p[zone + 2] < '0' || p[zone + 2] > '9' ||
            p[zone + 4] < '0' || p[zone + 4] > '9' ||
            p[zone + 5] < '0' || p[zone + 5] > '9')
            return -1;
    } else {
        return -1;
    }
    memcpy(report->last_reported_at, p, length);
    report->last_reported_at[length] = '\0';
    report->last_reported_at_present = 1;
    return 0;
}

int
abuseipdb_parse_report(const char *json, size_t length,
                       struct abuseipdb_report *report)
{
    struct json_span root, data, score, reports, last;
    const char *end, *after;
    unsigned parsed_score, parsed_reports;
    int rc;

    if (!json || !report || length == 0)
        return -1;
    memset(report, 0, sizeof(*report));
    root.begin = json;
    root.end = json + length;
    end = skip_space(json, root.end);
    if (end >= root.end || *end != '{' ||
        value_end(end, root.end, 0, &after) != 0 ||
        skip_space(after, root.end) != root.end)
        return -1;
    root.begin = end;
    root.end = after;
    rc = object_member(root, "data", &data);
    if (rc != 1)
        return -1;
    rc = object_member(data, "abuseConfidenceScore", &score);
    if (rc != 1 || parse_unsigned(score, 100U, &parsed_score) != 0)
        return -1;
    rc = object_member(data, "totalReports", &reports);
    if (rc != 1 ||
        parse_unsigned(reports, UINT32_MAX, &parsed_reports) != 0)
        return -1;
    rc = object_member(data, "lastReportedAt", &last);
    if (rc != 1 || parse_timestamp(last, report) != 0)
        return -1;
    report->confidence_score = parsed_score;
    report->total_reports = parsed_reports;
    return 0;
}
