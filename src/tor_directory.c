#define _POSIX_C_SOURCE 200809L
#include "tor_directory.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct json_cursor { const char *p; const char *end; unsigned depth; };

static void
ws(struct json_cursor *c)
{
    while (c->p < c->end && (*c->p == ' ' || *c->p == '\t' ||
        *c->p == '\r' || *c->p == '\n'))
        c->p++;
}

static int
string_value(struct json_cursor *c, char *out, size_t capacity)
{
    size_t used = 0;
    if (c->p >= c->end || *c->p++ != '"')
        return -1;
    while (c->p < c->end && *c->p != '"') {
        unsigned char ch = (unsigned char)*c->p++;
        if (ch == '\\') {
            if (c->p >= c->end) return -1;
            ch = (unsigned char)*c->p++;
            if (ch == 'u') {
                unsigned i;
                if ((size_t)(c->end - c->p) < 4) return -1;
                for (i = 0; i < 4; i++)
                    if (!isxdigit((unsigned char)c->p[i])) return -1;
                c->p += 4;
                ch = '?';
            } else if (ch == '"' || ch == '\\' || ch == '/') {
                /* literal escaped character */
            } else if (ch == 'b' || ch == 'f' || ch == 'n' ||
                       ch == 'r' || ch == 't') {
                ch = ' ';
            } else return -1;
        } else if (ch < 0x20) return -1;
        if (out && used + 1 < capacity)
            out[used] = (char)ch;
        used++;
    }
    if (c->p >= c->end || *c->p++ != '"')
        return -1;
    if (out && capacity) {
        if (used >= capacity) return -1;
        out[used] = '\0';
    }
    return used > INT32_MAX ? -1 : (int)used;
}

static int
skip_value(struct json_cursor *c)
{
    unsigned depth = c->depth;
    ws(c);
    if (c->p >= c->end || depth > 64) return -1;
    if (*c->p == '"') return string_value(c, NULL, 0) < 0 ? -1 : 0;
    if (*c->p == '{' || *c->p == '[') {
        char close = *c->p++ == '{' ? '}' : ']';
        c->depth++;
        ws(c);
        if (c->p < c->end && *c->p == close) {
            c->p++; c->depth--; return 0;
        }
        for (;;) {
            if (close == '}') {
                if (string_value(c, NULL, 0) < 0) return -1;
                ws(c);
                if (c->p >= c->end || *c->p++ != ':') return -1;
            }
            if (skip_value(c) != 0) return -1;
            ws(c);
            if (c->p >= c->end) return -1;
            if (*c->p == close) { c->p++; c->depth--; return 0; }
            if (*c->p++ != ',') return -1;
            ws(c);
        }
    }
    while (c->p < c->end && *c->p != ',' && *c->p != '}' &&
        *c->p != ']' && !isspace((unsigned char)*c->p))
        c->p++;
    return c->p > c->end ? -1 : 0;
}

static int
object_member(struct json_cursor object, const char *wanted,
    struct json_cursor *value)
{
    ws(&object);
    if (object.p >= object.end || *object.p++ != '{') return -1;
    ws(&object);
    while (object.p < object.end && *object.p != '}') {
        char key[64];
        if (string_value(&object, key, sizeof(key)) < 0) return -1;
        ws(&object);
        if (object.p >= object.end || *object.p++ != ':') return -1;
        ws(&object);
        *value = object;
        if (strcmp(key, wanted) == 0) return 1;
        if (skip_value(&object) != 0) return -1;
        ws(&object);
        if (object.p < object.end && *object.p == ',') {
            object.p++; ws(&object); continue;
        }
        break;
    }
    return 0;
}

static int
valid_public_address(const char *text, char normalized[46])
{
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, text, &v4) == 1) {
        /* Reuse the project's public IPv4 range policy. */
        extern int abuseipdb_public_ip_valid(const char *);
        if (!abuseipdb_public_ip_valid(text)) return 0;
        return inet_ntop(AF_INET, &v4, normalized, 46) != NULL;
    }
    if (inet_pton(AF_INET6, text, &v6) != 1) return 0;
    if (IN6_IS_ADDR_UNSPECIFIED(&v6) || IN6_IS_ADDR_LOOPBACK(&v6) ||
        IN6_IS_ADDR_LINKLOCAL(&v6) || IN6_IS_ADDR_MULTICAST(&v6) ||
        IN6_IS_ADDR_V4MAPPED(&v6) ||
        (v6.s6_addr[0] & 0xfe) == 0xfc ||
        (v6.s6_addr[0] == 0x20 && v6.s6_addr[1] == 0x01 &&
         v6.s6_addr[2] == 0x0d && v6.s6_addr[3] == 0xb8))
        return 0;
    return inet_ntop(AF_INET6, &v6, normalized, 46) != NULL;
}

static int
parse_onionoo_address(const char *raw, char normalized[46])
{
    char host[INET6_ADDRSTRLEN];
    const char *start = raw, *end;
    size_t n;
    if (!raw || !*raw) return 0;
    if (*start == '[') {
        start++;
        end = strchr(start, ']');
        if (!end || end[1] != ':' || end[2] == '\0') return 0;
    } else {
        end = strrchr(start, ':');
        if (!end || end == start || strchr(start, ':') != end) return 0;
    }
    n = (size_t)(end - start);
    if (n == 0 || n >= sizeof(host)) return 0;
    memcpy(host, start, n); host[n] = '\0';
    if (end[1] == ':') {
        const char *port = end + 2;
        if (!*port) return 0;
        while (*port) { if (!isdigit((unsigned char)*port)) return 0; port++; }
    } else {
        const char *port = end + 1;
        if (!*port) return 0;
        while (*port) { if (!isdigit((unsigned char)*port)) return 0; port++; }
    }
    return valid_public_address(host, normalized);
}

static int
add_address(struct tor_directory_address *items, size_t capacity,
    size_t *count, const char *raw, int is_exit, int has_port)
{
    char normalized[46];
    size_t i;
    if (has_port) {
        if (!parse_onionoo_address(raw, normalized)) return 0;
    } else if (!valid_public_address(raw, normalized)) return 0;
    for (i = 0; i < *count; i++) {
        if (strcmp(items[i].address, normalized) == 0) {
            if (is_exit) items[i].is_exit = 1;
            return 0;
        }
    }
    if (*count >= capacity) return -1;
    snprintf(items[*count].address, sizeof(items[*count].address),
        "%s", normalized);
    items[*count].is_exit = is_exit;
    (*count)++;
    return 0;
}

static int
parse_string_array(struct json_cursor array,
    struct tor_directory_address *items, size_t capacity, size_t *count,
    int is_exit, int has_port)
{
    ws(&array);
    if (array.p >= array.end || *array.p++ != '[') return -1;
    ws(&array);
    while (array.p < array.end && *array.p != ']') {
        char raw[128];
        if (string_value(&array, raw, sizeof(raw)) < 0) return -1;
        if (add_address(items, capacity, count, raw, is_exit, has_port) != 0)
            return -1;
        ws(&array);
        if (array.p < array.end && *array.p == ',') {
            array.p++; ws(&array); continue;
        }
        break;
    }
    if (array.p >= array.end || *array.p++ != ']') return -1;
    return 0;
}

static int
parse_relay(struct json_cursor relay, struct tor_directory_address *items,
    size_t capacity, size_t *count)
{
    struct json_cursor value;
    int rc;
    rc = object_member(relay, "or_addresses", &value);
    if (rc < 0) return -1;
    if (rc == 1 && parse_string_array(value, items, capacity, count,
            0, 1) != 0) return -1;
    rc = object_member(relay, "exit_addresses", &value);
    if (rc < 0) return -1;
    if (rc == 1 && parse_string_array(value, items, capacity, count,
            1, 0) != 0) return -1;
    return 0;
}

int
tor_directory_parse(const void *json, size_t json_length,
    struct tor_directory_address *addresses, size_t address_capacity,
    size_t *address_count)
{
    struct json_cursor root, relays;
    size_t count = 0, relay_count = 0;
    int rc;
    if (address_count) *address_count = 0;
    if (!json || !addresses || !address_count || address_capacity == 0 ||
        json_length == 0 || json_length > TOR_DIRECTORY_JSON_MAX_BYTES ||
        memchr(json, '\0', json_length) != NULL)
        return -1;
    root.p = json; root.end = root.p + json_length; root.depth = 0;
    ws(&root);
    if (root.p >= root.end || *root.p != '{') return -1;
    rc = object_member(root, "relays", &relays);
    if (rc != 1) return -1;
    ws(&relays);
    if (relays.p >= relays.end || *relays.p++ != '[') return -1;
    ws(&relays);
    while (relays.p < relays.end && *relays.p != ']') {
        struct json_cursor relay = relays;
        if (*relays.p != '{' || skip_value(&relays) != 0) return -1;
        relay.end = relays.p;
        if (parse_relay(relay, addresses, address_capacity, &count) != 0)
            return -1;
        relay_count++;
        ws(&relays);
        if (relays.p < relays.end && *relays.p == ',') {
            relays.p++; ws(&relays); continue;
        }
        break;
    }
    if (relays.p >= relays.end || *relays.p++ != ']' ||
        relay_count == 0 || count == 0)
        return -1;
    *address_count = count;
    return 0;
}

int
tor_directory_lookup(const struct tor_directory_address *addresses,
    size_t address_count, const char *address, int *is_exit)
{
    char normalized[46];
    struct in_addr v4;
    struct in6_addr v6;
    size_t i;

    if (is_exit) *is_exit = 0;
    if ((!addresses && address_count != 0) || !address)
        return -1;
    if (inet_pton(AF_INET, address, &v4) == 1) {
        if (!abuseipdb_public_ip_valid(address) ||
            !inet_ntop(AF_INET, &v4, normalized, sizeof(normalized)))
            return -1;
    } else if (inet_pton(AF_INET6, address, &v6) == 1) {
        if (!valid_public_address(address, normalized))
            return -1;
    } else {
        return -1;
    }
    for (i = 0; i < address_count; i++) {
        if (strcmp(addresses[i].address, normalized) == 0) {
            if (is_exit) *is_exit = addresses[i].is_exit != 0;
            return 1;
        }
    }
    return 0;
}
