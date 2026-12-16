#include "ip_reputation_feed_metadata.h"
#include "ip_reputation_feed.h"

#include <stdint.h>
#include <string.h>

static int
bounded_string(const char *value, size_t capacity)
{
    size_t i, length;

    if (!value)
        return 0;
    length = strnlen(value, capacity);
    if (length == 0 || length == capacity)
        return 0;
    for (i = 0; i < length; i++) {
        unsigned char ch = (unsigned char)value[i];
        if (ch < 0x20 || ch > 0x7e)
            return 0;
    }
    return 1;
}

static int
source_id_valid(const char *value)
{
    size_t i;

    if (!bounded_string(value, IP_REP_FEED_SOURCE_ID_LEN))
        return 0;
    for (i = 0; value[i]; i++) {
        unsigned char ch = (unsigned char)value[i];
        if (!((ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '_' || ch == '-'))
            return 0;
    }
    return 1;
}

static int
version_valid(const char *value)
{
    size_t i;

    if (!bounded_string(value, IP_REP_FEED_VERSION_LEN))
        return 0;
    for (i = 0; value[i]; i++) {
        unsigned char ch = (unsigned char)value[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' ||
              ch == '+' || ch == '-'))
            return 0;
    }
    return 1;
}

static int
https_url_valid(const char *value)
{
    const char *authority, *path, *host_end, *p, *port_start;
    unsigned int port = 443;
    size_t host_length;
    int has_host_character = 0, has_dot = 0;

    if (!bounded_string(value, IP_REP_FEED_URL_LEN) ||
        strncmp(value, "https://", 8) != 0)
        return 0;
    authority = value + 8;
    path = strpbrk(authority, "/");
    if (!path || path == authority)
        return 0;

    host_end = path;
    port_start = NULL;
    for (p = authority; p < path; p++) {
        if (*p == ':') {
            if (port_start != NULL)
                return 0;
            host_end = p;
            port_start = p + 1;
        }
    }
    if (port_start != NULL) {
        if (port_start == path)
            return 0;
        port = 0;
        for (p = port_start; p < path; p++) {
            unsigned int digit;
            if (*p < '0' || *p > '9')
                return 0;
            digit = (unsigned int)(*p - '0');
            if (port > (65535U - digit) / 10U)
                return 0;
            port = port * 10U + digit;
        }
        if (port == 0)
            return 0;
    }

    host_length = (size_t)(host_end - authority);
    if (host_length == 0 || host_length > 253U)
        return 0;
    for (p = authority; p < host_end; p++) {
        unsigned char ch = (unsigned char)*p;
        if (ch == '.') {
            has_dot = 1;
        } else if (!((ch >= 'a' && ch <= 'z') ||
                     (ch >= 'A' && ch <= 'Z') ||
                     (ch >= '0' && ch <= '9') || ch == '-')) {
            return 0;
        }
        has_host_character = 1;
    }
    if (!has_host_character || !has_dot || authority[0] == '-' ||
        host_end[-1] == '-' || host_end[-1] == '.')
        return 0;
    for (p = authority; p < host_end; p++) {
        if (*p == '.' && (p == authority || p[-1] == '.' || p[-1] == '-'))
            return 0;
    }
    for (p = path; *p; p++) {
        unsigned char ch = (unsigned char)*p;
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '/' || ch == '.' ||
              ch == '_' || ch == '-' || ch == '~' || ch == '%'))
            return 0;
    }
    return 1;
}

static int
sha256_valid(const char *value)
{
    size_t i;

    if (!value || strnlen(value, IP_REP_FEED_SHA256_LEN) != 64U)
        return 0;
    for (i = 0; i < 64U; i++) {
        unsigned char ch = (unsigned char)value[i];
        if (!((ch >= '0' && ch <= '9') ||
              (ch >= 'a' && ch <= 'f') ||
              (ch >= 'A' && ch <= 'F')))
            return 0;
    }
    return 1;
}

int
ip_rep_feed_metadata_valid(const struct ip_rep_feed_metadata *metadata)
{
    uintmax_t ttl;

    if (!metadata || !source_id_valid(metadata->source_id) ||
        !bounded_string(metadata->source_name, IP_REP_FEED_SOURCE_NAME_LEN) ||
        !https_url_valid(metadata->source_url) ||
        !bounded_string(metadata->license, IP_REP_FEED_LICENSE_LEN) ||
        !bounded_string(metadata->attribution, IP_REP_FEED_ATTRIBUTION_LEN) ||
        !version_valid(metadata->version) ||
        !sha256_valid(metadata->sha256) ||
        metadata->fetched_at <= 0 ||
        metadata->validated_at < metadata->fetched_at ||
        metadata->expires_at <= metadata->validated_at ||
        metadata->prefix_count == 0 ||
        metadata->prefix_count > IP_REP_FEED_MAX_PREFIXES)
        return 0;

    ttl = (uintmax_t)(metadata->expires_at - metadata->validated_at);
    return ttl <= IP_REP_FEED_METADATA_MAX_TTL_SECONDS;
}
