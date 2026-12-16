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
    const char *host, *path, *p;
    int has_host_character = 0, has_dot = 0;

    if (!bounded_string(value, IP_REP_FEED_URL_LEN) ||
        strncmp(value, "https://", 8) != 0)
        return 0;
    host = value + 8;
    path = strpbrk(host, "/");
    if (!path || path == host)
        return 0;
    for (p = host; p < path; p++) {
        unsigned char ch = (unsigned char)*p;
        if (ch == '.' )
            has_dot = 1;
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
            (ch >= '0' && ch <= '9') || ch == '.' || ch == '-')
            has_host_character = 1;
        else
            return 0;
    }
    if (!has_host_character || !has_dot)
        return 0;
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
