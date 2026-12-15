#define _POSIX_C_SOURCE 200809L
#include "abuseipdb_client.h"
#include "provider_secrets.h"

#include <curl/curl.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <ctype.h>
#include <errno.h>

struct response_sink {
    struct abuseipdb_response *response;
    int overflow;
};

int
abuseipdb_public_ip_valid(const char *address)
{
    struct in_addr v4;
    struct in6_addr v6;
    uint32_t host;
    static const unsigned char zero[16] = {0};

    if (!address)
        return 0;
    if (inet_pton(AF_INET, address, &v4) == 1) {
        host = ntohl(v4.s_addr);
        if ((host >> 24) == 0 || (host >> 24) == 10 ||
            (host >> 24) == 127 || (host >> 16) == 0xa9fe ||
            (host >> 20) == 0xac1 ||
            (host >> 16) == 0xc0a8 ||
            (host >> 16) == 0xc000 || (host >> 16) == 0xc01 ||
            (host >> 24) >= 224)
            return 0;
        return 1;
    }
    if (inet_pton(AF_INET6, address, &v6) != 1)
        return 0;
    if (memcmp(&v6, zero, sizeof(zero)) == 0 ||
        IN6_IS_ADDR_LOOPBACK(&v6) || IN6_IS_ADDR_LINKLOCAL(&v6) ||
        IN6_IS_ADDR_MULTICAST(&v6) || (v6.s6_addr[0] & 0xfe) == 0xfc)
        return 0;
    if (IN6_IS_ADDR_V4MAPPED(&v6)) {
        struct in_addr mapped;
        memcpy(&mapped, &v6.s6_addr[12], sizeof(mapped));
        return abuseipdb_public_ip_valid(inet_ntoa(mapped));
    }
    return 1;
}


static int
parse_header_number(const char *value, long *number)
{
    char *end;
    long parsed;

    while (*value && isspace((unsigned char)*value))
        value++;
    if (*value == '\\0' || *value == '-' || *value == '+')
        return -1;
    errno = 0;
    parsed = strtol(value, &end, 10);
    if (errno != 0 || end == value || parsed < 0)
        return -1;
    while (*end && isspace((unsigned char)*end))
        end++;
    if (*end != '\\0')
        return -1;
    *number = parsed;
    return 0;
}

int
abuseipdb_parse_rate_limit_header(const char *line,
                                  struct abuseipdb_response *response)
{
    static const char *names[] = {
        "X-RateLimit-Limit:",
        "X-RateLimit-Remaining:",
        "X-RateLimit-Reset:"
    };
    long value;
    size_t i, name_length;

    if (!line || !response)
        return -1;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        name_length = strlen(names[i]);
        if (strncasecmp(line, names[i], name_length) != 0)
            continue;
        if (parse_header_number(line + name_length, &value) != 0)
            return -1;
        if (i == 0) {
            response->rate_limit_limit = value;
            response->rate_limit_present |= ABUSEIPDB_RATE_LIMIT_HEADER_LIMIT;
        } else if (i == 1) {
            response->rate_limit_remaining = value;
            response->rate_limit_present |= ABUSEIPDB_RATE_LIMIT_HEADER_REMAINING;
        } else {
            response->rate_limit_reset = value;
            response->rate_limit_present |= ABUSEIPDB_RATE_LIMIT_HEADER_RESET;
        }
        return 1;
    }
    return 0;
}

static size_t
receive_header(char *data, size_t size, size_t count, void *userdata)
{
    struct response_sink *sink = userdata;
    size_t length;

    if (size != 0 && count > SIZE_MAX / size)
        return 0;
    length = size * count;
    if (length <= 256U) {
        char line[257];
        memcpy(line, data, length);
        line[length] = '\\0';
        (void)abuseipdb_parse_rate_limit_header(line, sink->response);
    }
    return length;
}

static size_t
receive_body(char *data, size_t size, size_t count, void *userdata)
{
    struct response_sink *sink = userdata;
    size_t length;

    if (size != 0 && count > SIZE_MAX / size)
        return 0;
    length = size * count;
    if (length > ABUSEIPDB_RESPONSE_MAX - sink->response->body_length) {
        sink->overflow = 1;
        return 0;
    }
    memcpy(sink->response->body + sink->response->body_length, data, length);
    sink->response->body_length += length;
    sink->response->body[sink->response->body_length] = '\0';
    return length;
}

enum abuseipdb_result
abuseipdb_check(const char *api_key, const char *address, long max_age_days,
                struct abuseipdb_response *response)
{
    CURL *curl = NULL;
    CURLcode code;
    struct curl_slist *headers = NULL;
    struct response_sink sink;
    char key_header[PROVIDER_SECRET_MAX + 8];
    char *escaped = NULL;
    char url[512];
    long status = 0;
    enum abuseipdb_result result = ABUSEIPDB_TRANSPORT_ERROR;

    if (!response || !provider_secrets_validate_value(api_key) ||
        !api_key || api_key[0] == '\0' ||
        !abuseipdb_public_ip_valid(address) ||
        max_age_days < 1 || max_age_days > 365) {
        return ABUSEIPDB_INVALID_INPUT;
    }
    memset(response, 0, sizeof(*response));
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
        return ABUSEIPDB_TRANSPORT_ERROR;
    curl = curl_easy_init();
    if (!curl)
        goto done;
    escaped = curl_easy_escape(curl, address, 0);
    if (!escaped)
        goto done;
    if (snprintf(url, sizeof(url),
        "https://api.abuseipdb.com/api/v2/check?ipAddress=%s&maxAgeInDays=%ld",
        escaped, max_age_days) >= (int)sizeof(url))
        goto done;
    if (snprintf(key_header, sizeof(key_header), "Key: %s", api_key) >=
        (int)sizeof(key_header))
        goto done;
    headers = curl_slist_append(headers, "Accept: application/json");
    headers = curl_slist_append(headers, key_header);
    if (!headers)
        goto done;
    sink.response = response;
    sink.overflow = 0;
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, receive_header);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &sink);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, receive_body);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 8L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 20L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    code = curl_easy_perform(curl);
    if (sink.overflow) {
        result = ABUSEIPDB_RESPONSE_TOO_LARGE;
        goto done;
    }
    if (code != CURLE_OK)
        goto done;
    if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK)
        goto done;
    response->http_status = status;
    result = (status == 200) ? ABUSEIPDB_OK : ABUSEIPDB_HTTP_ERROR;
done:
    if (headers)
        curl_slist_free_all(headers);
    if (curl)
        curl_easy_cleanup(curl);
    if (escaped)
        curl_free(escaped);
    curl_global_cleanup();
    memset(key_header, 0, sizeof(key_header));
    return result;
}
