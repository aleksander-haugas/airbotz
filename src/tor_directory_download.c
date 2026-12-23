#define _POSIX_C_SOURCE 200809L
#include "tor_directory_download.h"

#include <curl/curl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

struct tor_download_sink {
    unsigned char *output;
    size_t capacity;
    size_t length;
    int overflow;
    char *last_modified;
    size_t last_modified_capacity;
};

static pthread_once_t tor_curl_once = PTHREAD_ONCE_INIT;
static CURLcode tor_curl_result = CURLE_FAILED_INIT;

static void
tor_curl_initialize(void)
{
    tor_curl_result = curl_global_init(CURL_GLOBAL_DEFAULT);
}

static int
valid_http_date(const char *value)
{
    size_t i, n;
    if (!value || !*value) return 1;
    n = strlen(value);
    if (n >= TOR_DIRECTORY_LAST_MODIFIED_MAX) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)value[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == ',' || c == ' ' ||
              c == ':' || c == '-'))
            return 0;
    }
    return 1;
}

static size_t
tor_receive_body(char *data, size_t size, size_t count, void *userdata)
{
    struct tor_download_sink *sink = userdata;
    size_t length;
    if (size != 0 && count > SIZE_MAX / size) return 0;
    length = size * count;
    if (sink->length > sink->capacity ||
        length > sink->capacity - sink->length) {
        sink->overflow = 1;
        return 0;
    }
    if (length) memcpy(sink->output + sink->length, data, length);
    sink->length += length;
    return length;
}

static size_t
tor_receive_header(char *data, size_t size, size_t count, void *userdata)
{
    struct tor_download_sink *sink = userdata;
    static const char field[] = "Last-Modified:";
    size_t length, value_length;
    char value[TOR_DIRECTORY_LAST_MODIFIED_MAX];
    if (size != 0 && count > SIZE_MAX / size) return 0;
    length = size * count;
    if (length < sizeof(field) - 1 ||
        strncasecmp(data, field, sizeof(field) - 1) != 0)
        return length;
    {
        size_t start = sizeof(field) - 1;
        while (start < length && (data[start] == ' ' || data[start] == '\t'))
            start++;
        value_length = length - start;
        while (value_length && (data[start + value_length - 1] == '\r' ||
               data[start + value_length - 1] == '\n'))
            value_length--;
    }
    if (value_length == 0 ||
        value_length >= sizeof(value) ||
        value_length >= sink->last_modified_capacity)
        return 0;
    {
        size_t start = sizeof(field) - 1;
        while (start < length && (data[start] == ' ' || data[start] == '\t'))
            start++;
        memcpy(value, data + start, value_length);
    }
    value[value_length] = '\0';
    if (!valid_http_date(value)) return 0;
    memcpy(sink->last_modified, value, value_length + 1);
    return length;
}

enum tor_directory_download_result
tor_directory_download_https(const char *last_modified, void *output,
    size_t output_capacity, size_t *output_length, char *new_last_modified,
    size_t last_modified_capacity)
{
    CURL *curl = NULL;
    struct curl_slist *headers = NULL;
    struct tor_download_sink sink;
    CURLcode code;
    long status = 0;
    enum tor_directory_download_result result = TOR_DIRECTORY_DOWNLOAD_INVALID;

    if (output_length) *output_length = 0;
    if (new_last_modified && last_modified_capacity)
        new_last_modified[0] = '\0';
    if (!output || !output_length || !new_last_modified ||
        last_modified_capacity < TOR_DIRECTORY_LAST_MODIFIED_MAX ||
        output_capacity == 0 ||
        output_capacity > TOR_DIRECTORY_JSON_MAX_BYTES ||
        !valid_http_date(last_modified))
        return TOR_DIRECTORY_DOWNLOAD_INVALID;
    if (pthread_once(&tor_curl_once, tor_curl_initialize) != 0 ||
        tor_curl_result != CURLE_OK)
        return TOR_DIRECTORY_DOWNLOAD_RETRY;
    curl = curl_easy_init();
    if (!curl) return TOR_DIRECTORY_DOWNLOAD_RETRY;

    sink.output = output;
    sink.capacity = output_capacity;
    sink.length = 0;
    sink.overflow = 0;
    sink.last_modified = new_last_modified;
    sink.last_modified_capacity = last_modified_capacity;

#define TOR_SETOPT(option, value) do { \
    if (curl_easy_setopt(curl, option, value) != CURLE_OK) goto done; \
} while (0)
    TOR_SETOPT(CURLOPT_URL, TOR_DIRECTORY_URL);
    TOR_SETOPT(CURLOPT_PROXY, "");
    TOR_SETOPT(CURLOPT_WRITEFUNCTION, tor_receive_body);
    TOR_SETOPT(CURLOPT_WRITEDATA, &sink);
    TOR_SETOPT(CURLOPT_HEADERFUNCTION, tor_receive_header);
    TOR_SETOPT(CURLOPT_HEADERDATA, &sink);
    TOR_SETOPT(CURLOPT_CONNECTTIMEOUT, TOR_DIRECTORY_CONNECT_TIMEOUT_SECONDS);
    TOR_SETOPT(CURLOPT_TIMEOUT, TOR_DIRECTORY_TIMEOUT_SECONDS);
    TOR_SETOPT(CURLOPT_NOSIGNAL, 1L);
    TOR_SETOPT(CURLOPT_SSL_VERIFYPEER, 1L);
    TOR_SETOPT(CURLOPT_SSL_VERIFYHOST, 2L);
    TOR_SETOPT(CURLOPT_PROTOCOLS_STR, "https");
    TOR_SETOPT(CURLOPT_REDIR_PROTOCOLS_STR, "https");
    TOR_SETOPT(CURLOPT_FOLLOWLOCATION, 0L);
    TOR_SETOPT(CURLOPT_MAXREDIRS, 0L);
    TOR_SETOPT(CURLOPT_USERAGENT, "AirBotz-TorDirectory/1");
    TOR_SETOPT(CURLOPT_ACCEPT_ENCODING, "identity");
#undef TOR_SETOPT

    if (last_modified && *last_modified) {
        char conditional[96];
        int n = snprintf(conditional, sizeof(conditional),
            "If-Modified-Since: %s", last_modified);
        if (n < 0 || (size_t)n >= sizeof(conditional)) goto done;
        headers = curl_slist_append(headers, conditional);
        if (!headers) goto done;
        if (curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers) != CURLE_OK)
            goto done;
    }
    code = curl_easy_perform(curl);
    if (sink.overflow) goto done;
    if (code != CURLE_OK) {
        switch (code) {
        case CURLE_COULDNT_RESOLVE_HOST:
        case CURLE_COULDNT_CONNECT:
        case CURLE_OPERATION_TIMEDOUT:
        case CURLE_RECV_ERROR:
        case CURLE_SEND_ERROR:
        case CURLE_GOT_NOTHING:
        case CURLE_PARTIAL_FILE:
        case CURLE_AGAIN:
            result = TOR_DIRECTORY_DOWNLOAD_RETRY;
            break;
        default:
            result = TOR_DIRECTORY_DOWNLOAD_INVALID;
            break;
        }
        goto done;
    }
    if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK)
        goto done;
    if (status == 304) {
        if (last_modified && *last_modified)
            snprintf(new_last_modified, last_modified_capacity, "%s",
                last_modified);
        result = TOR_DIRECTORY_DOWNLOAD_NOT_MODIFIED;
        goto done;
    }
    if (status == 408 || status == 425 || status == 429 ||
        (status >= 500 && status <= 599)) {
        result = TOR_DIRECTORY_DOWNLOAD_RETRY;
        goto done;
    }
    if (status != 200 || sink.length == 0) goto done;
    *output_length = sink.length;
    result = TOR_DIRECTORY_DOWNLOAD_SUCCESS;

done:
    if (headers) curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    if (result != TOR_DIRECTORY_DOWNLOAD_SUCCESS) {
        memset(output, 0, output_capacity);
        *output_length = 0;
    }
    return result;
}
