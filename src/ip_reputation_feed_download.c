#define _POSIX_C_SOURCE 200809L
#include "ip_reputation_feed_download.h"

#include <curl/curl.h>
#include <stdint.h>
#include <string.h>

struct download_sink {
    unsigned char *output;
    size_t capacity;
    size_t length;
    int overflow;
};

int
ip_rep_feed_download_append(void *output, size_t capacity,
    size_t *current_length, const void *chunk, size_t chunk_length)
{
    if (!output || !current_length || (!chunk && chunk_length != 0) ||
        *current_length > capacity ||
        chunk_length > capacity - *current_length)
        return -1;
    if (chunk_length != 0)
        memcpy((unsigned char *)output + *current_length, chunk, chunk_length);
    *current_length += chunk_length;
    return 0;
}

static size_t
receive_feed(char *data, size_t size, size_t count, void *userdata)
{
    struct download_sink *sink = userdata;
    size_t length;

    if (size != 0 && count > SIZE_MAX / size)
        return 0;
    length = size * count;
    if (ip_rep_feed_download_append(sink->output, sink->capacity,
            &sink->length, data, length) != 0) {
        sink->overflow = 1;
        return 0;
    }
    return length;
}

int
ip_rep_feed_download_https(
    const struct ip_rep_feed_approval *approval, time_t now,
    void *output, size_t output_capacity, size_t *output_length)
{
    CURL *curl = NULL;
    CURLcode code;
    struct download_sink sink;
    long status = 0;
    int result = -1;

    if (output_length)
        *output_length = 0;
    if (!approval || !output || !output_length || output_capacity == 0 ||
        output_capacity > IP_REP_FEED_APPROVAL_MAX_BYTES ||
        !ip_rep_feed_approval_valid(approval, now) ||
        approval->download_approved != 1 ||
        (approval->state != IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED &&
         approval->state != IP_REP_FEED_APPROVAL_REPUTATION_APPROVED) ||
        output_capacity > approval->max_bytes)
        return -1;

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
        return -1;
    curl = curl_easy_init();
    if (!curl)
        goto done;

    sink.output = output;
    sink.capacity = output_capacity;
    sink.length = 0;
    sink.overflow = 0;

    curl_easy_setopt(curl, CURLOPT_URL, approval->endpoint);
    curl_easy_setopt(curl, CURLOPT_PROXY, "");
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, receive_feed);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT,
        IP_REP_FEED_DOWNLOAD_CONNECT_TIMEOUT_SECONDS);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT,
        IP_REP_FEED_DOWNLOAD_TIMEOUT_SECONDS);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 0L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "AirBotz-feed-fetch/1");
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "identity");

    code = curl_easy_perform(curl);
    if (sink.overflow || code != CURLE_OK)
        goto done;
    if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK ||
        status != 200 || sink.length == 0)
        goto done;

    *output_length = sink.length;
    result = 0;

done:
    if (curl)
        curl_easy_cleanup(curl);
    curl_global_cleanup();
    if (result != 0)
        memset(output, 0, output_capacity);
    return result;
}
