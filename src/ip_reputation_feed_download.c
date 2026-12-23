#define _POSIX_C_SOURCE 200809L
#include "ip_reputation_feed_download.h"

#include <curl/curl.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#ifdef AIRBOTZ_FEED_DOWNLOAD_TESTING
#include <stdio.h>
#include <stdlib.h>
#endif

struct download_sink {
    unsigned char *output;
    size_t capacity;
    size_t length;
    int overflow;
};

static pthread_once_t curl_global_once = PTHREAD_ONCE_INIT;
static CURLcode curl_global_result = CURLE_FAILED_INIT;

static void
initialize_curl_global(void)
{
    curl_global_result = curl_global_init(CURL_GLOBAL_DEFAULT);
}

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

static enum ip_rep_feed_download_result
classify_curl_error(CURLcode code)
{
    switch (code) {
    case CURLE_COULDNT_RESOLVE_HOST:
    case CURLE_COULDNT_CONNECT:
    case CURLE_OPERATION_TIMEDOUT:
    case CURLE_RECV_ERROR:
    case CURLE_SEND_ERROR:
    case CURLE_GOT_NOTHING:
    case CURLE_PARTIAL_FILE:
    case CURLE_AGAIN:
        return IP_REP_FEED_DOWNLOAD_RETRY;
    default:
        return IP_REP_FEED_DOWNLOAD_INVALID;
    }
}

enum ip_rep_feed_download_result
ip_rep_feed_download_https_result(
    const struct ip_rep_feed_approval *approval, time_t now,
    void *output, size_t output_capacity, size_t *output_length)
{
    CURL *curl = NULL;
    CURLcode code;
    struct download_sink sink;
    long status = 0;
    enum ip_rep_feed_download_result result =
        IP_REP_FEED_DOWNLOAD_INVALID;

    if (output_length)
        *output_length = 0;
    if (!output || !output_length || output_capacity == 0 ||
        output_capacity > IP_REP_FEED_APPROVAL_MAX_BYTES)
        return IP_REP_FEED_DOWNLOAD_INVALID;
    if (!approval || now <= 0)
        return IP_REP_FEED_DOWNLOAD_INVALID;
    if (approval->next_review_at > 0 &&
        approval->next_review_at <= now)
        return IP_REP_FEED_DOWNLOAD_BLOCKED;
    if (approval->download_approved != 1 ||
        (approval->state != IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED &&
         approval->state != IP_REP_FEED_APPROVAL_REPUTATION_APPROVED))
        return IP_REP_FEED_DOWNLOAD_BLOCKED;
    if (!ip_rep_feed_approval_valid(approval, now) ||
        output_capacity > approval->max_bytes)
        return IP_REP_FEED_DOWNLOAD_INVALID;

    if (pthread_once(&curl_global_once, initialize_curl_global) != 0 ||
        curl_global_result != CURLE_OK)
        return IP_REP_FEED_DOWNLOAD_RETRY;
    curl = curl_easy_init();
    if (!curl)
        return IP_REP_FEED_DOWNLOAD_RETRY;

    sink.output = output;
    sink.capacity = output_capacity;
    sink.length = 0;
    sink.overflow = 0;

#define SETOPT(option, value) do { \
    if (curl_easy_setopt(curl, option, value) != CURLE_OK) \
        goto done; \
} while (0)
    SETOPT(CURLOPT_URL, approval->endpoint);
    SETOPT(CURLOPT_PROXY, "");
    SETOPT(CURLOPT_WRITEFUNCTION, receive_feed);
    SETOPT(CURLOPT_WRITEDATA, &sink);
    SETOPT(CURLOPT_CONNECTTIMEOUT,
        IP_REP_FEED_DOWNLOAD_CONNECT_TIMEOUT_SECONDS);
    SETOPT(CURLOPT_TIMEOUT, IP_REP_FEED_DOWNLOAD_TIMEOUT_SECONDS);
    SETOPT(CURLOPT_NOSIGNAL, 1L);
    SETOPT(CURLOPT_SSL_VERIFYPEER, 1L);
    SETOPT(CURLOPT_SSL_VERIFYHOST, 2L);
#ifdef AIRBOTZ_FEED_DOWNLOAD_TESTING
    {
        const char *test_cainfo = getenv("AIRBOTZ_TEST_CAINFO");
        if (test_cainfo && test_cainfo[0] != '\0') {
            if (curl_easy_setopt(curl, CURLOPT_CAINFO, test_cainfo) !=
                CURLE_OK)
                goto done;
        }
    }
#endif
    SETOPT(CURLOPT_PROTOCOLS_STR, "https");
    SETOPT(CURLOPT_REDIR_PROTOCOLS_STR, "https");
    SETOPT(CURLOPT_FOLLOWLOCATION, 0L);
    SETOPT(CURLOPT_MAXREDIRS, 0L);
    SETOPT(CURLOPT_USERAGENT, "AirBotz-feed-fetch/1");
    SETOPT(CURLOPT_ACCEPT_ENCODING, "identity");
#undef SETOPT

    code = curl_easy_perform(curl);
#ifdef AIRBOTZ_FEED_DOWNLOAD_TESTING
    if (code != CURLE_OK)
        fprintf(stderr, "feed downloader test diagnostic: %s\n",
            curl_easy_strerror(code));
#endif
    if (sink.overflow)
        goto done;
    if (code != CURLE_OK) {
        result = classify_curl_error(code);
        goto done;
    }
    if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK)
        goto done;
    if (status == 408 || status == 425 || status == 429 ||
        (status >= 500 && status <= 599)) {
        result = IP_REP_FEED_DOWNLOAD_RETRY;
        goto done;
    }
    if (status != 200 || sink.length == 0)
        goto done;

    *output_length = sink.length;
    result = IP_REP_FEED_DOWNLOAD_SUCCESS;

done:
    if (curl)
        curl_easy_cleanup(curl);
    if (result != IP_REP_FEED_DOWNLOAD_SUCCESS) {
        memset(output, 0, output_capacity);
        *output_length = 0;
    }
    return result;
}

int
ip_rep_feed_download_https(
    const struct ip_rep_feed_approval *approval, time_t now,
    void *output, size_t output_capacity, size_t *output_length)
{
    return ip_rep_feed_download_https_result(approval, now, output,
        output_capacity, output_length) == IP_REP_FEED_DOWNLOAD_SUCCESS ?
        0 : -1;
}
