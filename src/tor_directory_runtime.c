#include "tor_directory_runtime.h"

#include "tor_directory.h"
#include "tor_directory_cache.h"

#include <stdlib.h>
#include <pthread.h>
#include <time.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static struct tor_directory_address runtime_addresses[TOR_DIRECTORY_MAX_ADDRESSES];
static size_t runtime_address_count;
static char runtime_last_modified[TOR_DIRECTORY_LAST_MODIFIED_MAX];
static int runtime_ready;
static pthread_mutex_t runtime_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t refresh_condition = PTHREAD_COND_INITIALIZER;
static pthread_t refresh_thread;
static int refresh_thread_started;
static int refresh_stop;

int
tor_directory_runtime_init(void)
{
    unsigned char *json;
    size_t json_length = 0;
    int rc;

    runtime_address_count = 0;
    runtime_last_modified[0] = '\0';
    runtime_ready = 0;

    json = malloc(TOR_DIRECTORY_JSON_MAX_BYTES);
    if (!json)
        return -1;
    rc = tor_directory_cache_load(json, TOR_DIRECTORY_JSON_MAX_BYTES,
        &json_length, runtime_last_modified, sizeof(runtime_last_modified));
    if (rc != 0) {
        free(json);
        runtime_last_modified[0] = '\0';
        return rc;
    }

    rc = tor_directory_parse(json, json_length, runtime_addresses,
        TOR_DIRECTORY_MAX_ADDRESSES, &runtime_address_count);
    free(json);
    if (rc != 0 || runtime_address_count == 0) {
        runtime_address_count = 0;
        runtime_last_modified[0] = '\0';
        return -1;
    }
    pthread_mutex_lock(&runtime_mutex);
    runtime_ready = 1;
    pthread_mutex_unlock(&runtime_mutex);
    return 0;
}

void
tor_directory_runtime_shutdown(void)
{
    pthread_mutex_lock(&runtime_mutex);
    refresh_stop = 1;
    pthread_cond_broadcast(&refresh_condition);
    pthread_mutex_unlock(&runtime_mutex);
    if (refresh_thread_started) {
        (void)pthread_join(refresh_thread, NULL);
        refresh_thread_started = 0;
    }
    pthread_mutex_lock(&runtime_mutex);
    runtime_ready = 0;
    runtime_address_count = 0;
    runtime_last_modified[0] = '\0';
    pthread_mutex_unlock(&runtime_mutex);
}

int
tor_directory_runtime_lookup(const char *address, int *is_exit)
{
    int rc;
    pthread_mutex_lock(&runtime_mutex);
    if (!runtime_ready) {
        pthread_mutex_unlock(&runtime_mutex);
        return -1;
    }
    rc = tor_directory_lookup(runtime_addresses, runtime_address_count,
        address, is_exit);
    pthread_mutex_unlock(&runtime_mutex);
    return rc;
}

size_t
tor_directory_runtime_address_count(void)
{
    size_t count;
    pthread_mutex_lock(&runtime_mutex);
    count = runtime_ready ? runtime_address_count : 0;
    pthread_mutex_unlock(&runtime_mutex);
    return count;
}

const char *
tor_directory_runtime_last_modified(void)
{
    return runtime_ready ? runtime_last_modified : "";
}

static void *
tor_directory_refresh_main(void *unused)
{
    (void)unused;
    for (;;) {
        unsigned char *json = malloc(TOR_DIRECTORY_JSON_MAX_BYTES);
        struct tor_directory_address *parsed = calloc(
            TOR_DIRECTORY_MAX_ADDRESSES, sizeof(*parsed));
        size_t json_length = 0, parsed_count = 0;
        char previous[TOR_DIRECTORY_LAST_MODIFIED_MAX];
        char updated[TOR_DIRECTORY_LAST_MODIFIED_MAX];
        enum tor_directory_download_result result;
        unsigned delay_seconds = 21600U;

        if (!json || !parsed) {
            free(json);
            free(parsed);
            delay_seconds = 900U;
        } else {
            pthread_mutex_lock(&runtime_mutex);
            snprintf(previous, sizeof(previous), "%s",
                runtime_ready ? runtime_last_modified : "");
            pthread_mutex_unlock(&runtime_mutex);
            result = tor_directory_download_https(previous, json,
                TOR_DIRECTORY_JSON_MAX_BYTES, &json_length, updated,
                sizeof(updated));
            if (result == TOR_DIRECTORY_DOWNLOAD_SUCCESS &&
                tor_directory_parse(json, json_length, parsed,
                    TOR_DIRECTORY_MAX_ADDRESSES, &parsed_count) == 0 &&
                parsed_count > 0 && updated[0] != '\0' &&
                tor_directory_cache_save(json, json_length, updated) == 0) {
                pthread_mutex_lock(&runtime_mutex);
                memcpy(runtime_addresses, parsed,
                    parsed_count * sizeof(*parsed));
                runtime_address_count = parsed_count;
                snprintf(runtime_last_modified, sizeof(runtime_last_modified),
                    "%s", updated);
                runtime_ready = 1;
                pthread_mutex_unlock(&runtime_mutex);
            } else if (result != TOR_DIRECTORY_DOWNLOAD_NOT_MODIFIED) {
                delay_seconds = 900U;
            }
            free(json);
            free(parsed);
        }

        pthread_mutex_lock(&runtime_mutex);
        if (refresh_stop) {
            pthread_mutex_unlock(&runtime_mutex);
            break;
        }
        {
            struct timespec deadline;
            clock_gettime(CLOCK_REALTIME, &deadline);
            deadline.tv_sec += (time_t)delay_seconds;
            while (!refresh_stop) {
                int wait_rc = pthread_cond_timedwait(&refresh_condition,
                    &runtime_mutex, &deadline);
                if (wait_rc == ETIMEDOUT)
                    break;
            }
        }
        if (refresh_stop) {
            pthread_mutex_unlock(&runtime_mutex);
            break;
        }
        pthread_mutex_unlock(&runtime_mutex);
    }
    return NULL;
}

int
tor_directory_runtime_start_refresh(void)
{
    int rc;
    pthread_mutex_lock(&runtime_mutex);
    if (refresh_thread_started) {
        pthread_mutex_unlock(&runtime_mutex);
        return 0;
    }
    refresh_stop = 0;
    rc = pthread_create(&refresh_thread, NULL, tor_directory_refresh_main, NULL);
    if (rc == 0)
        refresh_thread_started = 1;
    pthread_mutex_unlock(&runtime_mutex);
    return rc == 0 ? 0 : -1;
}
