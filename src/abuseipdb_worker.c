#define _POSIX_C_SOURCE 200809L
#include "abuseipdb_worker.h"
#include "provider_secrets.h"

#include <pthread.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define ABUSEIPDB_WORKER_RECORDS 32U
#define ABUSEIPDB_WORKER_QUEUE 16U
#define ABUSEIPDB_CREDENTIAL_PATH_MAX 1024U

struct worker_record {
    int used;
    char address[INET6_ADDRSTRLEN];
    struct abuseipdb_job_result result;
    unsigned long long sequence;
};

static pthread_mutex_t worker_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t worker_condition = PTHREAD_COND_INITIALIZER;
static pthread_t worker_thread;
static struct worker_record worker_records[ABUSEIPDB_WORKER_RECORDS];
static char worker_queue[ABUSEIPDB_WORKER_QUEUE][INET6_ADDRSTRLEN];
static size_t worker_queue_head;
static size_t worker_queue_count;
static unsigned long long worker_sequence;
static char worker_credential_path[ABUSEIPDB_CREDENTIAL_PATH_MAX];
static int worker_initialized;
static int worker_stopping;

static void
worker_wipe(void *memory, size_t length)
{
    volatile unsigned char *p = memory;
    while (length--)
        *p++ = 0;
}

static struct worker_record *
worker_find_record(const char *address)
{
    size_t i;
    for (i = 0; i < ABUSEIPDB_WORKER_RECORDS; i++) {
        if (worker_records[i].used &&
            strcmp(worker_records[i].address, address) == 0)
            return &worker_records[i];
    }
    return NULL;
}

static struct worker_record *
worker_allocate_record(void)
{
    struct worker_record *oldest = NULL;
    size_t i;
    for (i = 0; i < ABUSEIPDB_WORKER_RECORDS; i++) {
        struct worker_record *record = &worker_records[i];
        if (!record->used)
            return record;
        if (record->result.state != ABUSEIPDB_JOB_PENDING &&
            (!oldest || record->sequence < oldest->sequence))
            oldest = record;
    }
    return oldest;
}

static void
worker_set_result(const char *address,
                  const struct abuseipdb_job_result *result)
{
    struct worker_record *record;
    pthread_mutex_lock(&worker_mutex);
    record = worker_find_record(address);
    if (record) {
        record->result = *result;
        record->sequence = ++worker_sequence;
    }
    pthread_mutex_unlock(&worker_mutex);
}

static void *
worker_main(void *unused)
{
    (void)unused;
    for (;;) {
        char address[INET6_ADDRSTRLEN];
        char credential_path[ABUSEIPDB_CREDENTIAL_PATH_MAX];
        struct provider_secrets secrets;
        struct abuseipdb_response response;
        struct abuseipdb_job_result result;
        enum abuseipdb_result check_result;
        int loaded;

        pthread_mutex_lock(&worker_mutex);
        while (worker_queue_count == 0 && !worker_stopping)
            pthread_cond_wait(&worker_condition, &worker_mutex);
        if (worker_stopping) {
            pthread_mutex_unlock(&worker_mutex);
            break;
        }
        snprintf(address, sizeof(address), "%s",
            worker_queue[worker_queue_head]);
        worker_queue_head = (worker_queue_head + 1U) % ABUSEIPDB_WORKER_QUEUE;
        worker_queue_count--;
        snprintf(credential_path, sizeof(credential_path), "%s",
            worker_credential_path);
        pthread_mutex_unlock(&worker_mutex);

        memset(&result, 0, sizeof(result));
        memset(&secrets, 0, sizeof(secrets));
        loaded = provider_secrets_load(credential_path, &secrets);
        if (loaded != 0 || secrets.abuseipdb[0] == '\0') {
            result.state = ABUSEIPDB_JOB_NO_CREDENTIALS;
        } else {
            check_result = abuseipdb_check(secrets.abuseipdb, address,
                                            90, &response);
            result.http_status = response.http_status;
            result.rate_limit_limit = response.rate_limit_limit;
            result.rate_limit_remaining = response.rate_limit_remaining;
            result.rate_limit_reset = response.rate_limit_reset;
            result.rate_limit_present = response.rate_limit_present;
            result.body_length = response.body_length;
            if (response.body_length > 0)
                memcpy(result.body, response.body, response.body_length + 1U);
            switch (check_result) {
            case ABUSEIPDB_OK:
                result.state = ABUSEIPDB_JOB_COMPLETE;
                break;
            case ABUSEIPDB_HTTP_ERROR:
                result.state = ABUSEIPDB_JOB_HTTP_ERROR;
                break;
            case ABUSEIPDB_RESPONSE_TOO_LARGE:
                result.state = ABUSEIPDB_JOB_TOO_LARGE;
                break;
            case ABUSEIPDB_INVALID_INPUT:
                result.state = ABUSEIPDB_JOB_INVALID;
                break;
            default:
                result.state = ABUSEIPDB_JOB_TRANSPORT_ERROR;
                break;
            }
        }
        result.completed_at = time(NULL);
        worker_wipe(&secrets, sizeof(secrets));
        worker_set_result(address, &result);
        worker_wipe(&result, sizeof(result));
        worker_wipe(&response, sizeof(response));
        worker_wipe(credential_path, sizeof(credential_path));
        worker_wipe(address, sizeof(address));
    }
    return NULL;
}

int
abuseipdb_worker_init(const char *credential_path)
{
    int rc;
    size_t length;

    if (!credential_path || credential_path[0] != '/')
        return -1;
    length = strlen(credential_path);
    if (length == 0 || length >= sizeof(worker_credential_path))
        return -1;
    pthread_mutex_lock(&worker_mutex);
    if (worker_initialized) {
        pthread_mutex_unlock(&worker_mutex);
        return -1;
    }
    snprintf(worker_credential_path, sizeof(worker_credential_path),
        "%s", credential_path);
    worker_stopping = 0;
    rc = pthread_create(&worker_thread, NULL, worker_main, NULL);
    if (rc == 0)
        worker_initialized = 1;
    else
        worker_wipe(worker_credential_path, sizeof(worker_credential_path));
    pthread_mutex_unlock(&worker_mutex);
    return rc == 0 ? 0 : -1;
}

int
abuseipdb_worker_request(const char *address)
{
    struct worker_record *record;
    size_t tail;

    if (!abuseipdb_public_ip_valid(address))
        return -1;
    pthread_mutex_lock(&worker_mutex);
    if (!worker_initialized || worker_stopping ||
        worker_queue_count >= ABUSEIPDB_WORKER_QUEUE) {
        pthread_mutex_unlock(&worker_mutex);
        return -1;
    }
    record = worker_find_record(address);
    if (record && record->result.state == ABUSEIPDB_JOB_PENDING) {
        pthread_mutex_unlock(&worker_mutex);
        return 1;
    }
    if (!record)
        record = worker_allocate_record();
    if (!record) {
        pthread_mutex_unlock(&worker_mutex);
        return -1;
    }
    memset(record, 0, sizeof(*record));
    record->used = 1;
    snprintf(record->address, sizeof(record->address), "%s", address);
    record->result.state = ABUSEIPDB_JOB_PENDING;
    record->sequence = ++worker_sequence;
    tail = (worker_queue_head + worker_queue_count) % ABUSEIPDB_WORKER_QUEUE;
    snprintf(worker_queue[tail], sizeof(worker_queue[tail]), "%s", address);
    worker_queue_count++;
    pthread_cond_signal(&worker_condition);
    pthread_mutex_unlock(&worker_mutex);
    return 0;
}

int
abuseipdb_worker_status(const char *address,
                        struct abuseipdb_job_result *result)
{
    struct worker_record *record;
    if (!address || !result)
        return -1;
    pthread_mutex_lock(&worker_mutex);
    record = worker_find_record(address);
    if (!record) {
        pthread_mutex_unlock(&worker_mutex);
        memset(result, 0, sizeof(*result));
        result->state = ABUSEIPDB_JOB_NOT_FOUND;
        return 1;
    }
    *result = record->result;
    pthread_mutex_unlock(&worker_mutex);
    return 0;
}

void
abuseipdb_worker_shutdown(void)
{
    int join = 0;
    pthread_mutex_lock(&worker_mutex);
    if (worker_initialized) {
        worker_stopping = 1;
        worker_queue_count = 0;
        worker_queue_head = 0;
        pthread_cond_broadcast(&worker_condition);
        join = 1;
    }
    pthread_mutex_unlock(&worker_mutex);
    if (join)
        (void)pthread_join(worker_thread, NULL);
    pthread_mutex_lock(&worker_mutex);
    if (join) {
        worker_initialized = 0;
        worker_stopping = 0;
        worker_wipe(worker_credential_path, sizeof(worker_credential_path));
        worker_wipe(worker_queue, sizeof(worker_queue));
    }
    pthread_mutex_unlock(&worker_mutex);
}
