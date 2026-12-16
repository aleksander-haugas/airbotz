#define _POSIX_C_SOURCE 200809L
#include "spamcop_worker.h"
#include "abuseipdb_client.h"

#include <pthread.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define SPAMCOP_WORKER_RECORDS 32U
#define SPAMCOP_WORKER_QUEUE 16U

struct worker_record {
    int used;
    char address[INET6_ADDRSTRLEN];
    struct spamcop_job_result result;
    unsigned long long sequence;
};

static pthread_mutex_t worker_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t worker_condition = PTHREAD_COND_INITIALIZER;
static pthread_t worker_thread;
static struct worker_record worker_records[SPAMCOP_WORKER_RECORDS];
static char worker_queue[SPAMCOP_WORKER_QUEUE][INET6_ADDRSTRLEN];
static size_t worker_queue_head;
static size_t worker_queue_count;
static unsigned long long worker_sequence;
static int worker_initialized;
static int worker_stopping;

static struct worker_record *
worker_find_record(const char *address)
{
    size_t i;
    for (i = 0; i < SPAMCOP_WORKER_RECORDS; i++) {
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
    for (i = 0; i < SPAMCOP_WORKER_RECORDS; i++) {
        struct worker_record *record = &worker_records[i];
        if (!record->used)
            return record;
        if (record->result.state != SPAMCOP_JOB_PENDING &&
            (!oldest || record->sequence < oldest->sequence))
            oldest = record;
    }
    return oldest;
}

static void
worker_set_result(const char *address,
                  const struct spamcop_job_result *result)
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
        char listing_code[16];
        struct spamcop_job_result result;
        enum spamcop_result check_result;

        pthread_mutex_lock(&worker_mutex);
        while (worker_queue_count == 0 && !worker_stopping)
            pthread_cond_wait(&worker_condition, &worker_mutex);
        if (worker_stopping) {
            pthread_mutex_unlock(&worker_mutex);
            break;
        }
        snprintf(address, sizeof(address), "%s",
            worker_queue[worker_queue_head]);
        worker_queue_head = (worker_queue_head + 1U) % SPAMCOP_WORKER_QUEUE;
        worker_queue_count--;
        pthread_mutex_unlock(&worker_mutex);

        memset(&result, 0, sizeof(result));
        memset(listing_code, 0, sizeof(listing_code));
        check_result = spamcop_check(address, listing_code,
                                      sizeof(listing_code));
        switch (check_result) {
        case SPAMCOP_LISTED:
            result.state = SPAMCOP_JOB_LISTED;
            snprintf(result.listing_code, sizeof(result.listing_code),
                     "%s", listing_code);
            break;
        case SPAMCOP_NOT_LISTED:
            result.state = SPAMCOP_JOB_NOT_LISTED;
            break;
        case SPAMCOP_INVALID_IP:
            result.state = SPAMCOP_JOB_INVALID;
            break;
        case SPAMCOP_UNSUPPORTED_IP:
            result.state = SPAMCOP_JOB_UNSUPPORTED_IP;
            break;
        default:
            result.state = SPAMCOP_JOB_DNS_ERROR;
            break;
        }
        result.completed_at = time(NULL);
        worker_set_result(address, &result);
    }
    return NULL;
}

int
spamcop_worker_init(void)
{
    int rc;
    pthread_mutex_lock(&worker_mutex);
    if (worker_initialized) {
        pthread_mutex_unlock(&worker_mutex);
        return -1;
    }
    worker_stopping = 0;
    rc = pthread_create(&worker_thread, NULL, worker_main, NULL);
    if (rc == 0)
        worker_initialized = 1;
    pthread_mutex_unlock(&worker_mutex);
    return rc == 0 ? 0 : -1;
}

int
spamcop_worker_request(const char *address)
{
    struct worker_record *record;
    size_t tail;
    if (!address || !abuseipdb_public_ip_valid(address))
        return -1;
    pthread_mutex_lock(&worker_mutex);
    if (!worker_initialized || worker_stopping ||
        worker_queue_count >= SPAMCOP_WORKER_QUEUE) {
        pthread_mutex_unlock(&worker_mutex);
        return -1;
    }
    record = worker_find_record(address);
    if (record && record->result.state == SPAMCOP_JOB_PENDING) {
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
    record->result.state = SPAMCOP_JOB_PENDING;
    record->sequence = ++worker_sequence;
    tail = (worker_queue_head + worker_queue_count) % SPAMCOP_WORKER_QUEUE;
    snprintf(worker_queue[tail], sizeof(worker_queue[tail]), "%s", address);
    worker_queue_count++;
    pthread_cond_signal(&worker_condition);
    pthread_mutex_unlock(&worker_mutex);
    return 0;
}

int
spamcop_worker_status(const char *address, struct spamcop_job_result *result)
{
    struct worker_record *record;
    if (!address || !result)
        return -1;
    pthread_mutex_lock(&worker_mutex);
    record = worker_find_record(address);
    if (!record) {
        pthread_mutex_unlock(&worker_mutex);
        memset(result, 0, sizeof(*result));
        result->state = SPAMCOP_JOB_NOT_FOUND;
        return 1;
    }
    *result = record->result;
    pthread_mutex_unlock(&worker_mutex);
    return 0;
}

void
spamcop_worker_shutdown(void)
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
        memset(worker_queue, 0, sizeof(worker_queue));
    }
    pthread_mutex_unlock(&worker_mutex);
}
