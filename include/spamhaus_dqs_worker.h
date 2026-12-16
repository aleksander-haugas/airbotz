#ifndef AIRBOTZ_SPAMHAUS_DQS_WORKER_H
#define AIRBOTZ_SPAMHAUS_DQS_WORKER_H

#include "spamhaus_dqs_client.h"

enum spamhaus_dqs_job_state {
    SPAMHAUS_JOB_NOT_FOUND = 0,
    SPAMHAUS_JOB_PENDING,
    SPAMHAUS_JOB_LISTED,
    SPAMHAUS_JOB_NOT_LISTED,
    SPAMHAUS_JOB_DNS_ERROR,
    SPAMHAUS_JOB_PROVIDER_ERROR,
    SPAMHAUS_JOB_INVALID,
    SPAMHAUS_JOB_NO_CREDENTIALS
};

struct spamhaus_dqs_job_result {
    enum spamhaus_dqs_job_state state;
    size_t code_count;
    char codes[SPAMHAUS_DQS_MAX_CODES][16];
};

int spamhaus_dqs_worker_init(const char *credential_path);
int spamhaus_dqs_worker_request(const char *address);
int spamhaus_dqs_worker_status(const char *address,
                               struct spamhaus_dqs_job_result *result);
void spamhaus_dqs_worker_shutdown(void);

#endif
