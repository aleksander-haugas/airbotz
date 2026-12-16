#ifndef AIRBOTZ_SPAMCOP_WORKER_H
#define AIRBOTZ_SPAMCOP_WORKER_H

#include "spamcop_client.h"

#include <time.h>

enum spamcop_job_state {
    SPAMCOP_JOB_NOT_FOUND = 0,
    SPAMCOP_JOB_PENDING,
    SPAMCOP_JOB_LISTED,
    SPAMCOP_JOB_NOT_LISTED,
    SPAMCOP_JOB_DNS_ERROR,
    SPAMCOP_JOB_INVALID,
    SPAMCOP_JOB_UNSUPPORTED_IP
};

struct spamcop_job_result {
    enum spamcop_job_state state;
    time_t completed_at;
    char listing_code[16];
};

int spamcop_worker_init(void);
int spamcop_worker_request(const char *address);
int spamcop_worker_status(const char *address,
                          struct spamcop_job_result *result);
void spamcop_worker_shutdown(void);

#endif
