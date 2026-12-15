#ifndef AIRBOTZ_ABUSEIPDB_WORKER_H
#define AIRBOTZ_ABUSEIPDB_WORKER_H

#include "abuseipdb_client.h"

#include <time.h>

enum abuseipdb_job_state {
    ABUSEIPDB_JOB_NOT_FOUND = 0,
    ABUSEIPDB_JOB_PENDING,
    ABUSEIPDB_JOB_COMPLETE,
    ABUSEIPDB_JOB_HTTP_ERROR,
    ABUSEIPDB_JOB_TRANSPORT_ERROR,
    ABUSEIPDB_JOB_INVALID,
    ABUSEIPDB_JOB_TOO_LARGE,
    ABUSEIPDB_JOB_NO_CREDENTIALS
};

struct abuseipdb_job_result {
    enum abuseipdb_job_state state;
    time_t completed_at;
    long http_status;
    long rate_limit_limit;
    long rate_limit_remaining;
    long rate_limit_reset;
    unsigned rate_limit_present;
    size_t body_length;
    char body[ABUSEIPDB_RESPONSE_MAX + 1];
};

/* One bounded worker serializes provider requests outside the daemon loop. */
int abuseipdb_worker_init(const char *credential_path);
int abuseipdb_worker_request(const char *address);
int abuseipdb_worker_status(const char *address,
                            struct abuseipdb_job_result *result);
void abuseipdb_worker_shutdown(void);

#endif
