#ifndef AIRBOTZ_PSBL_WORKER_H
#define AIRBOTZ_PSBL_WORKER_H
#include "psbl_client.h"
#include <time.h>
enum psbl_job_state { PSBL_JOB_NOT_FOUND=0, PSBL_JOB_PENDING, PSBL_JOB_LISTED, PSBL_JOB_NOT_LISTED, PSBL_JOB_DNS_ERROR, PSBL_JOB_INVALID, PSBL_JOB_UNSUPPORTED_IP };
struct psbl_job_result { enum psbl_job_state state; time_t completed_at; };
int psbl_worker_init(void);
int psbl_worker_request(const char *address);
int psbl_worker_status(const char *address, struct psbl_job_result *result);
void psbl_worker_shutdown(void);
#endif
