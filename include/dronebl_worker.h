#ifndef AIRBOTZ_DRONEBL_WORKER_H
#define AIRBOTZ_DRONEBL_WORKER_H
#include "dronebl_client.h"
#include <time.h>
enum dronebl_job_state { DRONEBL_JOB_NOT_FOUND=0, DRONEBL_JOB_PENDING, DRONEBL_JOB_LISTED, DRONEBL_JOB_NOT_LISTED, DRONEBL_JOB_DNS_ERROR, DRONEBL_JOB_INVALID, DRONEBL_JOB_UNSUPPORTED_IP };
struct dronebl_job_result { enum dronebl_job_state state; time_t completed_at; char listing_code[16]; };
int dronebl_worker_init(void);
int dronebl_worker_request(const char *address);
int dronebl_worker_status(const char *address, struct dronebl_job_result *result);
void dronebl_worker_shutdown(void);
#endif
