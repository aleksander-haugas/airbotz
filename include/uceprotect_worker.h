#ifndef AIRBOTZ_UCEPROTECT_WORKER_H
#define AIRBOTZ_UCEPROTECT_WORKER_H
#include "uceprotect_client.h"
#include <time.h>
enum uceprotect_job_state { UCEPROTECT_JOB_NOT_FOUND=0, UCEPROTECT_JOB_PENDING, UCEPROTECT_JOB_LISTED, UCEPROTECT_JOB_NOT_LISTED, UCEPROTECT_JOB_DNS_ERROR, UCEPROTECT_JOB_INVALID, UCEPROTECT_JOB_UNSUPPORTED_IP };
struct uceprotect_job_result { enum uceprotect_job_state level1; enum uceprotect_job_state level2; enum uceprotect_job_state level3; time_t completed_at; };
int uceprotect_worker_init(void);
int uceprotect_worker_request(const char *address);
int uceprotect_worker_status(const char *address, struct uceprotect_job_result *result);
void uceprotect_worker_shutdown(void);
#endif
