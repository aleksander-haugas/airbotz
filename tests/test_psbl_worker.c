#define _POSIX_C_SOURCE 200809L
#include "psbl_worker.h"
#include <stdio.h>
int main(void) {
 struct psbl_job_result result;
 if (psbl_worker_init()!=0) return 1;
 if (psbl_worker_request("192.168.1.1")!=-1) return 1;
 if (psbl_worker_request("2001:4860:4860::8888")!=-1) return 1;
 if (psbl_worker_status("8.8.8.8",&result)!=1 || result.state!=PSBL_JOB_NOT_FOUND) return 1;
 psbl_worker_shutdown();
 puts("PASS: PSBL asynchronous worker lifecycle and input validation");
 return 0;
}
