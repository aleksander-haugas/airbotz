#define _POSIX_C_SOURCE 200809L
#include "dronebl_worker.h"
#include <stdio.h>
#define CHECK(c,m) do { if(!(c)){fprintf(stderr,"FAIL: %s\n",m);return 1;} } while(0)
int main(void){struct dronebl_job_result result;
 CHECK(dronebl_worker_init()==0,"start DroneBL worker");
 CHECK(dronebl_worker_request("192.168.1.1")==-1,"reject private target");
 CHECK(dronebl_worker_request("2001:4860:4860::8888")==-1,"reject unsupported IPv6");
 CHECK(dronebl_worker_status("8.8.8.8",&result)==1&&result.state==DRONEBL_JOB_NOT_FOUND&&result.completed_at==0,"explicit not-found state");
 dronebl_worker_shutdown();puts("PASS: DroneBL asynchronous worker lifecycle and input validation");return 0;}
