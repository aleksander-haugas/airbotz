#define _POSIX_C_SOURCE 200809L
#include "uceprotect_worker.h"
#include <stdio.h>
#define CHECK(c,m) do { if(!(c)){fprintf(stderr,"FAIL: %s\n",m);return 1;} } while(0)
int main(void){struct uceprotect_job_result result;
 CHECK(uceprotect_worker_init()==0,"start UCEPROTECT worker");
 CHECK(uceprotect_worker_request("192.168.1.1")==-1,"reject private target");
 CHECK(uceprotect_worker_request("2001:4860:4860::8888")==-1,"reject unsupported IPv6");
 CHECK(uceprotect_worker_status("8.8.8.8",&result)==1,"unknown address status");
 CHECK(result.level1==UCEPROTECT_JOB_NOT_FOUND&&result.level2==UCEPROTECT_JOB_NOT_FOUND&&result.level3==UCEPROTECT_JOB_NOT_FOUND,"explicit per-level not-found");
 uceprotect_worker_shutdown();puts("PASS: UCEPROTECT asynchronous worker lifecycle and input validation");return 0;}
