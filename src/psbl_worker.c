#define _POSIX_C_SOURCE 200809L
#include "psbl_worker.h"
#include "abuseipdb_client.h"
#include <pthread.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#define PSBL_WORKER_RECORDS 32U
#define PSBL_WORKER_QUEUE 16U
struct worker_record { int used; char address[INET_ADDRSTRLEN]; struct psbl_job_result result; unsigned long long sequence; };
static pthread_mutex_t worker_mutex=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t worker_condition=PTHREAD_COND_INITIALIZER;
static pthread_t worker_thread;
static struct worker_record worker_records[PSBL_WORKER_RECORDS];
static char worker_queue[PSBL_WORKER_QUEUE][INET_ADDRSTRLEN];
static size_t worker_queue_head,worker_queue_count;
static unsigned long long worker_sequence;
static int worker_initialized,worker_stopping;
static struct worker_record *worker_find_record(const char *address) {
 size_t i; for(i=0;i<PSBL_WORKER_RECORDS;i++) if(worker_records[i].used && strcmp(worker_records[i].address,address)==0) return &worker_records[i]; return NULL;
}
static struct worker_record *worker_allocate_record(void) {
 struct worker_record *oldest=NULL; size_t i;
 for(i=0;i<PSBL_WORKER_RECORDS;i++){struct worker_record *r=&worker_records[i]; if(!r->used)return r; if(r->result.state!=PSBL_JOB_PENDING&&(!oldest||r->sequence<oldest->sequence))oldest=r;} return oldest;
}
static void worker_set_result(const char *address,const struct psbl_job_result *result) {
 struct worker_record *r; pthread_mutex_lock(&worker_mutex); r=worker_find_record(address); if(r){r->result=*result;r->sequence=++worker_sequence;} pthread_mutex_unlock(&worker_mutex);
}
static void *worker_main(void *unused) {
 (void)unused;
 for(;;){char address[INET_ADDRSTRLEN];struct psbl_job_result result;enum psbl_result checked;
  pthread_mutex_lock(&worker_mutex);while(worker_queue_count==0&&!worker_stopping)pthread_cond_wait(&worker_condition,&worker_mutex);
  if(worker_stopping){pthread_mutex_unlock(&worker_mutex);break;}
  snprintf(address,sizeof(address),"%s",worker_queue[worker_queue_head]);worker_queue_head=(worker_queue_head+1U)%PSBL_WORKER_QUEUE;worker_queue_count--;pthread_mutex_unlock(&worker_mutex);
  memset(&result,0,sizeof(result));checked=psbl_check(address);
  switch(checked){case PSBL_LISTED:result.state=PSBL_JOB_LISTED;break;case PSBL_NOT_LISTED:result.state=PSBL_JOB_NOT_LISTED;break;case PSBL_INVALID_IP:result.state=PSBL_JOB_INVALID;break;case PSBL_UNSUPPORTED_IP:result.state=PSBL_JOB_UNSUPPORTED_IP;break;default:result.state=PSBL_JOB_DNS_ERROR;break;}
  result.completed_at=time(NULL);worker_set_result(address,&result);
 }return NULL;
}
int psbl_worker_init(void){int rc;pthread_mutex_lock(&worker_mutex);if(worker_initialized){pthread_mutex_unlock(&worker_mutex);return -1;}worker_stopping=0;rc=pthread_create(&worker_thread,NULL,worker_main,NULL);if(rc==0)worker_initialized=1;pthread_mutex_unlock(&worker_mutex);return rc==0?0:-1;}
int psbl_worker_request(const char *address){
 struct worker_record *r;size_t tail;
 if(!address||!abuseipdb_public_ip_valid(address)||inet_pton(AF_INET,address,&(struct in_addr){0})!=1)return -1;
 pthread_mutex_lock(&worker_mutex);if(!worker_initialized||worker_stopping||worker_queue_count>=PSBL_WORKER_QUEUE){pthread_mutex_unlock(&worker_mutex);return -1;}
 r=worker_find_record(address);if(r&&r->result.state==PSBL_JOB_PENDING){pthread_mutex_unlock(&worker_mutex);return 1;}if(!r)r=worker_allocate_record();if(!r){pthread_mutex_unlock(&worker_mutex);return -1;}
 memset(r,0,sizeof(*r));r->used=1;snprintf(r->address,sizeof(r->address),"%s",address);r->result.state=PSBL_JOB_PENDING;r->sequence=++worker_sequence;
 tail=(worker_queue_head+worker_queue_count)%PSBL_WORKER_QUEUE;snprintf(worker_queue[tail],sizeof(worker_queue[tail]),"%s",address);worker_queue_count++;pthread_cond_signal(&worker_condition);pthread_mutex_unlock(&worker_mutex);return 0;
}
int psbl_worker_status(const char *address,struct psbl_job_result *result){
 struct worker_record *r;if(!address||!result)return -1;pthread_mutex_lock(&worker_mutex);r=worker_find_record(address);if(!r){pthread_mutex_unlock(&worker_mutex);memset(result,0,sizeof(*result));result->state=PSBL_JOB_NOT_FOUND;return 1;}*result=r->result;pthread_mutex_unlock(&worker_mutex);return 0;
}
void psbl_worker_shutdown(void){
 int join=0;pthread_mutex_lock(&worker_mutex);if(worker_initialized){worker_stopping=1;worker_queue_count=0;worker_queue_head=0;pthread_cond_broadcast(&worker_condition);join=1;}pthread_mutex_unlock(&worker_mutex);if(join)(void)pthread_join(worker_thread,NULL);
 pthread_mutex_lock(&worker_mutex);if(join){worker_initialized=0;worker_stopping=0;memset(worker_queue,0,sizeof(worker_queue));}pthread_mutex_unlock(&worker_mutex);
}
