#define _POSIX_C_SOURCE 200809L
#include "uceprotect_worker.h"
#include "abuseipdb_client.h"
#include <pthread.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define WORKER_RECORDS 32U
#define WORKER_QUEUE 16U
struct worker_record { int used; char address[INET_ADDRSTRLEN]; struct uceprotect_job_result result; unsigned long long sequence; };
static pthread_mutex_t worker_mutex=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t worker_condition=PTHREAD_COND_INITIALIZER;
static pthread_t worker_thread;
static struct worker_record worker_records[WORKER_RECORDS];
static char worker_queue[WORKER_QUEUE][INET_ADDRSTRLEN];
static size_t worker_queue_head,worker_queue_count;
static unsigned long long worker_sequence;
static int worker_initialized,worker_stopping;

static struct worker_record *find_record(const char *address) {
 size_t i; for(i=0;i<WORKER_RECORDS;i++) if(worker_records[i].used && strcmp(worker_records[i].address,address)==0) return &worker_records[i]; return NULL;
}
static struct worker_record *allocate_record(void) {
 struct worker_record *oldest=NULL; size_t i;
 for(i=0;i<WORKER_RECORDS;i++){struct worker_record *r=&worker_records[i];if(!r->used)return r;if(r->result.level1!=UCEPROTECT_JOB_PENDING&&(!oldest||r->sequence<oldest->sequence))oldest=r;}return oldest;
}
static enum uceprotect_job_state map_status(enum uceprotect_level_status status) {
 switch(status){case UCEPROTECT_LISTED:return UCEPROTECT_JOB_LISTED;case UCEPROTECT_NOT_LISTED:return UCEPROTECT_JOB_NOT_LISTED;default:return UCEPROTECT_JOB_DNS_ERROR;}
}
static void *worker_main(void *unused) {
 (void)unused;
 for(;;){char address[INET_ADDRSTRLEN];struct uceprotect_job_result result;struct uceprotect_result checked;
  pthread_mutex_lock(&worker_mutex);while(worker_queue_count==0&&!worker_stopping)pthread_cond_wait(&worker_condition,&worker_mutex);
  if(worker_stopping){pthread_mutex_unlock(&worker_mutex);break;}
  snprintf(address,sizeof(address),"%s",worker_queue[worker_queue_head]);worker_queue_head=(worker_queue_head+1U)%WORKER_QUEUE;worker_queue_count--;pthread_mutex_unlock(&worker_mutex);
  memset(&result,0,sizeof(result));
  if(uceprotect_check(address,&checked)==0){result.level1=map_status(checked.level1);result.level2=map_status(checked.level2);result.level3=map_status(checked.level3);}
  else result.level1=result.level2=result.level3=UCEPROTECT_JOB_DNS_ERROR;
  result.completed_at=time(NULL);
  pthread_mutex_lock(&worker_mutex);{struct worker_record *r=find_record(address);if(r){r->result=result;r->sequence=++worker_sequence;}}pthread_mutex_unlock(&worker_mutex);
 }return NULL;
}
int uceprotect_worker_init(void){int rc;pthread_mutex_lock(&worker_mutex);if(worker_initialized){pthread_mutex_unlock(&worker_mutex);return -1;}worker_stopping=0;rc=pthread_create(&worker_thread,NULL,worker_main,NULL);if(rc==0)worker_initialized=1;pthread_mutex_unlock(&worker_mutex);return rc==0?0:-1;}
int uceprotect_worker_request(const char *address){
 struct worker_record *r;size_t tail;
 if(!address||!abuseipdb_public_ip_valid(address)||inet_pton(AF_INET,address,&(struct in_addr){0})!=1)return -1;
 pthread_mutex_lock(&worker_mutex);if(!worker_initialized||worker_stopping||worker_queue_count>=WORKER_QUEUE){pthread_mutex_unlock(&worker_mutex);return -1;}
 r=find_record(address);if(r&&r->result.level1==UCEPROTECT_JOB_PENDING){pthread_mutex_unlock(&worker_mutex);return 1;}if(!r)r=allocate_record();if(!r){pthread_mutex_unlock(&worker_mutex);return -1;}
 memset(r,0,sizeof(*r));r->used=1;snprintf(r->address,sizeof(r->address),"%s",address);r->result.level1=r->result.level2=r->result.level3=UCEPROTECT_JOB_PENDING;r->sequence=++worker_sequence;
 tail=(worker_queue_head+worker_queue_count)%WORKER_QUEUE;snprintf(worker_queue[tail],sizeof(worker_queue[tail]),"%s",address);worker_queue_count++;pthread_cond_signal(&worker_condition);pthread_mutex_unlock(&worker_mutex);return 0;
}
int uceprotect_worker_status(const char *address,struct uceprotect_job_result *result){
 struct worker_record *r;if(!address||!result)return -1;pthread_mutex_lock(&worker_mutex);r=find_record(address);if(!r){pthread_mutex_unlock(&worker_mutex);memset(result,0,sizeof(*result));result->level1=result->level2=result->level3=UCEPROTECT_JOB_NOT_FOUND;return 1;}*result=r->result;pthread_mutex_unlock(&worker_mutex);return 0;
}
void uceprotect_worker_shutdown(void){
 int join=0;pthread_mutex_lock(&worker_mutex);if(worker_initialized){worker_stopping=1;worker_queue_count=0;worker_queue_head=0;pthread_cond_broadcast(&worker_condition);join=1;}pthread_mutex_unlock(&worker_mutex);if(join)(void)pthread_join(worker_thread,NULL);
 pthread_mutex_lock(&worker_mutex);if(join){worker_initialized=0;worker_stopping=0;memset(worker_queue,0,sizeof(worker_queue));}pthread_mutex_unlock(&worker_mutex);
}
