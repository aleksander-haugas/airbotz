#ifndef AIRBOTZ_CORE_H
#define AIRBOTZ_CORE_H
#include "config.h"
#include <stddef.h>
#include <sys/types.h>
int core_init(const char *config_path);
void core_set_worker_executable_path(const char *path);
int core_audit_worker_run(int request_fd, int report_fd);
int core_run(void);
void core_shutdown(void);
#ifdef AIRBOTZ_AUDIT_WORKER_TESTING
int core_test_audit_worker_start(void);
void core_test_audit_worker_set_timeout(unsigned int seconds);
void core_test_audit_worker_launch(void);
int core_test_audit_worker_status(char *response, size_t response_size);
int core_test_audit_worker_cancel(char *response, size_t response_size);
#endif
#ifdef AIRBOTZ_NOTIFICATION_TESTING
int core_test_notify_scan_event(const char *fifo_path, uid_t target_uid);
#endif
#endif
