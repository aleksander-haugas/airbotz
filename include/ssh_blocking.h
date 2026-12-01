#ifndef AIRBOTZ_SSH_BLOCKING_H
#define AIRBOTZ_SSH_BLOCKING_H

#include "address_manager.h"
#include "ssh_parser.h"

#include <stdint.h>
#include <time.h>

#define SSH_BLOCKING_THRESHOLD 8U
#define SSH_BLOCKING_WINDOW_SECONDS 300U
#define SSH_BLOCKING_TEMP_SECONDS 600U
#define SSH_BLOCKING_CAPACITY STORAGE_MAX_ENTRIES

enum ssh_blocking_action {
    SSH_BLOCKING_NONE = 0,
    SSH_BLOCKING_TEMPORARY,
    SSH_BLOCKING_PERMANENT,
    SSH_BLOCKING_ERROR
};

/* Explicit failed authentication methods with a validated source address count. */
enum ssh_blocking_action ssh_blocking_process_at(
    struct address_manager *manager, const struct ssh_event *event,
    uint64_t monotonic_ns, time_t wall_time);

/* Production wrapper using CLOCK_MONOTONIC and time(NULL). */
enum ssh_blocking_action ssh_blocking_handle(
    struct address_manager *manager, const struct ssh_event *event);
void ssh_blocking_reset(void);
int ssh_blocking_restore(time_t now);
int ssh_blocking_configure(unsigned threshold, unsigned window_seconds,
                           unsigned temporary_seconds,
                           unsigned level2_seconds, unsigned level3_seconds,
                           unsigned promotion_window_seconds,
                           unsigned permanent_after);
int ssh_blocking_set_exemptions(const char addresses[][46], size_t count);

#endif
