#ifndef AIRBOTZ_IP_REPUTATION_HISTORY_H
#define AIRBOTZ_IP_REPUTATION_HISTORY_H

#include "storage.h"

#include <stddef.h>
#include <time.h>

/* Daemon-thread-only manager for the durable IP/provider observation log. */
int ip_rep_history_init(void);
int ip_rep_history_record(const char *ip, const char *source_id,
                          const char *status, time_t checked_at);
/* Records local discovery only; it is not a provider reputation result. */
int ip_rep_history_record_discovered(const char *ip, time_t discovered_at);
int ip_rep_history_record_abuseipdb(const char *ip, unsigned confidence_score,
                                    unsigned total_reports,
                                    const char *last_reported_at,
                                    time_t checked_at);
int ip_rep_history_latest(const char *ip, const char *source_id,
                          struct storage_ip_reputation_observation *out);
/* Returns unique IPs whose latest source observation is absent or expired. */
int ip_rep_history_due(const char *source_id, time_t now,
                       const char *after_ip,
                       char (*ips)[STORAGE_IP_LEN], size_t capacity,
                       size_t *count, char *next_cursor,
                       size_t cursor_size, int *has_more);
void ip_rep_history_shutdown(void);

#endif
