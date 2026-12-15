#ifndef AIRBOTZ_IP_REPUTATION_PENDING_H
#define AIRBOTZ_IP_REPUTATION_PENDING_H

#include "storage.h"

#include <stddef.h>

#define IP_REP_PENDING_MAX 64U

/*
 * Main-daemon-thread-only tracker for provider/IP jobs submitted to workers.
 * It does not own worker queues and is deliberately not internally threaded.
 */
struct ip_rep_pending_entry {
    char source_id[STORAGE_IP_REPUTATION_SOURCE_ID_LEN];
    char ip[STORAGE_IP_LEN];
};

struct ip_rep_pending {
    struct ip_rep_pending_entry entries[IP_REP_PENDING_MAX];
    size_t count;
};

void ip_rep_pending_init(struct ip_rep_pending *pending);
/* 0=new entry, 1=already tracked, -1=invalid input or capacity exhausted. */
int ip_rep_pending_add(struct ip_rep_pending *pending,
                       const char *source_id, const char *ip);
int ip_rep_pending_contains(const struct ip_rep_pending *pending,
                            const char *source_id, const char *ip);
/* 0=removed, 1=not present, -1=invalid arguments. */
int ip_rep_pending_remove(struct ip_rep_pending *pending,
                          const char *source_id, const char *ip);
size_t ip_rep_pending_count(const struct ip_rep_pending *pending);

#endif
