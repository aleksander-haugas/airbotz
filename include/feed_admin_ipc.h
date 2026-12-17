#ifndef AIRBOTZ_FEED_ADMIN_IPC_H
#define AIRBOTZ_FEED_ADMIN_IPC_H

#include <sys/types.h>
#include <stddef.h>

typedef int (*feed_admin_ipc_handler)(const char *request, char *response,
                                      size_t response_size, void *context);

/*
 * Dedicated privileged feed-administration endpoint. The socket is owned by
 * the configured non-root UID, mode 0600, and every accepted peer is checked
 * with getpeereid(). It is separate from dashboard read-only IPC.
 */
int feed_admin_ipc_init(const char *path, uid_t allowed_uid,
                        feed_admin_ipc_handler handler, void *context);
int feed_admin_ipc_process(void);
void feed_admin_ipc_shutdown(void);

#endif
