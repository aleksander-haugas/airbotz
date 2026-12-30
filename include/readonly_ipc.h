#ifndef AIRBOTZ_READONLY_IPC_H
#define AIRBOTZ_READONLY_IPC_H

#include <sys/types.h>
#include <stddef.h>

typedef int (*readonly_ipc_handler)(const char *request, char *response,
                                    size_t response_size, void *context);

/*
 * Dedicated dashboard socket. The socket is owned by allowed_uid with mode
 * 0600; peer credentials are checked again after accept(2). One bounded
 * request is read per process call. CLEANUP_* requests run on one dedicated
 * worker; a second cleanup request while it is active receives a busy error.
 */
int readonly_ipc_init(const char *path, uid_t allowed_uid,
                      readonly_ipc_handler handler, void *context);
int readonly_ipc_process(void);
void readonly_ipc_shutdown(void);

#endif
