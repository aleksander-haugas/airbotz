#ifndef AIRBOTZ_NOTIFY_PUBLISHER_H
#define AIRBOTZ_NOTIFY_PUBLISHER_H

#include <sys/types.h>

/*
 * One-way, best-effort event publisher. The target directory must be owned
 * by target_uid with mode 0700; the FIFO must be owned by target_uid with
 * mode 0600. No command or response channel is provided.
 */
int notify_publisher_send(const char *fifo_path, uid_t target_uid,
                          const char *record);

#endif
