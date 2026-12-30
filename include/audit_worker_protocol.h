#ifndef AIRBOTZ_AUDIT_WORKER_PROTOCOL_H
#define AIRBOTZ_AUDIT_WORKER_PROTOCOL_H

#include "audit_worker_snapshot.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define AIRBOTZ_AUDIT_WORKER_PROTOCOL_VERSION 1U
#define AIRBOTZ_AUDIT_WORKER_CATEGORY_MAX 64U
#define AIRBOTZ_AUDIT_WORKER_CHECK_MAX 128U

/*
 * Fixed-size, same-host exec protocol. The sender writes exactly one request
 * and shuts down its write side; the receiver rejects short or trailing data.
 */
struct airbotz_audit_worker_request {
    uint32_t version;
    uint32_t size;
    struct airbotz_audit_worker_snapshot snapshot;
    uint32_t enable_pf;
    uint32_t integrity_signature_required;
    char socket_path[104];
    char log_file[512];
    char storage_dir[512];
    char integrity_public_key[512];
    char ssh_log[512];
    char category_filter[AIRBOTZ_AUDIT_WORKER_CATEGORY_MAX];
    char check_filter[AIRBOTZ_AUDIT_WORKER_CHECK_MAX];
    uint32_t reserved[4];
};

static inline void
airbotz_audit_worker_request_init(
    struct airbotz_audit_worker_request *request)
{
    if (!request)
        return;
    memset(request, 0, sizeof(*request));
    request->version = AIRBOTZ_AUDIT_WORKER_PROTOCOL_VERSION;
    request->size = (uint32_t)sizeof(*request);
}

static inline int
airbotz_audit_worker_request_valid(
    const struct airbotz_audit_worker_request *request)
{
    size_t i;

    if (!request || request->version !=
            AIRBOTZ_AUDIT_WORKER_PROTOCOL_VERSION ||
        request->size != sizeof(*request) ||
        !airbotz_audit_worker_snapshot_valid(&request->snapshot) ||
        request->enable_pf > 1U ||
        request->integrity_signature_required > 1U ||
        request->socket_path[0] == '\0' ||
        request->log_file[0] == '\0' ||
        request->storage_dir[0] == '\0' ||
        request->ssh_log[0] == '\0' ||
        (request->integrity_signature_required &&
         request->integrity_public_key[0] == '\0') ||
        !memchr(request->socket_path, '\0', sizeof(request->socket_path)) ||
        !memchr(request->log_file, '\0', sizeof(request->log_file)) ||
        !memchr(request->storage_dir, '\0', sizeof(request->storage_dir)) ||
        !memchr(request->integrity_public_key, '\0',
                sizeof(request->integrity_public_key)) ||
        !memchr(request->ssh_log, '\0', sizeof(request->ssh_log)) ||
        !memchr(request->category_filter, '\0',
                sizeof(request->category_filter)) ||
        !memchr(request->check_filter, '\0',
                sizeof(request->check_filter)))
        return 0;
    for (i = 0; i < sizeof(request->reserved) /
                    sizeof(request->reserved[0]); i++)
        if (request->reserved[i] != 0)
            return 0;
    return 1;
}

static inline int
airbotz_audit_worker_request_write(int fd,
    const struct airbotz_audit_worker_request *request)
{
    const unsigned char *data = (const unsigned char *)request;
    size_t offset = 0;

    if (fd < 0 || !airbotz_audit_worker_request_valid(request))
        return -1;
    while (offset < sizeof(*request)) {
        ssize_t written = send(fd, data + offset,
                               sizeof(*request) - offset, MSG_NOSIGNAL);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            return -1;
        offset += (size_t)written;
    }
    return 0;
}

static inline int
airbotz_audit_worker_request_read(int fd,
    struct airbotz_audit_worker_request *request)
{
    unsigned char *data = (unsigned char *)request;
    size_t offset = 0;
    unsigned char extra;
    ssize_t count;

    if (fd < 0 || !request)
        return -1;
    while (offset < sizeof(*request)) {
        count = read(fd, data + offset, sizeof(*request) - offset);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return -1;
        offset += (size_t)count;
    }
    do {
        count = read(fd, &extra, sizeof(extra));
    } while (count < 0 && errno == EINTR);
    if (count != 0 || !airbotz_audit_worker_request_valid(request))
        return -1;
    return 0;
}

#endif
