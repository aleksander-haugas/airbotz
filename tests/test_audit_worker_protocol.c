#include "audit_worker_protocol.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void
valid_request(struct airbotz_audit_worker_request *request)
{
    airbotz_audit_worker_request_init(request);
    airbotz_audit_worker_snapshot_init(&request->snapshot, 1, 2, 1);
    request->enable_pf = 1;
    request->integrity_signature_required = 1;
    (void)snprintf(request->socket_path, sizeof(request->socket_path),
                   "/var/run/airbotz.sock");
    (void)snprintf(request->log_file, sizeof(request->log_file),
                   "/var/log/airbotz.log");
    (void)snprintf(request->storage_dir, sizeof(request->storage_dir),
                   "/var/db/airbotz");
    (void)snprintf(request->integrity_public_key,
                   sizeof(request->integrity_public_key),
                   "/usr/local/etc/airbotz/integrity.pub");
    (void)snprintf(request->ssh_log, sizeof(request->ssh_log),
                   "/var/log/auth.log");
    (void)snprintf(request->category_filter,
                   sizeof(request->category_filter), "system");
    (void)snprintf(request->check_filter,
                   sizeof(request->check_filter), "SYS-PLATFORM-001");
}

static int
round_trip(void)
{
    struct airbotz_audit_worker_request sent, received;
    int pipefd[2], rc;

    valid_request(&sent);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pipefd) != 0)
        return -1;
    rc = airbotz_audit_worker_request_write(pipefd[1], &sent);
    (void)shutdown(pipefd[1], SHUT_WR);
    close(pipefd[1]);
    if (rc == 0)
        rc = airbotz_audit_worker_request_read(pipefd[0], &received);
    close(pipefd[0]);
    if (rc != 0 || memcmp(&sent, &received, sizeof(sent)) != 0)
        return -1;
    return 0;
}

static int
reject_invalid(void)
{
    struct airbotz_audit_worker_request request;

    valid_request(&request);
    request.version++;
    if (airbotz_audit_worker_request_valid(&request))
        return -1;
    valid_request(&request);
    request.size--;
    if (airbotz_audit_worker_request_valid(&request))
        return -1;
    valid_request(&request);
    request.enable_pf = 2;
    if (airbotz_audit_worker_request_valid(&request))
        return -1;
    valid_request(&request);
    request.integrity_signature_required = 0;
    request.integrity_public_key[0] = '\0';
    if (!airbotz_audit_worker_request_valid(&request))
        return -1;
    valid_request(&request);
    request.reserved[2] = 1;
    if (airbotz_audit_worker_request_valid(&request))
        return -1;
    valid_request(&request);
    memset(request.category_filter, 'x', sizeof(request.category_filter));
    if (airbotz_audit_worker_request_valid(&request))
        return -1;
    valid_request(&request);
    request.snapshot.active_interfaces = 3;
    if (airbotz_audit_worker_request_valid(&request))
        return -1;
    return 0;
}

static int
reject_short_and_trailing(void)
{
    struct airbotz_audit_worker_request request, received;
    int pipefd[2], rc;

    valid_request(&request);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pipefd) != 0)
        return -1;
    if (write(pipefd[1], &request, sizeof(request) - 1) !=
        (ssize_t)(sizeof(request) - 1)) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    (void)shutdown(pipefd[1], SHUT_WR);
    close(pipefd[1]);
    rc = airbotz_audit_worker_request_read(pipefd[0], &received);
    close(pipefd[0]);
    if (rc == 0)
        return -1;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pipefd) != 0)
        return -1;
    if (write(pipefd[1], &request, sizeof(request)) !=
        (ssize_t)sizeof(request) ||
        write(pipefd[1], "x", 1) != 1) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    (void)shutdown(pipefd[1], SHUT_WR);
    close(pipefd[1]);
    rc = airbotz_audit_worker_request_read(pipefd[0], &received);
    close(pipefd[0]);
    return rc == 0 ? -1 : 0;
}

int
main(void)
{
    if (round_trip() != 0 || reject_invalid() != 0 ||
        reject_short_and_trailing() != 0) {
        fprintf(stderr, "FAIL: audit worker request protocol validation\\n");
        return 1;
    }
    puts("PASS: audit worker request protocol round-trip, version, size, fields and exact framing");
    return 0;
}
