#include "ipc.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <signal.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <errno.h>
#include <sys/time.h>

static int
test_handler(const char *request, char *response, size_t size, void *context)
{
    (void)context;
    if (strcmp(request, "FILL") == 0) {
        if (size < 2)
            return -1;
        memset(response, 'X', size - 1);
        response[size - 2] = '\n';
        response[size - 1] = '\0';
        return 0;
    }
    if (strcmp(request, "PING") != 0) {
        size_t request_length = strlen(request);
        size_t i;

        /* The request-limit regression pads a valid command to the
         * largest accepted payload with synthetic X bytes. */
        if (request_length != 254 || memcmp(request, "PING", 4) != 0)
            return -1;
        for (i = 4; i < request_length; i++) {
            if (request[i] != 'X')
                return -1;
        }
    }
    if (snprintf(response, size, "OK pong\n") >= (int)size)
        return -1;
    return 0;
}


static int
test_incomplete_client(const char *path, int send_partial)
{
    int fd;
    struct sockaddr_un address;
    char response[32];
    ssize_t n;
    /* The server deadline is 3s; leave margin for scheduling before EOF. */
    struct timeval timeout = {5, 0};

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                   sizeof(timeout)) != 0) {
        close(fd);
        return -1;
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(fd);
        return -1;
    }
    if (send_partial) {
        if (write(fd, "PIN", 3) != 3 || shutdown(fd, SHUT_WR) != 0) {
            close(fd);
            return -1;
        }
    }
    do {
        n = read(fd, response, sizeof(response));
    } while (n < 0 && errno == EINTR);
    close(fd);
    return n == 0 ? 0 : -1;
}


static int
test_malformed_client(const char *path, int split_terminator)
{
    int fd;
    struct sockaddr_un address;
    char response[32];
    struct timeval timeout = {3, 0};
    struct timespec delay = {0, 50000000L};
    ssize_t n;

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                   sizeof(timeout)) != 0) {
        close(fd);
        return -1;
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(fd);
        return -1;
    }

    if (split_terminator) {
        if (write(fd, "PING\n", 5) != 5) {
            close(fd);
            return -1;
        }
        (void)nanosleep(&delay, NULL);
        if (write(fd, "EXTRA", 5) != 5) {
            close(fd);
            return -1;
        }
    } else if (write(fd, "PING\nPING\n", 10) != 10) {
        close(fd);
        return -1;
    }
    (void)shutdown(fd, SHUT_WR);
    do {
        n = read(fd, response, sizeof(response));
    } while (n < 0 && errno == EINTR);
    close(fd);
    return n == 0 ? 0 : -1;
}


static int
test_request_limit(const char *path, int oversized)
{
    int fd;
    struct sockaddr_un address;
    struct timeval timeout = {3, 0};
    char frame[257];
    char response[32];
    size_t payload = oversized ? 255 : 254;
    ssize_t n;

    memset(frame, 'X', payload);
    memcpy(frame, "PING", 4);
    frame[payload] = '\n';
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                   sizeof(timeout)) != 0) {
        close(fd);
        return -1;
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        write(fd, frame, payload + 1) != (ssize_t)(payload + 1) ||
        shutdown(fd, SHUT_WR) != 0) {
        close(fd);
        return -1;
    }
    do {
        n = read(fd, response, sizeof(response) - 1);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (oversized)
        return n == 0 ? 0 : -1;
    if (n <= 0)
        return -1;
    response[n] = '\0';
    return strcmp(response, "OK pong\n") == 0 ? 0 : -1;
}

static int
test_slow_client_timeout(const char *path)
{
    int fd;
    struct sockaddr_un address;
    struct timeval timeout = {5, 0};
    struct timespec delay = {11, 0};
    char response[16];
    ssize_t n;

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                   sizeof(timeout)) != 0) {
        close(fd);
        return -1;
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        write(fd, "P", 1) != 1) {
        close(fd);
        return -1;
    }
    (void)nanosleep(&delay, NULL);
    do {
        n = read(fd, response, sizeof(response));
    } while (n < 0 && errno == EINTR);
    close(fd);
    return n == 0 ? 0 : -1;
}

static int
test_client_response_error(const char *payload, size_t payload_length,
                           size_t response_size, int expected_errno)
{
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    struct sockaddr_un address;
    int gate[2], listener;
    pid_t child;
    char ready = 'R';
    char response[32];
    int status, rc, saved_errno;

    if (response_size > sizeof(response) || response_size < 2)
        return -1;
    snprintf(path, sizeof(path), "/tmp/airbotz-ipc-response-%ld.sock",
             (long)getpid());
    if (pipe(gate) != 0)
        return -1;
    child = fork();
    if (child < 0) {
        close(gate[0]);
        close(gate[1]);
        return -1;
    }
    if (child == 0) {
        int client;
        char request[256];
        ssize_t n;
        size_t offset = 0;

        close(gate[0]);
        listener = socket(AF_UNIX, SOCK_STREAM, 0);
        if (listener < 0)
            _exit(2);
        memset(&address, 0, sizeof(address));
        address.sun_family = AF_UNIX;
        if (snprintf(address.sun_path, sizeof(address.sun_path), "%s", path) >=
                (int)sizeof(address.sun_path) ||
            bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
            listen(listener, 1) != 0)
            _exit(3);
        if (write(gate[1], &ready, 1) != 1)
            _exit(4);
        close(gate[1]);
        client = accept(listener, NULL, NULL);
        if (client < 0)
            _exit(5);
        do {
            n = read(client, request, sizeof(request));
        } while (n < 0 && errno == EINTR);
        while (n > 0) {
            do {
                n = read(client, request, sizeof(request));
            } while (n < 0 && errno == EINTR);
        }
        if (n < 0)
            _exit(6);
        while (offset < payload_length) {
            n = write(client, payload + offset, payload_length - offset);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                _exit(7);
            offset += (size_t)n;
        }
        close(client);
        close(listener);
        (void)unlink(path);
        _exit(0);
    }

    close(gate[1]);
    if (read(gate[0], &ready, 1) != 1) {
        close(gate[0]);
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        return -1;
    }
    close(gate[0]);
    rc = ipc_client_request(path, "PING", response, response_size);
    saved_errno = errno;
    if (waitpid(child, &status, 0) < 0)
        return -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return -1;
    return rc == -1 && saved_errno == expected_errno ? 0 : -1;
}

static int
test_client_response_timeout(void)
{
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    struct sockaddr_un address;
    struct timespec delay = {11, 0};
    struct timespec started, finished;
    int gate[2], listener;
    pid_t child;
    char ready;
    char response[32];
    double elapsed;
    int status;

    snprintf(path, sizeof(path), "/tmp/airbotz-ipc-stall-%ld.sock",
             (long)getpid());
    if (pipe(gate) != 0)
        return -1;
    child = fork();
    if (child < 0) {
        close(gate[0]);
        close(gate[1]);
        return -1;
    }
    if (child == 0) {
        int client;
        close(gate[0]);
        listener = socket(AF_UNIX, SOCK_STREAM, 0);
        if (listener < 0)
            _exit(2);
        memset(&address, 0, sizeof(address));
        address.sun_family = AF_UNIX;
        if (snprintf(address.sun_path, sizeof(address.sun_path), "%s", path) >=
                (int)sizeof(address.sun_path) ||
            bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
            listen(listener, 1) != 0)
            _exit(3);
        ready = 'R';
        if (write(gate[1], &ready, 1) != 1)
            _exit(4);
        close(gate[1]);
        client = accept(listener, NULL, NULL);
        if (client < 0)
            _exit(5);
        (void)nanosleep(&delay, NULL);
        close(client);
        close(listener);
        (void)unlink(path);
        _exit(0);
    }

    close(gate[1]);
    if (read(gate[0], &ready, 1) != 1) {
        close(gate[0]);
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        return -1;
    }
    close(gate[0]);
    if (clock_gettime(CLOCK_MONOTONIC, &started) != 0)
        return -1;
    if (ipc_client_request(path, "PING", response, sizeof(response)) == 0)
        return -1;
    if (errno != ETIMEDOUT)
        return -1;
    if (clock_gettime(CLOCK_MONOTONIC, &finished) != 0)
        return -1;
    elapsed = (double)(finished.tv_sec - started.tv_sec) +
              (double)(finished.tv_nsec - started.tv_nsec) / 1000000000.0;
    if (waitpid(child, &status, 0) < 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0)
        return -1;
    return elapsed >= 9.0 && elapsed < 11.0 ? 0 : -1;
}

static int
test_stalled_response_write(const char *path)
{
    int fd, received = 0;
    struct sockaddr_un address;
    struct timeval timeout = {2, 0};
    struct timespec delay = {4, 0};
    char buffer[4096];
    ssize_t n;

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    {
        int small_receive_buffer = 1024;
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small_receive_buffer,
                       sizeof(small_receive_buffer)) != 0 ||
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                       sizeof(timeout)) != 0) {
            close(fd);
            return -1;
        }
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (snprintf(address.sun_path, sizeof(address.sun_path), "%s", path) >=
            (int)sizeof(address.sun_path) ||
        connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        write(fd, "FILL\n", 5) != 5 ||
        shutdown(fd, SHUT_WR) != 0) {
        close(fd);
        return -1;
    }

    /* Do not drain the deliberately small receive buffer while the daemon writes. */
    (void)nanosleep(&delay, NULL);
    for (;;) {
        n = read(fd, buffer, sizeof(buffer));
        if (n > 0) {
            received += (int)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        break;
    }
    close(fd);

    /* A bounded server write must close with a partial response, not finish it. */
    return n == 0 && received > 0 &&
           received < IPC_RESPONSE_SIZE - 1 ? 0 : -1;
}

static int
test_nonroot_peer_rejected(const char *path)
{
    pid_t child;
    int status, rc = -1;
    char parent[sizeof(((struct sockaddr_un *)0)->sun_path)];
    const char *slash;
    size_t parent_length;
    struct stat parent_st;

    /*
     * The test socket lives in a private mkdtemp directory. Permit traversal
     * only (never directory listing or writes) while the unprivileged client
     * reaches connect(2), then restore the original directory mode.
     */
    slash = strrchr(path, '/');
    if (!slash || slash[1] == '\0')
        return -1;
    parent_length = slash == path ? 1U : (size_t)(slash - path);
    if (parent_length >= sizeof(parent))
        return -1;
    memcpy(parent, path, parent_length);
    parent[parent_length] = '\0';
    if (lstat(parent, &parent_st) != 0 || !S_ISDIR(parent_st.st_mode) ||
        parent_st.st_uid != 0 || (parent_st.st_mode & 0022) != 0)
        return -1;
    if (chmod(parent, 0711) != 0)
        return -1;
    if (chmod(path, 0666) != 0) {
        (void)chmod(parent, parent_st.st_mode & 07777);
        return -1;
    }
    child = fork();
    if (child < 0) {
        (void)chmod(path, 0600);
        (void)chmod(parent, parent_st.st_mode & 07777);
        return -1;
    }
    if (child == 0) {
        int fd;
        struct sockaddr_un address;
        char response;
        ssize_t n;

        if (setgid((gid_t)65534) != 0 || setuid((uid_t)65534) != 0)
            _exit(2);
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0)
            _exit(3);
        memset(&address, 0, sizeof(address));
        address.sun_family = AF_UNIX;
        if (snprintf(address.sun_path, sizeof(address.sun_path), "%s", path) >=
                (int)sizeof(address.sun_path) ||
            connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
            write(fd, "PING\n", 5) != 5 ||
            shutdown(fd, SHUT_WR) != 0) {
            close(fd);
            _exit(4);
        }
        do {
            n = read(fd, &response, 1);
        } while (n < 0 && errno == EINTR);
        close(fd);
        _exit(n == 0 ? 0 : 5);
    }

    if (waitpid(child, &status, 0) == child &&
        WIFEXITED(status) && WEXITSTATUS(status) == 0)
        rc = 0;
    if (chmod(path, 0600) != 0)
        rc = -1;
    if (chmod(parent, parent_st.st_mode & 07777) != 0)
        rc = -1;
    return rc;
}


static int
test_abrupt_disconnect(const char *path)
{
    int fd;
    struct sockaddr_un address;

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(fd);
        return -1;
    }
    if (write(fd, "PIN", 3) != 3) {
        close(fd);
        return -1;
    }
    close(fd); /* Disconnect without completing the request. */
    return 0;
}

static int
test_response_peer_reset(const char *path)
{
    int fd;
    struct linger reset = {1, 0};
    struct sockaddr_un address;
    struct timespec delay = {0, 100000000L};

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) != 0) {
        close(fd);
        return -1;
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (snprintf(address.sun_path, sizeof(address.sun_path), "%s", path) >=
            (int)sizeof(address.sun_path) ||
        connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        write(fd, "FILL\n", 5) != 5 ||
        shutdown(fd, SHUT_WR) != 0) {
        close(fd);
        return -1;
    }
    (void)nanosleep(&delay, NULL);
    close(fd); /* Reset while the server is backpressured on a large reply. */
    return 0;
}

static int
test_simultaneous_clients(const char *path)
{
    enum { CLIENTS = 4 };
    int fds[CLIENTS];
    struct sockaddr_un address;
    struct timeval timeout = {3, 0};
    char response[32];
    ssize_t n;
    int i;

    for (i = 0; i < CLIENTS; i++) fds[i] = -1;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);

    for (i = 0; i < CLIENTS; i++) {
        fds[i] = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fds[i] < 0) goto fail;
        if (setsockopt(fds[i], SOL_SOCKET, SO_RCVTIMEO, &timeout,
                       sizeof(timeout)) != 0 ||
            connect(fds[i], (struct sockaddr *)&address, sizeof(address)) != 0 ||
            write(fds[i], "PING\n", 5) != 5 ||
            shutdown(fds[i], SHUT_WR) != 0)
            goto fail;
    }

    for (i = 0; i < CLIENTS; i++) {
        size_t used = 0;
        while (used < sizeof(response) - 1) {
            do {
                n = read(fds[i], response + used,
                         sizeof(response) - 1 - used);
            } while (n < 0 && errno == EINTR);
            if (n < 0) goto fail;
            if (n == 0) break;
            used += (size_t)n;
        }
        response[used] = '\0';
        if (strcmp(response, "OK pong\n") != 0) goto fail;
        close(fds[i]);
        fds[i] = -1;
    }
    return 0;

fail:
    for (i = 0; i < CLIENTS; i++) {
        if (fds[i] >= 0) close(fds[i]);
    }
    return -1;
}

/*
 * A stale socket may be removed only after acquiring the per-path instance
 * lock. A second process must fail before it can unlink the live listener.
 */
static int
test_stale_recovery_and_instance_lock(const char *path)
{
    struct sockaddr_un address;
    struct stat socket_st, lock_st;
    char lock_path[sizeof(((struct sockaddr_un *)0)->sun_path) + sizeof(".lock")];
    int stale_fd, gate[2], n;
    pid_t child;
    int status;
    char token = 'x';

    stale_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (stale_fd < 0)
        return -1;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (snprintf(address.sun_path, sizeof(address.sun_path), "%s", path) >=
            (int)sizeof(address.sun_path) ||
        bind(stale_fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(stale_fd);
        return -1;
    }
    close(stale_fd); /* Leave a root-owned socket with no listener. */

    if (pipe(gate) != 0)
        return -1;
    child = fork();
    if (child < 0) {
        close(gate[0]);
        close(gate[1]);
        return -1;
    }
    if (child == 0) {
        close(gate[1]);
        do {
            n = (int)read(gate[0], &token, 1);
        } while (n < 0 && errno == EINTR);
        close(gate[0]);
        if (n != 1)
            _exit(2);
        if (ipc_init(path, test_handler, NULL) == 0) {
            ipc_shutdown();
            _exit(1);
        }
        _exit(0);
    }

    close(gate[0]);
    if (ipc_init(path, test_handler, NULL) != 0) {
        close(gate[1]);
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        return -1;
    }
    n = snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    if (n < 0 || (size_t)n >= sizeof(lock_path) ||
        lstat(path, &socket_st) != 0 || !S_ISSOCK(socket_st.st_mode) ||
        lstat(lock_path, &lock_st) != 0 || !S_ISREG(lock_st.st_mode) ||
        lock_st.st_uid != 0 || (lock_st.st_mode & 0777) != 0600) {
        close(gate[1]);
        ipc_shutdown();
        (void)waitpid(child, NULL, 0);
        return -1;
    }
    if (write(gate[1], &token, 1) != 1) {
        close(gate[1]);
        ipc_shutdown();
        (void)waitpid(child, NULL, 0);
        return -1;
    }
    close(gate[1]);
    if (waitpid(child, &status, 0) < 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        ipc_shutdown();
        return -1;
    }
    ipc_shutdown();
    if (unlink(lock_path) != 0)
        return -1;
    return 0;
}

static int
test_ipc_parent_descriptor_cleanup(void)
{
    char base[] = "/tmp/airbotz-ipc-pinned.XXXXXX";
    char moved[sizeof(((struct sockaddr_un *)0)->sun_path)];
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    char moved_lock_path[sizeof(((struct sockaddr_un *)0)->sun_path) + sizeof(".lock")];
    struct stat st;
    int fd, rc = -1;

    if (!mkdtemp(base))
        return -1;
    if (snprintf(moved, sizeof(moved), "%s.moved", base) >=
            (int)sizeof(moved) ||
        snprintf(path, sizeof(path), "%s/socket", base) >=
            (int)sizeof(path) ||
        snprintf(moved_lock_path, sizeof(moved_lock_path), "%s/socket.lock",
                 moved) >= (int)sizeof(moved_lock_path))
        goto done;

    if (ipc_init(path, test_handler, NULL) != 0)
        goto done;
    if (rename(base, moved) != 0) {
        ipc_shutdown();
        goto done;
    }
    if (mkdir(base, 0700) != 0) {
        ipc_shutdown();
        (void)rename(moved, base);
        goto done;
    }
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        ipc_shutdown();
        (void)unlink(path);
        (void)rmdir(base);
        (void)rename(moved, base);
        goto done;
    }
    if (write(fd, "keep", 4) != 4) {
        close(fd);
        ipc_shutdown();
        goto cleanup_replacement;
    }
    close(fd);

    ipc_shutdown();
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        goto cleanup_replacement;
    if (lstat(moved, &st) != 0 || !S_ISDIR(st.st_mode))
        goto cleanup_replacement;
    if (unlink(path) != 0 || rmdir(base) != 0)
        goto cleanup_moved;
    if (unlink(moved_lock_path) != 0 || rmdir(moved) != 0)
        goto done;
    rc = 0;
    goto done;

cleanup_replacement:
    (void)unlink(path);
    (void)rmdir(base);
cleanup_moved:
    (void)unlink(moved_lock_path);
    (void)unlink(moved);
    (void)rmdir(moved);
done:
    return rc;
}

static int
test_unsafe_socket_parent_rejected(void)
{
    char base[] = "/tmp/airbotz-ipc-parent.XXXXXX";
    char real_dir[sizeof(((struct sockaddr_un *)0)->sun_path)];
    char alias[sizeof(((struct sockaddr_un *)0)->sun_path)];
    char unsafe_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    char safe_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    char traversal[sizeof(((struct sockaddr_un *)0)->sun_path)];

    if (!mkdtemp(base))
        return -1;
    if (snprintf(real_dir, sizeof(real_dir), "%s/real", base) >=
            (int)sizeof(real_dir) ||
        snprintf(alias, sizeof(alias), "%s/alias", base) >=
            (int)sizeof(alias) ||
        snprintf(unsafe_path, sizeof(unsafe_path), "%s/socket", alias) >=
            (int)sizeof(unsafe_path) ||
        snprintf(safe_path, sizeof(safe_path), "%s/socket", real_dir) >=
            (int)sizeof(safe_path) ||
        snprintf(traversal, sizeof(traversal),
                 "/tmp/../tmp/airbotz-ipc-invalid-%ld.sock", (long)getpid()) >=
            (int)sizeof(traversal))
        return -1;
    if (mkdir(real_dir, 0700) != 0 || symlink(real_dir, alias) != 0)
        return -1;

    if (ipc_init(unsafe_path, test_handler, NULL) == 0) {
        ipc_shutdown();
        return -1;
    }
    if (ipc_init(traversal, test_handler, NULL) == 0) {
        ipc_shutdown();
        return -1;
    }

    {
        char lock_target[sizeof(((struct sockaddr_un *)0)->sun_path)];
        char lock_link[sizeof(((struct sockaddr_un *)0)->sun_path)];
        int target_fd;
        if (snprintf(lock_target, sizeof(lock_target), "%s/target", real_dir) >=
                (int)sizeof(lock_target) ||
            snprintf(lock_link, sizeof(lock_link), "%s/socket.lock", real_dir) >=
                (int)sizeof(lock_link))
            return -1;
        target_fd = open(lock_target, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (target_fd < 0)
            return -1;
        if (write(target_fd, "safe", 4) != 4) {
            close(target_fd);
            return -1;
        }
        close(target_fd);
        if (symlink(lock_target, lock_link) != 0)
            return -1;
        if (ipc_init(safe_path, test_handler, NULL) == 0) {
            ipc_shutdown();
            return -1;
        }
        if (unlink(lock_link) != 0 || unlink(lock_target) != 0)
            return -1;
    }

    if (unlink(alias) != 0 || rmdir(real_dir) != 0 || rmdir(base) != 0)
        return -1;
    return 0;
}

int
main(void)
{
    char base[] = "/tmp/airbotz-ipc-main.XXXXXX";
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    char lock_path[sizeof(((struct sockaddr_un *)0)->sun_path) + sizeof(".lock")];
    char response[128];
    struct stat st;
    struct timespec pause = {0, 10000000L};
    pid_t child;
    int status, i;

    if (geteuid() != 0) {
        puts("SKIP: IPC server integration test requires root");
        return 0;
    }
    if (test_unsafe_socket_parent_rejected() != 0) {
        fprintf(stderr, "FAIL: unsafe IPC socket parent path was accepted\n");
        return 1;
    }
    if (test_ipc_parent_descriptor_cleanup() != 0) {
        fprintf(stderr, "FAIL: IPC cleanup escaped its pinned parent directory\n");
        return 1;
    }
    if (test_client_response_timeout() != 0) {
        fprintf(stderr, "FAIL: IPC client did not enforce response deadline\n");
        return 1;
    }
    if (test_client_response_error(NULL, 0, 32, ECONNRESET) != 0) {
        fprintf(stderr, "FAIL: IPC client accepted an empty EOF response\n");
        return 1;
    }
    if (test_client_response_error("OK", 2, 32, EPROTO) != 0) {
        fprintf(stderr, "FAIL: IPC client accepted a truncated response\n");
        return 1;
    }
    if (test_client_response_error("OK\nEXTRA", 8, 32, EPROTO) != 0) {
        fprintf(stderr, "FAIL: IPC client accepted data after response framing\n");
        return 1;
    }
    if (test_client_response_error("TOOLONG\n", 8, 4, EMSGSIZE) != 0) {
        fprintf(stderr, "FAIL: IPC client did not reject oversized response\n");
        return 1;
    }
    if (!mkdtemp(base) ||
        snprintf(path, sizeof(path), "%s/socket", base) >= (int)sizeof(path) ||
        snprintf(lock_path, sizeof(lock_path), "%s.lock", path) >=
            (int)sizeof(lock_path)) {
        fprintf(stderr, "FAIL: private IPC test directory setup\\n");
        return 1;
    }
    if (test_stale_recovery_and_instance_lock(path) != 0) {
        fprintf(stderr, "FAIL: stale socket recovery or single-instance lock\n");
        return 1;
    }
    if (ipc_init(path, test_handler, NULL) != 0) {
        perror("ipc_init");
        return 1;
    }
    if (lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode) ||
        (st.st_mode & 0777) != 0600 || st.st_uid != 0) {
        fprintf(stderr, "FAIL: socket ownership or permissions\n");
        ipc_shutdown();
        return 1;
    }

    child = fork();
    if (child < 0) {
        perror("fork");
        ipc_shutdown();
        return 1;
    }
    if (child == 0) {
        for (i = 0; i < 1800; i++) {
            (void)ipc_process();
            (void)nanosleep(&pause, NULL);
        }
        ipc_shutdown();
        _exit(0);
    }

    if (test_nonroot_peer_rejected(path) != 0) {
        fprintf(stderr, "FAIL: non-root IPC peer was not rejected by credentials\n");
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        ipc_shutdown();
        return 1;
    }

    if (test_incomplete_client(path, 1) != 0) {
        fprintf(stderr, "FAIL: incomplete IPC request was not closed cleanly\n");
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        ipc_shutdown();
        return 1;
    }
    if (test_incomplete_client(path, 0) != 0) {
        fprintf(stderr, "FAIL: idle IPC client was not timed out cleanly\n");
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        ipc_shutdown();
        return 1;
    }

    if (test_request_limit(path, 0) != 0) {
        fprintf(stderr, "FAIL: maximum-size IPC request was rejected\n");
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        ipc_shutdown();
        return 1;
    }
    if (test_request_limit(path, 1) != 0) {
        fprintf(stderr, "FAIL: oversized IPC request was not rejected\n");
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        ipc_shutdown();
        return 1;
    }
    if (test_slow_client_timeout(path) != 0) {
        fprintf(stderr, "FAIL: slow IPC client exceeded the absolute deadline\n");
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        ipc_shutdown();
        return 1;
    }

    if (test_malformed_client(path, 0) != 0) {
        fprintf(stderr, "FAIL: multiple IPC frames were not rejected\n");
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        ipc_shutdown();
        return 1;
    }
    if (test_malformed_client(path, 1) != 0) {
        fprintf(stderr, "FAIL: trailing IPC data in a later write was not rejected\n");
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        ipc_shutdown();
        return 1;
    }

    if (test_abrupt_disconnect(path) != 0) {
        fprintf(stderr, "FAIL: abrupt client disconnect setup\n");
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        ipc_shutdown();
        return 1;
    }
    if (test_response_peer_reset(path) != 0) {
        fprintf(stderr, "FAIL: response peer reset setup\n");
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        ipc_shutdown();
        return 1;
    }
    if (test_simultaneous_clients(path) != 0) {
        fprintf(stderr, "FAIL: queued simultaneous IPC clients\n");
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        ipc_shutdown();
        return 1;
    }

    if (test_stalled_response_write(path) != 0) {
        fprintf(stderr, "FAIL: IPC server response write was not bounded\n");
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        ipc_shutdown();
        return 1;
    }

    if (ipc_client_request(path, "PING", response, sizeof(response)) != 0 ||
        strcmp(response, "OK pong\n") != 0) {
        fprintf(stderr, "FAIL: IPC client/server round trip: %s\n", response);
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
        ipc_shutdown();
        return 1;
    }
    if (waitpid(child, &status, 0) < 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: IPC server child did not exit cleanly\n");
        ipc_shutdown();
        return 1;
    }
    ipc_shutdown();
    ipc_shutdown(); /* Shutdown must be safe to repeat after full cleanup. */
    if (lstat(path, &st) == 0 || errno != ENOENT) {
        fprintf(stderr, "FAIL: IPC shutdown did not remove its socket path\\n");
        return 1;
    }
    /* The same process must be able to reacquire the persistent lock and bind. */
    if (ipc_init(path, test_handler, NULL) != 0) {
        perror("ipc_init after shutdown");
        return 1;
    }
    if (lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode) ||
        (st.st_mode & 0777) != 0600 || st.st_uid != 0) {
        fprintf(stderr, "FAIL: IPC restart socket ownership or permissions\\n");
        ipc_shutdown();
        return 1;
    }
    ipc_shutdown();
    if (lstat(path, &st) == 0 || errno != ENOENT) {
        fprintf(stderr, "FAIL: IPC restart shutdown left its socket path\\n");
        return 1;
    }
    if (unlink(lock_path) != 0 || rmdir(base) != 0) {
        fprintf(stderr, "FAIL: IPC test directory cleanup\\n");
        return 1;
    }
    puts("PASS: IPC root-only socket permissions, client/server round trip and restart cleanup");
    return 0;
}
