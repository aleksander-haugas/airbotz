#ifdef _POSIX_C_SOURCE
#undef _POSIX_C_SOURCE
#endif

#include "ipc.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <signal.h>
#include <poll.h>
#include <time.h>

/* FreeBSD exposes this BSD API outside strict POSIX feature profiles. */
#if defined(__FreeBSD__)
int getpeereid(int, uid_t *, gid_t *);
#endif

#define IPC_REQUEST_SIZE 256
#define IPC_REQUEST_TIMEOUT_MS 3000
#define IPC_CLIENT_RESPONSE_TIMEOUT_MS 10000

static int listen_fd = -1;
static int instance_lock_fd = -1;
static int socket_parent_fd = -1;
static char socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
static char socket_basename[sizeof(((struct sockaddr_un *)0)->sun_path)];
static ipc_request_handler request_handler;
static void *handler_context;

static int
ipc_remaining_timeout_ms(const struct timespec *deadline)
{
    struct timespec now;
    time_t seconds;
    long nanoseconds;
    long long milliseconds;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return -1;
    seconds = deadline->tv_sec - now.tv_sec;
    nanoseconds = deadline->tv_nsec - now.tv_nsec;
    if (nanoseconds < 0) {
        seconds--;
        nanoseconds += 1000000000L;
    }
    milliseconds = (long long)seconds * 1000LL +
                   (nanoseconds + 999999L) / 1000000L;
    if (milliseconds <= 0)
        return 0;
    if (milliseconds > 2147483647LL)
        return 2147483647;
    return (int)milliseconds;
}

static int
ipc_wait_ready(int fd, short events, const struct timespec *deadline)
{
    struct pollfd pfd;

    pfd.fd = fd;
    pfd.events = events;
    for (;;) {
        int timeout = ipc_remaining_timeout_ms(deadline);
        int ready;

        if (timeout < 0)
            return -1;
        if (timeout == 0) {
            errno = ETIMEDOUT;
            return 0;
        }
        ready = poll(&pfd, 1, timeout);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0)
            return -1;
        if (ready == 0) {
            errno = ETIMEDOUT;
            return 0;
        }
        return 1;
    }
}

/*
 * A connected root client may stop reading after issuing a valid request.
 * Keep response delivery from blocking the single-threaded daemon forever.
 */
static int
ipc_write_all_deadline(int fd, const char *data, size_t length,
                       const struct timespec *deadline)
{
    size_t offset = 0;

    while (offset < length) {
        ssize_t n;
        int remaining = ipc_remaining_timeout_ms(deadline);

        if (remaining < 0)
            return -1;
        if (remaining == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        n = write(fd, data + offset, length - offset);
        if (n > 0) {
            offset += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int ready = ipc_wait_ready(fd, POLLOUT, deadline);
            if (ready > 0)
                continue;
            return -1;
        }
        if (n == 0)
            errno = EIO;
        return -1;
    }
    return 0;
}


/*
 * Open and retain the validated parent directory. Socket bind/connect still
 * require a pathname on AF_UNIX, but lock, stale-socket inspection/removal and
 * shutdown cleanup are anchored to this descriptor.
 */
static int
ipc_open_socket_parent(const char *path, char *basename, size_t basename_size)
{
    char parent[sizeof(((struct sockaddr_un *)0)->sun_path)];
    const char *slash, *p;
    size_t parent_length, basename_length;
    int current, next;
    struct stat root_st;

    if (!path || path[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    slash = strrchr(path, '/');
    if (!slash || slash[1] == '\0' ||
        (strcmp(slash + 1, ".") == 0) ||
        (strcmp(slash + 1, "..") == 0)) {
        errno = EINVAL;
        return -1;
    }
    basename_length = strlen(slash + 1);
    if (basename_length == 0 || basename_length >= basename_size) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(basename, slash + 1, basename_length + 1);
    parent_length = slash == path ? 1U : (size_t)(slash - path);
    if (parent_length >= sizeof(parent)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(parent, path, parent_length);
    parent[parent_length] = '\0';

    current = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (current < 0)
        return -1;
    if (fstat(current, &root_st) != 0) {
        int saved = errno;
        close(current);
        errno = saved;
        return -1;
    }
    if (!S_ISDIR(root_st.st_mode) || root_st.st_uid != 0 ||
        (root_st.st_mode & 0022) != 0) {
        close(current);
        errno = EPERM;
        return -1;
    }
    p = parent + 1;
    while (*p) {
        char component[sizeof(parent)];
        const char *start;
        size_t length;
        int final_component;
        struct stat st;

        while (*p == '/')
            p++;
        if (*p == '\0')
            break;
        start = p;
        while (*p && *p != '/')
            p++;
        length = (size_t)(p - start);
        if (length == 1 && start[0] == '.') {
            close(current);
            errno = EINVAL;
            return -1;
        }
        if (length == 2 && start[0] == '.' && start[1] == '.') {
            close(current);
            errno = EINVAL;
            return -1;
        }
        if (length == 0 || length >= sizeof(component)) {
            close(current);
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(component, start, length);
        component[length] = '\0';
        {
            const char *q = p;
            while (*q == '/')
                q++;
            final_component = (*q == '\0');
        }
        next = openat(current, component,
                      O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            int saved = errno;
            close(current);
            errno = saved;
            return -1;
        }
        if (fstat(next, &st) != 0) {
            int saved = errno;
            close(next);
            close(current);
            errno = saved;
            return -1;
        }
        if (!S_ISDIR(st.st_mode) || st.st_uid != 0 ||
            (final_component && (st.st_mode & 0022) != 0) ||
            ((st.st_mode & 0022) != 0 &&
             (st.st_mode & S_ISVTX) == 0)) {
            close(next);
            close(current);
            errno = EPERM;
            return -1;
        }
        close(current);
        current = next;
    }
    return current;
}

static void
ipc_release_socket_parent(void)
{
    if (socket_parent_fd >= 0) {
        (void)close(socket_parent_fd);
        socket_parent_fd = -1;
    }
    socket_basename[0] = '\0';
}

static void
ipc_release_instance_lock(void)
{
    if (instance_lock_fd >= 0) {
        (void)close(instance_lock_fd);
        instance_lock_fd = -1;
    }
    ipc_release_socket_parent();
}

/*
 * Serialize daemon startup before inspecting or removing a stale socket.
 * The lock file is deliberately retained after shutdown: flock ownership,
 * not pathname existence, represents the live instance.
 */
static int
ipc_acquire_instance_lock(void)
{
    char lock_name[sizeof(socket_basename) + sizeof(".lock")];
    struct stat st;
    int fd, n;

    n = snprintf(lock_name, sizeof(lock_name), "%s.lock", socket_basename);
    if (n < 0 || (size_t)n >= sizeof(lock_name)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    fd = openat(socket_parent_fd, lock_name,
                O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                0600);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        (void)close(fd);
        errno = saved;
        return -1;
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != 0 || st.st_nlink != 1) {
        (void)close(fd);
        errno = EPERM;
        return -1;
    }
    if (fchmod(fd, 0600) != 0) {
        int saved = errno;
        (void)close(fd);
        errno = saved;
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int saved = errno;
        (void)close(fd);
        errno = saved;
        return -1;
    }
    instance_lock_fd = fd;
    return 0;
}

int
ipc_init(const char *path, ipc_request_handler handler, void *context)
{
    struct sockaddr_un address;
    struct stat st;
    mode_t old_mask;

    if (!path || !*path || strlen(path) >= sizeof(address.sun_path) ||
        !handler || geteuid() != 0 || listen_fd >= 0 ||
        instance_lock_fd >= 0)
        return -1;
    socket_parent_fd = ipc_open_socket_parent(path, socket_basename,
                                               sizeof(socket_basename));
    if (socket_parent_fd < 0)
        return -1;
    if (ipc_acquire_instance_lock() != 0) {
        ipc_release_socket_parent();
        return -1;
    }

    if (fstatat(socket_parent_fd, socket_basename, &st,
                AT_SYMLINK_NOFOLLOW) == 0) {
        int probe;
        if (!S_ISSOCK(st.st_mode) || st.st_uid != 0) {
            ipc_release_instance_lock();
            return -1;
        }
        probe = socket(AF_UNIX, SOCK_STREAM, 0);
        if (probe < 0) {
            ipc_release_instance_lock();
            return -1;
        }
        memset(&address, 0, sizeof(address));
        address.sun_family = AF_UNIX;
        snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
        if (connect(probe, (struct sockaddr *)&address, sizeof(address)) == 0) {
            close(probe);
            ipc_release_instance_lock();
            return -1; /* Another daemon already owns this socket. */
        }
        if (errno != ECONNREFUSED && errno != ENOENT) {
            close(probe);
            ipc_release_instance_lock();
            return -1;
        }
        close(probe);
        if (unlinkat(socket_parent_fd, socket_basename, 0) != 0) {
            ipc_release_instance_lock();
            return -1;
        }
    } else if (errno != ENOENT) {
        ipc_release_instance_lock();
        return -1;
    }

#ifndef SO_NOSIGPIPE
    /* Portable fallback where per-socket SIGPIPE suppression is unavailable. */
    (void)signal(SIGPIPE, SIG_IGN);
#endif
    listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        ipc_release_instance_lock();
        return -1;
    }

    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);

    old_mask = umask(0177);
    if (bind(listen_fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        umask(old_mask);
        close(listen_fd);
        listen_fd = -1;
        ipc_release_instance_lock();
        return -1;
    }
    umask(old_mask);

    if (listen(listen_fd, 8) != 0) {
        (void)unlinkat(socket_parent_fd, socket_basename, 0);
        close(listen_fd);
        listen_fd = -1;
        ipc_release_instance_lock();
        return -1;
    }

    {
        int flags = fcntl(listen_fd, F_GETFL, 0);
        if (flags < 0 || fcntl(listen_fd, F_SETFL, flags | O_NONBLOCK) != 0) {
            (void)unlinkat(socket_parent_fd, socket_basename, 0);
            close(listen_fd);
            listen_fd = -1;
            ipc_release_instance_lock();
            return -1;
        }
    }

    snprintf(socket_path, sizeof(socket_path), "%s", path);
    request_handler = handler;
    handler_context = context;
    return 0;
}

int
ipc_process(void)
{
    int client_fd;
    char request[IPC_REQUEST_SIZE];
    char response[IPC_RESPONSE_SIZE];
    ssize_t n;
    uid_t peer_uid;
    gid_t peer_gid;
    size_t length;

    if (listen_fd < 0) return -1;
    client_fd = accept(listen_fd, NULL, NULL);
    if (client_fd < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return 0;
        return -1;
    }

#ifdef SO_NOSIGPIPE
    {
        int no_sigpipe = 1;
        if (setsockopt(client_fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe,
                       sizeof(no_sigpipe)) != 0) {
            close(client_fd);
            return 0;
        }
    }
#endif

#ifdef AIRBOTZ_IPC_TESTING
    {
        int small_send_buffer = 1024;
        (void)setsockopt(client_fd, SOL_SOCKET, SO_SNDBUF,
                         &small_send_buffer, sizeof(small_send_buffer));
    }
#endif

    if (getpeereid(client_fd, &peer_uid, &peer_gid) != 0 || peer_uid != 0) {
        close(client_fd);
        return 0;
    }
    (void)peer_gid;

    {
        struct pollfd pfd;
        size_t used = 0;
        int ready, timeout, newline_seen = 0;
        char overflow_byte;
        struct timespec deadline;
        if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
            close(client_fd);
            return 0;
        }
        deadline.tv_sec += IPC_REQUEST_TIMEOUT_MS / 1000;
        deadline.tv_nsec += (IPC_REQUEST_TIMEOUT_MS % 1000) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000L;
        }
        pfd.fd = client_fd;
        pfd.events = POLLIN;
        for (;;) {
            timeout = ipc_remaining_timeout_ms(&deadline);
            if (timeout <= 0) {
                close(client_fd);
                return 0; /* One absolute deadline prevents slow-client stalls. */
            }
            ready = poll(&pfd, 1, timeout);
            if (ready < 0 && errno == EINTR)
                continue;
            if (ready <= 0) {
                close(client_fd);
                return 0; /* Idle or timed-out client cannot stall the daemon. */
            }

            if (used == sizeof(request) - 1) {
                n = recv(client_fd, &overflow_byte, 1, 0);
                if (n > 0) {
                    close(client_fd); /* Request exceeds the framing limit. */
                    return 0;
                }
                if (n < 0 && errno == EINTR)
                    continue;
                if (n < 0) {
                    close(client_fd);
                    return 0;
                }
                break; /* EOF after a complete, maximum-size request. */
            }

            n = recv(client_fd, request + used,
                     sizeof(request) - 1 - used, 0);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0) {
                close(client_fd);
                return 0;
            }
            if (n == 0)
                break; /* The client must half-close after its one request. */

            if (memchr(request + used, '\0', (size_t)n) != NULL) {
                close(client_fd);
                return 0; /* Embedded NUL is never valid framing. */
            }
            if (newline_seen) {
                close(client_fd);
                return 0; /* Reject bytes arriving after the terminator. */
            }

            {
                char *found = memchr(request + used, '\n', (size_t)n);
                if (found) {
                    if (found != request + used + n - 1) {
                        close(client_fd);
                        return 0; /* Reject trailing bytes or a second frame. */
                    }
                    newline_seen = 1;
                }
            }
            used += (size_t)n;
            request[used] = '\0';
        }

        if (!newline_seen || used == 0 || request[used - 1] != '\n') {
            close(client_fd);
            return 0;
        }
        request[used - 1] = '\0';
    }

    memset(response, 0, sizeof(response));
    if (request_handler(request, response, sizeof(response), handler_context) != 0 &&
        response[0] == '\0')
        snprintf(response, sizeof(response), "ERROR internal error\n");

    length = strnlen(response, sizeof(response));
    if (length == sizeof(response)) length = sizeof(response) - 1;
    {
        int flags = fcntl(client_fd, F_GETFL, 0);
        struct timespec deadline;

        if (flags < 0 ||
            fcntl(client_fd, F_SETFL, flags | O_NONBLOCK) != 0 ||
            clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
            close(client_fd);
            return 0;
        }
        deadline.tv_sec += IPC_REQUEST_TIMEOUT_MS / 1000;
        deadline.tv_nsec += (IPC_REQUEST_TIMEOUT_MS % 1000) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000L;
        }
        (void)ipc_write_all_deadline(client_fd, response, length, &deadline);
    }
    close(client_fd);
    return 0;
}

void
ipc_shutdown(void)
{
    struct stat st;
    if (listen_fd >= 0) {
        close(listen_fd);
        listen_fd = -1;
    }
    if (socket_parent_fd >= 0 && socket_basename[0] &&
        fstatat(socket_parent_fd, socket_basename, &st,
                AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISSOCK(st.st_mode) && st.st_uid == 0)
        (void)unlinkat(socket_parent_fd, socket_basename, 0);
    socket_path[0] = '\0';
    ipc_release_instance_lock();
    ipc_release_socket_parent();
    request_handler = NULL;
    handler_context = NULL;
}

int
ipc_client_request(const char *path, const char *request,
                   char *response, size_t response_size)
{
    int fd, flags, rc, socket_error;
    socklen_t socket_error_size;
    struct sockaddr_un address;
    char message[IPC_REQUEST_SIZE];
    size_t total = 0, message_length, sent = 0;
    ssize_t n;
    struct timespec deadline;

    if (!path || !request || !response || response_size < 2 ||
        strlen(path) >= sizeof(address.sun_path) ||
        snprintf(message, sizeof(message), "%s\n", request) >= (int)sizeof(message))
        return -1;
    message_length = strlen(message);

    /* One absolute deadline covers socket connection, request write and reply. */
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0)
        return -1;
    deadline.tv_sec += IPC_CLIENT_RESPONSE_TIMEOUT_MS / 1000;
    deadline.tv_nsec += (IPC_CLIENT_RESPONSE_TIMEOUT_MS % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
#ifdef SO_NOSIGPIPE
    {
        int no_sigpipe = 1;
        if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe,
                       sizeof(no_sigpipe)) != 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
    }
#endif
    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }

    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
    rc = connect(fd, (struct sockaddr *)&address, sizeof(address));
    if (rc != 0) {
        int ready;
        if (errno != EINPROGRESS && errno != EWOULDBLOCK) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        ready = ipc_wait_ready(fd, POLLOUT, &deadline);
        if (ready <= 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        socket_error = 0;
        socket_error_size = sizeof(socket_error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error,
                       &socket_error_size) != 0 || socket_error != 0) {
            int saved = socket_error != 0 ? socket_error : errno;
            close(fd);
            errno = saved;
            return -1;
        }
    }

    while (sent < message_length) {
        n = write(fd, message + sent, message_length - sent);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            rc = ipc_wait_ready(fd, POLLOUT, &deadline);
            if (rc > 0)
                continue;
            {
                int saved = errno;
                close(fd);
                errno = saved;
                return -1;
            }
        }
        {
            int saved = n == 0 ? EIO : errno;
            close(fd);
            errno = saved;
            return -1;
        }
    }
    (void)shutdown(fd, SHUT_WR);

    for (;;) {
        int ready;
        char overflow_byte;
        void *destination;
        size_t capacity;

        ready = ipc_wait_ready(fd, POLLIN, &deadline);
        if (ready <= 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        if (total == response_size - 1) {
            destination = &overflow_byte;
            capacity = 1;
        } else {
            destination = response + total;
            capacity = response_size - 1 - total;
        }
        n = read(fd, destination, capacity);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            {
                int saved = errno;
                close(fd);
                errno = saved;
                return -1;
            }
        }
        if (n == 0)
            break;
        if (total == response_size - 1) {
            close(fd);
            errno = EMSGSIZE;
            return -1;
        }
        total += (size_t)n;
    }

    close(fd);
    if (total == 0) {
        errno = ECONNRESET;
        return -1;
    }
    if (response[total - 1] != '\n') {
        errno = EPROTO;
        return -1;
    }
    response[total] = '\0';
    return 0;
}
