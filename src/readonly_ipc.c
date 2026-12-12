#ifdef _POSIX_C_SOURCE
#undef _POSIX_C_SOURCE
#endif

#include "readonly_ipc.h"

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
#include <poll.h>
#include <time.h>

#if defined(__FreeBSD__)
int getpeereid(int, uid_t *, gid_t *);
#endif

#define RO_REQUEST_MAX 64U
#define RO_RESPONSE_MAX 131072U
#define RO_TIMEOUT_MS 1000

static int ro_listener = -1;
static int ro_lock = -1;
static uid_t ro_uid = (uid_t)-1;
static char ro_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
static readonly_ipc_handler ro_handler;
static void *ro_context;

static int
ro_remaining_ms(const struct timespec *deadline)
{
    struct timespec now;
    long long milliseconds;
    time_t seconds;
    long nanoseconds;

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
    if (milliseconds <= 0) {
        errno = ETIMEDOUT;
        return 0;
    }
    return milliseconds > 2147483647LL ? 2147483647 : (int)milliseconds;
}

static int
ro_wait_until(int fd, short events, const struct timespec *deadline)
{
    struct pollfd pfd;
    int rc;

    pfd.fd = fd;
    pfd.events = events;
    for (;;) {
        int timeout = ro_remaining_ms(deadline);
        if (timeout <= 0)
            return timeout;
        rc = poll(&pfd, 1, timeout);
        if (rc < 0 && errno == EINTR)
            continue;
        if (rc == 0)
            errno = ETIMEDOUT;
        return rc;
    }
}

int
readonly_ipc_init(const char *path, uid_t allowed_uid,
                  readonly_ipc_handler handler, void *context)
{
    struct sockaddr_un address;
    struct stat st, dir_st;
    char lock_path[sizeof(ro_path) + 8];
    mode_t old_mask;
    int n, bound = 0;

    if (!path || path[0] != '/' || strlen(path) >= sizeof(address.sun_path) ||
        allowed_uid == 0 || !handler || geteuid() != 0 || ro_listener >= 0)
        return -1;

    /* Keep this endpoint in the root-controlled runtime directory only. */
    if (strncmp(path, "/var/run/", 9) != 0 ||
        strchr(path + 9, '/') != NULL || strstr(path + 9, "..") != NULL)
        return -1;
    if (lstat("/var/run", &dir_st) != 0 || !S_ISDIR(dir_st.st_mode) ||
        dir_st.st_uid != 0 || (dir_st.st_mode & 0022) != 0) {
        errno = EPERM;
        return -1;
    }

    n = snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    if (n < 0 || (size_t)n >= sizeof(lock_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    ro_lock = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (ro_lock < 0)
        return -1;
    if (fstat(ro_lock, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != 0 || st.st_nlink != 1 || fchmod(ro_lock, 0600) != 0 ||
        flock(ro_lock, LOCK_EX | LOCK_NB) != 0)
        goto fail;

    if (lstat(path, &st) == 0) {
        int probe;
        if (!S_ISSOCK(st.st_mode) || st.st_uid != allowed_uid) {
            errno = EPERM;
            goto fail;
        }
        probe = socket(AF_UNIX, SOCK_STREAM, 0);
        if (probe < 0) goto fail;
        memset(&address, 0, sizeof(address));
        address.sun_family = AF_UNIX;
        (void)snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
        if (connect(probe, (struct sockaddr *)&address, sizeof(address)) == 0) {
            close(probe);
            errno = EADDRINUSE;
            goto fail;
        }
        if (errno != ECONNREFUSED && errno != ENOENT) {
            close(probe);
            goto fail;
        }
        close(probe);
        if (unlink(path) != 0) goto fail;
    } else if (errno != ENOENT) {
        goto fail;
    }

    ro_listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (ro_listener < 0) goto fail;
    if (fcntl(ro_listener, F_SETFD, FD_CLOEXEC) != 0) goto fail;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    (void)snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
    old_mask = umask(0777);
    n = bind(ro_listener, (struct sockaddr *)&address, sizeof(address));
    umask(old_mask);
    if (n == 0)
        bound = 1;
    if (n != 0 || chown(path, allowed_uid, (gid_t)-1) != 0 ||
        chmod(path, 0600) != 0 || listen(ro_listener, 4) != 0)
        goto fail;
    {
        int flags = fcntl(ro_listener, F_GETFL, 0);
        if (flags < 0 || fcntl(ro_listener, F_SETFL, flags | O_NONBLOCK) != 0)
            goto fail;
    }
#ifdef SO_NOSIGPIPE
    {
        int one = 1;
        if (setsockopt(ro_listener, SOL_SOCKET, SO_NOSIGPIPE, &one,
                       sizeof(one)) != 0)
            goto fail;
    }
#else
    /* Do not alter the daemon's process-wide SIGPIPE disposition here. */
#endif
    ro_uid = allowed_uid;
    (void)snprintf(ro_path, sizeof(ro_path), "%s", path);
    ro_handler = handler;
    ro_context = context;
    return 0;

fail:
    {
        int saved = errno;
        if (ro_listener >= 0) {
            close(ro_listener);
            ro_listener = -1;
        }
        if (bound && lstat(path, &st) == 0 && S_ISSOCK(st.st_mode) &&
            (st.st_uid == 0 || st.st_uid == allowed_uid))
            (void)unlink(path);
        if (ro_lock >= 0) {
            close(ro_lock);
            ro_lock = -1;
        }
        errno = saved;
        return -1;
    }
}

int
readonly_ipc_process(void)
{
    int client;
    uid_t peer_uid;
    gid_t peer_gid;
    char request[RO_REQUEST_MAX], response[RO_RESPONSE_MAX];
    size_t used = 0, length;
    ssize_t n;
    struct timespec deadline;

    if (ro_listener < 0) return -1;
    client = accept(ro_listener, NULL, NULL);
    if (client < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return 0;
        return -1;
    }
    if (fcntl(client, F_SETFD, FD_CLOEXEC) != 0) {
        close(client);
        return 0;
    }
#ifdef SO_NOSIGPIPE
    {
        int one = 1;
        if (setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one,
                       sizeof(one)) != 0) {
            close(client);
            return 0;
        }
    }
#endif
    if (getpeereid(client, &peer_uid, &peer_gid) != 0 || peer_uid != ro_uid) {
        close(client);
        return 0;
    }
    (void)peer_gid;
    {
        int flags = fcntl(client, F_GETFL, 0);
        if (flags < 0 || fcntl(client, F_SETFL, flags | O_NONBLOCK) != 0) {
            close(client);
            return 0;
        }
    }
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
        close(client);
        return 0;
    }
    deadline.tv_sec += RO_TIMEOUT_MS / 1000;
    deadline.tv_nsec += (RO_TIMEOUT_MS % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }
    {
        int newline_seen = 0;
        char input[RO_REQUEST_MAX];

        /*
         * The dashboard sends one newline-terminated frame and then waits
         * for the reply on the same connection. Do not wait for EOF: Qt's
         * QLocalSocket keeps its write side open while awaiting readyRead.
         */
        while (!newline_seen) {
            char *newline;
            size_t chunk_length, payload_length;

            if (ro_wait_until(client, POLLIN, &deadline) <= 0) {
                close(client);
                return 0;
            }
            n = recv(client, input, sizeof(input), 0);
            if (n < 0 && (errno == EINTR || errno == EAGAIN ||
                          errno == EWOULDBLOCK))
                continue;
            if (n <= 0) {
                close(client);
                return 0;
            }
            chunk_length = (size_t)n;
            newline = memchr(input, '\\n', chunk_length);
            if (memchr(input, '\\0', chunk_length) != NULL ||
                memchr(input, '\\r', chunk_length) != NULL ||
                (newline && newline != input + chunk_length - 1U)) {
                close(client);
                return 0;
            }
            payload_length = newline ?
                (size_t)(newline - input) : chunk_length;
            if (payload_length > sizeof(request) - 1U - used) {
                close(client);
                return 0;
            }
            memcpy(request + used, input, payload_length);
            used += payload_length;
            newline_seen = newline != NULL;
        }

        if (used == 0) {
            close(client);
            return 0;
        }
        request[used] = '\0';
    }
    memset(response, 0, sizeof(response));
    if (ro_handler(request, response, sizeof(response), ro_context) != 0 &&
        response[0] == '\0')
        (void)snprintf(response, sizeof(response), "ERROR request unavailable\n");
    length = strnlen(response, sizeof(response));
    if (length == sizeof(response)) length--;
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) == 0) {
        size_t sent = 0;
        deadline.tv_sec += RO_TIMEOUT_MS / 1000;
        deadline.tv_nsec += (RO_TIMEOUT_MS % 1000) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000L;
        }
        while (sent < length) {
            if (ro_wait_until(client, POLLOUT, &deadline) <= 0)
                break;
            n = send(client, response + sent, length - sent, 0);
            if (n < 0 && (errno == EINTR || errno == EAGAIN ||
                          errno == EWOULDBLOCK))
                continue;
            if (n <= 0)
                break;
            sent += (size_t)n;
        }
    }
    close(client);
    return 0;
}

void
readonly_ipc_shutdown(void)
{
    struct stat st;
    if (ro_listener >= 0) {
        close(ro_listener);
        ro_listener = -1;
    }
    if (ro_path[0] && lstat(ro_path, &st) == 0 &&
        S_ISSOCK(st.st_mode) && st.st_uid == ro_uid)
        (void)unlink(ro_path);
    ro_path[0] = '\0';
    ro_uid = (uid_t)-1;
    ro_handler = NULL;
    ro_context = NULL;
    if (ro_lock >= 0) {
        close(ro_lock);
        ro_lock = -1;
    }
}
