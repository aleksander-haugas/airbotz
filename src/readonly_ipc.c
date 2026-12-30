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
#include <time.h>
#include <poll.h>
#include <pthread.h>

#if defined(__FreeBSD__)
int getpeereid(int, uid_t *, gid_t *);
#endif

#define RO_REQUEST_MAX 4096U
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
ro_set_deadline(struct timespec *deadline)
{
    if (clock_gettime(CLOCK_MONOTONIC, deadline) != 0)
        return -1;
    deadline->tv_sec += RO_TIMEOUT_MS / 1000;
    deadline->tv_nsec += (RO_TIMEOUT_MS % 1000) * 1000000L;
    if (deadline->tv_nsec >= 1000000000L) {
        deadline->tv_sec++;
        deadline->tv_nsec -= 1000000000L;
    }
    return 0;
}

static int ro_client = -1;
static char ro_request[RO_REQUEST_MAX];
static char ro_response[RO_RESPONSE_MAX];
static size_t ro_request_used;
static size_t ro_response_length;
static size_t ro_response_sent;
static int ro_response_ready;
static struct timespec ro_client_deadline;

static pthread_t ro_worker_thread;
static pthread_mutex_t ro_worker_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ro_worker_cond = PTHREAD_COND_INITIALIZER;
static int ro_worker_started;
static int ro_worker_stopping;
static int ro_worker_pending;
static int ro_worker_busy;
static int ro_worker_fd = -1;
static char ro_worker_request[RO_REQUEST_MAX];
static readonly_ipc_handler ro_worker_handler;
static void *ro_worker_context;

static int
ro_request_is_cleanup(const char *request)
{
    return request && strncmp(request, "CLEANUP_", 8) == 0;
}

static void
ro_worker_send_response(int fd, const char *response, size_t length)
{
    struct timespec deadline;

    if (ro_set_deadline(&deadline) != 0)
        return;
    while (length > 0) {
        struct pollfd pfd;
        int remaining = ro_remaining_ms(&deadline);
        int pr;
        ssize_t n;

        if (remaining <= 0)
            return;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        pr = poll(&pfd, 1, remaining);
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)))
            return;
        n = send(fd, response, length, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        if (n <= 0)
            return;
        response += (size_t)n;
        length -= (size_t)n;
    }
}

static void *
ro_worker_main(void *unused)
{
    (void)unused;
    for (;;) {
        char request[RO_REQUEST_MAX];
        char response[RO_RESPONSE_MAX];
        readonly_ipc_handler handler;
        void *context;
        int fd, handler_rc;
        size_t response_length;

        pthread_mutex_lock(&ro_worker_mutex);
        while (!ro_worker_pending && !ro_worker_stopping)
            pthread_cond_wait(&ro_worker_cond, &ro_worker_mutex);
        if (ro_worker_stopping && !ro_worker_pending) {
            pthread_mutex_unlock(&ro_worker_mutex);
            break;
        }
        fd = ro_worker_fd;
        ro_worker_fd = -1;
        memcpy(request, ro_worker_request, sizeof(request));
        handler = ro_worker_handler;
        context = ro_worker_context;
        ro_worker_pending = 0;
        pthread_mutex_unlock(&ro_worker_mutex);

        memset(response, 0, sizeof(response));
        handler_rc = handler(request, response, sizeof(response), context);
        if (handler_rc != 0 && response[0] == '\0')
            (void)snprintf(response, sizeof(response),
                           "ERROR request unavailable\n");
        response_length = strnlen(response, sizeof(response));
        if (response_length == sizeof(response))
            response_length--;
        ro_worker_send_response(fd, response, response_length);
        close(fd);

        pthread_mutex_lock(&ro_worker_mutex);
        ro_worker_busy = 0;
        pthread_cond_broadcast(&ro_worker_cond);
        pthread_mutex_unlock(&ro_worker_mutex);
    }
    return NULL;
}

static void
ro_client_reset(void)
{
    if (ro_client >= 0)
        close(ro_client);
    ro_client = -1;
    ro_request_used = 0;
    ro_response_length = 0;
    ro_response_sent = 0;
    ro_response_ready = 0;
    memset(ro_request, 0, sizeof(ro_request));
    memset(ro_response, 0, sizeof(ro_response));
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
    ro_worker_stopping = 0;
    ro_worker_pending = 0;
    ro_worker_busy = 0;
    ro_worker_handler = handler;
    ro_worker_context = context;
    {
        int thread_rc = pthread_create(&ro_worker_thread, NULL,
                                       ro_worker_main, NULL);
        if (thread_rc != 0) {
            errno = thread_rc;
            goto fail;
        }
    }
    ro_worker_started = 1;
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
        ro_handler = NULL;
        ro_context = NULL;
        ro_worker_handler = NULL;
        ro_worker_context = NULL;
        ro_uid = (uid_t)-1;
        ro_path[0] = '\0';
        ro_worker_stopping = 0;
        ro_worker_pending = 0;
        ro_worker_busy = 0;
        ro_worker_fd = -1;
        memset(ro_worker_request, 0, sizeof(ro_worker_request));
        errno = saved;
        return -1;
    }
}

int
readonly_ipc_process(void)
{
    uid_t peer_uid;
    gid_t peer_gid;

    if (ro_listener < 0)
        return -1;

    if (ro_client < 0) {
        struct sockaddr_un peer_address;
        socklen_t peer_length = sizeof(peer_address);
        ro_client = accept(ro_listener, (struct sockaddr *)&peer_address,
                           &peer_length);
        if (ro_client < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                return 0;
            return -1;
        }
        if (fcntl(ro_client, F_SETFD, FD_CLOEXEC) != 0) {
            ro_client_reset();
            return 0;
        }
#ifdef SO_NOSIGPIPE
        {
            int one = 1;
            if (setsockopt(ro_client, SOL_SOCKET, SO_NOSIGPIPE, &one,
                           sizeof(one)) != 0) {
                ro_client_reset();
                return 0;
            }
        }
#endif
        if (getpeereid(ro_client, &peer_uid, &peer_gid) != 0 ||
            peer_uid != ro_uid) {
            ro_client_reset();
            return 0;
        }
        (void)peer_gid;
        {
            int flags = fcntl(ro_client, F_GETFL, 0);
            if (flags < 0 ||
                fcntl(ro_client, F_SETFL, flags | O_NONBLOCK) != 0 ||
                ro_set_deadline(&ro_client_deadline) != 0) {
                ro_client_reset();
                return 0;
            }
        }
    }

    if (ro_remaining_ms(&ro_client_deadline) <= 0) {
        ro_client_reset();
        return 0;
    }

    if (!ro_response_ready) {
        char input[RO_REQUEST_MAX];
        int newline_seen = 0;

        while (!newline_seen) {
            char *newline;
            size_t chunk_length, payload_length;
            ssize_t n = recv(ro_client, input, sizeof(input), 0);

            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                return 0;
            if (n <= 0) {
                ro_client_reset();
                return 0;
            }
            chunk_length = (size_t)n;
            newline = memchr(input, '\n', chunk_length);
            if (memchr(input, '\0', chunk_length) != NULL ||
                memchr(input, '\r', chunk_length) != NULL ||
                (newline && newline != input + chunk_length - 1U)) {
                ro_client_reset();
                return 0;
            }
            payload_length = newline ?
                (size_t)(newline - input) : chunk_length;
            if (payload_length > sizeof(ro_request) - 1U -
                                 ro_request_used) {
                ro_client_reset();
                return 0;
            }
            memcpy(ro_request + ro_request_used, input, payload_length);
            ro_request_used += payload_length;
            newline_seen = newline != NULL;
            if (ro_remaining_ms(&ro_client_deadline) <= 0) {
                ro_client_reset();
                return 0;
            }
        }

        if (ro_request_used == 0) {
            ro_client_reset();
            return 0;
        }
        ro_request[ro_request_used] = '\0';
        if (ro_request_is_cleanup(ro_request)) {
            int queue_rc = pthread_mutex_lock(&ro_worker_mutex);
            if (queue_rc != 0) {
                (void)snprintf(ro_response, sizeof(ro_response),
                               "ERROR cleanup worker unavailable\n");
                ro_response_length = strlen(ro_response);
                ro_response_ready = 1;
            } else if (ro_worker_busy || ro_worker_stopping) {
                pthread_mutex_unlock(&ro_worker_mutex);
                (void)snprintf(ro_response, sizeof(ro_response),
                               "ERROR cleanup worker busy\n");
                ro_response_length = strlen(ro_response);
                ro_response_ready = 1;
            } else {
                ro_worker_busy = 1;
                ro_worker_pending = 1;
                ro_worker_fd = ro_client;
                memcpy(ro_worker_request, ro_request, sizeof(ro_worker_request));
                ro_client = -1;
                ro_request_used = 0;
                ro_response_length = 0;
                ro_response_sent = 0;
                ro_response_ready = 0;
                memset(ro_request, 0, sizeof(ro_request));
                memset(ro_response, 0, sizeof(ro_response));
                pthread_cond_signal(&ro_worker_cond);
                pthread_mutex_unlock(&ro_worker_mutex);
                return 0;
            }
        } else {
            memset(ro_response, 0, sizeof(ro_response));
            if (ro_handler(ro_request, ro_response, sizeof(ro_response),
                           ro_context) != 0 && ro_response[0] == '\0')
                (void)snprintf(ro_response, sizeof(ro_response),
                               "ERROR request unavailable\n");
            ro_response_length = strnlen(ro_response, sizeof(ro_response));
            if (ro_response_length == sizeof(ro_response))
                ro_response_length--;
            ro_response_ready = 1;
        }
        if (ro_set_deadline(&ro_client_deadline) != 0) {
            ro_client_reset();
            return 0;
        }
    }

    while (ro_response_sent < ro_response_length) {
        ssize_t n;

        if (ro_remaining_ms(&ro_client_deadline) <= 0) {
            ro_client_reset();
            return 0;
        }
        n = send(ro_client, ro_response + ro_response_sent,
                 ro_response_length - ro_response_sent, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return 0;
        if (n <= 0) {
            ro_client_reset();
            return 0;
        }
        ro_response_sent += (size_t)n;
    }

    ro_client_reset();
    return 0;
}

void
readonly_ipc_shutdown(void)
{
    struct stat st;
    ro_client_reset();
    if (ro_worker_started) {
        pthread_mutex_lock(&ro_worker_mutex);
        ro_worker_stopping = 1;
        pthread_cond_broadcast(&ro_worker_cond);
        pthread_mutex_unlock(&ro_worker_mutex);
        (void)pthread_join(ro_worker_thread, NULL);
        ro_worker_started = 0;
    }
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
    ro_worker_handler = NULL;
    ro_worker_context = NULL;
    ro_worker_stopping = 0;
    ro_worker_pending = 0;
    ro_worker_busy = 0;
    ro_worker_fd = -1;
    memset(ro_worker_request, 0, sizeof(ro_worker_request));
    if (ro_lock >= 0) {
        close(ro_lock);
        ro_lock = -1;
    }
}
