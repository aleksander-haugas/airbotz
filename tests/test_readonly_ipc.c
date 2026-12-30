#include "readonly_ipc.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <time.h>
#include <stdatomic.h>
#include <spawn.h>

#define TEST_UID ((uid_t)65534)
#define TEST_GID ((gid_t)65534)

extern char **environ;

static atomic_uint handler_calls;

static int
test_handler(const char *request, char *response, size_t size, void *context)
{
    (void)context;
    atomic_fetch_add_explicit(&handler_calls, 1, memory_order_relaxed);
    if (strcmp(request, "CLEANUP_SLOW") == 0) {
        (void)sleep(2);
        return snprintf(response, size, "OK cleanup complete\n") < (int)size ? 0 : -1;
    }
    if (strcmp(request, "STATUS") == 0)
        return snprintf(response, size, "OK schema=1\n") < (int)size ? 0 : -1;
    if (strcmp(request, "LAN_PAGE 0") == 0)
        return snprintf(response, size,
            "OK schema=1 lan_offset=0 lan_matched=0 lan_next=end lan_records=\n") < (int)size ? 0 : -1;
    return -1;
}

static int
client_child(const char *path, int gate_fd, const char *request,
             const char *expected)
{
    int fd, status = 1;
    struct sockaddr_un address;
    char buffer[128];
    ssize_t n;

    if (setgid(TEST_GID) != 0 || setuid(TEST_UID) != 0)
        _exit(10);
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        _exit(11);
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (snprintf(address.sun_path, sizeof(address.sun_path), "%s", path) >=
            (int)sizeof(address.sun_path) ||
        connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        write(fd, request, strlen(request)) != (ssize_t)strlen(request))
        _exit(12);
    if (write(gate_fd, "R", 1) != 1)
        _exit(13);
    close(gate_fd);
    n = read(fd, buffer, sizeof(buffer) - 1);
    if (n > 0) {
        buffer[n] = '\0';
        if (expected && strcmp(buffer, expected) == 0)
            status = 0;
    } else if (n == 0 && expected == NULL) {
        status = 0;
    }
    close(fd);
    _exit(status);
}

static pid_t
spawn_child_request(const char *program, const char *path,
                    const char *request, const char *expected)
{
    int gate[2], spawn_rc;
    pid_t child;
    char ready, gate_text[24];
    char *child_argv[7];

    if (pipe(gate) != 0)
        return -1;
    (void)snprintf(gate_text, sizeof(gate_text), "%d", gate[1]);
    child_argv[0] = (char *)program;
    child_argv[1] = (char *)"--client";
    child_argv[2] = gate_text;
    child_argv[3] = (char *)path;
    child_argv[4] = (char *)request;
    child_argv[5] = (char *)(expected ? expected : "-");
    child_argv[6] = NULL;
    spawn_rc = posix_spawn(&child, program, NULL, NULL, child_argv, environ);
    close(gate[1]);
    if (spawn_rc != 0) {
        close(gate[0]);
        errno = spawn_rc;
        return -1;
    }
    if (read(gate[0], &ready, 1) != 1) {
        close(gate[0]);
        (void)kill(child, SIGKILL);
        (void)waitpid(child, NULL, 0);
        return -1;
    }
    close(gate[0]);
    return child;
}

static int
wait_child_success(pid_t child)
{
    int status;
    if (waitpid(child, &status, 0) < 0 ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return -1;
    return 0;
}

static int
run_child_request(const char *program, const char *path,
                  const char *request, const char *expected)
{
    pid_t child = spawn_child_request(program, path, request, expected);
    if (child < 0)
        return -1;
    if (readonly_ipc_process() != 0 || wait_child_success(child) != 0)
        return -1;
    return 0;
}

int
main(int argc, char **argv)
{
    if (argc == 6 && strcmp(argv[1], "--client") == 0) {
        int gate_fd = atoi(argv[2]);
        client_child(argv[3], gate_fd, argv[4],
                     strcmp(argv[5], "-") == 0 ? NULL : argv[5]);
    }
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    char lock_path[sizeof(((struct sockaddr_un *)0)->sun_path) + 8];
    struct stat st;

    if (geteuid() != 0) {
        puts("SKIP: read-only IPC credential test requires root");
        return 0;
    }
    if (snprintf(path, sizeof(path),
                 "/var/run/airbotz-readonly-test-%ld.sock",
                 (long)getpid()) >= (int)sizeof(path) ||
        snprintf(lock_path, sizeof(lock_path), "%s.lock", path) >=
            (int)sizeof(lock_path))
        return 1;
    if (readonly_ipc_init(path, TEST_UID, test_handler, NULL) != 0) {
        perror("readonly_ipc_init");
        return 1;
    }
    if (lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode) ||
        st.st_uid != TEST_UID || (st.st_mode & 0777) != 0600) {
        readonly_ipc_shutdown();
        return 1;
    }
    if (run_child_request(argv[0], path, "STATUS\n", "OK schema=1\n") != 0 ||
        atomic_load_explicit(&handler_calls, memory_order_relaxed) != 1) {
        readonly_ipc_shutdown();
        return 1;
    }
    if (run_child_request(argv[0], path, "LAN_PAGE 0\n",
            "OK schema=1 lan_offset=0 lan_matched=0 lan_next=end lan_records=\n") != 0 ||
        atomic_load_explicit(&handler_calls, memory_order_relaxed) != 2) {
        readonly_ipc_shutdown();
        return 1;
    }
    /*
     * A slow cleanup request must not prevent the main IPC loop from serving
     * an ordinary STATUS request on another connection.
     */
    {
        pid_t cleanup_child, busy_child, status_child;
        int status, status_done = 0;
        struct timespec start, now, pause = { 0, 10000000L };

        cleanup_child = spawn_child_request(argv[0], path, "CLEANUP_SLOW\n",
                                            "OK cleanup complete\n");
        busy_child = spawn_child_request(argv[0], path, "CLEANUP_SLOW\n",
                                         "ERROR cleanup worker busy\n");
        status_child = spawn_child_request(argv[0], path, "STATUS\n", "OK schema=1\n");
        if (cleanup_child < 0 || busy_child < 0 || status_child < 0) {
            if (cleanup_child > 0) {
                (void)kill(cleanup_child, SIGKILL);
                (void)waitpid(cleanup_child, NULL, 0);
            }
            if (busy_child > 0) {
                (void)kill(busy_child, SIGKILL);
                (void)waitpid(busy_child, NULL, 0);
            }
            if (status_child > 0) {
                (void)kill(status_child, SIGKILL);
                (void)waitpid(status_child, NULL, 0);
            }
            readonly_ipc_shutdown();
            return 1;
        }
        if (clock_gettime(CLOCK_MONOTONIC, &start) != 0 ||
            readonly_ipc_process() != 0 ||
            readonly_ipc_process() != 0) {
            (void)kill(status_child, SIGKILL);
            (void)kill(busy_child, SIGKILL);
            (void)kill(cleanup_child, SIGKILL);
            (void)waitpid(status_child, NULL, 0);
            (void)waitpid(busy_child, NULL, 0);
            (void)waitpid(cleanup_child, NULL, 0);
            readonly_ipc_shutdown();
            return 1;
        }
        while (!status_done) {
            pid_t waited;
            if (readonly_ipc_process() != 0) {
                (void)kill(status_child, SIGKILL);
                (void)kill(busy_child, SIGKILL);
                (void)kill(cleanup_child, SIGKILL);
                (void)waitpid(status_child, NULL, 0);
                (void)waitpid(busy_child, NULL, 0);
                (void)waitpid(cleanup_child, NULL, 0);
                readonly_ipc_shutdown();
                return 1;
            }
            waited = waitpid(status_child, &status, WNOHANG);
            if (waited == status_child)
                status_done = 1;
            else if (waited < 0) {
                (void)kill(busy_child, SIGKILL);
                (void)kill(cleanup_child, SIGKILL);
                (void)waitpid(busy_child, NULL, 0);
                (void)waitpid(cleanup_child, NULL, 0);
                readonly_ipc_shutdown();
                return 1;
            }
            (void)nanosleep(&pause, NULL);
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
            clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
            (now.tv_sec - start.tv_sec) * 1000L +
                (now.tv_nsec - start.tv_nsec) / 1000000L >= 1500L ||
            wait_child_success(busy_child) != 0 ||
            wait_child_success(cleanup_child) != 0 ||
            atomic_load_explicit(&handler_calls, memory_order_relaxed) != 4) {
            readonly_ipc_shutdown();
            return 1;
        }
    }

    /* Trailing bytes after the newline must be rejected before dispatch. */
    if (run_child_request(argv[0], path, "STATUS\nEXTRA\n", NULL) != 0 ||
        atomic_load_explicit(&handler_calls, memory_order_relaxed) != 4) {
        readonly_ipc_shutdown();
        return 1;
    }
    if (run_child_request(argv[0], path, "ADMIN!\n", "ERROR request unavailable\n") != 0 ||
        atomic_load_explicit(&handler_calls, memory_order_relaxed) != 5) {
        readonly_ipc_shutdown();
        return 1;
    }
    /* Root can traverse the 0600 socket, but peer credentials still deny it. */
    {
        int fd;
        struct sockaddr_un address;
        char reply[32];
        ssize_t n;
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            readonly_ipc_shutdown();
            return 1;
        }
        memset(&address, 0, sizeof(address));
        address.sun_family = AF_UNIX;
        (void)snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
        if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
            write(fd, "STATUS\\n", 7) != 7 || shutdown(fd, SHUT_WR) != 0 ||
            readonly_ipc_process() != 0) {
            close(fd);
            readonly_ipc_shutdown();
            return 1;
        }
        n = read(fd, reply, sizeof(reply));
        close(fd);
        if (n != 0 || atomic_load_explicit(&handler_calls, memory_order_relaxed) != 5) {
            readonly_ipc_shutdown();
            return 1;
        }
    }
    /*
     * Shutdown must join an active cleanup worker before releasing its
     * handler context or removing the IPC endpoint.
     */
    {
        pid_t shutdown_child = spawn_child_request(argv[0], path,
            "CLEANUP_SLOW\\n", "OK cleanup complete\\n");
        if (shutdown_child < 0 || readonly_ipc_process() != 0) {
            if (shutdown_child > 0) {
                (void)kill(shutdown_child, SIGKILL);
                (void)waitpid(shutdown_child, NULL, 0);
            }
            readonly_ipc_shutdown();
            return 1;
        }
        readonly_ipc_shutdown();
        if (wait_child_success(shutdown_child) != 0)
            return 1;
    }
    if (lstat(path, &st) == 0 || errno != ENOENT) {
        (void)unlink(path);
        (void)unlink(lock_path);
        return 1;
    }
    (void)unlink(lock_path);
    puts("PASS: dashboard IPC enforces credentials, serves STATUS during slow cleanup, bounds cleanup concurrency and joins worker on shutdown");
    return 0;
}
