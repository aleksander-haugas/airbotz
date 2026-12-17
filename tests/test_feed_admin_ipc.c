#include "feed_admin_ipc.h"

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

#define TEST_UID ((uid_t)65534)
#define TEST_GID ((gid_t)65534)

static unsigned handler_calls;

static int
test_handler(const char *request, char *response, size_t size, void *context)
{
    (void)context;
    handler_calls++;
    if (strcmp(request, "STATUS") == 0)
        return snprintf(response, size, "OK admin=1\n") < (int)size ? 0 : -1;
    if (strcmp(request, "FEED_ADMIN_STATUS") == 0)
        return snprintf(response, size,
            "OK admin=1\n") < (int)size ? 0 : -1;
    if (strncmp(request, "LONG", 4) == 0)
        return snprintf(response, size, "OK long\n") < (int)size ? 0 : -1;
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

static int
run_child_request(const char *path, const char *request,
                  const char *expected)
{
    int gate[2], status;
    pid_t child;
    char ready;

    if (pipe(gate) != 0)
        return -1;
    child = fork();
    if (child < 0) {
        close(gate[0]);
        close(gate[1]);
        return -1;
    }
    if (child == 0) {
        close(gate[0]);
        client_child(path, gate[1], request, expected);
    }
    close(gate[1]);
    if (read(gate[0], &ready, 1) != 1) {
        close(gate[0]);
        (void)kill(child, SIGKILL);
        (void)waitpid(child, NULL, 0);
        return -1;
    }
    close(gate[0]);
    if (feed_admin_ipc_process() != 0 ||
        waitpid(child, &status, 0) < 0 ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return -1;
    return 0;
}

int
main(void)
{
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    char lock_path[sizeof(((struct sockaddr_un *)0)->sun_path) + 8];
    struct stat st;
    char long_request[256];
    size_t long_length;

    if (geteuid() != 0) {
        puts("SKIP: feed-admin IPC credential test requires root");
        return 0;
    }
    if (snprintf(path, sizeof(path),
                 "/var/run/airbotz-feed-admin-test-%ld.sock",
                 (long)getpid()) >= (int)sizeof(path) ||
        snprintf(lock_path, sizeof(lock_path), "%s.lock", path) >=
            (int)sizeof(lock_path))
        return 1;
    if (feed_admin_ipc_init(path, TEST_UID, test_handler, NULL) != 0) {
        perror("feed_admin_ipc_init");
        return 1;
    }
    if (lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode) ||
        st.st_uid != TEST_UID || (st.st_mode & 0777) != 0600) {
        feed_admin_ipc_shutdown();
        return 1;
    }
    if (run_child_request(path, "FEED_ADMIN_STATUS\n", "OK admin=1\n") != 0 ||
        handler_calls != 1) {
        feed_admin_ipc_shutdown();
        return 1;
    }
    if (run_child_request(path, "FEED_ADMIN_STATUS\n",
            "OK admin=1\n") != 0 ||
        handler_calls != 2) {
        feed_admin_ipc_shutdown();
        return 1;
    }
    /* The reviewed-source frame is larger than the original status token. */
    memcpy(long_request, "LONG", 4);
    memset(long_request + 4, 'A', 180);
    long_length = 184;
    long_request[long_length++] = '\n';
    long_request[long_length] = '\0';
    if (run_child_request(path, long_request, "OK long\n") != 0 ||
        handler_calls != 3) {
        feed_admin_ipc_shutdown();
        return 1;
    }
    /* Trailing bytes after the newline must be rejected before dispatch. */
    if (run_child_request(path, "FEED_ADMIN_STATUS\nEXTRA\n", NULL) != 0 ||
        handler_calls != 3) {
        feed_admin_ipc_shutdown();
        return 1;
    }
    if (run_child_request(path, "ADMIN!\n", "ERROR request unavailable\n") != 0 ||
        handler_calls != 4) {
        feed_admin_ipc_shutdown();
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
            feed_admin_ipc_shutdown();
            return 1;
        }
        memset(&address, 0, sizeof(address));
        address.sun_family = AF_UNIX;
        (void)snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
        if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
            write(fd, "FEED_ADMIN_STATUS\n", 18) != 18 || shutdown(fd, SHUT_WR) != 0 ||
            feed_admin_ipc_process() != 0) {
            close(fd);
            feed_admin_ipc_shutdown();
            return 1;
        }
        n = read(fd, reply, sizeof(reply));
        close(fd);
        if (n != 0 || handler_calls != 4) {
            feed_admin_ipc_shutdown();
            return 1;
        }
    }
    feed_admin_ipc_shutdown();
    if (lstat(path, &st) == 0 || errno != ENOENT) {
        (void)unlink(path);
        (void)unlink(lock_path);
        return 1;
    }
    (void)unlink(lock_path);
    puts("PASS: feed administration IPC enforces UID ownership, peer credentials and bounded request framing");
    return 0;
}
