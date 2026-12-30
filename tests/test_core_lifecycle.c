#include "core.h"

#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <errno.h>
#include <limits.h>

static int
test_failed_init_restores_signal_handlers(void)
{
    pid_t pid = fork();
    int status;

    if (pid < 0)
        return -1;
    if (pid == 0) {
        struct sigaction ignored, current;
        memset(&ignored, 0, sizeof(ignored));
        ignored.sa_handler = SIG_IGN;
        sigemptyset(&ignored.sa_mask);
        if (sigaction(SIGINT, &ignored, NULL) != 0 ||
            sigaction(SIGTERM, &ignored, NULL) != 0)
            _exit(2);

        /*
         * A failed configuration load must roll back both handlers instead
         * of leaving process-global signal state changed for the caller.
         */
        if (core_init("/nonexistent/airbotz-lifecycle-test.conf") == 0)
            _exit(3);
        if (sigaction(SIGINT, NULL, &current) != 0 ||
            current.sa_handler != SIG_IGN)
            _exit(4);
        if (sigaction(SIGTERM, NULL, &current) != 0 ||
            current.sa_handler != SIG_IGN)
            _exit(5);
        if (raise(SIGINT) != 0 || raise(SIGTERM) != 0)
            _exit(6);
        _exit(0);
    }

    if (waitpid(pid, &status, 0) != pid)
        return -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return -1;
    return 0;
}

static int
wait_for_worker_result(char *response, size_t response_size,
                       const char *expected_prefix)
{
    struct timespec pause = { 0, 10000000L };
    int i;

    for (i = 0; i < 300; i++) {
        (void)core_test_audit_worker_status(response, response_size);
        if (strncmp(response, "RUNNING", 7) != 0)
            return strncmp(response, expected_prefix,
                           strlen(expected_prefix)) == 0 ? 0 : -1;
        (void)nanosleep(&pause, NULL);
    }
    return -1;
}

static int
create_abnormal_worker(char *path, size_t path_size)
{
    static const char script[] = "#!/bin/sh\nsleep 1\nexit 7\n";
    int fd, rc = -1;
    ssize_t written;
    size_t offset = 0;

    if (!path || path_size < sizeof("/tmp/airbotz-worker-fail.XXXXXX"))
        return -1;
    (void)snprintf(path, path_size, "/tmp/airbotz-worker-fail.XXXXXX");
    fd = mkstemp(path);
    if (fd < 0)
        return -1;
    while (offset < sizeof(script) - 1) {
        written = write(fd, script + offset, sizeof(script) - 1 - offset);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            goto done;
        offset += (size_t)written;
    }
    if (fchmod(fd, 0700) == 0)
        rc = 0;
done:
    close(fd);
    if (rc != 0)
        (void)unlink(path);
    return rc;
}

static int
create_timeout_worker(char *worker_path, size_t worker_size,
                      char *ready_path, size_t ready_size,
                      char *marker_path, size_t marker_size)
{
    char script[PATH_MAX * 2 + 128];
    int fd, ready_fd, marker_fd, n, rc = -1;
    ssize_t written;
    size_t offset = 0;

    if (!worker_path || !ready_path || !marker_path ||
        worker_size < sizeof("/tmp/airbotz-timeout-worker.XXXXXX") ||
        ready_size < sizeof("/tmp/airbotz-worker-ready.XXXXXX") ||
        marker_size < sizeof("/tmp/airbotz-worker-marker.XXXXXX"))
        return -1;
    (void)snprintf(worker_path, worker_size,
                   "/tmp/airbotz-timeout-worker.XXXXXX");
    (void)snprintf(ready_path, ready_size,
                   "/tmp/airbotz-worker-ready.XXXXXX");
    (void)snprintf(marker_path, marker_size,
                   "/tmp/airbotz-worker-marker.XXXXXX");
    fd = mkstemp(worker_path);
    if (fd < 0)
        return -1;
    ready_fd = mkstemp(ready_path);
    if (ready_fd < 0)
        goto done;
    marker_fd = mkstemp(marker_path);
    if (marker_fd < 0) {
        close(ready_fd);
        goto done;
    }
    close(ready_fd);
    close(marker_fd);
    (void)unlink(ready_path);
    (void)unlink(marker_path);

    n = snprintf(script, sizeof(script),
        "#!/bin/sh\\n(sleep 1; echo alive > %s) &\\necho ready > %s\\nwait\\n",
        marker_path, ready_path);
    if (n < 0 || (size_t)n >= sizeof(script))
        goto done;
    while (offset < (size_t)n) {
        written = write(fd, script + offset, (size_t)n - offset);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            goto done;
        offset += (size_t)written;
    }
    if (fchmod(fd, 0700) == 0)
        rc = 0;
done:
    close(fd);
    if (rc != 0) {
        (void)unlink(worker_path);
        (void)unlink(ready_path);
        (void)unlink(marker_path);
    }
    return rc;
}

static int
test_audit_worker_lifecycle(const char *self_path)
{
    char response[65536];
    char abnormal_path[PATH_MAX];
    char timeout_worker_path[PATH_MAX], ready_path[PATH_MAX];
    char marker_path[PATH_MAX];
    struct timespec pause = { 0, 10000000L };
    int i, rc;

    /* A missing executable must fail cleanly and leave the slot reusable. */
    core_set_worker_executable_path("/nonexistent/airbotz-audit-worker");
    if (core_test_audit_worker_start() != 0)
        return -1;
    core_test_audit_worker_launch();
    if (core_test_audit_worker_status(response, sizeof(response)) == 0 ||
        strncmp(response, "ERROR could not launch", 22) != 0)
        return -1;
    core_set_worker_executable_path(self_path);

    /* A worker that starts but exits non-zero must be collected and reported. */
    if (create_abnormal_worker(abnormal_path, sizeof(abnormal_path)) != 0)
        return -1;
    core_set_worker_executable_path(abnormal_path);
    if (core_test_audit_worker_start() != 0)
        goto abnormal_failed;
    core_test_audit_worker_launch();
    rc = wait_for_worker_result(response, sizeof(response),
                                "ERROR audit worker exited abnormally");
    (void)unlink(abnormal_path);
    core_set_worker_executable_path(self_path);
    if (rc != 0)
        return -1;

    /*
     * Keep a descendant alive beyond the deadline. The marker must never be
     * created, proving timeout kills the worker's entire process group.
     */
    if (create_timeout_worker(timeout_worker_path,
            sizeof(timeout_worker_path), ready_path, sizeof(ready_path),
            marker_path, sizeof(marker_path)) != 0)
        return -1;
    core_set_worker_executable_path(timeout_worker_path);
    if (core_test_audit_worker_start() != 0)
        goto timeout_failed;
    core_test_audit_worker_set_timeout(0);
    core_test_audit_worker_launch();
    for (i = 0; i < 100 && access(ready_path, F_OK) != 0; i++)
        (void)nanosleep(&pause, NULL);
    if (access(ready_path, F_OK) != 0) {
        rc = -1;
    } else {
        rc = wait_for_worker_result(response, sizeof(response),
                                    "ERROR audit worker exceeded");
    }
    core_test_audit_worker_set_timeout(15);
    core_set_worker_executable_path(self_path);
    (void)unlink(timeout_worker_path);
    (void)unlink(ready_path);
    if (rc != 0)
        goto timeout_marker_cleanup;
    {
        struct timespec descendant_grace = { 1, 200000000L };
        (void)nanosleep(&descendant_grace, NULL);
    }
    if (access(marker_path, F_OK) == 0)
        goto timeout_marker_cleanup;
    (void)unlink(marker_path);
    goto timeout_test_complete;

timeout_failed:
    core_test_audit_worker_set_timeout(15);
    core_set_worker_executable_path(self_path);
    (void)unlink(timeout_worker_path);
    (void)unlink(ready_path);
    (void)unlink(marker_path);
    return -1;

timeout_marker_cleanup:
    (void)unlink(marker_path);
    return -1;

timeout_test_complete:
    /* The same process must still launch and complete a normal exec worker. */
    if (core_test_audit_worker_start() != 0)
        return -1;
    core_test_audit_worker_launch();
    if (core_test_audit_worker_start() != 1)
        return -1;
    rc = core_test_audit_worker_status(response, sizeof(response));
    if (rc != 0 || strncmp(response, "RUNNING", 7) != 0)
        return -1;
    rc = wait_for_worker_result(response, sizeof(response),
                                "OK audit selection completed");
    if (rc != 0)
        return -1;

    if (core_test_audit_worker_start() != 0)
        return -1;
    core_test_audit_worker_launch();
    if (core_test_audit_worker_cancel(response, sizeof(response)) != 0 ||
        strncmp(response, "OK audit cancelled", 18) != 0)
        return -1;
    if (core_test_audit_worker_status(response, sizeof(response)) == 0 ||
        strncmp(response, "ERROR audit cancelled", 21) != 0)
        return -1;

    return 0;

abnormal_failed:
    (void)unlink(abnormal_path);
    core_set_worker_executable_path(self_path);
    return -1;
}


static int
test_core_scan_detection_to_fifo(void)
{
    char directory[] = "/tmp/airbotz-core-notify.XXXXXX";
    char fifo_path[512] = { 0 }, record[512];
    int reader = -1, rc = -1;
    ssize_t length;

    if (!mkdtemp(directory) || chmod(directory, 0700) != 0)
        return -1;
    if (snprintf(fifo_path, sizeof(fifo_path),
            "%s/airbotz-notify.fifo", directory) < 0 ||
        strlen(fifo_path) >= sizeof(fifo_path) ||
        mkfifo(fifo_path, 0600) != 0)
        goto done;
    reader = open(fifo_path, O_RDONLY | O_NONBLOCK);
    if (reader < 0)
        goto done;
    if (core_test_notify_scan_event(fifo_path, getuid()) != 0)
        goto done;
    length = read(reader, record, sizeof(record) - 1);
    if (length <= 0)
        goto done;
    record[length] = '\0';
    if (strcmp(record,
        "SCAN_ALERT|syn_scan_compatible|medium|198.51.100.10|192.0.2.20|2223|tcp|test0\n") != 0)
        goto done;
    rc = 0;

done:
    if (reader >= 0)
        close(reader);
    if (fifo_path[0])
        (void)unlink(fifo_path);
    (void)rmdir(directory);
    return rc;
}

static int
parse_test_worker_fd(const char *text, int *fd)
{
    char *end = NULL;
    long value;

    if (!text || !text[0] || !fd)
        return -1;
    errno = 0;
    value = strtol(text, &end, 10);
    if (errno != 0 || !end || *end != '\0' || value < 3 || value > INT_MAX)
        return -1;
    *fd = (int)value;
    return 0;
}

int
main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "--audit-worker") == 0) {
        int request_fd, report_fd;
        if (parse_test_worker_fd(argv[2], &request_fd) != 0 ||
            parse_test_worker_fd(argv[3], &report_fd) != 0 ||
            request_fd == report_fd)
            return 2;
        return core_audit_worker_run(request_fd, report_fd);
    }
    core_set_worker_executable_path(argv[0]);
    if (argc == 3 && strcmp(argv[1], "--notify-live") == 0) {
        if (core_test_notify_scan_event(argv[2], getuid()) != 0) {
            fprintf(stderr, "FAIL: synthetic packet did not reach notification FIFO\n");
            return 1;
        }
        puts("PASS: synthetic TCP SYN scan traversed packet parser, detector and notification publisher");
        return 0;
    }
    if (argc != 1) {
        fprintf(stderr, "usage: %s [--notify-live FIFO_PATH]\n", argv[0]);
        return 2;
    }
    if (test_core_scan_detection_to_fifo() != 0) {
        fprintf(stderr, "FAIL: core scan detection to FIFO integration\n");
        return 1;
    }
    puts("PASS: synthetic TCP SYN scan traversed packet parser, detector and notification FIFO");
    if (test_failed_init_restores_signal_handlers() != 0) {
        fprintf(stderr, "FAIL: failed core_init restores prior SIGINT/SIGTERM handlers\n");
        return 1;
    }
    puts("PASS: failed core_init restores prior SIGINT/SIGTERM dispositions");

    if (test_audit_worker_lifecycle(argv[0]) != 0) {
        fprintf(stderr, "FAIL: audit worker spawn failure, abnormal exit, timeout, restart, completion and cancel\n");
        return 1;
    }
    puts("PASS: audit worker spawn failure, abnormal exit, timeout, restart, completion and cancel");
    return 0;
}
