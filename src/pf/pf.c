#include "pf.h"
#include "pf_rules.h"
#include "logger.h"
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <stdint.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

static char temp_table[64];
static char perm_table[64];
static const char *pfctl_path = "/sbin/pfctl";
#define PFCTL_TIMEOUT_SECONDS 15
#ifdef AIRBOTZ_PF_TESTING
static int pf_test_read_error;
static unsigned pf_test_timeout_seconds;
#endif

static unsigned
pfctl_timeout_seconds(void)
{
#ifdef AIRBOTZ_PF_TESTING
    if (pf_test_timeout_seconds)
        return pf_test_timeout_seconds;
#endif
    return PFCTL_TIMEOUT_SECONDS;
}

static int
deadline_remaining_ms(const struct timespec *deadline)
{
    struct timespec now;
    int64_t seconds;
    int64_t nanoseconds;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return 0;
    seconds = (int64_t)deadline->tv_sec - (int64_t)now.tv_sec;
    nanoseconds = (int64_t)deadline->tv_nsec - (int64_t)now.tv_nsec;
    if (nanoseconds < 0) {
        seconds--;
        nanoseconds += 1000000000LL;
    }
    if (seconds < 0 || (seconds == 0 && nanoseconds <= 0))
        return 0;
    if (seconds > 2147483)
        return 2147483647;
    return (int)(seconds * 1000 + (nanoseconds + 999999LL) / 1000000LL);
}

static int
make_pfctl_deadline(struct timespec *deadline)
{
    if (clock_gettime(CLOCK_MONOTONIC, deadline) != 0)
        return -1;
    deadline->tv_sec += (time_t)pfctl_timeout_seconds();
    return 0;
}

static void
kill_and_reap_pfctl(pid_t pid)
{
    int status;
    pid_t result;

    (void)kill(pid, SIGKILL);
    do {
        result = waitpid(pid, &status, 0);
    } while (result < 0 && errno == EINTR);
}

#ifdef AIRBOTZ_PF_TESTING
void pf_test_set_command_path(const char *path) {
    pfctl_path = path ? path : "/sbin/pfctl";
}

void pf_test_set_read_error(int enabled) {
    pf_test_read_error = enabled != 0;
}

void pf_test_set_timeout_seconds(unsigned seconds) {
    pf_test_timeout_seconds = seconds;
}
#endif

int pf_valid_address(const char *ip) {
    unsigned char buf[sizeof(struct in6_addr)];
    return ip && (inet_pton(AF_INET, ip, buf) == 1 ||
                  inet_pton(AF_INET6, ip, buf) == 1);
}

static int valid_table(const char *s) {
    size_t i, n;
    if (!s || !(n = strlen(s)) || n >= sizeof(temp_table)) return 0;
    for (i = 0; i < n; i++) {
        if (!((s[i] >= 'a' && s[i] <= 'z') ||
              (s[i] >= 'A' && s[i] <= 'Z') ||
              (s[i] >= '0' && s[i] <= '9') || s[i] == '_')) return 0;
    }
    return 1;
}

static void
log_pfctl_failure(char *const argv[], const char *detail)
{
    char command[256];
    size_t used = 0, i;

    command[0] = '\0';
    for (i = 1; argv[i] && used < sizeof(command); i++) {
        int n = snprintf(command + used, sizeof(command) - used,
                         "%s%s", used ? " " : "", argv[i]);
        if (n < 0 || (size_t)n >= sizeof(command) - used)
            break;
        used += (size_t)n;
    }
    logger_log("ERROR", "pfctl %s failed (%s)",
               command[0] ? command : "command", detail);
}

static int
wait_pfctl_until(pid_t pid, int *status, char *const argv[],
                 const struct timespec *deadline)
{
    pid_t result;

    for (;;) {
        result = waitpid(pid, status, WNOHANG);
        if (result == pid)
            break;
        if (result < 0 && errno != EINTR) {
            int saved_errno = errno;
            char detail[128];
            snprintf(detail, sizeof(detail), "waitpid: %s",
                     strerror(saved_errno));
            log_pfctl_failure(argv, detail);
            return -1;
        }
        if (deadline_remaining_ms(deadline) <= 0) {
            kill_and_reap_pfctl(pid);
            log_pfctl_failure(argv, "timed out; child killed and reaped");
            return -1;
        }
        {
            struct timespec pause = {0, 10000000L};
            while (nanosleep(&pause, &pause) != 0 && errno == EINTR)
                ;
        }
    }

    if (WIFEXITED(*status)) {
        if (WEXITSTATUS(*status) == 0)
            return 0;
        {
            char detail[64];
            snprintf(detail, sizeof(detail), "exit status %d",
                     WEXITSTATUS(*status));
            log_pfctl_failure(argv, detail);
        }
    } else if (WIFSIGNALED(*status)) {
        char detail[64];
        snprintf(detail, sizeof(detail), "terminated by signal %d",
                 WTERMSIG(*status));
        log_pfctl_failure(argv, detail);
    } else {
        log_pfctl_failure(argv, "unexpected child state");
    }
    return -1;
}

static int
run_pfctl(char *const argv[])
{
    pid_t pid;
    int status;
    struct timespec deadline;

    if (make_pfctl_deadline(&deadline) != 0) {
        log_pfctl_failure(argv, "cannot read monotonic clock");
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        int saved_errno = errno;
        char detail[128];
        snprintf(detail, sizeof(detail), "fork: %s", strerror(saved_errno));
        log_pfctl_failure(argv, detail);
        return -1;
    }
    if (pid == 0) {
        execv(pfctl_path, argv);
        _exit(127);
    }
    return wait_pfctl_until(pid, &status, argv, &deadline);
}

static int
run_pfctl_capture(char *const argv[], char **output,
                  size_t *output_length)
{
    int pipefd[2], read_error = 0, oversized = 0;
    size_t used = 0;
    char *buffer;
    pid_t pid;
    int status;
    char chunk[4096];
    struct timespec deadline;

    if (!output || !output_length) return -1;
    *output = NULL;
    *output_length = 0;
    if (make_pfctl_deadline(&deadline) != 0) {
        log_pfctl_failure(argv, "cannot read monotonic clock");
        return -1;
    }
    buffer = malloc(PF_SNAPSHOT_MAX_BYTES + 1);
    if (!buffer) {
        log_pfctl_failure(argv, "cannot allocate output buffer");
        return -1;
    }
    if (pipe(pipefd) != 0) {
        int saved_errno = errno;
        char detail[128];
        snprintf(detail, sizeof(detail), "pipe: %s", strerror(saved_errno));
        log_pfctl_failure(argv, detail);
        free(buffer);
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        int saved_errno = errno;
        char detail[128];
        snprintf(detail, sizeof(detail), "fork: %s", strerror(saved_errno));
        log_pfctl_failure(argv, detail);
        close(pipefd[0]);
        close(pipefd[1]);
        free(buffer);
        return -1;
    }
    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(126);
        close(pipefd[1]);
        execv(pfctl_path, argv);
        _exit(127);
    }

    close(pipefd[1]);
#ifdef AIRBOTZ_PF_TESTING
    if (pf_test_read_error) {
        read_error = 1;
    } else
#endif
    for (;;) {
        struct pollfd pfd;
        int remaining = deadline_remaining_ms(&deadline);
        int ready;
        ssize_t n;

        if (remaining <= 0) {
            close(pipefd[0]);
            kill_and_reap_pfctl(pid);
            log_pfctl_failure(argv, "timed out; child killed and reaped");
            free(buffer);
            return -1;
        }
        pfd.fd = pipefd[0];
        pfd.events = POLLIN | POLLHUP;
        pfd.revents = 0;
        ready = poll(&pfd, 1, remaining > 100 ? 100 : remaining);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0) {
            read_error = 1;
            break;
        }
        if (ready == 0)
            continue;
        n = read(pipefd[0], chunk, sizeof(chunk));
        if (n > 0) {
            if ((size_t)n > PF_SNAPSHOT_MAX_BYTES - used) {
                oversized = 1;
            } else if (!oversized) {
                memcpy(buffer + used, chunk, (size_t)n);
                used += (size_t)n;
            }
            continue;
        }
        if (n == 0)
            break;
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            continue;
        read_error = 1;
        break;
    }
    close(pipefd[0]);
    if (read_error) {
        kill_and_reap_pfctl(pid);
        log_pfctl_failure(argv, "failed while reading command output; child killed and reaped");
        free(buffer);
        return -1;
    }
    if (wait_pfctl_until(pid, &status, argv, &deadline) != 0) {
        free(buffer);
        return -1;
    }
    if (oversized) {
        log_pfctl_failure(argv, "command output exceeded 256 KiB limit");
        free(buffer);
        return -1;
    }
    buffer[used] = '\0';
    *output = buffer;
    *output_length = used;
    return 0;
}

int pf_parse_table_output(const char *output, size_t length,
                          char entries[][PF_IP_LEN], size_t capacity,
                          size_t *count) {
    size_t pos = 0, used = 0;

    if (!count || (length && !output) || (capacity && !entries) ||
        capacity > PF_SNAPSHOT_MAX_ENTRIES)
        return -1;
    *count = 0;
    if (length == 0) return 0;
    if (output[length - 1] != '\n') return -1;

    while (pos < length) {
        size_t start = pos, n, i;
        char address[PF_IP_LEN];

        while (pos < length && output[pos] != '\n') {
            if (output[pos] == '\0') return -1;
            pos++;
        }
        if (pos == length) return -1;
        n = pos - start;
        pos++;
        /* FreeBSD pfctl indents table entries; trim surrounding horizontal
         * whitespace but keep the address itself strictly validated. */
        while (n && (output[start] == ' ' || output[start] == '\t')) {
            start++;
            n--;
        }
        while (n && (output[start + n - 1] == ' ' ||
                     output[start + n - 1] == '\t' ||
                     output[start + n - 1] == '\r'))
            n--;
        if (n == 0 || n >= sizeof(address) || used >= capacity)
            return -1;
        memcpy(address, output + start, n);
        address[n] = '\0';
        if (!pf_valid_address(address)) return -1;
        for (i = 0; i < used; i++)
            if (strcmp(entries[i], address) == 0) return -1;
        memcpy(entries[used], address, n + 1);
        used++;
    }
    *count = used;
    return 0;
}

static int table_snapshot(const char *table, char entries[][PF_IP_LEN],
                          size_t capacity, size_t *count) {
    char *const args[] = {(char *)pfctl_path, "-t", (char *)table,
                          "-T", "show", NULL};
    char *output = NULL;
    size_t length = 0;
    int rc;

    if (!valid_table(table) || !count ||
        (capacity && !entries) || capacity > PF_SNAPSHOT_MAX_ENTRIES)
        return -1;
    *count = 0;
    if (run_pfctl_capture(args, &output, &length) != 0)
        return -1;
    rc = pf_parse_table_output(output, length, entries, capacity, count);
    free(output);
    return rc;
}

int pf_init(const char *temporary, const char *permanent) {
    if (!valid_table(temporary) || !valid_table(permanent) ||
        strcmp(temporary, permanent) == 0)
        return -1;

    snprintf(temp_table, sizeof(temp_table), "%s", temporary);
    snprintf(perm_table, sizeof(perm_table), "%s", permanent);
    return 0;
}

int pf_status(void) {
    char *const args[] = {(char *)pfctl_path, "-s", "info", NULL};
    return run_pfctl(args);
}

int pf_parse_status_output(const char *output, size_t length,
                           int *enabled) {
    size_t pos = 0;
    int found = 0, value = 0;

    if (!output || !enabled || length == 0)
        return -1;
    while (pos < length) {
        size_t start = pos, n;
        while (pos < length && output[pos] != '\n') {
            if (output[pos] == '\0')
                return -1;
            pos++;
        }
        n = pos - start;
        if (pos < length)
            pos++;
        if (n && output[start + n - 1] == '\r')
            n--;
        if (n >= sizeof("Status: Enabled") - 1 &&
            memcmp(output + start, "Status: Enabled",
                   sizeof("Status: Enabled") - 1) == 0 &&
            (n == sizeof("Status: Enabled") - 1 ||
             output[start + sizeof("Status: Enabled") - 1] == ' ' ||
             output[start + sizeof("Status: Enabled") - 1] == '\t')) {
            if (found) return -1;
            found = 1;
            value = 1;
        } else if (n >= sizeof("Status: Disabled") - 1 &&
                   memcmp(output + start, "Status: Disabled",
                          sizeof("Status: Disabled") - 1) == 0 &&
                   (n == sizeof("Status: Disabled") - 1 ||
                    output[start + sizeof("Status: Disabled") - 1] == ' ' ||
                    output[start + sizeof("Status: Disabled") - 1] == '\t')) {
            if (found) return -1;
            found = 1;
            value = 0;
        }
    }
    if (!found)
        return -1;
    *enabled = value;
    return 0;
}

int pf_get_status(int *enabled) {
    char *const args[] = {(char *)pfctl_path, "-s", "info", NULL};
    char *output = NULL;
    size_t length = 0;
    int rc;

    if (!enabled)
        return -1;
    if (run_pfctl_capture(args, &output, &length) != 0)
        return -1;
    rc = pf_parse_status_output(output, length, enabled);
    free(output);
    return rc;
}


static int table_operation(const char *table, const char *operation,
                           const char *ip) {
    char *const args[] = {(char *)pfctl_path, "-t", (char *)table, "-T",
                          (char *)operation, (char *)ip, NULL};
    if (!table[0] || !pf_valid_address(ip)) return -1;
    return run_pfctl(args);
}

int pf_temp_add(const char *ip) {
    return table_operation(temp_table, "add", ip);
}

int pf_temp_delete(const char *ip) {
    return table_operation(temp_table, "delete", ip);
}

int pf_perm_add(const char *ip) {
    return table_operation(perm_table, "add", ip);
}

int pf_perm_delete(const char *ip) {
    return table_operation(perm_table, "delete", ip);
}

int pf_temp_snapshot(char entries[][PF_IP_LEN], size_t capacity,
                     size_t *count) {
    return table_snapshot(temp_table, entries, capacity, count);
}

int pf_perm_snapshot(char entries[][PF_IP_LEN], size_t capacity,
                     size_t *count) {
    return table_snapshot(perm_table, entries, capacity, count);
}

int pf_rules_snapshot(struct pf_rules_report *report) {
    char *const args[] = {(char *)pfctl_path, "-vvsr", NULL};
    char *output = NULL;
    size_t length = 0;
    int rc;

    if (!report)
        return -1;
    memset(report, 0, sizeof(*report));
    if (run_pfctl_capture(args, &output, &length) != 0)
        return -1;
    rc = pf_rules_parse_verbose(output, length, report);
    free(output);
    return rc;
}

void pf_shutdown(void) {
    temp_table[0] = '\0';
    perm_table[0] = '\0';
}
