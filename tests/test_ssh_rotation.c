#include "ssh.h"
#include "logger.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

struct observed_events {
    int failed_password;
    int total;
    char last_address[SSH_EVENT_IP_MAX];
};

static void
capture_event(const struct ssh_event *event, void *context)
{
    struct observed_events *observed = context;

    observed->total++;
    if (event->type == SSH_EVENT_FAILED_PASSWORD) {
        observed->failed_password++;
        if (event->has_address)
            snprintf(observed->last_address, sizeof(observed->last_address),
                     "%s", event->address);
    }
}

static void write_file(const char *path, const char *text, int append)
{
    int flags = O_WRONLY | O_CREAT | (append ? O_APPEND : O_TRUNC);
    int fd = open(path, flags, 0600);
    size_t len = strlen(text);
    ssize_t written = 0;

    assert(fd >= 0);
    while ((size_t)written < len) {
        ssize_t n = write(fd, text + written, len - (size_t)written);
        assert(n > 0);
        written += n;
    }
    assert(close(fd) == 0);
}


int main(void)
{
    char dir[] = "/tmp/airbotz-ssh-test.XXXXXX";
    char log_path[512], rotated_path[512], missing_path[512], output_path[512];
    char symlink_path[512], directory_path[512];
    const char *event1 =
        "Dec 10 06:55:46 testhost sshd[1001]: Failed password for root from 192.0.2.1 port 22 ssh2\n";
    const char *event2 =
        "Dec 10 06:55:47 testhost sshd[1002]: Failed password for root from 192.0.2.2 port 22 ssh2";
    const char *event3 =
        "Dec 10 06:55:48 testhost sshd[1003]: Failed password for root from 192.0.2.3 port 22 ssh2\n";
    const char *long_event =
        "Dec 10 06:55:49 testhost sshd[1004]: Failed password for deliberately-very-long-test-account-name-"
        "to-force-a-large-file-offset from 192.0.2.4 port 22 ssh2\n";
    const char *short_event =
        "Dec 10 06:55:50 testhost sshd[1005]: Failed password for x from 192.0.2.5 port 22 ssh2\n";
    const char *regrown_event =
        "Dec 10 06:55:51 testhost sshd[1006]: Failed password for rewritten-"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        " from 192.0.2.6 port 22 ssh2\n";
    const char *event4 =
        "Dec 10 06:55:52 testhost sshd[1007]: Failed password for root from 192.0.2.7 port 22 ssh2\n";
    int fd;
    struct observed_events observed = {0, 0, ""};
    struct ssh_reader_stats stats;

    assert(mkdtemp(dir) != NULL);
    assert(snprintf(log_path, sizeof(log_path), "%s/auth.log", dir) > 0);
    assert(snprintf(rotated_path, sizeof(rotated_path), "%s/auth.log.0", dir) > 0);
    assert(snprintf(missing_path, sizeof(missing_path), "%s/auth.log.gone", dir) > 0);
    assert(snprintf(output_path, sizeof(output_path), "%s/airbotz.log", dir) > 0);
    assert(snprintf(symlink_path, sizeof(symlink_path), "%s/auth-link.log", dir) > 0);
    assert(snprintf(directory_path, sizeof(directory_path), "%s/auth-dir", dir) > 0);

    /* Source files must be owned by this UID and not writable by
     * group/other; the normal 0640 auth.log mode remains acceptable. */
    fd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    assert(fchmod(fd, 0660) == 0);
    assert(close(fd) == 0);
    assert(ssh_init(log_path, capture_event, &observed) == -1);
    assert(chmod(log_path, 0640) == 0);
    assert(ssh_init(log_path, capture_event, &observed) == 0);
    ssh_shutdown();
    assert(unlink(log_path) == 0);

    /* Initial SSH source open rejects symlinks and non-regular objects. */
    assert(symlink(log_path, symlink_path) == 0);
    assert(ssh_init(symlink_path, capture_event, &observed) == -1);
    assert(unlink(symlink_path) == 0);
    assert(mkdir(directory_path, 0700) == 0);
    assert(ssh_init(directory_path, capture_event, &observed) == -1);
    assert(rmdir(directory_path) == 0);

    fd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    assert(close(fd) == 0);
    write_file(log_path, event1, 1); /* Existing records must not be replayed. */

    assert(logger_init(output_path) == 0);
    assert(ssh_init(log_path, capture_event, &observed) == 0);
    assert(observed.failed_password == 0);
    ssh_get_stats(&stats);
    assert(stats.source_available == 1 && stats.records_seen == 0);

    /* A deterministic read failure is counted and the reader recovers next poll. */
    ssh_test_inject_read_error();
    ssh_process();
    ssh_get_stats(&stats);
    assert(stats.read_errors == 1 && stats.source_available == 1);

    write_file(log_path, event1, 1);
    ssh_process();
    assert(observed.failed_password == 1);
    ssh_get_stats(&stats);
    assert(stats.records_seen == 1 && stats.records_parsed == 1);
    assert(stats.events_classified == 1 && stats.events_unknown == 0);
    ssh_process();
    assert(observed.failed_password == 1);

    /* Drain pending records from the renamed file before following its replacement. */
    write_file(log_path, event2, 1);
    assert(rename(log_path, rotated_path) == 0);
    write_file(log_path, event4, 0);
    ssh_process();
    assert(observed.failed_password == 3);

    /* A temporarily missing pathname must recover when a new file appears. */
    assert(rename(log_path, missing_path) == 0);
    ssh_process();
    ssh_get_stats(&stats);
    assert(stats.source_available == 0 && stats.missing_transitions == 1);
    write_file(log_path, event3, 0);
    ssh_process();
    ssh_get_stats(&stats);
    assert(stats.source_available == 1 && stats.recovery_transitions == 1);
    assert(stats.rotations == 2);
    assert(observed.failed_password == 4);

    /*
     * copytruncate: append and consume a long record first, then truncate
     * the same inode to a shorter record so size < previous read offset.
     */
    write_file(log_path, long_event, 1);
    ssh_process();
    assert(observed.failed_password == 5);
    write_file(log_path, short_event, 0);
    ssh_process();
    assert(observed.failed_password == 6);
    ssh_process();
    assert(observed.failed_password == 6);

    /* Truncate and regrow beyond the old offset between polls. */
    write_file(log_path, long_event, 1);
    ssh_process();
    assert(observed.failed_password == 7);
    assert(strlen(regrown_event) > strlen(short_event) + strlen(long_event));
    write_file(log_path, regrown_event, 0);
    ssh_process();
    assert(observed.failed_password == 8);
    assert(strcmp(observed.last_address, "192.0.2.6") == 0);

    /* A partial record is held until its newline arrives. */
    write_file(log_path,
        "Dec 10 06:55:53 testhost sshd[1008]: Failed password for partial from 192.0.2.8 port 22 ssh2",
        1);
    ssh_process();
    assert(observed.failed_password == 8);
    write_file(log_path, "\n", 1);
    ssh_process();
    assert(observed.failed_password == 9);
    assert(strcmp(observed.last_address, "192.0.2.8") == 0);

    /*
     * Exercise the exact reader boundary: 4096 bytes reach the parser
     * (which rejects this deliberately oversized message field), while
     * 4097 bytes are discarded by the reader. The following valid record
     * must remain synchronized and be dispatched.
     */
    {
        char boundary[4098];
        const char *prefix = "Dec 10 06:55:54 testhost sshd[1009]: ";
        const char *next =
            "\nDec 10 06:55:55 testhost sshd[1010]: Failed password for boundary from 192.0.2.10 port 22 ssh2\n";
        size_t prefix_len = strlen(prefix);

        memset(boundary, 'X', sizeof(boundary) - 1);
        memcpy(boundary, prefix, prefix_len);
        boundary[4096] = '\0';
        write_file(log_path, boundary, 1);
        write_file(log_path, "\n", 1);
        ssh_process();
        ssh_get_stats(&stats);
        assert(stats.records_malformed == 1);
        assert(stats.records_oversized == 0);

        boundary[4096] = 'X';
        boundary[4097] = '\0';
        write_file(log_path, boundary, 1);
        write_file(log_path, next, 1);
        ssh_process();
        assert(observed.failed_password == 10);
        assert(strcmp(observed.last_address, "192.0.2.10") == 0);
        ssh_get_stats(&stats);
        assert(stats.records_malformed == 1);
        assert(stats.records_oversized == 1);
    }

    /* Oversized records are discarded through newline; the next record survives. */
    {
        char oversized[5001];
        const char *prefix =
            "Dec 10 06:55:54 testhost sshd[1009]: ";
        const char *next =
            "\nDec 10 06:55:55 testhost sshd[1010]: Failed password for next from 192.0.2.9 port 22 ssh2\n";
        size_t prefix_len = strlen(prefix);
        size_t next_len = strlen(next);
        memset(oversized, 'X', sizeof(oversized) - 1);
        oversized[sizeof(oversized) - 1] = '\0';
        memcpy(oversized, prefix, prefix_len);
        /*
         * Keep the complete next record, including its terminating newline,
         * inside the bytes written below (sizeof(oversized) - 1).
         */
        memcpy(oversized + sizeof(oversized) - 1 - next_len,
               next, next_len);
        write_file(log_path, oversized, 1);
        ssh_process();
        assert(observed.failed_password == 11);
        assert(strcmp(observed.last_address, "192.0.2.9") == 0);
        ssh_get_stats(&stats);
        assert(stats.records_oversized == 2);
    }

    /* Appends after the previous poll reached EOF must be visible immediately. */
    write_file(log_path,
        "Dec 10 06:55:56 testhost sshd[1011]: Synthetic unclassified diagnostic\n", 1);
    ssh_process();
    ssh_get_stats(&stats);
    assert(stats.records_seen == 15);
    assert(stats.records_parsed == 12);
    assert(stats.events_unknown == 1);

    /* Valid non-SSH records are accounted as ignored, not malformed. */
    write_file(log_path,
        "Dec 10 06:55:57 testhost sudo[1012]: user : COMMAND=/bin/true\n", 1);
    ssh_process();
    ssh_get_stats(&stats);
    assert(stats.records_seen == 16);
    assert(stats.records_ignored == 1);
    assert(stats.records_parsed == 12);

    write_file(log_path, "not-a-syslog-record\n", 1);
    ssh_process();
    ssh_get_stats(&stats);
    /* One malformed 4096-byte parser-boundary record plus this bad record. */
    assert(stats.records_malformed == 2);

    /*
     * Independent fixture ledger: the initial pre-existing line is skipped
     * at ssh_init(), while the subsequent stream contains exactly 17
     * completed records: 12 SSH records parsed (11 classified, 1 unknown),
     * one valid non-SSH record ignored, two malformed and two oversized.
     */
    assert(stats.records_seen == 17);
    assert(stats.records_parsed == 12);
    assert(stats.records_ignored == 1);
    assert(stats.events_classified == 11);
    assert(stats.events_unknown == 1);
    assert(stats.records_malformed == 2);
    assert(stats.records_oversized == 2);
    assert(observed.total == 12);
    assert(observed.failed_password == 11);

    /*
     * Reconcile the reader's cumulative record counters. Every completed
     * record must be exactly one of parsed, ignored, malformed or oversized;
     * every parsed record must be either classified or unknown.
     */
    assert(stats.records_seen ==
           stats.records_parsed + stats.records_ignored +
           stats.records_malformed + stats.records_oversized);
    assert(stats.records_parsed ==
           stats.events_classified + stats.events_unknown);
    /* Exact transition/error totals for this deterministic fixture. */
    assert(stats.read_errors == 1);
    assert(stats.rotations == 2);
    assert(stats.missing_transitions == 1);
    assert(stats.recovery_transitions == 1);
    assert(stats.source_available == 1);
    assert(stats.last_read_time != 0);
    assert(stats.last_record_time != 0);
    assert(stats.last_record_time >= stats.last_read_time);

    ssh_shutdown();
    logger_close();

    assert(unlink(log_path) == 0);
    assert(unlink(rotated_path) == 0);
    assert(unlink(missing_path) == 0);
    assert(unlink(output_path) == 0);
    assert(rmdir(dir) == 0);
    puts("PASS: SSH parser dispatch, initial offset, append, rename drain, missing-path recovery and copytruncate/regrowth");
    return 0;
}
