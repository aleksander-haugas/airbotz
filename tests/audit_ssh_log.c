#include "ssh_parser.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>

#define AUDIT_RECORD_MAX 4096U
#define UNKNOWN_SHAPE_MAX 32U
#define EVENT_TYPE_COUNT ((unsigned int)SSH_EVENT_PERSOURCE_PENALTY_ACTIVATED + 1U)

struct unknown_shape_count {
    uint64_t fingerprint;
    uint64_t records;
};

struct audit_counts {
    uint64_t completed_records;
    uint64_t parsed_records;
    uint64_t ignored_records;
    uint64_t classified_records;
    uint64_t unknown_records;
    uint64_t malformed_records;
    uint64_t oversized_records;
    uint64_t blank_records;
    uint64_t bytes_read;
    uint64_t trailing_partial_bytes;
    int changed_during_scan;
    uint64_t repetition_summaries;
    uint64_t represented_additional_events;
    uint64_t event_records[EVENT_TYPE_COUNT];
    uint64_t event_weighted[EVENT_TYPE_COUNT];
    uint64_t unknown_process[4];
    uint64_t unknown_severity[3];
    struct unknown_shape_count unknown_shapes[UNKNOWN_SHAPE_MAX];
    unsigned int unknown_shape_count;
    uint64_t unknown_shape_overflow_records;
};

static const char *const event_names[EVENT_TYPE_COUNT] = {
    "unknown",
    "failed_password",
    "failed_none",
    "failed_publickey",
    "failed_keyboard_interactive",
    "failed_gssapi",
    "failed_hostbased",
    "accepted_password",
    "accepted_publickey",
    "accepted_keyboard_interactive",
    "accepted_hostbased",
    "accepted_gssapi",
    "partial_auth",
    "postponed_auth",
    "invalid_user",
    "pam_auth_failure",
    "received_disconnect",
    "server_disconnect",
    "connection_closed",
    "session_opened",
    "session_closed",
    "pam_check_pass",
    "pam_failure_summary",
    "pam_max_retries",
    "pam_account_denied",
    "pam_session_error",
    "reverse_dns_warning",
    "identification_missing",
    "sshd_error",
    "sshd_fatal",
    "transport_error",
    "bad_protocol_version",
    "bad_packet_length",
    "corrupted_mac",
    "server_listening",
    "syslogin_logout_error",
    "maxstartups_throttling",
    "maxstartups_drop",
    "maxstartups_recovered",
    "persource_penalty_drop",
    "persource_penalty_summary",
    "persource_penalty_deferred",
    "persource_penalty_activated"
};

static void
increment(uint64_t *value)
{
    if (*value != UINT64_MAX)
        ++*value;
}

static void
add_saturated(uint64_t *value, uint64_t amount)
{
    if (UINT64_MAX - *value < amount)
        *value = UINT64_MAX;
    else
        *value += amount;
}

static uint64_t
shape_hash_byte(uint64_t hash, unsigned char byte)
{
    hash ^= (uint64_t)byte;
    return hash * UINT64_C(1099511628211);
}

/* Hash token classes, coarse run-length buckets and punctuation only. */
static uint64_t
unknown_shape_fingerprint(const char *message)
{
    const unsigned char *p = (const unsigned char *)message;
    uint64_t hash = UINT64_C(14695981039346656037);

    while (*p) {
        unsigned char kind;
        size_t run = 0;
        unsigned char bucket;

        if (isalpha(*p))
            kind = 'A';
        else if (isdigit(*p))
            kind = 'D';
        else if (isspace(*p))
            kind = 'S';
        else
            kind = 'P';

        if (kind == 'P') {
            hash = shape_hash_byte(hash, kind);
            hash = shape_hash_byte(hash, *p++);
            continue;
        }
        if (kind == 'S') {
            while (*p && isspace(*p)) {
                ++p;
                ++run;
            }
            hash = shape_hash_byte(hash, kind);
            continue;
        }
        while (*p && ((kind == 'A' && isalpha(*p)) ||
                      (kind == 'D' && isdigit(*p)))) {
            ++p;
            ++run;
        }
        bucket = run == 1U ? 1U :
                 run <= 4U ? 2U :
                 run <= 8U ? 3U : 4U;
        hash = shape_hash_byte(hash, kind);
        hash = shape_hash_byte(hash, bucket);
    }
    return hash;
}

static void
record_unknown_shape(struct audit_counts *counts, const char *message)
{
    uint64_t fingerprint = unknown_shape_fingerprint(message);
    unsigned int i;

    printf("unknown_shape_overflow_records=%llu\\n",
           (unsigned long long)counts->unknown_shape_overflow_records);
    for (i = 0; i < counts->unknown_shape_count; ++i) {
        if (counts->unknown_shapes[i].fingerprint == fingerprint) {
            increment(&counts->unknown_shapes[i].records);
            return;
        }
    }
    if (counts->unknown_shape_count < UNKNOWN_SHAPE_MAX) {
        struct unknown_shape_count *entry =
            &counts->unknown_shapes[counts->unknown_shape_count++];
        entry->fingerprint = fingerprint;
        entry->records = 1;
    } else {
        increment(&counts->unknown_shape_overflow_records);
    }
}

static void
process_record(const unsigned char *record, size_t length,
               struct audit_counts *counts)
{
    struct ssh_event event;
    unsigned int type;
    uint64_t represented;

    increment(&counts->completed_records);
    {
        int result = ssh_parse_record_n(record, length, &event);
        if (result > 0) {
            increment(&counts->ignored_records);
            return;
        }
        if (result < 0) {
            increment(&counts->malformed_records);
            return;
        }
    }

    increment(&counts->parsed_records);
    type = (unsigned int)event.type;
    if (type >= EVENT_TYPE_COUNT)
        type = SSH_EVENT_UNKNOWN;
    increment(&counts->event_records[type]);

    represented = event.is_repetition_summary ?
        (uint64_t)event.repetition_count : 1U;
    add_saturated(&counts->event_weighted[type], represented);
    if (event.is_repetition_summary) {
        increment(&counts->repetition_summaries);
        add_saturated(&counts->represented_additional_events,
                      event.repetition_count);
    }

    if (event.type == SSH_EVENT_UNKNOWN) {
        increment(&counts->unknown_records);
        if ((unsigned int)event.process_kind < 4U)
            increment(&counts->unknown_process[(unsigned int)event.process_kind]);
        if ((unsigned int)event.severity < 3U)
            increment(&counts->unknown_severity[(unsigned int)event.severity]);
        record_unknown_shape(counts, event.message);
    } else {
        increment(&counts->classified_records);
    }
}

static int
scan_file(const char *path, struct audit_counts *counts)
{
    unsigned char record[AUDIT_RECORD_MAX];
    size_t record_length = 0;
    int dropping_record = 0;
    uint64_t dropping_bytes = 0;
    int fd;
    struct stat st;
    unsigned char input[8192];
    ssize_t n;

    fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        fprintf(stderr, "Cannot open input file (errno=%d)\n", errno);
        return -1;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        fprintf(stderr, "Input must be an opened regular file\n");
        close(fd);
        return -1;
    }

    for (;;) {
        size_t i;

        n = read(fd, input, sizeof(input));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            fprintf(stderr, "Read failed (errno=%d)\n", errno);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        add_saturated(&counts->bytes_read, (uint64_t)n);

        for (i = 0; i < (size_t)n; ++i) {
            unsigned char ch = input[i];

            if (ch == '\n') {
                if (dropping_record) {
                    increment(&counts->completed_records);
                    increment(&counts->oversized_records);
                } else if (record_length != 0) {
                    process_record(record, record_length, counts);
                } else {
                    increment(&counts->blank_records);
                }
                record_length = 0;
                dropping_record = 0;
                dropping_bytes = 0;
                continue;
            }

            if (dropping_record) {
                increment(&dropping_bytes);
                continue;
            }
            if (record_length == sizeof(record)) {
                dropping_record = 1;
                dropping_bytes = (uint64_t)AUDIT_RECORD_MAX + 1U;
                record_length = 0;
                continue;
            }
            record[record_length++] = ch;
        }
    }

    if (record_length != 0 || dropping_record) {
        counts->trailing_partial_bytes = dropping_record ?
            dropping_bytes : (uint64_t)record_length;
    }

    {
        struct stat after;
        if (fstat(fd, &after) != 0) {
            fprintf(stderr, "Final file metadata check failed (errno=%d)\n", errno);
            close(fd);
            return -1;
        }
        counts->changed_during_scan =
            st.st_size != after.st_size ||
            st.st_mtim.tv_sec != after.st_mtim.tv_sec ||
            st.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
            st.st_ctim.tv_sec != after.st_ctim.tv_sec ||
            st.st_ctim.tv_nsec != after.st_ctim.tv_nsec;
    }

    if (close(fd) != 0) {
        fprintf(stderr, "Close failed (errno=%d)\n", errno);
        return -1;
    }
    return 0;
}

static void
print_report(const struct audit_counts *counts)
{
    unsigned int i;

    printf("mode=offline_read_only\n");
    printf("raw_records_or_fields_emitted=no\n");
    printf("bytes_read=%llu\n", (unsigned long long)counts->bytes_read);
    printf("completed_records=%llu\n",
           (unsigned long long)counts->completed_records);
    printf("parsed_records=%llu\n",
           (unsigned long long)counts->parsed_records);
    printf("ignored_records=%llu\n",
           (unsigned long long)counts->ignored_records);
    printf("classified_records=%llu\n",
           (unsigned long long)counts->classified_records);
    printf("unknown_records=%llu\n",
           (unsigned long long)counts->unknown_records);
    printf("malformed_records=%llu\n",
           (unsigned long long)counts->malformed_records);
    printf("oversized_records=%llu\n",
           (unsigned long long)counts->oversized_records);
    printf("blank_lines=%llu\n",
           (unsigned long long)counts->blank_records);
    printf("trailing_partial_bytes=%llu\n",
           (unsigned long long)counts->trailing_partial_bytes);
    printf("file_changed_during_scan=%s\n",
           counts->changed_during_scan ? "yes" : "no");
    printf("repetition_summary_records=%llu\n",
           (unsigned long long)counts->repetition_summaries);
    printf("represented_additional_events=%llu\n",
           (unsigned long long)counts->represented_additional_events);

    for (i = 0; i < EVENT_TYPE_COUNT; ++i) {
        if (counts->event_records[i] == 0)
            continue;
        printf("event.%s.records=%llu weighted_events=%llu\n",
               event_names[i],
               (unsigned long long)counts->event_records[i],
               (unsigned long long)counts->event_weighted[i]);
    }

    for (i = 0; i < counts->unknown_shape_count; ++i) {
        printf("unknown.shape.%016llx.records=%llu\n",
               (unsigned long long)counts->unknown_shapes[i].fingerprint,
               (unsigned long long)counts->unknown_shapes[i].records);
    }

    {
        static const char *const process_names[] = {
            "unknown", "sshd", "sshd_session", "sshd_auth"
        };
        static const char *const severity_names[] = {
            "unknown", "error", "fatal"
        };
        for (i = 0; i < 4U; ++i) {
            if (counts->unknown_process[i] != 0)
                printf("unknown.process.%s.records=%llu\n", process_names[i],
                       (unsigned long long)counts->unknown_process[i]);
        }
        for (i = 0; i < 3U; ++i) {
            if (counts->unknown_severity[i] != 0)
                printf("unknown.severity.%s.records=%llu\n", severity_names[i],
                       (unsigned long long)counts->unknown_severity[i]);
        }
    }

    printf("note=unknown shape fingerprints use token classes, coarse length buckets and punctuation only; message text and identity fields are never emitted\n");
    printf("note=offline snapshot totals; not live reader rotation, availability, or timestamp counters\n");
    printf("note=trailing partial data is reported separately and is not included in completed_records\n");
}

int
main(int argc, char **argv)
{
    struct audit_counts counts;

    memset(&counts, 0, sizeof(counts));
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <regular-log-file>\n", argv[0]);
        return 2;
    }
    if (scan_file(argv[1], &counts) != 0)
        return 1;
    print_report(&counts);
    return 0;
}
