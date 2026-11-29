#include "ssh.h"
#include "logger.h"
#include "ssh_parser.h"

#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <time.h>
#include <limits.h>

#define SSH_READ_ERROR (-2)

#ifdef AIRBOTZ_SSH_TESTING
static int inject_read_error;
static unsigned long long test_bytes_read;
static unsigned long long test_newlines;

void
ssh_test_inject_read_error(void)
{
    inject_read_error = 1;
}

#endif

#define SSH_PATH_MAX 512
#define SSH_TAIL_SIZE 128
#define SSH_RECORD_MAX 4096

static FILE *logf;
static char log_path[SSH_PATH_MAX];
static unsigned char tail_snapshot[SSH_TAIL_SIZE];
static size_t tail_length;
static off_t tail_offset;
static ssh_event_handler event_handler;
static void *event_context;
static unsigned char record_buffer[SSH_RECORD_MAX];
static size_t record_length;
static int dropping_record;
static struct ssh_reader_stats reader_stats;

#ifdef AIRBOTZ_SSH_TESTING
void
ssh_test_dump_reader_state(const char *label)
{
    off_t stream_position = logf ? ftello(logf) : (off_t)-1;
    off_t descriptor_position = logf ? lseek(fileno(logf), 0, SEEK_CUR) : (off_t)-1;

    fprintf(stderr, "SSH reader state %s: stream=%lld descriptor=%lld eof=%d error=%d bytes=%llu newlines=%llu record_length=%zu dropping=%d\\n",
            label, (long long)stream_position, (long long)descriptor_position,
            logf ? feof(logf) : 0, logf ? ferror(logf) : 0,
            test_bytes_read, test_newlines, record_length, dropping_record);
}
#endif

/*
 * Open only the final regular-file path component. Validate the descriptor
 * actually opened so a symlink or non-regular object cannot be followed.
 */
static FILE *
open_log_file(const char *path, struct stat *opened_stat)
{
    struct stat st;
    int fd;
    FILE *stream;

    fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return NULL;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return NULL;
    }
    stream = fdopen(fd, "r");
    if (!stream) {
        close(fd);
        return NULL;
    }
    if (opened_stat)
        *opened_stat = st;
    return stream;
}

static void
counter_increment(unsigned long long *counter)
{
    if (*counter != ULLONG_MAX)
        ++*counter;
}

static void
dispatch_record(const unsigned char *record, size_t length)
{
    struct ssh_event event;

    counter_increment(&reader_stats.records_seen);
    reader_stats.last_record_time = time(NULL);
    if (ssh_parse_record_n(record, length, &event) != 0) {
        counter_increment(&reader_stats.records_malformed);
        return;
    }
    counter_increment(&reader_stats.records_parsed);
    if (event.type == SSH_EVENT_UNKNOWN)
        counter_increment(&reader_stats.events_unknown);
    else
        counter_increment(&reader_stats.events_classified);
    if (event_handler)
        event_handler(&event, event_context);
}

static void
reset_record_buffer(void)
{
    record_length = 0;
    dropping_record = 0;
}

static void
dispatch_pending_record(void)
{
    if (!dropping_record && record_length != 0)
        dispatch_record(record_buffer, record_length);
    else if (dropping_record) {
        counter_increment(&reader_stats.records_seen);
        counter_increment(&reader_stats.records_oversized);
        reader_stats.last_record_time = time(NULL);
        logger_log("WARN", "SSH log record exceeded parser limit; discarded");
    }
    reset_record_buffer();
}

/*
 * Consume complete newline-delimited records only. A partial final line is
 * retained across polls and is flushed only when the file is rotated or the
 * reader shuts down. Oversized records are discarded through their newline,
 * preventing their suffix from being misinterpreted as a new syslog record.
 */
static int
reader_getc(FILE *stream)
{
#ifdef AIRBOTZ_SSH_TESTING
    if (inject_read_error) {
        inject_read_error = 0;
        return SSH_READ_ERROR;
    }
#endif
    {
        int ch = fgetc(stream);
        if (ch == EOF && ferror(stream))
            return SSH_READ_ERROR;
        return ch;
    }
}

static void
process_available(void)
{
    int ch;

    /*
     * A stdio stream that previously reached EOF may not reliably observe
     * later appends on every libc unless it is repositioned. Synchronize the
     * logical stream position before polling for newly appended bytes.
     */
#ifdef AIRBOTZ_SSH_TESTING
    test_bytes_read = 0;
    test_newlines = 0;
#endif
    clearerr(logf);
    if (fseeko(logf, 0, SEEK_CUR) != 0) {
        counter_increment(&reader_stats.read_errors);
        clearerr(logf);
        logger_log("WARN", "SSH log stream reposition failed");
        return;
    }
    while ((ch = reader_getc(logf)) != EOF && ch != SSH_READ_ERROR) {
#ifdef AIRBOTZ_SSH_TESTING
        ++test_bytes_read;
#endif
        reader_stats.last_read_time = time(NULL);
        if (ch == '\n') {
#ifdef AIRBOTZ_SSH_TESTING
            ++test_newlines;
            fprintf(stderr, "SSH newline: length=%zu dropping=%d seen_before=%llu\\n",
                    record_length, dropping_record, reader_stats.records_seen);
#endif
            if (!dropping_record && record_length != 0) {
                dispatch_record(record_buffer, record_length);
#ifdef AIRBOTZ_SSH_TESTING
                fprintf(stderr, "SSH dispatch complete: seen_after=%llu parsed=%llu\\n",
                        reader_stats.records_seen, reader_stats.records_parsed);
#endif
            } else if (dropping_record) {
                counter_increment(&reader_stats.records_seen);
                counter_increment(&reader_stats.records_oversized);
                reader_stats.last_record_time = time(NULL);
                logger_log("WARN", "SSH log record exceeded parser limit; discarded");
            }
            reset_record_buffer();
            continue;
        }

        if (dropping_record)
            continue;
        if (record_length == sizeof(record_buffer)) {
            dropping_record = 1;
            record_length = 0;
            continue;
        }
        record_buffer[record_length++] = (unsigned char)ch;
    }

    if (ch == SSH_READ_ERROR) {
        counter_increment(&reader_stats.read_errors);
        clearerr(logf);
        logger_log("WARN", "SSH log read error");
    }
}

static void
save_tail_snapshot(void)
{
    off_t position = ftello(logf);
    size_t length;
    ssize_t n;

    tail_length = 0;
    if (position <= 0)
        return;

    length = position < (off_t)sizeof(tail_snapshot) ?
        (size_t)position : sizeof(tail_snapshot);
    tail_offset = position - (off_t)length;
    n = pread(fileno(logf), tail_snapshot, length, tail_offset);
    if (n == (ssize_t)length)
        tail_length = length;
}

static int
tail_snapshot_changed(void)
{
    unsigned char current[SSH_TAIL_SIZE];
    ssize_t n;

    if (tail_length == 0)
        return 0;

    n = pread(fileno(logf), current, tail_length, tail_offset);
    return n != (ssize_t)tail_length ||
        memcmp(current, tail_snapshot, tail_length) != 0;
}

int
ssh_init(const char *path, ssh_event_handler handler, void *context)
{
    FILE *new_log;

    if (!path || strlen(path) >= sizeof(log_path))
        return -1;

    new_log = open_log_file(path, NULL);
    if (!new_log)
        return -1;

    /* Start at EOF so old authentication records are not replayed. */
    if (fseeko(new_log, 0, SEEK_END) != 0) {
        fclose(new_log);
        return -1;
    }

    if (logf)
        fclose(logf);
    logf = new_log;
    event_handler = handler;
    event_context = context;
    memset(&reader_stats, 0, sizeof(reader_stats));
    reader_stats.source_available = 1;
    reset_record_buffer();
    (void)snprintf(log_path, sizeof(log_path), "%s", path);
    tail_length = 0;
    save_tail_snapshot();
    return 0;
}

static void
refresh_log_file(void)
{
    struct stat path_stat, fd_stat;
    FILE *path_file;
    off_t position;

    if (!logf)
        return;

    /*
     * Open the current pathname securely before comparing identities. This
     * avoids following a symlink and avoids the stat-then-open race during
     * rotation. The descriptor remains tied to the object we validated.
     */
    path_file = open_log_file(log_path, &path_stat);
    if (!path_file) {
        if (reader_stats.source_available) {
            reader_stats.source_available = 0;
            counter_increment(&reader_stats.missing_transitions);
            logger_log("WARN", "SSH log source path is unavailable");
        }
        return;
    }
    if (!reader_stats.source_available) {
        reader_stats.source_available = 1;
        counter_increment(&reader_stats.recovery_transitions);
        logger_log("INFO", "SSH log source path recovered");
    }

    if (fstat(fileno(logf), &fd_stat) != 0) {
        fclose(path_file);
        return;
    }

    /* Drain the renamed file before switching, preserving its final records. */
    if (path_stat.st_dev != fd_stat.st_dev ||
        path_stat.st_ino != fd_stat.st_ino) {
        process_available();
        dispatch_pending_record();
        fclose(logf);
        logf = path_file;
        reset_record_buffer();
        tail_length = 0;
        counter_increment(&reader_stats.rotations);
        logger_log("INFO", "SSH log rotated; following new file");
        return;
    }
    fclose(path_file);

    position = ftello(logf);
    if (position < 0)
        return;

    /* Detect ordinary copytruncate, including truncate-and-regrow past offset. */
    if (path_stat.st_size < position || tail_snapshot_changed()) {
        clearerr(logf);
        if (fseeko(logf, 0, SEEK_SET) == 0) {
            reset_record_buffer();
            tail_length = 0;
            logger_log("INFO", "SSH log rewritten or truncated; reading from beginning");
        }
    }
}

void
ssh_process(void)
{
    if (!logf)
        return;

    refresh_log_file();
    process_available();
    save_tail_snapshot();
}

void
ssh_get_stats(struct ssh_reader_stats *stats)
{
    if (stats)
        *stats = reader_stats;
}

void
ssh_shutdown(void)
{
    if (logf) {
        process_available();
        dispatch_pending_record();
        fclose(logf);
    }
    logf = NULL;
    event_handler = NULL;
    event_context = NULL;
    reset_record_buffer();
    log_path[0] = '\0';
    tail_length = 0;
}
