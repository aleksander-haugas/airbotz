#include "ip_reputation_history.h"
#include "ip_reputation.h"
#include "abuseipdb_parse.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static struct storage_ip_reputation_observation history[
    STORAGE_IP_REPUTATION_HISTORY_MAX];
static size_t history_count;
static int history_ready;

static int
valid_public_address(const char *ip)
{
    unsigned char bytes[16];
    if (!ip || !*ip)
        return 0;
    if (inet_pton(AF_INET, ip, bytes) == 1) {
        unsigned a = bytes[0], b = bytes[1];
        if (a == 0 || a == 10 || a == 127 || a >= 224 ||
            (a == 100 && b >= 64 && b <= 127) ||
            (a == 169 && b == 254) ||
            (a == 172 && b >= 16 && b <= 31) ||
            (a == 192 && b == 168))
            return 0;
        return 1;
    }
    if (inet_pton(AF_INET6, ip, bytes) == 1) {
        static const unsigned char zero[16] = {0};
        if (memcmp(bytes, zero, 16) == 0 ||
            (bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 0 &&
             bytes[3] == 0 && bytes[4] == 0 && bytes[5] == 0 &&
             bytes[6] == 0 && bytes[7] == 0 && bytes[8] == 0 &&
             bytes[9] == 0 && bytes[10] == 0 && bytes[11] == 0 &&
             bytes[12] == 0 && bytes[13] == 0 && bytes[14] == 0 &&
             bytes[15] == 1) ||
            (bytes[0] & 0xfe) == 0xfc ||
            (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80) ||
            bytes[0] == 0xff)
            return 0;
        return 1;
    }
    return 0;
}

static int
status_valid(const char *status, int has_abuse_metrics)
{
    return status &&
        (strcmp(status, "LISTED") == 0 ||
         strcmp(status, "NOT_LISTED") == 0 ||
         strcmp(status, "ERROR") == 0 ||
         strcmp(status, "UNAVAILABLE") == 0 ||
         strcmp(status, "UNSUPPORTED") == 0 ||
         (has_abuse_metrics && strcmp(status, "ASSESSED") == 0));
}

static int
history_record_internal(const char *ip, const char *source_id,
                        const char *status, time_t checked_at,
                        const struct abuseipdb_report *abuse_report)
{
    const struct ip_rep_source *source;
    struct storage_ip_reputation_observation *entry;
    time_t fresh_until;
    size_t i;
    int rc;

    if (!history_ready || !valid_public_address(ip) || !source_id ||
        !status_valid(status, abuse_report != NULL) || checked_at <= 0)
        return -1;
    source = ip_rep_source_find(source_id);
    if (!source || !source->enabled ||
        strlen(ip) >= STORAGE_IP_LEN ||
        strlen(source_id) >= STORAGE_IP_REPUTATION_SOURCE_ID_LEN)
        return -1;
    if (abuse_report &&
        (strcmp(source_id, "abuseipdb") != 0 ||
         abuse_report->confidence_score > 100 ||
         !memchr(abuse_report->last_reported_at, '\0',
             sizeof(abuse_report->last_reported_at))))
        return -1;

    /* Repeated status polling must not create duplicate history entries. */
    for (i = history_count; i > 0; i--) {
        entry = &history[i - 1U];
        if (strcmp(entry->ip, ip) == 0 &&
            strcmp(entry->source_id, source_id) == 0) {
            if (entry->checked_at == checked_at &&
                strcmp(entry->status, status) == 0 &&
                ((!abuse_report && !entry->abuse_metrics_present) ||
                 (abuse_report && entry->abuse_metrics_present &&
                  entry->abuse_confidence_score == abuse_report->confidence_score &&
                  entry->abuse_total_reports == abuse_report->total_reports &&
                  strcmp(entry->abuse_last_reported_at,
                      abuse_report->last_reported_at) == 0)))
                return 0;
            break;
        }
    }

    fresh_until = checked_at;
    if (strcmp(status, "LISTED") == 0 ||
        strcmp(status, "NOT_LISTED") == 0 ||
        strcmp(status, "ASSESSED") == 0) {
        if (checked_at <=
            (time_t)(INT64_MAX - source->refresh_interval_seconds))
            fresh_until = checked_at + (time_t)source->refresh_interval_seconds;
        else
            fresh_until = 0;
    } else if (strcmp(status, "ERROR") == 0 ||
               strcmp(status, "UNAVAILABLE") == 0) {
        /* Retry transient provider failures after a bounded backoff. */
        fresh_until = checked_at <= (time_t)(INT64_MAX - 300) ?
            checked_at + 300 : 0;
    }

    if (history_count == STORAGE_IP_REPUTATION_HISTORY_MAX) {
        memmove(history, history + 1,
            (history_count - 1U) * sizeof(history[0]));
        history_count--;
    }
    entry = &history[history_count];
    memset(entry, 0, sizeof(*entry));
    snprintf(entry->ip, sizeof(entry->ip), "%s", ip);
    snprintf(entry->source_id, sizeof(entry->source_id), "%s", source_id);
    snprintf(entry->status, sizeof(entry->status), "%s", status);
    entry->checked_at = checked_at;
    entry->fresh_until = fresh_until;
    if (abuse_report) {
        entry->abuse_metrics_present = 1;
        entry->abuse_confidence_score = abuse_report->confidence_score;
        entry->abuse_total_reports = abuse_report->total_reports;
        snprintf(entry->abuse_last_reported_at,
            sizeof(entry->abuse_last_reported_at), "%s",
            abuse_report->last_reported_at);
    }
    history_count++;
    rc = storage_save_ip_reputation_history(history, history_count);
    if (rc != 0) {
        history_count--;
        memset(&history[history_count], 0, sizeof(history[0]));
        return rc;
    }
    return 0;
}

int
ip_rep_history_init(void)
{
    if (history_ready)
        return -1;
    history_count = 0;
    if (storage_load_ip_reputation_history(history,
            STORAGE_IP_REPUTATION_HISTORY_MAX, &history_count) != 0)
        return -1;
    history_ready = 1;
    return 0;
}

int
ip_rep_history_record(const char *ip, const char *source_id,
                      const char *status, time_t checked_at)
{
    return history_record_internal(ip, source_id, status, checked_at, NULL);
}

int
ip_rep_history_record_abuseipdb(const char *ip, unsigned confidence_score,
                                unsigned total_reports,
                                const char *last_reported_at,
                                time_t checked_at)
{
    struct abuseipdb_report report;
    if (!last_reported_at ||
        strlen(last_reported_at) >= sizeof(report.last_reported_at))
        return -1;
    memset(&report, 0, sizeof(report));
    report.confidence_score = confidence_score;
    report.total_reports = total_reports;
    snprintf(report.last_reported_at, sizeof(report.last_reported_at),
        "%s", last_reported_at);
    report.last_reported_at_present = strcmp(last_reported_at, "-") != 0;
    return history_record_internal(ip, "abuseipdb", "ASSESSED",
        checked_at, &report);
}

int
ip_rep_history_latest(const char *ip, const char *source_id,
                      struct storage_ip_reputation_observation *out)
{
    size_t i;
    if (!history_ready || !ip || !source_id || !out)
        return -1;
    for (i = history_count; i > 0; i--) {
        if (strcmp(history[i - 1U].ip, ip) == 0 &&
            strcmp(history[i - 1U].source_id, source_id) == 0) {
            *out = history[i - 1U];
            return 0;
        }
    }
    return 1;
}

int
ip_rep_history_due(const char *source_id, time_t now, const char *after_ip,
                   char (*ips)[STORAGE_IP_LEN], size_t capacity,
                   size_t *count, char *next_cursor, size_t cursor_size,
                   int *has_more)
{
    const struct ip_rep_source *source;
    size_t used = 0;
    char cursor[STORAGE_IP_LEN];

    if (!history_ready || !source_id || !ips || !count || capacity == 0 ||
        !next_cursor || cursor_size < STORAGE_IP_LEN || !has_more || now <= 0 ||
        (after_ip && strlen(after_ip) >= sizeof(cursor)))
        return -1;
    source = ip_rep_source_find(source_id);
    if (!source || !source->enabled)
        return -1;

    cursor[0] = '\0';
    if (after_ip)
        snprintf(cursor, sizeof(cursor), "%s", after_ip);
    *has_more = 0;
    *count = 0;
    next_cursor[0] = '\0';

    /*
     * Select due addresses in lexical order. The cursor makes each bounded
     * page independent of insertion order, so large histories cannot starve
     * later addresses when the worker queue is smaller than the history.
     */
    while (used < capacity) {
        const struct storage_ip_reputation_observation *best = NULL;
        size_t i;
        for (i = 0; i < history_count; i++) {
            const struct storage_ip_reputation_observation *candidate =
                &history[i];
            size_t j;
            int newer = 0;
            if (strcmp(candidate->source_id, source_id) != 0 ||
                strcmp(candidate->ip, cursor) <= 0 ||
                candidate->fresh_until > now ||
                strcmp(candidate->status, "UNSUPPORTED") == 0)
                continue;
            for (j = i + 1U; j < history_count; j++) {
                if (strcmp(history[j].ip, candidate->ip) == 0 &&
                    strcmp(history[j].source_id, source_id) == 0) {
                    newer = 1;
                    break;
                }
            }
            if (newer)
                continue;
            if (!best || strcmp(candidate->ip, best->ip) < 0)
                best = candidate;
        }
        if (!best)
            break;
        snprintf(ips[used], STORAGE_IP_LEN, "%s", best->ip);
        snprintf(cursor, sizeof(cursor), "%s", best->ip);
        used++;
    }

    /* Tell the caller whether another page exists after this one. */
    {
        size_t i;
        for (i = 0; i < history_count; i++) {
            const struct storage_ip_reputation_observation *candidate =
                &history[i];
            size_t j;
            int newer = 0;
            if (strcmp(candidate->source_id, source_id) != 0 ||
                strcmp(candidate->ip, cursor) <= 0 ||
                candidate->fresh_until > now ||
                strcmp(candidate->status, "UNSUPPORTED") == 0)
                continue;
            for (j = i + 1U; j < history_count; j++) {
                if (strcmp(history[j].ip, candidate->ip) == 0 &&
                    strcmp(history[j].source_id, source_id) == 0) {
                    newer = 1;
                    break;
                }
            }
            if (!newer) {
                *has_more = 1;
                break;
            }
        }
    }
    *count = used;
    if (used > 0)
        snprintf(next_cursor, cursor_size, "%s", cursor);
    return 0;
}

void
ip_rep_history_shutdown(void)
{
    memset(history, 0, sizeof(history));
    history_count = 0;
    history_ready = 0;
}
