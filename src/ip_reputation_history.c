#include "ip_reputation_history.h"
#include "ip_reputation.h"
#include "abuseipdb_parse.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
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
         (has_abuse_metrics && strcmp(status, "ASSESSED") == 0) ||
         strcmp(status, "DISCOVERED") == 0);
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
    if (strcmp(source_id, "local_discovery") == 0) {
        if (strcmp(status, "DISCOVERED") != 0 || abuse_report != NULL)
            return -1;
    } else if (!source || !source->enabled ||
               strcmp(status, "DISCOVERED") == 0) {
        return -1;
    }
    if (strlen(ip) >= STORAGE_IP_LEN ||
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
    if (strcmp(status, "DISCOVERED") == 0) {
        fresh_until = checked_at;
    } else if (strcmp(status, "LISTED") == 0 ||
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
    entry->last_seen = checked_at;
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
ip_rep_history_record_discovered(const char *ip, time_t discovered_at)
{
    struct storage_ip_reputation_observation existing;
    int rc = ip_rep_history_latest(ip, "local_discovery", &existing);

    /* Discovery is a membership snapshot: preserve first_seen and advance
     * last_seen without appending one event per polling interval. */
    if (rc == 0 && strcmp(existing.status, "DISCOVERED") == 0) {
        size_t i;
        struct storage_ip_reputation_observation previous;
        for (i = history_count; i > 0; i--) {
            if (strcmp(history[i - 1U].ip, ip) == 0 &&
                strcmp(history[i - 1U].source_id, "local_discovery") == 0) {
                if (discovered_at <= history[i - 1U].last_seen)
                    return 0;
                previous = history[i - 1U];
                history[i - 1U].last_seen = discovered_at;
                rc = storage_save_ip_reputation_history(history, history_count);
                if (rc != 0)
                    history[i - 1U] = previous;
                return rc;
            }
        }
        return -1;
    }
    if (rc < 0)
        return -1;
    return history_record_internal(ip, "local_discovery", "DISCOVERED",
        discovered_at, NULL);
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

struct history_sort_entry {
    const char *ip;
    const char *source_id;
    size_t index;
};

static struct history_sort_entry history_sort[
    STORAGE_IP_REPUTATION_HISTORY_MAX];

static int
history_sort_compare(const void *left, const void *right)
{
    const struct history_sort_entry *a = left;
    const struct history_sort_entry *b = right;
    int order = strcmp(a->ip, b->ip);
    if (order != 0)
        return order;
    order = strcmp(a->source_id, b->source_id);
    if (order != 0)
        return order;
    if (a->index > b->index)
        return -1;
    if (a->index < b->index)
        return 1;
    return 0;
}

int
ip_rep_history_due(const char *source_id, time_t now, const char *after_ip,
                   char (*ips)[STORAGE_IP_LEN], size_t capacity,
                   size_t *count, char *next_cursor, size_t cursor_size,
                   int *has_more)
{
    const struct ip_rep_source *source;
    char cursor_copy[STORAGE_IP_LEN] = "";
    size_t used = 0, i;

    if (!history_ready || !source_id || !ips || !count || capacity == 0 ||
        !next_cursor || cursor_size < STORAGE_IP_LEN || !has_more || now <= 0 ||
        (after_ip && strlen(after_ip) >= STORAGE_IP_LEN))
        return -1;
    if (after_ip)
        snprintf(cursor_copy, sizeof(cursor_copy), "%s", after_ip);
    source = ip_rep_source_find(source_id);
    if (!source || !source->enabled)
        return -1;

    *has_more = 0;
    *count = 0;
    next_cursor[0] = '\0';

    /*
     * Build a deterministic IP/source index. For every known IP, the first
     * matching source entry is its latest observation because index sorts
     * newest-first. IPs known through another provider are eligible too:
     * a new provider must be able to assess the existing address inventory.
     */
    for (i = 0; i < history_count; i++) {
        history_sort[i].ip = history[i].ip;
        history_sort[i].source_id = history[i].source_id;
        history_sort[i].index = i;
    }
    qsort(history_sort, history_count, sizeof(history_sort[0]),
        history_sort_compare);

    i = 0;
    while (i < history_count) {
        size_t group_end = i + 1U;
        const struct storage_ip_reputation_observation *latest = NULL;
        int due;
        while (group_end < history_count &&
            strcmp(history_sort[group_end].ip, history_sort[i].ip) == 0)
            group_end++;

        {
            size_t j;
            for (j = i; j < group_end; j++) {
                if (strcmp(history_sort[j].source_id, source_id) == 0) {
                    latest = &history[history_sort[j].index];
                    break;
                }
            }
        }
        due = !latest ||
            (latest->fresh_until <= now &&
             strcmp(latest->status, "UNSUPPORTED") != 0);
        if (due && (!cursor_copy[0] ||
                strcmp(history_sort[i].ip, cursor_copy) > 0)) {
            if (used == capacity) {
                *has_more = 1;
                break;
            }
            snprintf(ips[used], STORAGE_IP_LEN, "%s", history_sort[i].ip);
            snprintf(next_cursor, cursor_size, "%s", history_sort[i].ip);
            used++;
        }
        i = group_end;
    }

    *count = used;
    return 0;
}

void
ip_rep_history_shutdown(void)
{
    memset(history, 0, sizeof(history));
    history_count = 0;
    history_ready = 0;
}
