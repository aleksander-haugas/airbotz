#ifndef AIRBOTZ_ABUSEIPDB_PARSE_H
#define AIRBOTZ_ABUSEIPDB_PARSE_H

#include <stddef.h>

#define ABUSEIPDB_LAST_REPORTED_MAX 40

struct abuseipdb_report {
    unsigned confidence_score;
    unsigned total_reports;
    char last_reported_at[ABUSEIPDB_LAST_REPORTED_MAX];
    int last_reported_at_present;
};

/* Strictly extracts the stable reputation fields from an AbuseIPDB v2
 * check response. Returns 0 on a valid data object, -1 otherwise. */
int abuseipdb_parse_report(const char *json, size_t length,
                           struct abuseipdb_report *report);

#endif
