#include "abuseipdb_parse.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\\n", message); \
        return 1; \
    } \
} while (0)

int
main(void)
{
    struct abuseipdb_report report;
    static const char clean[] =
        "{\"data\":{\"ipAddress\":\"8.8.8.8\","
        "\"abuseConfidenceScore\":0,\"totalReports\":0,"
        "\"lastReportedAt\":null}}";
    static const char reported[] =
        "{\"data\":{\"abuseConfidenceScore\":87,"
        "\"totalReports\":123,\"lastReportedAt\":"
        "\"2026-12-14T12:34:56Z\",\"hostnames\":[\"x\"]}}";
    static const char duplicate[] =
        "{\"data\":{\"abuseConfidenceScore\":0,"
        "\"abuseConfidenceScore\":99,\"totalReports\":0,"
        "\"lastReportedAt\":null}}";
    static const char bad_score[] =
        "{\"data\":{\"abuseConfidenceScore\":101,"
        "\"totalReports\":0,\"lastReportedAt\":null}}";
    static const char bad_date[] =
        "{\"data\":{\"abuseConfidenceScore\":1,"
        "\"totalReports\":1,\"lastReportedAt\":\"yesterday\"}}";
    static const char truncated[] =
        "{\"data\":{\"abuseConfidenceScore\":1";

    CHECK(abuseipdb_parse_report(clean, strlen(clean), &report) == 0,
        "parse clean response");
    CHECK(report.confidence_score == 0 && report.total_reports == 0 &&
          !report.last_reported_at_present &&
          strcmp(report.last_reported_at, "-") == 0,
        "preserve zero values and null last report");
    CHECK(abuseipdb_parse_report(reported, strlen(reported), &report) == 0,
        "parse reported response with nested unrelated fields");
    CHECK(report.confidence_score == 87 && report.total_reports == 123 &&
          report.last_reported_at_present &&
          strcmp(report.last_reported_at, "2026-12-14T12:34:56Z") == 0,
        "extract report metrics and timestamp");
    CHECK(abuseipdb_parse_report(duplicate, strlen(duplicate), &report) == -1,
        "reject duplicate score key");
    CHECK(abuseipdb_parse_report(bad_score, strlen(bad_score), &report) == -1,
        "reject score outside provider range");
    CHECK(abuseipdb_parse_report(bad_date, strlen(bad_date), &report) == -1,
        "reject malformed last report timestamp");
    CHECK(abuseipdb_parse_report(truncated, strlen(truncated), &report) == -1,
        "reject truncated JSON");
    puts("PASS: AbuseIPDB response JSON parsing and field validation");
    return 0;
}
