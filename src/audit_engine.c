#include "audit_engine.h"

#include <sys/utsname.h>
#include <time.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>

static int
check_platform(struct audit_check_result *result)
{
    struct utsname info;

    if (!result)
        return -1;
    if (uname(&info) != 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "platform_identification_failed");
        snprintf(result->source, sizeof(result->source), "uname");
        return -1;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "operating_system_and_architecture_identified");
    snprintf(result->evidence, sizeof(result->evidence),
             "system=%s;release=%s;machine=%s",
             info.sysname, info.release, info.machine);
    snprintf(result->expected, sizeof(result->expected),
             "platform_metadata_available");
    snprintf(result->recommendation, sizeof(result->recommendation), "none");
    snprintf(result->source, sizeof(result->source), "uname");
    snprintf(result->platform, sizeof(result->platform),
             "%s %s %s", info.sysname, info.release, info.machine);
    return 0;
}

static const struct audit_check_descriptor checks[] = {
    {
        "SYS-PLATFORM-001",
        "system",
        "Platform identification",
        AUDIT_PRIVILEGE_NONE,
        check_platform
    }
};

size_t
audit_engine_check_count(void)
{
    return sizeof(checks) / sizeof(checks[0]);
}

const struct audit_check_descriptor *
audit_engine_check_at(size_t index)
{
    if (index >= audit_engine_check_count())
        return NULL;
    return &checks[index];
}

int
audit_engine_selection_matches(size_t index, const char *category,
                               const char *check_id)
{
    const struct audit_check_descriptor *check = audit_engine_check_at(index);

    if (!check)
        return 0;
    if (category && strcmp(category, check->category) != 0)
        return 0;
    if (check_id && strcmp(check_id, check->check_id) != 0)
        return 0;
    return 1;
}

int
audit_engine_run_check(size_t index, struct audit_check_result *result)
{
    const struct audit_check_descriptor *check;
    struct timespec start, end;

    if (!result || !(check = audit_engine_check_at(index))) {
        errno = EINVAL;
        return -1;
    }
    memset(result, 0, sizeof(*result));
    result->schema_version = AUDIT_SCHEMA_VERSION;
    snprintf(result->check_id, sizeof(result->check_id), "%s", check->check_id);
    snprintf(result->category, sizeof(result->category), "%s", check->category);
    snprintf(result->title, sizeof(result->title), "%s", check->title);
    result->privilege = check->privilege;
    result->severity = AUDIT_SEVERITY_INFO;
    {
        time_t now = time(NULL);
        struct tm utc;
        if (now != (time_t)-1 && gmtime_r(&now, &utc) != NULL)
            (void)strftime(result->timestamp, sizeof(result->timestamp),
                           "%Y-%m-%dT%H:%M:%SZ", &utc);
    }
    if (check->privilege == AUDIT_PRIVILEGE_ROOT && geteuid() != 0) {
        result->status = AUDIT_STATUS_SKIP;
        snprintf(result->summary, sizeof(result->summary),
                 "check_skipped_required_privilege_unavailable");
        snprintf(result->evidence, sizeof(result->evidence),
                 "required_privilege=root;effective_privilege=user");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "run_audit_with_root_privileges");
        snprintf(result->source, sizeof(result->source), "privilege_guard");
        return 0;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
        memset(&start, 0, sizeof(start));
    if (check->run(result) != 0 && result->status != AUDIT_STATUS_ERROR)
        result->status = AUDIT_STATUS_ERROR;
    if (clock_gettime(CLOCK_MONOTONIC, &end) == 0 &&
        (start.tv_sec != 0 || start.tv_nsec != 0)) {
        long long ms = (long long)(end.tv_sec - start.tv_sec) * 1000LL +
            (end.tv_nsec - start.tv_nsec) / 1000000LL;
        if (ms < 0) ms = 0;
        if (ms > 2147483647LL) ms = 2147483647LL;
        result->duration_ms = (long)ms;
    }
    return result->status == AUDIT_STATUS_ERROR ? -1 : 0;
}

const char *
audit_status_name(enum audit_status status)
{
    switch (status) {
    case AUDIT_STATUS_PASS: return "PASS";
    case AUDIT_STATUS_WARN: return "WARN";
    case AUDIT_STATUS_FAIL: return "FAIL";
    case AUDIT_STATUS_INFO: return "INFO";
    case AUDIT_STATUS_SKIP: return "SKIP";
    case AUDIT_STATUS_ERROR: return "ERROR";
    }
    return "ERROR";
}

const char *
audit_severity_name(enum audit_severity severity)
{
    switch (severity) {
    case AUDIT_SEVERITY_CRITICAL: return "CRITICAL";
    case AUDIT_SEVERITY_HIGH: return "HIGH";
    case AUDIT_SEVERITY_MEDIUM: return "MEDIUM";
    case AUDIT_SEVERITY_LOW: return "LOW";
    case AUDIT_SEVERITY_INFO: return "INFO";
    }
    return "INFO";
}

const char *
audit_privilege_name(enum audit_privilege privilege)
{
    switch (privilege) {
    case AUDIT_PRIVILEGE_NONE: return "none";
    case AUDIT_PRIVILEGE_USER: return "user";
    case AUDIT_PRIVILEGE_ROOT: return "root";
    }
    return "unknown";
}
