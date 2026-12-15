#define _POSIX_C_SOURCE 200809L
#include "abuseipdb_worker.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\n", message); \
        return 1; \
    } \
} while (0)

int
main(void)
{
    char missing_path[128];
    struct abuseipdb_job_result result;
    struct timespec pause = { 0, 10000000L };
    unsigned attempt;
    int status;

    snprintf(missing_path, sizeof(missing_path),
        "/tmp/airbotz-missing-provider-secrets-%ld", (long)getpid());
    CHECK(abuseipdb_worker_init(missing_path) == 0,
        "start asynchronous worker");
    CHECK(abuseipdb_worker_request("192.168.1.1") == -1,
        "reject private address before queueing");
    CHECK(abuseipdb_worker_request("8.8.8.8") == 0,
        "queue public address");
    status = abuseipdb_worker_request("8.8.8.8");
    CHECK(status == 0 || status == 1,
        "second request is queued or deduplicated safely");

    status = 1;
    for (attempt = 0; attempt < 100; attempt++) {
        if (abuseipdb_worker_status("8.8.8.8", &result) == 0 &&
            result.state != ABUSEIPDB_JOB_PENDING) {
            status = 0;
            break;
        }
        (void)nanosleep(&pause, NULL);
    }
    CHECK(status == 0, "worker completes missing-credential job");
    CHECK(result.state == ABUSEIPDB_JOB_NO_CREDENTIALS,
        "missing credential is reported distinctly");
    CHECK(result.completed_at > 0,
        "completed worker result carries its completion timestamp");
    CHECK(abuseipdb_worker_status("1.1.1.1", &result) == 1 &&
        result.state == ABUSEIPDB_JOB_NOT_FOUND && result.completed_at == 0,
        "unknown address has explicit not-found state");
    abuseipdb_worker_shutdown();
    puts("PASS: asynchronous AbuseIPDB queue, deduplication, address validation and missing-credential state");
    return 0;
}
