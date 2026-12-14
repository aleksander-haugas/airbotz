#define _POSIX_C_SOURCE 200809L
#include "spamhaus_dqs_worker.h"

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
    struct spamhaus_dqs_job_result result;
    struct timespec pause = { 0, 10000000L };
    unsigned attempt;
    int status;

    snprintf(missing_path, sizeof(missing_path),
        "/tmp/airbotz-missing-provider-secrets-%ld", (long)getpid());
    CHECK(spamhaus_dqs_worker_init(missing_path) == 0,
        "start asynchronous Spamhaus worker");
    CHECK(spamhaus_dqs_worker_request("192.168.1.1") == -1,
        "reject private target before queueing");
    CHECK(spamhaus_dqs_worker_request("8.8.8.8") == 0,
        "queue public target");
    status = 1;
    for (attempt = 0; attempt < 100; attempt++) {
        if (spamhaus_dqs_worker_status("8.8.8.8", &result) == 0 &&
            result.state != SPAMHAUS_JOB_PENDING) {
            status = 0;
            break;
        }
        (void)nanosleep(&pause, NULL);
    }
    CHECK(status == 0, "worker completes missing-credential job");
    CHECK(result.state == SPAMHAUS_JOB_NO_CREDENTIALS,
        "missing credential is reported distinctly");
    CHECK(spamhaus_dqs_worker_status("1.1.1.1", &result) == 1 &&
        result.state == SPAMHAUS_JOB_NOT_FOUND,
        "unknown address has explicit not-found state");
    spamhaus_dqs_worker_shutdown();
    puts("PASS: asynchronous Spamhaus DQS queue and missing-credential state");
    return 0;
}
