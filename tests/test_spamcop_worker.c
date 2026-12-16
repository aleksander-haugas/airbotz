#define _POSIX_C_SOURCE 200809L
#include "spamcop_worker.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\n", message); \
        return 1; \
    } \
} while (0)

int
main(void)
{
    struct spamcop_job_result result;

    CHECK(spamcop_worker_init() == 0, "start SpamCop worker");
    CHECK(spamcop_worker_request("192.168.1.1") == -1,
        "reject private target before queueing");
    CHECK(spamcop_worker_status("8.8.8.8", &result) == 1 &&
        result.state == SPAMCOP_JOB_NOT_FOUND && result.completed_at == 0,
        "unknown address has explicit not-found state");
    spamcop_worker_shutdown();
    puts("PASS: SpamCop asynchronous worker lifecycle and input validation");
    return 0;
}
