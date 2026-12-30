#include "cleanup_deadline.h"

#include <stdio.h>
#include <stdlib.h>

static int
check(const char *name, const struct timespec *deadline,
      const struct timespec *now, int expected_rc, int expected_ms)
{
    int timeout_ms = -1;
    int rc = airbotz_cleanup_deadline_remaining_ms(deadline, now, &timeout_ms);

    if (rc != expected_rc ||
        (expected_rc == 1 && timeout_ms != expected_ms)) {
        fprintf(stderr, "FAIL %s: rc=%d timeout_ms=%d expected rc=%d ms=%d\n",
                name, rc, timeout_ms, expected_rc, expected_ms);
        return -1;
    }
    return 0;
}

int
main(void)
{
    const struct timespec deadline = { 100, 500000000L };
    const struct timespec start = { 95, 500000000L };
    const struct timespec partial_progress = { 99, 900000000L };
    const struct timespec final_fraction = { 100, 499500000L };
    const struct timespec expired = { 100, 500000000L };
    const struct timespec after = { 101, 0 };
    const struct timespec invalid = { 100, 1000000000L };

    if (check("initial five-second budget", &deadline, &start, 1, 5000) != 0 ||
        check("partial output does not reset absolute budget", &deadline,
              &partial_progress, 1, 600) != 0 ||
        check("sub-millisecond remainder rounds up", &deadline,
              &final_fraction, 1, 1) != 0 ||
        check("deadline boundary expires", &deadline, &expired, 0, -1) != 0 ||
        check("past deadline expires", &deadline, &after, 0, -1) != 0 ||
        check("invalid nanoseconds rejected", &deadline, &invalid, -1, -1) != 0 ||
        airbotz_cleanup_deadline_remaining_ms(NULL, &start, &(int){0}) != -1) {
        return EXIT_FAILURE;
    }

    puts("PASS: cleanup absolute deadline and partial-progress budget");
    return EXIT_SUCCESS;
}
