#ifndef AIRBOTZ_CLEANUP_DEADLINE_H
#define AIRBOTZ_CLEANUP_DEADLINE_H

#include <limits.h>
#include <stdint.h>
#include <time.h>

/*
 * Return 1 and a rounded-up poll timeout while time remains, 0 when the
 * absolute deadline has expired, or -1 for invalid arguments.
 */
static inline int
airbotz_cleanup_deadline_remaining_ms(const struct timespec *deadline,
                                      const struct timespec *now,
                                      int *timeout_ms)
{
    int64_t seconds, nanoseconds, remaining_ns, remaining_ms;

    if (!deadline || !now || !timeout_ms ||
        deadline->tv_nsec < 0 || deadline->tv_nsec >= 1000000000L ||
        now->tv_nsec < 0 || now->tv_nsec >= 1000000000L)
        return -1;

    seconds = (int64_t)deadline->tv_sec - (int64_t)now->tv_sec;
    nanoseconds = (int64_t)deadline->tv_nsec - (int64_t)now->tv_nsec;
    if (seconds > INT64_MAX / 1000000000LL ||
        seconds < INT64_MIN / 1000000000LL)
        return -1;
    remaining_ns = seconds * 1000000000LL + nanoseconds;
    if (remaining_ns <= 0)
        return 0;

    remaining_ms = (remaining_ns + 999999LL) / 1000000LL;
    if (remaining_ms > INT_MAX)
        remaining_ms = INT_MAX;
    *timeout_ms = (int)remaining_ms;
    return 1;
}

#endif
