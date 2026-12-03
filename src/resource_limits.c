#include "resource_limits.h"

#include <sys/types.h>
#include <sys/resource.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#define AIRBOTZ_NOFILE_CAP ((rlim_t)128)
#define AIRBOTZ_NOFILE_MIN ((rlim_t)64)
#define AIRBOTZ_DATA_CAP ((rlim_t)512 * 1024 * 1024)
#define AIRBOTZ_DATA_MIN ((rlim_t)128 * 1024 * 1024)

static int
apply_limit(int resource, rlim_t cap, rlim_t minimum, const char *name)
{
    struct rlimit current, limited;

    if (getrlimit(resource, &current) != 0) {
        fprintf(stderr, "AirBotz: cannot read %s limit: %s\n",
                name, strerror(errno));
        return -1;
    }

    limited.rlim_max = current.rlim_max;
    if (limited.rlim_max == RLIM_INFINITY || limited.rlim_max > cap)
        limited.rlim_max = cap;
    if (limited.rlim_max < minimum) {
        fprintf(stderr,
                "AirBotz: inherited %s hard limit is too low "
                "(minimum %llu, available %llu)\n",
                name, (unsigned long long)minimum,
                (unsigned long long)limited.rlim_max);
        errno = ENFILE;
        return -1;
    }

    limited.rlim_cur = limited.rlim_max;
    if (setrlimit(resource, &limited) != 0) {
        fprintf(stderr, "AirBotz: cannot enforce %s limit: %s\n",
                name, strerror(errno));
        return -1;
    }
    return 0;
}

int
resource_limits_apply(void)
{
    /*
     * The daemon has at most 16 configured BPF descriptors plus its SSH,
     * logger, storage, IPC and short-lived PF/socket descriptors. 64 is the
     * minimum supported inherited ceiling; 128 is the enforced maximum.
     */
    if (apply_limit(RLIMIT_NOFILE, AIRBOTZ_NOFILE_CAP,
                    AIRBOTZ_NOFILE_MIN, "RLIMIT_NOFILE") != 0)
        return -1;

#ifdef RLIMIT_DATA
    /*
     * Bound the traditional data/heap segment. This is not a total RSS or
     * virtual-address-space cap; mmap-backed allocations may be outside it.
     */
    if (apply_limit(RLIMIT_DATA, AIRBOTZ_DATA_CAP,
                    AIRBOTZ_DATA_MIN, "RLIMIT_DATA") != 0)
        return -1;
#else
    fprintf(stderr, "AirBotz: RLIMIT_DATA is unavailable on this platform\n");
    errno = ENOTSUP;
    return -1;
#endif
    return 0;
}
