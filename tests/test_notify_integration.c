#include "notify_publisher.h"

#include <sys/types.h>
#include <errno.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
    static const char event[] =
        "SCAN_ALERT|tcp_syn_vertical_scan|medium|198.51.100.10|192.0.2.20|2222|tcp|em0";
    struct timespec pause = { 0, 10000000L };
    int attempt, rc;

    if (argc != 2) {
        fprintf(stderr, "usage: %s FIFO_PATH\n", argv[0]);
        return 2;
    }

    /*
     * The frontend opens the FIFO asynchronously. Retry only the expected
     * no-reader condition; failed attempts are not entered in the dedupe cache.
     */
    for (attempt = 0; attempt < 200; attempt++) {
        rc = notify_publisher_send(argv[1], getuid(), event);
        if (rc == 1) {
            puts("PASS: synthetic event delivered to notification FIFO");
            return 0;
        }
        if (rc == 0) {
            fprintf(stderr, "unexpected duplicate suppression\n");
            return 1;
        }
        if (errno != ENXIO && errno != EAGAIN && errno != EINTR) {
            perror("notify_publisher_send");
            return 1;
        }
        (void)nanosleep(&pause, NULL);
    }

    fprintf(stderr, "notification frontend did not open FIFO in time\n");
    return 1;
}
