#include "notify_publisher.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

static void
fail(const char *message)
{
    perror(message);
    exit(1);
}

int
main(void)
{
    char dir[] = "/tmp/airbotz-notify-test.XXXXXX";
    char fifo[PATH_MAX], buffer[600];
    const char *event =
        "SCAN_ALERT|tcp_syn_vertical_scan|medium|192.0.2.10|192.0.2.20|2222|tcp|em0";
    int reader, n, rc;

    if (!mkdtemp(dir))
        fail("mkdtemp");
    if (chmod(dir, 0700) != 0)
        fail("chmod directory");
    if (snprintf(fifo, sizeof(fifo), "%s/events.fifo", dir) >=
        (int)sizeof(fifo))
        return 1;
    if (mkfifo(fifo, 0600) != 0)
        fail("mkfifo");
    /*
     * With no desktop listener, delivery must fail immediately and must not
     * poison the deduplication cache: the same event must remain deliverable
     * once the user session opens the FIFO.
     */
    errno = 0;
    rc = notify_publisher_send(fifo, getuid(), event);
    if (rc != -1 || errno != ENXIO) {
        fprintf(stderr, "missing listener was not handled as a nonblocking drop\n");
        return 1;
    }

    reader = open(fifo, O_RDONLY | O_NONBLOCK);
    if (reader < 0)
        fail("open reader");

    rc = notify_publisher_send(fifo, getuid(), event);
    if (rc != 1)
        fail("publisher should deliver");
    n = (int)read(reader, buffer, sizeof(buffer) - 1);
    if (n <= 0)
        fail("read event");
    buffer[n] = '\0';
    if (strcmp(buffer, "SCAN_ALERT|tcp_syn_vertical_scan|medium|192.0.2.10|192.0.2.20|2222|tcp|em0\n") != 0) {
        fprintf(stderr, "unexpected event: %s", buffer);
        return 1;
    }

    /* Exact duplicate within the suppression window is silently dropped. */
    rc = notify_publisher_send(fifo, getuid(), event);
    if (rc != 0)
        fail("duplicate should be suppressed");
    if (read(reader, buffer, sizeof(buffer)) != 0) {
        fprintf(stderr, "duplicate event was written\n");
        return 1;
    }

    errno = 0;
    if (notify_publisher_send(fifo, getuid(), "SCAN_ALERT|bad\n") != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "malformed record was accepted\n");
        return 1;
    }

    if (notify_publisher_send(fifo, getuid(),
        "SCAN_ALERT|bad|critical|192.0.2.1|192.0.2.2|80|tcp|em0") != -1) {
        fprintf(stderr, "invalid severity was accepted\n");
        return 1;
    }
    if (notify_publisher_send(fifo, getuid(),
        "SCAN_ALERT|bad|medium|192.0.2.1|192.0.2.2|99999|tcp|em0") != -1) {
        fprintf(stderr, "invalid port was accepted\n");
        return 1;
    }
    if (notify_publisher_send(fifo, getuid(),
        "SCAN_ALERT|bad|medium|192.0.2.1|192.0.2.2|80|tcp|em0|extra") != -1) {
        fprintf(stderr, "extra field was accepted\n");
        return 1;
    }

    close(reader);
    unlink(fifo);
    rmdir(dir);
    puts("PASS: bounded, permission-checked, nonblocking notification publisher");
    return 0;
}
