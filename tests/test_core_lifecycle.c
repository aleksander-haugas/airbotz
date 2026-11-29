#include "core.h"

#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

static int
test_failed_init_restores_signal_handlers(void)
{
    pid_t pid = fork();
    int status;

    if (pid < 0)
        return -1;
    if (pid == 0) {
        struct sigaction ignored, current;
        memset(&ignored, 0, sizeof(ignored));
        ignored.sa_handler = SIG_IGN;
        sigemptyset(&ignored.sa_mask);
        if (sigaction(SIGINT, &ignored, NULL) != 0 ||
            sigaction(SIGTERM, &ignored, NULL) != 0)
            _exit(2);

        /*
         * A failed configuration load must roll back both handlers instead
         * of leaving process-global signal state changed for the caller.
         */
        if (core_init("/nonexistent/airbotz-lifecycle-test.conf") == 0)
            _exit(3);
        if (sigaction(SIGINT, NULL, &current) != 0 ||
            current.sa_handler != SIG_IGN)
            _exit(4);
        if (sigaction(SIGTERM, NULL, &current) != 0 ||
            current.sa_handler != SIG_IGN)
            _exit(5);
        if (raise(SIGINT) != 0 || raise(SIGTERM) != 0)
            _exit(6);
        _exit(0);
    }

    if (waitpid(pid, &status, 0) != pid)
        return -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return -1;
    return 0;
}

int
main(void)
{
    if (test_failed_init_restores_signal_handlers() != 0) {
        fprintf(stderr, "FAIL: failed core_init restores prior SIGINT/SIGTERM handlers\n");
        return 1;
    }
    puts("PASS: failed core_init restores prior SIGINT/SIGTERM dispositions");
    return 0;
}
