#include "core.h"

#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

static int
test_early_termination_signal(int sig)
{
    pid_t pid = fork();
    int status;

    if (pid < 0)
        return -1;
    if (pid == 0) {
        /*
         * A missing config forces core_init() to fail immediately after
         * installing its handlers. The signal must be converted to a stop
         * request rather than terminating this child with the default action.
         */
        if (core_init("/nonexistent/airbotz-lifecycle-test.conf") == 0)
            _exit(2);
        if (raise(sig) != 0)
            _exit(3);
        if (core_run() != 0)
            _exit(4);
        core_shutdown();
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
    if (test_early_termination_signal(SIGINT) != 0) {
        fprintf(stderr, "FAIL: SIGINT before runtime initialization\n");
        return 1;
    }
    if (test_early_termination_signal(SIGTERM) != 0) {
        fprintf(stderr, "FAIL: SIGTERM before runtime initialization\n");
        return 1;
    }
    puts("PASS: early SIGINT/SIGTERM are converted to orderly stop requests");
    return 0;
}
