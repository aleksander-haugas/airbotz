#include "ip_reputation_feed_approval_audit.h"
#include "logger.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int
main(void)
{
    char path[] = "/tmp/airbotz-feed-audit.XXXXXX";
    char buffer[1024];
    int fd;
    ssize_t length;

    fd = mkstemp(path);
    assert(fd >= 0);
    assert(close(fd) == 0);
    assert(logger_init(path) == 0);

    assert(ip_rep_feed_approval_audit_log("operator_1", "approve_download",
        "stamparm_ipsum", IP_REP_FEED_APPROVAL_REVIEWED,
        IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED, "committed") == 0);
    assert(ip_rep_feed_approval_audit_log("operator_1", "suspend",
        "stamparm_ipsum", IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED,
        IP_REP_FEED_APPROVAL_SUSPENDED, "committed") == 0);

    assert(ip_rep_feed_approval_audit_log("bad actor", "approve",
        "stamparm_ipsum", IP_REP_FEED_APPROVAL_REVIEWED,
        IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED, "committed") == -1);
    assert(ip_rep_feed_approval_audit_log("operator_1", "approve",
        "stamparm_ipsum", IP_REP_FEED_APPROVAL_REVIEWED,
        IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED, "bad\noutcome") == -1);
    assert(ip_rep_feed_approval_audit_log("operator_1", "approve",
        "stamparm_ipsum", (enum ip_rep_feed_approval_state)99,
        IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED, "committed") == -1);
    logger_close();

    fd = open(path, O_RDONLY);
    assert(fd >= 0);
    length = read(fd, buffer, sizeof(buffer) - 1);
    assert(length > 0);
    buffer[length] = '\0';
    assert(strstr(buffer, "event=feed_approval") != NULL);
    assert(strstr(buffer, "actor=operator_1") != NULL);
    assert(strstr(buffer, "action=approve_download") != NULL);
    assert(strstr(buffer, "source=stamparm_ipsum") != NULL);
    assert(strstr(buffer, "old_state=REVIEWED") != NULL);
    assert(strstr(buffer, "new_state=DOWNLOAD_APPROVED") != NULL);
    assert(strstr(buffer, "outcome=committed") != NULL);
    assert(strstr(buffer, "bad actor") == NULL);
    assert(strstr(buffer, "bad\\noutcome") == NULL);
    assert(close(fd) == 0);
    assert(unlink(path) == 0);

    puts("PASS: feed approval audit records are durable, structured and injection-safe");
    return 0;
}
