#include "ssh_detection.h"
#include "logger.h"

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SECOND UINT64_C(1000000000)

static struct ssh_event
failure(const char *address, const char *username)
{
    struct ssh_event event;

    memset(&event, 0, sizeof(event));
    event.type = SSH_EVENT_FAILED_PASSWORD;
    event.auth_result = SSH_AUTH_RESULT_FAILED;
    event.has_address = 1;
    (void)snprintf(event.address, sizeof(event.address), "%s", address);
    event.has_username = 1;
    (void)snprintf(event.username, sizeof(event.username), "%s", username);
    return event;
}

static struct ssh_event
summary_failure(const char *address, const char *username,
                unsigned int represented_attempts)
{
    struct ssh_event event = failure(address, username);

    event.is_repetition_summary = 1;
    event.repetition_count = represented_attempts;
    return event;
}

static struct ssh_event
identified_failure(const char *address, const char *username,
                   const char *pid, unsigned int port)
{
    struct ssh_event event = failure(address, username);
    event.has_pid = 1;
    event.process_kind = SSH_PROCESS_SSHD;
    (void)snprintf(event.pid, sizeof(event.pid), "%s", pid);
    event.has_port = 1;
    event.port = port;
    return event;
}

static struct ssh_event
accepted(const char *address, const char *username,
         const char *pid, unsigned int port,
         enum ssh_event_type type)
{
    struct ssh_event event;

    memset(&event, 0, sizeof(event));
    event.type = type;
    event.has_address = 1;
    (void)snprintf(event.address, sizeof(event.address), "%s", address);
    event.has_username = 1;
    (void)snprintf(event.username, sizeof(event.username), "%s", username);
    event.has_pid = 1;
    event.process_kind = SSH_PROCESS_SSHD;
    (void)snprintf(event.pid, sizeof(event.pid), "%s", pid);
    event.has_port = 1;
    event.port = port;
    return event;
}

static unsigned int
count_success_after_failure_findings(const char *path)
{
    FILE *file = fopen(path, "r");
    char line[1024];
    unsigned int found = 0;

    assert(file != NULL);
    while (fgets(line, sizeof(line), file) != NULL)
        if (strstr(line, "rule=ssh.authentication.success_after_failures"))
            ++found;
    fclose(file);
    return found;
}

static unsigned int
count_spray_findings(const char *path)
{
    FILE *file = fopen(path, "r");
    char line[1024];
    unsigned int found = 0;

    assert(file != NULL);
    while (fgets(line, sizeof(line), file) != NULL) {
        if (strstr(line, "rule=ssh.password_spray.source"))
            ++found;
    }
    fclose(file);
    return found;
}

static unsigned int
count_distributed_findings(const char *path)
{
    FILE *file = fopen(path, "r");
    char line[1024];
    unsigned int found = 0;

    assert(file != NULL);
    while (fgets(line, sizeof(line), file) != NULL) {
        if (strstr(line, "rule=ssh.bruteforce.distributed"))
            ++found;
    }
    fclose(file);
    return found;
}

static unsigned int
count_invalid_enum_findings(const char *path)
{
    FILE *file = fopen(path, "r");
    char line[1024];
    unsigned int found = 0;
    assert(file != NULL);
    while (fgets(line, sizeof(line), file) != NULL)
        if (strstr(line, "rule=ssh.account.enumeration.invalid"))
            ++found;
    fclose(file);
    return found;
}

static unsigned int
count_distributed_spray_findings(const char *path)
{
    FILE *file = fopen(path, "r");
    char line[1024];
    unsigned int found = 0;
    assert(file != NULL);
    while (fgets(line, sizeof(line), file) != NULL)
        if (strstr(line, "rule=ssh.password_spray.distributed"))
            ++found;
    fclose(file);
    return found;
}

static unsigned int
count_findings(const char *path)
{
    FILE *file = fopen(path, "r");
    char line[1024];
    unsigned int found = 0;

    assert(file != NULL);
    while (fgets(line, sizeof(line), file) != NULL) {
        if (strstr(line, "rule=ssh.bruteforce.source_account"))
            ++found;
    }
    fclose(file);
    return found;
}


static void
assert_finding_log_schema(const char *path)
{
    static const char *rules[] = {
        "rule=ssh.bruteforce.source_account",
        "rule=ssh.password_spray.source",
        "rule=ssh.bruteforce.distributed",
        "rule=ssh.password_spray.distributed",
        "rule=ssh.account.enumeration.invalid",
        "rule=ssh.authentication.success_after_failures"
    };
    static const char *evidence[] = {
        "evidence=failed_authentication_records",
        "evidence=failed_authentication_records",
        "evidence=failed_authentication_records",
        "evidence=failed_authentication_records",
        "evidence=failed_authentication_invalid_user_records",
        "evidence=same_connection_failed_authentication_then_accepted"
    };
    unsigned int seen[sizeof(rules) / sizeof(rules[0])] = {0};
    FILE *file = fopen(path, "r");
    char line[2048];
    unsigned int i;
    unsigned int degraded = 0;
    unsigned int no_known_loss = 0;

    assert(file != NULL);
    while (fgets(line, sizeof(line), file) != NULL) {
        if (!strstr(line, "rule=ssh."))
            continue;

        assert(strstr(line, "classification=behavioral_indicator") != NULL);
        assert(strstr(line, "confidence=") == NULL);
        if (strstr(line, "visibility=capacity_degraded") != NULL)
            ++degraded;
        else if (strstr(line, "visibility=no_known_capacity_loss") != NULL)
            ++no_known_loss;
        else
            assert(0);
        for (i = 0; i < sizeof(rules) / sizeof(rules[0]); ++i) {
            if (strstr(line, rules[i]) != NULL) {
                assert(strstr(line, evidence[i]) != NULL);
                ++seen[i];
            }
        }
    }
    assert(fclose(file) == 0);

    for (i = 0; i < sizeof(rules) / sizeof(rules[0]); ++i)
        assert(seen[i] != 0);
    assert(degraded != 0);
    assert(no_known_loss != 0);
}

int
main(void)
{
    char path[] = "/tmp/airbotz-ssh-detect.XXXXXX";
    int fd = mkstemp(path);
    struct ssh_event event;
    struct ssh_detection_stats stats;
    unsigned int i;
    unsigned int invalid_enum_findings_before;
    unsigned int source_findings_before;
    unsigned int summary_findings_before;
    unsigned int ipv6_findings_before;
    unsigned int spray_findings_before;
    unsigned int distributed_findings_before;
    unsigned int distributed_spray_findings_before;

    assert(fd >= 0);
    close(fd);
    assert(logger_init(path) == 0);
    ssh_detection_reset();

    /*
     * Standalone invalid-user diagnostics are metadata, not failed-password
     * attempts. Even a burst of distinct names must not feed auth detection.
     */
    for (i = 0; i < 8; ++i) {
        memset(&event, 0, sizeof(event));
        event.type = SSH_EVENT_INVALID_USER;
        event.invalid_user = 1;
        event.has_address = 1;
        (void)snprintf(event.address, sizeof(event.address),
                       "198.51.100.55");
        event.has_username = 1;
        (void)snprintf(event.username, sizeof(event.username),
                       "ghost%u", i);
        ssh_detection_process_at(&event, (uint64_t)(1 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 8 * SECOND);
    assert(stats.auth_failures_observed == 0);
    assert(stats.active_observations == 0);
    assert(stats.invalid_account_enumeration_findings == 0);
    assert(count_invalid_enum_findings(path) == 0);

    ssh_detection_reset();

    /* Seven failures are below threshold; the eighth crosses it once. */
    for (i = 0; i < 7; ++i) {
        event = failure("192.0.2.10", "root");
        ssh_detection_process_at(&event, (uint64_t)(10 + i) * SECOND);
    }
    assert(count_findings(path) == 0);
    event = failure("192.0.2.10", "root");
    ssh_detection_process_at(&event, 17 * SECOND);
    assert(count_findings(path) == 1);
    ssh_detection_process_at(&event, 18 * SECOND);
    assert(count_findings(path) == 1);

    /*
     * Explicit failed keyboard-interactive/PAM outcomes are authentication
     * failures too; postponed and PAM diagnostic records are not.
     */
    ssh_detection_reset();
    for (i = 0; i < 8; ++i) {
        event = failure("192.0.2.11", "mobile-user");
        event.type = SSH_EVENT_FAILED_KEYBOARD_INTERACTIVE;
        event.auth_method = SSH_AUTH_METHOD_KEYBOARD_INTERACTIVE;
        ssh_detection_process_at(&event, (uint64_t)(20 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 27 * SECOND);
    assert(stats.auth_failures_observed == 8);
    assert(stats.auth_failures_represented == 8);
    assert(stats.brute_force_findings == 1);

    /* A different source cannot contribute to the first source's threshold. */
    ssh_detection_reset();
    source_findings_before = count_findings(path);
    for (i = 0; i < 7; ++i) {
        event = failure(i % 2 ? "192.0.2.20" : "192.0.2.21", "root");
        ssh_detection_process_at(&event, (uint64_t)(30 + i) * SECOND);
    }
    assert(count_findings(path) == source_findings_before);

    /* Expired observations do not contribute to a later window. */
    ssh_detection_reset();
    source_findings_before = count_findings(path);
    for (i = 0; i < 7; ++i) {
        event = failure("192.0.2.30", "root");
        ssh_detection_process_at(&event, 100 * SECOND);
    }
    event = failure("192.0.2.30", "root");
    ssh_detection_process_at(&event, 401 * SECOND);
    assert(count_findings(path) == source_findings_before);

    /*
     * The 300-second window is inclusive at its exact boundary, but an
     * observation older by one nanosecond must already have expired.
     */
    ssh_detection_reset();
    source_findings_before = count_findings(path);
    for (i = 0; i < 7; ++i) {
        event = failure("192.0.2.41", "boundary-account");
        ssh_detection_process_at(&event, 100 * SECOND);
    }
    event = failure("192.0.2.41", "boundary-account");
    ssh_detection_process_at(&event, 400 * SECOND);
    assert(count_findings(path) == source_findings_before + 1U);

    ssh_detection_reset();
    source_findings_before = count_findings(path);
    for (i = 0; i < 7; ++i) {
        event = failure("192.0.2.42", "expired-account");
        ssh_detection_process_at(&event, 100 * SECOND);
    }
    event = failure("192.0.2.42", "expired-account");
    ssh_detection_process_at(&event, 400 * SECOND + 1U);
    assert(count_findings(path) == source_findings_before);
    ssh_detection_get_stats_at(&stats, 400 * SECOND + 1U);
    /* The ring retains the maximum configured rule window (1800 seconds). */
    assert(stats.active_observations == 8);
    assert(stats.brute_force_findings == 0);

    /* Repetition summary contributes N additional copies, not N+1. */
    ssh_detection_reset();
    summary_findings_before = count_findings(path);
    for (i = 0; i < 7; ++i) {
        event = failure("192.0.2.40", "root");
        ssh_detection_process_at(&event, (uint64_t)(500 + i) * SECOND);
    }
    event = failure("192.0.2.40", "root");
    event.is_repetition_summary = 1;
    event.repetition_count = 1;
    ssh_detection_process_at(&event, 507 * SECOND);
    assert(count_findings(path) == summary_findings_before + 1U);
    ssh_detection_get_stats_at(&stats, 507 * SECOND);
    assert(stats.auth_failures_observed == 8);
    assert(stats.auth_failures_represented == 8);

    /* A summary's additional-copy weight is distinct from its one record. */
    ssh_detection_reset();
    event = failure("192.0.2.41", "summary-weight");
    event.is_repetition_summary = 1;
    event.repetition_count = 6;
    ssh_detection_process_at(&event, 508 * SECOND);
    ssh_detection_get_stats_at(&stats, 508 * SECOND);
    assert(stats.auth_failures_observed == 1);
    assert(stats.auth_failures_represented == 6);
    assert(stats.active_observations == 1);

    /* Maximum parser-representable summary weight remains one ring record. */
    ssh_detection_reset();
    event = summary_failure("192.0.2.42", "maximum-summary", UINT_MAX);
    ssh_detection_process_at(&event, 509 * SECOND);
    ssh_detection_get_stats_at(&stats, 509 * SECOND);
    assert(stats.auth_failures_observed == 1);
    assert(stats.auth_failures_represented == (unsigned long long)UINT_MAX);
    assert(stats.active_observations == 1);
    assert(stats.brute_force_findings == 1);

    /*
     * Repetition weights must be honored by each aggregate rule, while
     * per-account/per-source caps must still reject over-concentrated traffic.
     */
    ssh_detection_reset();
    for (i = 0; i < 5; ++i) {
        char account[32];
        (void)snprintf(account, sizeof(account), "spray%u", i);
        event = summary_failure("192.0.2.60", account, 2);
        ssh_detection_process_at(&event, (uint64_t)(520 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 524 * SECOND);
    assert(stats.password_spray_findings == 1);
    assert(stats.auth_failures_observed == 5);
    assert(stats.auth_failures_represented == 10);

    ssh_detection_reset();
    for (i = 0; i < 5; ++i) {
        char address[64];
        (void)snprintf(address, sizeof(address), "198.51.100.%u", 60U + i);
        event = summary_failure(address, "distributed-root", 2);
        ssh_detection_process_at(&event, (uint64_t)(530 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 534 * SECOND);
    assert(stats.distributed_brute_force_findings == 1);
    assert(stats.auth_failures_observed == 5);
    assert(stats.auth_failures_represented == 10);

    ssh_detection_reset();
    for (i = 0; i < 5; ++i) {
        char address[64], account[32];
        (void)snprintf(address, sizeof(address), "198.51.100.%u", 70U + i);
        (void)snprintf(account, sizeof(account), "dist-spray%u", i);
        event = summary_failure(address, account, 2);
        ssh_detection_process_at(&event, (uint64_t)(540 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 544 * SECOND);
    assert(stats.distributed_password_spray_findings == 1);
    assert(stats.auth_failures_observed == 5);
    assert(stats.auth_failures_represented == 10);

    ssh_detection_reset();
    for (i = 0; i < 5; ++i) {
        char account[32];
        (void)snprintf(account, sizeof(account), "invalid%u", i);
        event = summary_failure("192.0.2.61", account, 2);
        event.invalid_user = 1;
        ssh_detection_process_at(&event, (uint64_t)(550 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 554 * SECOND);
    assert(stats.invalid_account_enumeration_findings == 1);
    assert(stats.auth_failures_observed == 5);
    assert(stats.auth_failures_represented == 10);

    /* A summary weight of three violates every relevant per-identity cap. */
    ssh_detection_reset();
    for (i = 0; i < 5; ++i) {
        char account[32];
        (void)snprintf(account, sizeof(account), "cap-spray%u", i);
        event = summary_failure("192.0.2.62", account, i == 0 ? 3U : 2U);
        ssh_detection_process_at(&event, (uint64_t)(560 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 564 * SECOND);
    assert(stats.password_spray_findings == 0);

    ssh_detection_reset();
    for (i = 0; i < 5; ++i) {
        char address[64];
        (void)snprintf(address, sizeof(address), "198.51.100.%u", 80U + i);
        event = summary_failure(address, "cap-distributed-root",
                                i == 0 ? 3U : 2U);
        ssh_detection_process_at(&event, (uint64_t)(570 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 574 * SECOND);
    assert(stats.distributed_brute_force_findings == 0);

    ssh_detection_reset();
    for (i = 0; i < 5; ++i) {
        char address[64], account[32];
        (void)snprintf(address, sizeof(address), "198.51.100.%u", 90U + i);
        (void)snprintf(account, sizeof(account), "cap-dist-spray%u", i);
        event = summary_failure(address, account, i == 0 ? 3U : 2U);
        ssh_detection_process_at(&event, (uint64_t)(580 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 584 * SECOND);
    assert(stats.distributed_password_spray_findings == 0);

    ssh_detection_reset();
    for (i = 0; i < 5; ++i) {
        char account[32];
        (void)snprintf(account, sizeof(account), "cap-invalid%u", i);
        event = summary_failure("192.0.2.63", account, i == 0 ? 3U : 2U);
        event.invalid_user = 1;
        ssh_detection_process_at(&event, (uint64_t)(590 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 594 * SECOND);
    assert(stats.invalid_account_enumeration_findings == 0);

    /* Exact brute-force threshold and one-below threshold use represented weight. */
    ssh_detection_reset();
    event = summary_failure("192.0.2.64", "weighted-brute", 7);
    ssh_detection_process_at(&event, 600 * SECOND);
    ssh_detection_get_stats_at(&stats, 600 * SECOND);
    assert(stats.brute_force_findings == 0);
    event = summary_failure("192.0.2.64", "weighted-brute", 1);
    ssh_detection_process_at(&event, 601 * SECOND);
    ssh_detection_get_stats_at(&stats, 601 * SECOND);
    assert(stats.brute_force_findings == 1);
    assert(stats.auth_failures_represented == 8);

    /* Equivalent IPv6 spellings share one canonical source key. */
    ssh_detection_reset();
    ipv6_findings_before = count_findings(path);
    for (i = 0; i < 7; ++i) {
        event = failure(i % 2 ? "2001:db8::1" :
                        "2001:0db8:0:0:0:0:0:1", "root");
        ssh_detection_process_at(&event, (uint64_t)(800 + i) * SECOND);
    }
    assert(count_findings(path) == ipv6_findings_before);
    event = failure("2001:0db8:0:0:0:0:0:1", "root");
    ssh_detection_process_at(&event, 807 * SECOND);
    assert(count_findings(path) == ipv6_findings_before + 1U);

    /* Broad low-rate account targeting is a spray, not brute force. */
    ssh_detection_reset();
    spray_findings_before = count_spray_findings(path);
    for (i = 0; i < 7; ++i) {
        char username[SSH_EVENT_USER_MAX];
        unsigned int account = i < 6 ? i / 2U : 3U;
        (void)snprintf(username, sizeof(username), "account%u", account);
        event = failure("192.0.2.70", username);
        ssh_detection_process_at(&event, (uint64_t)(900 + i) * SECOND);
    }
    assert(count_spray_findings(path) == spray_findings_before);
    ssh_detection_get_stats_at(&stats, 906 * SECOND);
    assert(stats.brute_force_findings == 0);
    event = failure("192.0.2.70", "account4");
    ssh_detection_process_at(&event, 907 * SECOND);
    assert(count_spray_findings(path) == spray_findings_before + 1U);
    ssh_detection_get_stats_at(&stats, 907 * SECOND);
    assert(stats.password_spray_findings == 1);
    assert(stats.brute_force_findings == 0);

    /*
     * Once the source-spray condition is already true, another new account
     * must not emit a duplicate threshold-crossing finding.
     */
    event = failure("192.0.2.70", "account5");
    ssh_detection_process_at(&event, 908 * SECOND);
    assert(count_spray_findings(path) == spray_findings_before + 1U);
    ssh_detection_get_stats_at(&stats, 908 * SECOND);
    assert(stats.password_spray_findings == 1);

    /* Repeated targeting of one account is brute force, not password spray. */
    ssh_detection_reset();
    for (i = 0; i < 8; ++i) {
        event = failure("192.0.2.71", "single-account");
        ssh_detection_process_at(&event, (uint64_t)(920 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 927 * SECOND);
    assert(stats.brute_force_findings == 1);
    assert(stats.password_spray_findings == 0);

    /* Distributed brute force: one account, many sources, low rate per source. */
    ssh_detection_reset();
    distributed_findings_before = count_distributed_findings(path);
    for (i = 0; i < 8; ++i) {
        char address[SSH_EVENT_IP_MAX];
        (void)snprintf(address, sizeof(address), "198.51.100.%u",
                       (i / 2U) + 10U);
        event = failure(address, "shared-account");
        ssh_detection_process_at(&event, (uint64_t)(940 + i) * SECOND);
    }
    assert(count_distributed_findings(path) == distributed_findings_before);
    event = failure("198.51.100.15", "shared-account");
    ssh_detection_process_at(&event, 948 * SECOND);
    assert(count_distributed_findings(path) == distributed_findings_before + 1U);
    ssh_detection_get_stats_at(&stats, 948 * SECOND);
    assert(stats.distributed_brute_force_findings == 1);
    assert(stats.brute_force_findings == 0);
    assert(stats.password_spray_findings == 0);

    /* A single source repeatedly attacking one account is not distributed. */
    ssh_detection_reset();
    for (i = 0; i < 8; ++i) {
        event = failure("198.51.100.20", "single-source-account");
        ssh_detection_process_at(&event, (uint64_t)(960 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 967 * SECOND);
    assert(stats.distributed_brute_force_findings == 0);

    /* Distributed password spray: many sources, many accounts, low per-key rates. */
    ssh_detection_reset();
    distributed_spray_findings_before = count_distributed_spray_findings(path);
    for (i = 0; i < 7; ++i) {
        char address[SSH_EVENT_IP_MAX];
        char username[SSH_EVENT_USER_MAX];
        (void)snprintf(address, sizeof(address), "203.0.113.%u", 10U + i % 5U);
        (void)snprintf(username, sizeof(username), "target%u", i % 5U);
        event = failure(address, username);
        ssh_detection_process_at(&event, (uint64_t)(980 + i) * SECOND);
    }
    assert(count_distributed_spray_findings(path) == distributed_spray_findings_before);
    event = failure("203.0.113.12", "target2");
    ssh_detection_process_at(&event, 987 * SECOND);
    assert(count_distributed_spray_findings(path) == distributed_spray_findings_before + 1U);
    ssh_detection_get_stats_at(&stats, 987 * SECOND);
    assert(stats.distributed_password_spray_findings == 1);
    assert(stats.distributed_brute_force_findings == 0);
    assert(stats.password_spray_findings == 0);
    assert(stats.brute_force_findings == 0);

    /* A single source spraying many accounts is not distributed spraying. */
    ssh_detection_reset();
    for (i = 0; i < 8; ++i) {
        char username[SSH_EVENT_USER_MAX];
        (void)snprintf(username, sizeof(username), "single%u", i);
        event = failure("203.0.113.40", username);
        ssh_detection_process_at(&event, (uint64_t)(1000 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 1007 * SECOND);
    assert(stats.distributed_password_spray_findings == 0);

    /* Malformed address text must never become a source key. */
    ssh_detection_reset();
    event = failure("not-an-ip-address", "root");
    ssh_detection_process_at(&event, 850 * SECOND);
    ssh_detection_get_stats_at(&stats, 850 * SECOND);
    assert(stats.auth_failures_observed == 0);

    /* Invalid-account enumeration requires several distinct invalid names. */
    ssh_detection_reset();
    invalid_enum_findings_before = count_invalid_enum_findings(path);
    for (i = 0; i < 8; ++i) {
        char username[SSH_EVENT_USER_MAX];
        (void)snprintf(username, sizeof(username), "ghost%u", i < 6 ? i / 2U : i - 3U);
        event = failure("192.0.2.77", username);
        event.invalid_user = 1;
        ssh_detection_process_at(&event, (uint64_t)(580 + i) * SECOND);
    }
    /* A later distinct invalid account must not emit the same crossing again. */
    event = failure("192.0.2.77", "ghost-later");
    event.invalid_user = 1;
    ssh_detection_process_at(&event, 588 * SECOND);
    assert(count_invalid_enum_findings(path) == invalid_enum_findings_before + 1U);
    ssh_detection_get_stats_at(&stats, 587 * SECOND);
    assert(stats.invalid_account_enumeration_findings == 1);

    /*
     * Valid failures for an account must not inflate that account's invalid
     * username weight or the invalid-enumeration attempt total.
     */
    ssh_detection_reset();
    for (i = 0; i < 4; ++i) {
        char username[SSH_EVENT_USER_MAX];
        (void)snprintf(username, sizeof(username), "invalid%u", i);
        event = failure("192.0.2.80", username);
        event.invalid_user = 1;
        ssh_detection_process_at(&event, (uint64_t)(588 + i) * SECOND);
    }
    for (i = 0; i < 4; ++i) {
        char username[SSH_EVENT_USER_MAX];
        (void)snprintf(username, sizeof(username), "valid%u", i);
        event = failure("192.0.2.80", username);
        ssh_detection_process_at(&event, (uint64_t)(592 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 595 * SECOND);
    assert(stats.invalid_account_enumeration_findings == 0);
    for (i = 0; i < 4; ++i) {
        char username[SSH_EVENT_USER_MAX];
        (void)snprintf(username, sizeof(username), "invalid-extra%u", i);
        event = failure("192.0.2.80", username);
        event.invalid_user = 1;
        ssh_detection_process_at(&event, (uint64_t)(596 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 599 * SECOND);
    assert(stats.invalid_account_enumeration_findings == 1);

    /* Repeated guesses against one invalid name are not enumeration. */
    ssh_detection_reset();
    invalid_enum_findings_before = count_invalid_enum_findings(path);
    for (i = 0; i < 8; ++i) {
        event = failure("192.0.2.78", "ghost");
        event.invalid_user = 1;
        ssh_detection_process_at(&event, (uint64_t)(590 + i) * SECOND);
    }
    assert(count_invalid_enum_findings(path) == invalid_enum_findings_before);
    ssh_detection_get_stats_at(&stats, 597 * SECOND);
    assert(stats.invalid_account_enumeration_findings == 0);

    /* Valid-account spray records do not satisfy invalid-account enumeration. */
    ssh_detection_reset();
    for (i = 0; i < 8; ++i) {
        char username[SSH_EVENT_USER_MAX];
        (void)snprintf(username, sizeof(username), "known%u", i);
        event = failure("192.0.2.79", username);
        ssh_detection_process_at(&event, (uint64_t)(600 + i) * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 607 * SECOND);
    assert(stats.invalid_account_enumeration_findings == 0);

    /* A successful authentication after three failures on the exact same
     * source/port/sshd-PID/account tuple emits one observe-only finding. */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
        event = identified_failure("192.0.2.90", "alice", "4100", 53001);
        ssh_detection_process_at(&event, (uint64_t)(700 + i) * SECOND);
    }
    event = accepted("192.0.2.90", "alice", "4100", 53001,
                     SSH_EVENT_ACCEPTED_PUBLICKEY);
    ssh_detection_process_at(&event, 704 * SECOND);
    ssh_detection_get_stats_at(&stats, 704 * SECOND);
    assert(stats.success_after_failure_findings == 1);
    assert(count_success_after_failure_findings(path) == 1);

    /* A second Accepted record for the same connection cannot duplicate it. */
    event.type = SSH_EVENT_ACCEPTED_PASSWORD;
    ssh_detection_process_at(&event, 705 * SECOND);
    assert(count_success_after_failure_findings(path) == 1);

    /* Two failures are below threshold. */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD - 1U; ++i) {
        event = identified_failure("192.0.2.91", "alice", "4101", 53002);
        ssh_detection_process_at(&event, (uint64_t)(710 + i) * SECOND);
    }
    event = accepted("192.0.2.91", "alice", "4101", 53002,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 713 * SECOND);
    ssh_detection_get_stats_at(&stats, 713 * SECOND);
    assert(stats.success_after_failure_findings == 0);

    /* Same IP/account is insufficient when the source port or PID differs. */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
        event = identified_failure("192.0.2.92", "alice", "4102", 53003);
        ssh_detection_process_at(&event, (uint64_t)(720 + i) * SECOND);
    }
    event = accepted("192.0.2.92", "alice", "4102", 53004,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 724 * SECOND);
    event = accepted("192.0.2.92", "alice", "9999", 53003,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 725 * SECOND);
    ssh_detection_get_stats_at(&stats, 725 * SECOND);
    assert(stats.success_after_failure_findings == 0);

    /* Missing connection evidence must fail closed. */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
        event = identified_failure("192.0.2.93", "alice", "4103", 53005);
        ssh_detection_process_at(&event, (uint64_t)(730 + i) * SECOND);
    }
    event = accepted("192.0.2.93", "alice", "4103", 53005,
                     SSH_EVENT_ACCEPTED_KEYBOARD_INTERACTIVE);
    event.has_port = 0;
    ssh_detection_process_at(&event, 734 * SECOND);
    ssh_detection_get_stats_at(&stats, 734 * SECOND);
    assert(stats.success_after_failure_findings == 0);

    /*
     * A mismatch in source address or account must not consume evidence for
     * the real connection; the exact tuple can still correlate afterwards.
     */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
        event = identified_failure("192.0.2.94", "alice", "4104", 53006);
        ssh_detection_process_at(&event, (uint64_t)(740 + i) * SECOND);
    }
    event = accepted("192.0.2.95", "alice", "4104", 53006,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 744 * SECOND);
    event = accepted("192.0.2.94", "bob", "4104", 53006,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 745 * SECOND);
    ssh_detection_get_stats_at(&stats, 745 * SECOND);
    assert(stats.success_after_failure_findings == 0);
    event = accepted("192.0.2.94", "alice", "4104", 53006,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 746 * SECOND);
    ssh_detection_get_stats_at(&stats, 746 * SECOND);
    assert(stats.success_after_failure_findings == 1);

    /* A repetition summary adds its stated copies to an earlier record. */
    ssh_detection_reset();
    event = identified_failure("192.0.2.96", "carol", "4105", 53007);
    ssh_detection_process_at(&event, 750 * SECOND);
    event = identified_failure("192.0.2.96", "carol", "4105", 53007);
    event.is_repetition_summary = 1;
    event.repetition_count = 2;
    ssh_detection_process_at(&event, 751 * SECOND);
    event = accepted("192.0.2.96", "carol", "4105", 53007,
                     SSH_EVENT_ACCEPTED_KEYBOARD_INTERACTIVE);
    ssh_detection_process_at(&event, 752 * SECOND);
    ssh_detection_get_stats_at(&stats, 752 * SECOND);
    assert(stats.success_after_failure_findings == 1);

    /*
     * Two interleaved connections from one source and account, sharing the
     * sshd PID but using different client ports, must remain independent.
     */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
        event = identified_failure("192.0.2.100", "grace", "4200", 53100);
        ssh_detection_process_at(&event, (uint64_t)(760 + i) * SECOND);
        event = identified_failure("192.0.2.100", "grace", "4200", 53101);
        ssh_detection_process_at(&event, (uint64_t)(760 + i) * SECOND);
    }
    event = accepted("192.0.2.100", "grace", "4200", 53100,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 763 * SECOND);
    event = accepted("192.0.2.100", "grace", "4200", 53101,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 764 * SECOND);
    ssh_detection_get_stats_at(&stats, 764 * SECOND);
    assert(stats.success_after_failure_findings == 2);

    /*
     * Likewise, separate sshd child PIDs must not share observations when
     * source address, client port and account happen to be equal.
     */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
        event = identified_failure("192.0.2.101", "heidi", "4201", 53102);
        ssh_detection_process_at(&event, (uint64_t)(770 + i) * SECOND);
        event = identified_failure("192.0.2.101", "heidi", "4202", 53102);
        ssh_detection_process_at(&event, (uint64_t)(770 + i) * SECOND);
    }
    event = accepted("192.0.2.101", "heidi", "4201", 53102,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 773 * SECOND);
    event = accepted("192.0.2.101", "heidi", "4202", 53102,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 774 * SECOND);
    ssh_detection_get_stats_at(&stats, 774 * SECOND);
    assert(stats.success_after_failure_findings == 2);

    /*
     * Equal numeric PIDs from different OpenSSH process roles are not the
     * same correlation identity. A failure from sshd must not be joined to
     * an Accepted event emitted by sshd-auth.
     */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
        event = identified_failure("192.0.2.102", "ivan", "4300", 53103);
        ssh_detection_process_at(&event, (uint64_t)(780 + i) * SECOND);
    }
    event = accepted("192.0.2.102", "ivan", "4300", 53103,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    event.process_kind = SSH_PROCESS_SSHD_AUTH;
    ssh_detection_process_at(&event, 783 * SECOND);
    ssh_detection_get_stats_at(&stats, 783 * SECOND);
    assert(stats.success_after_failure_findings == 0);

    event.process_kind = SSH_PROCESS_SSHD;
    ssh_detection_process_at(&event, 784 * SECOND);
    ssh_detection_get_stats_at(&stats, 784 * SECOND);
    assert(stats.success_after_failure_findings == 1);

    /*
     * Unknown and out-of-range process roles must fail closed even when all
     * the remaining tuple fields match a stored failure.
     */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
        event = identified_failure("192.0.2.103", "judy", "4301", 53104);
        ssh_detection_process_at(&event, (uint64_t)(790 + i) * SECOND);
    }
    event = accepted("192.0.2.103", "judy", "4301", 53104,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    event.process_kind = SSH_PROCESS_UNKNOWN;
    ssh_detection_process_at(&event, 793 * SECOND);
    event.process_kind = (enum ssh_process_kind)99;
    ssh_detection_process_at(&event, 794 * SECOND);
    ssh_detection_get_stats_at(&stats, 794 * SECOND);
    assert(stats.success_after_failure_findings == 0);

    event.process_kind = SSH_PROCESS_SSHD;
    ssh_detection_process_at(&event, 795 * SECOND);
    ssh_detection_get_stats_at(&stats, 795 * SECOND);
    assert(stats.success_after_failure_findings == 1);

    /* The success-correlation window includes 300 seconds, not 300s + 1ns. */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
        event = identified_failure("192.0.2.97", "dave", "4106", 53008);
        ssh_detection_process_at(&event, 800 * SECOND);
    }
    event = accepted("192.0.2.97", "dave", "4106", 53008,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 1100 * SECOND);
    ssh_detection_get_stats_at(&stats, 1100 * SECOND);
    assert(stats.success_after_failure_findings == 1);

    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
        event = identified_failure("192.0.2.98", "erin", "4107", 53009);
        ssh_detection_process_at(&event, 800 * SECOND);
    }
    event = accepted("192.0.2.98", "erin", "4107", 53009,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 1100 * SECOND + 1U);
    ssh_detection_get_stats_at(&stats, 1100 * SECOND + 1U);
    assert(stats.success_after_failure_findings == 0);

    /* PID and username are mandatory correlation evidence on both sides. */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
        event = identified_failure("192.0.2.99", "frank", "4108", 53010);
        ssh_detection_process_at(&event, (uint64_t)(1110 + i) * SECOND);
    }
    event = accepted("192.0.2.99", "frank", "4108", 53010,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    event.has_pid = 0;
    ssh_detection_process_at(&event, 1114 * SECOND);
    event = accepted("192.0.2.99", "frank", "4108", 53010,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    event.has_username = 0;
    ssh_detection_process_at(&event, 1115 * SECOND);
    ssh_detection_get_stats_at(&stats, 1115 * SECOND);
    assert(stats.success_after_failure_findings == 0);
    event = accepted("192.0.2.99", "frank", "4108", 53010,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 1116 * SECOND);
    ssh_detection_get_stats_at(&stats, 1116 * SECOND);
    assert(stats.success_after_failure_findings == 1);

    /*
     * Failed records without a source port or sshd PID cannot contribute to
     * success correlation; later complete evidence can still reach threshold.
     */
    ssh_detection_reset();
    event = identified_failure("192.0.2.102", "ivan", "4203", 53103);
    event.has_port = 0;
    ssh_detection_process_at(&event, 1120 * SECOND);
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD - 1U; ++i) {
        event = identified_failure("192.0.2.102", "ivan", "4203", 53103);
        ssh_detection_process_at(&event, (uint64_t)(1121 + i) * SECOND);
    }
    event = accepted("192.0.2.102", "ivan", "4203", 53103,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 1123 * SECOND);
    ssh_detection_get_stats_at(&stats, 1123 * SECOND);
    assert(stats.success_after_failure_findings == 0);
    event = identified_failure("192.0.2.102", "ivan", "4203", 53103);
    ssh_detection_process_at(&event, 1124 * SECOND);
    event = accepted("192.0.2.102", "ivan", "4203", 53103,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 1125 * SECOND);
    ssh_detection_get_stats_at(&stats, 1125 * SECOND);
    assert(stats.success_after_failure_findings == 1);

    ssh_detection_reset();
    event = identified_failure("192.0.2.103", "judy", "4204", 53104);
    event.has_pid = 0;
    ssh_detection_process_at(&event, 1130 * SECOND);
    for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD - 1U; ++i) {
        event = identified_failure("192.0.2.103", "judy", "4204", 53104);
        ssh_detection_process_at(&event, (uint64_t)(1131 + i) * SECOND);
    }
    event = accepted("192.0.2.103", "judy", "4204", 53104,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 1133 * SECOND);
    ssh_detection_get_stats_at(&stats, 1133 * SECOND);
    assert(stats.success_after_failure_findings == 0);
    event = identified_failure("192.0.2.103", "judy", "4204", 53104);
    ssh_detection_process_at(&event, 1134 * SECOND);
    event = accepted("192.0.2.103", "judy", "4204", 53104,
                     SSH_EVENT_ACCEPTED_PASSWORD);
    ssh_detection_process_at(&event, 1135 * SECOND);
    ssh_detection_get_stats_at(&stats, 1135 * SECOND);
    assert(stats.success_after_failure_findings == 1);

    /* Other event families and missing source addresses are not attempts. */
    ssh_detection_reset();
    event = failure("192.0.2.50", "root");
    event.type = SSH_EVENT_PAM_AUTH_FAILURE;
    ssh_detection_process_at(&event, 600 * SECOND);
    event = failure("192.0.2.50", "root");
    event.has_address = 0;
    ssh_detection_process_at(&event, 601 * SECOND);
    ssh_detection_get_stats_at(&stats, 601 * SECOND);
    assert(stats.auth_failures_observed == 0);

    /* The fixed ring never exceeds capacity; overflow is visible. */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_CAPACITY + 1U; ++i) {
        char address[SSH_EVENT_IP_MAX];
        (void)snprintf(address, sizeof(address), "192.0.2.%u", (i % 250U) + 1U);
        event = failure(address, "root");
        ssh_detection_process_at(&event, 1000 * SECOND + (uint64_t)i);
    }
    ssh_detection_get_stats_at(&stats, 1000 * SECOND + SSH_DETECTION_CAPACITY + 1U);
    assert(stats.active_observations == SSH_DETECTION_CAPACITY);
    assert(stats.capacity_evictions == 1);
    assert(stats.partial_visibility == 1);
    ssh_detection_get_stats_at(&stats, 1000 * SECOND +
                               SSH_DETECTION_CAPACITY + 1U +
                               1800 * SECOND);
    assert(stats.partial_visibility == 0);
    assert(stats.active_observations == 1);
    ssh_detection_get_stats_at(&stats, 1000 * SECOND +
                               SSH_DETECTION_CAPACITY + 1U +
                               1800 * SECOND + 1U);
    assert(stats.active_observations == 0);

    /*
     * A later eviction refreshes the partial-visibility deadline. At the
     * first eviction's 300-second boundary, the second eviction is only
     * 299 seconds old and visibility must remain partial. It clears exactly
     * 300 seconds after the most recent eviction.
     */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_CAPACITY + 2U; ++i) {
        char address[SSH_EVENT_IP_MAX];
        (void)snprintf(address, sizeof(address), "198.18.%u.%u",
                       (i / 250U) % 256U, (i % 250U) + 1U);
        event = failure(address, "not-used");
        event.has_username = 0;
        event.username[0] = '\0';
        ssh_detection_process_at(&event, 2000 * SECOND + (uint64_t)i);
    }
    ssh_detection_get_stats_at(&stats, 2000 * SECOND +
                               SSH_DETECTION_CAPACITY + 1U);
    assert(stats.active_observations == SSH_DETECTION_CAPACITY);
    assert(stats.capacity_evictions == 2);
    assert(stats.partial_visibility == 1);
    ssh_detection_get_stats_at(&stats, 2000 * SECOND +
                               SSH_DETECTION_CAPACITY +
                               1800 * SECOND);
    assert(stats.partial_visibility == 1);
    assert(stats.active_observations == SSH_DETECTION_CAPACITY);
    ssh_detection_get_stats_at(&stats, 2000 * SECOND +
                               SSH_DETECTION_CAPACITY + 1U +
                               1800 * SECOND);
    assert(stats.partial_visibility == 0);
    assert(stats.active_observations == 1);
    ssh_detection_get_stats_at(&stats, 2000 * SECOND +
                               SSH_DETECTION_CAPACITY + 1U +
                               1800 * SECOND + 1U);
    assert(stats.active_observations == 0);

    /*
     * Username-less failures remain in the bounded ring and count toward
     * eviction telemetry, but cannot trigger username-based detections.
     */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_CAPACITY + 1U; ++i) {
        char address[SSH_EVENT_IP_MAX];
        (void)snprintf(address, sizeof(address), "198.18.%u.%u",
                       (i / 250U) % 256U, (i % 250U) + 1U);
        event = failure(address, "not-used");
        event.has_username = 0;
        event.username[0] = '\0';
        ssh_detection_process_at(&event, 1500 * SECOND + (uint64_t)i);
    }
    ssh_detection_get_stats_at(&stats, 1500 * SECOND +
                               SSH_DETECTION_CAPACITY + 1U);
    assert(stats.active_observations == SSH_DETECTION_CAPACITY);
    assert(stats.capacity_evictions == 1);
    assert(stats.auth_failures_observed == SSH_DETECTION_CAPACITY + 1U);
    assert(stats.brute_force_findings == 0);
    assert(stats.password_spray_findings == 0);
    assert(stats.distributed_brute_force_findings == 0);
    assert(stats.distributed_password_spray_findings == 0);
    assert(stats.invalid_account_enumeration_findings == 0);

    /*
     * A stats read may advance the monotonic clock and expire old evidence.
     * A later event carrying an older timestamp must be clamped to that
     * watermark; it must not resurrect the expired failures and cross a rule.
     */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_BRUTE_FORCE_THRESHOLD - 1U; ++i) {
        event = failure("192.0.2.60", "clock-regression");
        ssh_detection_process_at(&event, 2000 * SECOND);
    }
    ssh_detection_get_stats_at(&stats, 2301 * SECOND);
    assert(stats.active_observations == 0);
    event = failure("192.0.2.60", "clock-regression");
    ssh_detection_process_at(&event, 2200 * SECOND);
    ssh_detection_get_stats_at(&stats, 2301 * SECOND);
    assert(stats.active_observations == 1);
    assert(stats.auth_failures_observed == SSH_DETECTION_BRUTE_FORCE_THRESHOLD);
    assert(stats.brute_force_findings == 0);

    /*
     * A finding emitted while the ring is full must report capacity-degraded
     * visibility independently of its behavioral classification.
     */
    ssh_detection_reset();
    for (i = 0; i < SSH_DETECTION_CAPACITY; ++i) {
        char address[SSH_EVENT_IP_MAX];
        (void)snprintf(address, sizeof(address), "198.18.%u.%u",
                       (i / 250U) % 256U, (i % 250U) + 1U);
        event = failure(address, "unused");
        event.has_username = 0;
        event.username[0] = '\0';
        ssh_detection_process_at(&event, 3000 * SECOND);
    }
    for (i = 0; i < SSH_DETECTION_BRUTE_FORCE_THRESHOLD; ++i) {
        event = failure("192.0.2.200", "visibility-degraded");
        ssh_detection_process_at(&event, 3000 * SECOND + (uint64_t)i + 1U);
    }

    assert_finding_log_schema(path);
    logger_close();
    assert(unlink(path) == 0);

    /* Runtime policy values supplied by the configuration change detection thresholds. */
    {
        const struct ssh_detection_config custom = {
            300U, 300U, 300U, 300U, 300U, 300U, 300U,
            2U, 8U, 5U, 2U, 8U, 5U, 2U, 8U, 5U, 5U, 2U, 4U, 8U, 5U, 2U, 3U
        };
        ssh_detection_reset();
        assert(ssh_detection_configure(&custom) == 0);
        event = failure("192.0.2.222", "runtime-policy");
        ssh_detection_process_at(&event, 4000 * SECOND);
        ssh_detection_process_at(&event, 4001 * SECOND);
        ssh_detection_get_stats_at(&stats, 4001 * SECOND);
        assert(stats.brute_force_findings == 1);
    }

    /* Brute-force expiry is independent from the longer spray/other windows. */
    {
        const struct ssh_detection_config custom = {
            300U, 10U, 30U, 30U, 30U, 30U, 30U,
            2U, 1000U, 5U, 2U, 1000U, 5U, 2U, 1000U,
            5U, 5U, 2U, 4U, 1000U, 5U, 2U, 1000U
        };
        ssh_detection_reset();
        assert(ssh_detection_configure(&custom) == 0);
        event = failure("192.0.2.223", "independent-window");
        ssh_detection_process_at(&event, 5000U * SECOND);
        ssh_detection_process_at(&event, 5011U * SECOND);
        ssh_detection_get_stats_at(&stats, 5011U * SECOND);
        assert(stats.brute_force_findings == 0);
        ssh_detection_process_at(&event, 5012U * SECOND);
        ssh_detection_get_stats_at(&stats, 5012U * SECOND);
        assert(stats.brute_force_findings == 1);
    }

    puts("PASS: SSH brute-force, password-spray, invalid-account enumeration and success-after-failure correlation, windows, thresholds, expiry, summaries and capacity telemetry");
    return 0;
}
