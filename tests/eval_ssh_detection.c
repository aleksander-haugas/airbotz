#include "ssh_detection.h"
#include "logger.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SECOND UINT64_C(1000000000)
#define RULE_COUNT 6U
#define SCENARIO_COUNT 37U
#define SCENARIO_UNLABELLED UINT_MAX

enum rule_bit {
    RULE_BRUTE_FORCE = 1U << 0,
    RULE_SOURCE_SPRAY = 1U << 1,
    RULE_DISTRIBUTED_BRUTE = 1U << 2,
    RULE_DISTRIBUTED_SPRAY = 1U << 3,
    RULE_INVALID_ENUM = 1U << 4,
    RULE_SUCCESS_AFTER_FAILURE = 1U << 5
};

struct scenario {
    const char *name;
    unsigned int expected;
};

struct confusion {
    unsigned int tp;
    unsigned int fp;
    unsigned int tn;
    unsigned int fn;
};

static const struct scenario scenarios[SCENARIO_COUNT] = {
    {"attack_source_account_bruteforce", RULE_BRUTE_FORCE},
    {"benign_two_admin_retries", 0},
    {"attack_single_source_password_spray", RULE_SOURCE_SPRAY},
    {"benign_low_rate_account_rotation", 0},
    {"attack_distributed_account_bruteforce", RULE_DISTRIBUTED_BRUTE},
    {"benign_small_shared_egress_sample", 0},
    {"attack_distributed_password_spray", RULE_DISTRIBUTED_SPRAY},
    {"benign_low_volume_multi_source_activity", 0},
    {"attack_invalid_account_enumeration", RULE_INVALID_ENUM | RULE_SOURCE_SPRAY},
    {"benign_valid_account_failures", 0},
    {"attack_success_after_failures_same_tuple", RULE_SUCCESS_AFTER_FAILURE},
    {"benign_success_after_failures_tuple_mismatch", 0},
    {"benign_seven_same_account_failures", 0},
    {"attack_eight_same_account_failures", RULE_BRUTE_FORCE},
    {"benign_spray_single_account_overconcentration", 0},
    {"benign_distributed_single_source_overconcentration", 0},
    {"attack_repeated_invalid_account_bruteforce", RULE_BRUTE_FORCE},
    {"attack_invalid_enumeration_exact_threshold", RULE_INVALID_ENUM | RULE_SOURCE_SPRAY},
    {"benign_nat_shared_egress_below_distributed_threshold", 0},
    {"attack_distributed_bruteforce_exact_threshold", RULE_DISTRIBUTED_BRUTE},
    {"attack_success_correlation_exact_window_boundary", RULE_SUCCESS_AFTER_FAILURE},
    {"benign_success_correlation_one_ns_outside_window", 0},
    {"benign_repetition_summary_below_bruteforce_threshold", 0},
    {"attack_repetition_summary_at_bruteforce_threshold", RULE_BRUTE_FORCE},
    {"benign_repeated_failures_without_username", 0},
    {"benign_repeated_failures_without_source_address", 0},
    {"attack_invalid_enumeration_weighted_summary_exact_threshold",
        RULE_SOURCE_SPRAY | RULE_INVALID_ENUM},
    {"benign_bruteforce_observations_expired_before_threshold", 0},
    {"benign_success_without_complete_tuple", 0},
    {"benign_clock_regression_after_expiry", 0},
    {"candidate_unlabelled_stale_automation_credential_summary", SCENARIO_UNLABELLED},
    {"candidate_unlabelled_shared_jump_host_account_rotation", SCENARIO_UNLABELLED},
    {"candidate_unlabelled_fleet_automation_shared_account", SCENARIO_UNLABELLED},
    {"candidate_unlabelled_admin_typos_then_success", SCENARIO_UNLABELLED},
    {"attack_publickey_source_account_bruteforce", RULE_BRUTE_FORCE},
    {"control_pam_failure_summary_burst", 0},
    {"control_maxstartups_rate_limit_drop_burst", 0}
};

static const char *const rule_names[RULE_COUNT] = {
    "source_account_bruteforce",
    "source_password_spray",
    "distributed_account_bruteforce",
    "distributed_password_spray",
    "invalid_account_enumeration",
    "success_after_failures"
};

static const unsigned int rule_bits[RULE_COUNT] = {
    RULE_BRUTE_FORCE,
    RULE_SOURCE_SPRAY,
    RULE_DISTRIBUTED_BRUTE,
    RULE_DISTRIBUTED_SPRAY,
    RULE_INVALID_ENUM,
    RULE_SUCCESS_AFTER_FAILURE
};

static struct ssh_event
failed(const char *address, const char *username, int invalid)
{
    struct ssh_event event;

    memset(&event, 0, sizeof(event));
    event.type = SSH_EVENT_FAILED_PASSWORD;
    event.has_address = 1;
    event.has_username = 1;
    event.invalid_user = invalid != 0;
    (void)snprintf(event.address, sizeof(event.address), "%s", address);
    (void)snprintf(event.username, sizeof(event.username), "%s", username);
    return event;
}

static struct ssh_event
identified(const char *address, const char *username, const char *pid,
           unsigned int port, enum ssh_event_type type)
{
    struct ssh_event event = failed(address, username, 0);

    event.type = type;
    event.has_pid = 1;
    event.process_kind = SSH_PROCESS_SSHD;
    event.has_port = 1;
    event.port = port;
    (void)snprintf(event.pid, sizeof(event.pid), "%s", pid);
    return event;
}

static unsigned int
read_findings(void)
{
    struct ssh_detection_stats stats;
    unsigned int mask = 0;

    ssh_detection_get_stats(&stats);
    if (stats.brute_force_findings != 0)
        mask |= RULE_BRUTE_FORCE;
    if (stats.password_spray_findings != 0)
        mask |= RULE_SOURCE_SPRAY;
    if (stats.distributed_brute_force_findings != 0)
        mask |= RULE_DISTRIBUTED_BRUTE;
    if (stats.distributed_password_spray_findings != 0)
        mask |= RULE_DISTRIBUTED_SPRAY;
    if (stats.invalid_account_enumeration_findings != 0)
        mask |= RULE_INVALID_ENUM;
    if (stats.success_after_failure_findings != 0)
        mask |= RULE_SUCCESS_AFTER_FAILURE;
    return mask;
}

static void
process_event_at(struct ssh_event *event, uint64_t now_ns)
{
    ssh_detection_process_at(event, now_ns);
}

static void
process_event(struct ssh_event *event, unsigned int sequence)
{
    process_event_at(event, (uint64_t)(1000U + sequence) * SECOND);
}

static void
run_scenario(unsigned int index)
{
    struct ssh_event event;
    unsigned int i;

    ssh_detection_reset();

    switch (index) {
    case 0: /* One source, one account, eight failures. */
        for (i = 0; i < 8; ++i) {
            event = failed("192.0.2.10", "admin", 0);
            process_event(&event, i);
        }
        break;
    case 1: /* A common benign typo pattern, below the provisional threshold. */
        for (i = 0; i < 2; ++i) {
            event = identified("192.0.2.11", "operator", "4101", 51001,
                               SSH_EVENT_FAILED_PASSWORD);
            process_event(&event, i);
        }
        event = identified("192.0.2.11", "operator", "4101", 51001,
                           SSH_EVENT_ACCEPTED_PASSWORD);
        process_event(&event, 2);
        break;
    case 2: /* One source, five accounts, no more than two attempts per account. */
        for (i = 0; i < 8; ++i) {
            char username[SSH_EVENT_USER_MAX];
            (void)snprintf(username, sizeof(username), "user%u", i % 5U);
            event = failed("192.0.2.12", username, 0);
            process_event(&event, i);
        }
        break;
    case 3: /* Low-volume account rotation from one egress address. */
        for (i = 0; i < 7; ++i) {
            char username[SSH_EVENT_USER_MAX];
            (void)snprintf(username, sizeof(username), "staff%u", i % 4U);
            event = failed("192.0.2.13", username, 0);
            process_event(&event, i);
        }
        break;
    case 4: /* One account, five sources, no more than two attempts per source. */
        for (i = 0; i < 8; ++i) {
            char address[SSH_EVENT_IP_MAX];
            (void)snprintf(address, sizeof(address), "198.51.100.%u",
                           20U + i % 5U);
            event = failed(address, "shared-admin", 0);
            process_event(&event, i);
        }
        break;
    case 5: /* Small sample of legitimate multi-egress administration. */
        for (i = 0; i < 7; ++i) {
            char address[SSH_EVENT_IP_MAX];
            (void)snprintf(address, sizeof(address), "198.51.100.%u",
                           30U + i % 4U);
            event = failed(address, "operator", 0);
            process_event(&event, i);
        }
        break;
    case 6: /* Multiple sources and accounts, bounded per-key rates. */
        for (i = 0; i < 8; ++i) {
            char address[SSH_EVENT_IP_MAX];
            char username[SSH_EVENT_USER_MAX];
            (void)snprintf(address, sizeof(address), "203.0.113.%u",
                           40U + i % 5U);
            (void)snprintf(username, sizeof(username), "target%u", i % 5U);
            event = failed(address, username, 0);
            process_event(&event, i);
        }
        break;
    case 7: /* Lower-volume mixed-source activity, below aggregate thresholds. */
        for (i = 0; i < 7; ++i) {
            char address[SSH_EVENT_IP_MAX];
            char username[SSH_EVENT_USER_MAX];
            (void)snprintf(address, sizeof(address), "203.0.113.%u",
                           50U + i % 4U);
            (void)snprintf(username, sizeof(username), "known%u", i % 4U);
            event = failed(address, username, 0);
            process_event(&event, i);
        }
        break;
    case 8: /* Eight invalid-user failures over five distinct names. */
        for (i = 0; i < 8; ++i) {
            char username[SSH_EVENT_USER_MAX];
            (void)snprintf(username, sizeof(username), "ghost%u", i % 5U);
            event = failed("192.0.2.14", username, 1);
            process_event(&event, i);
        }
        break;
    case 9: /* Valid account failures must not be labelled invalid-user enumeration. */
        for (i = 0; i < 7; ++i) {
            char username[SSH_EVENT_USER_MAX];
            (void)snprintf(username, sizeof(username), "known%u", i % 4U);
            event = failed("192.0.2.15", username, 0);
            process_event(&event, i);
        }
        break;
    case 10: /* Three failures followed by success on the exact same tuple. */
        for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
            event = identified("192.0.2.16", "alice", "4200", 52000,
                               SSH_EVENT_FAILED_PASSWORD);
            process_event(&event, i);
        }
        event = identified("192.0.2.16", "alice", "4200", 52000,
                           SSH_EVENT_ACCEPTED_PUBLICKEY);
        process_event(&event, 3);
        break;
    case 11: /* Same IP/account but a different sshd PID: fail-closed correlation. */
        for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
            event = identified("192.0.2.17", "alice", "4300", 53000,
                               SSH_EVENT_FAILED_PASSWORD);
            process_event(&event, i);
        }
        event = identified("192.0.2.17", "alice", "4301", 53000,
                           SSH_EVENT_ACCEPTED_PASSWORD);
        process_event(&event, 3);
        break;
    case 12: /* Seven same-account failures remain below brute-force threshold. */
        for (i = 0; i < SSH_DETECTION_BRUTE_FORCE_THRESHOLD - 1U; ++i) {
            event = failed("192.0.2.18", "backup-admin", 0);
            process_event(&event, i);
        }
        break;
    case 13: /* Exact source/account brute-force threshold. */
        for (i = 0; i < SSH_DETECTION_BRUTE_FORCE_THRESHOLD; ++i) {
            event = failed("192.0.2.19", "backup-admin", 0);
            process_event(&event, i);
        }
        break;
    case 14: /* Spray shape rejected when one account exceeds the concentration cap. */
        for (i = 0; i < SSH_DETECTION_SPRAY_ACCOUNT_THRESHOLD; ++i) {
            char username[SSH_EVENT_USER_MAX];
            unsigned int weight = i == 0 ? 3U : 2U;
            unsigned int n;
            (void)snprintf(username, sizeof(username), "cap-user%u", i);
            for (n = 0; n < weight; ++n) {
                event = failed("192.0.2.20", username, 0);
                process_event(&event, i * 3U + n);
            }
        }
        break;
    case 15: /* Distributed brute force rejects one over-concentrated source. */
        for (i = 0; i < SSH_DETECTION_DISTRIBUTED_SOURCE_THRESHOLD; ++i) {
            char address[SSH_EVENT_IP_MAX];
            unsigned int weight = i == 0 ? 3U : 2U;
            unsigned int n;
            (void)snprintf(address, sizeof(address), "198.51.100.%u", 60U + i);
            for (n = 0; n < weight; ++n) {
                event = failed(address, "shared-root", 0);
                process_event(&event, i * 3U + n);
            }
        }
        break;
    case 16: /* Repeated invalid-user failures against one name are not enumeration. */
        for (i = 0; i < SSH_DETECTION_INVALID_ENUM_ATTEMPT_THRESHOLD; ++i) {
            event = failed("192.0.2.21", "ghost", 1);
            process_event(&event, i);
        }
        break;
    case 17: /* Invalid enumeration at exact weighted threshold across five names. */
        for (i = 0; i < SSH_DETECTION_INVALID_ENUM_ACCOUNT_THRESHOLD; ++i) {
            char username[SSH_EVENT_USER_MAX];
            unsigned int n;
            (void)snprintf(username, sizeof(username), "unknown%u", i);
            for (n = 0; n < 2; ++n) {
                event = failed("192.0.2.22", username, 1);
                process_event(&event, i * 2U + n);
            }
        }
        break;
    case 18: /* Four-source shared egress pattern stays below distributed threshold. */
        for (i = 0; i < SSH_DETECTION_DISTRIBUTED_ATTEMPT_THRESHOLD - 1U; ++i) {
            char address[SSH_EVENT_IP_MAX];
            (void)snprintf(address, sizeof(address), "203.0.113.%u", 70U + i % 4U);
            event = failed(address, "shared-operator", 0);
            process_event(&event, i);
        }
        break;
    case 19: /* Exact distributed brute-force threshold, two attempts per source. */
        for (i = 0; i < SSH_DETECTION_DISTRIBUTED_SOURCE_THRESHOLD; ++i) {
            char address[SSH_EVENT_IP_MAX];
            unsigned int n;
            (void)snprintf(address, sizeof(address), "198.51.100.%u", 80U + i);
            for (n = 0; n < 2; ++n) {
                event = failed(address, "distributed-admin", 0);
                process_event(&event, i * 2U + n);
            }
        }
        break;
    case 20: /* Three failures followed by success exactly 300 seconds later. */
        for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
            event = identified("192.0.2.23", "window-admin", "4400", 54000,
                               SSH_EVENT_FAILED_PASSWORD);
            process_event_at(&event, 1000U * SECOND);
        }
        event = identified("192.0.2.23", "window-admin", "4400", 54000,
                           SSH_EVENT_ACCEPTED_PASSWORD);
        process_event_at(&event, 1300U * SECOND);
        break;
    case 21: /* Same tuple, but success arrives one nanosecond outside the window. */
        for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
            event = identified("192.0.2.24", "window-admin", "4401", 54001,
                               SSH_EVENT_FAILED_PASSWORD);
            process_event_at(&event, 1000U * SECOND);
        }
        event = identified("192.0.2.24", "window-admin", "4401", 54001,
                           SSH_EVENT_ACCEPTED_PASSWORD);
        process_event_at(&event, 1300U * SECOND + 1U);
        break;
    case 22: /* Original failure plus six repeats represents seven attempts. */
        event = failed("192.0.2.25", "automation", 0);
        process_event(&event, 0);
        event.is_repetition_summary = 1;
        event.repetition_count = SSH_DETECTION_BRUTE_FORCE_THRESHOLD - 2U;
        process_event(&event, 1);
        break;
    case 23: /* Original failure plus seven repeats reaches eight attempts. */
        event = failed("192.0.2.26", "automation", 0);
        process_event(&event, 0);
        event.is_repetition_summary = 1;
        event.repetition_count = SSH_DETECTION_BRUTE_FORCE_THRESHOLD - 1U;
        process_event(&event, 1);
        break;
    case 24: /* Repeated records without a parsed username cannot key a rule. */
        event = failed("192.0.2.27", "ignored", 0);
        event.has_username = 0;
        for (i = 0; i < SSH_DETECTION_BRUTE_FORCE_THRESHOLD; ++i)
            process_event(&event, i);
        break;
    case 25: /* Repeated records without a source address cannot key a rule. */
        event = failed("192.0.2.28", "operator", 0);
        event.has_address = 0;
        for (i = 0; i < SSH_DETECTION_BRUTE_FORCE_THRESHOLD; ++i)
            process_event(&event, i);
        break;
    case 26: /* Five invalid names, each with one original plus one repeat. */
        for (i = 0; i < SSH_DETECTION_INVALID_ENUM_ACCOUNT_THRESHOLD; ++i) {
            char username[SSH_EVENT_USER_MAX];
            (void)snprintf(username, sizeof(username), "batch-ghost%u", i);
            event = failed("192.0.2.29", username, 1);
            process_event(&event, i * 2U);
            event.is_repetition_summary = 1;
            event.repetition_count = 1U;
            process_event(&event, i * 2U + 1U);
        }
        break;
    case 27: /* Seven failures expire before a later eighth attempt. */
        for (i = 0; i < SSH_DETECTION_BRUTE_FORCE_THRESHOLD - 1U; ++i) {
            event = failed("192.0.2.30", "expired-admin", 0);
            process_event_at(&event, 100U * SECOND);
        }
        event = failed("192.0.2.30", "expired-admin", 0);
        process_event_at(&event, 401U * SECOND);
        break;
    case 28: /* Accepted events without PID or username cannot correlate. */
        for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
            event = identified("192.0.2.31", "tuple-admin", "4500", 55000,
                               SSH_EVENT_FAILED_PASSWORD);
            process_event_at(&event, (2500U + i) * SECOND);
        }
        event = identified("192.0.2.31", "tuple-admin", "4500", 55000,
                           SSH_EVENT_ACCEPTED_PASSWORD);
        event.has_pid = 0;
        process_event_at(&event, 2503U * SECOND);
        event = identified("192.0.2.31", "tuple-admin", "4500", 55000,
                           SSH_EVENT_ACCEPTED_PASSWORD);
        event.has_username = 0;
        process_event_at(&event, 2504U * SECOND);
        break;
    case 29: /* A stats-read expiry watermark prevents older events reviving evidence. */
        for (i = 0; i < SSH_DETECTION_BRUTE_FORCE_THRESHOLD - 1U; ++i) {
            event = failed("192.0.2.32", "clock-regression", 0);
            process_event_at(&event, 2000U * SECOND);
        }
        {
            struct ssh_detection_stats stats;
            ssh_detection_get_stats_at(&stats, 2301U * SECOND);
        }
        event = failed("192.0.2.32", "clock-regression", 0);
        process_event_at(&event, 2200U * SECOND);
        break;
    case 30: /* Candidate benign stale automation: original plus seven repeats. */
        event = failed("192.0.2.33", "backup-service", 0);
        process_event(&event, 0);
        event.is_repetition_summary = 1;
        event.repetition_count = SSH_DETECTION_BRUTE_FORCE_THRESHOLD - 1U;
        process_event(&event, 1);
        break;
    case 31: /* Candidate benign administrators rotate accounts behind one jump host. */
        for (i = 0; i < SSH_DETECTION_SPRAY_ATTEMPT_THRESHOLD; ++i) {
            char username[SSH_EVENT_USER_MAX];
            (void)snprintf(username, sizeof(username), "jump-user%u", i % 5U);
            event = failed("192.0.2.34", username, 0);
            process_event(&event, i);
        }
        break;
    case 32: /* Candidate benign fleet automation uses several egress addresses. */
        for (i = 0; i < SSH_DETECTION_DISTRIBUTED_ATTEMPT_THRESHOLD; ++i) {
            char address[SSH_EVENT_IP_MAX];
            (void)snprintf(address, sizeof(address), "198.51.100.%u",
                           100U + i % SSH_DETECTION_DISTRIBUTED_SOURCE_THRESHOLD);
            event = failed(address, "fleet-maintenance", 0);
            process_event(&event, i);
        }
        break;
    case 33: /* Candidate benign administrator mistypes three times, then succeeds. */
        for (i = 0; i < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD; ++i) {
            event = identified("192.0.2.35", "administrator", "4600", 56000,
                               SSH_EVENT_FAILED_PASSWORD);
            process_event(&event, i);
        }
        event = identified("192.0.2.35", "administrator", "4600", 56000,
                           SSH_EVENT_ACCEPTED_PASSWORD);
        process_event(&event, 3);
        break;
    case 34: /* Explicit attack-labelled public-key failures exercise non-password auth. */
        for (i = 0; i < SSH_DETECTION_BRUTE_FORCE_THRESHOLD; ++i) {
            event = failed("192.0.2.36", "deploy-key", 0);
            event.type = SSH_EVENT_FAILED_PUBLICKEY;
            process_event(&event, i);
        }
        break;
    case 35: /* PAM aggregate diagnostics are not individual authentication attempts. */
        for (i = 0; i < SSH_DETECTION_BRUTE_FORCE_THRESHOLD * 2U; ++i) {
            event = failed("192.0.2.37", "service-account", 0);
            event.type = SSH_EVENT_PAM_FAILURE_SUMMARY;
            process_event(&event, i);
        }
        break;
    case 36: /* MaxStartups rate-limit drops are not authentication failures. */
        for (i = 0; i < SSH_DETECTION_BRUTE_FORCE_THRESHOLD * 2U; ++i) {
            event = failed("192.0.2.38", "unknown", 0);
            event.type = SSH_EVENT_MAXSTARTUPS_DROP;
            process_event(&event, i);
        }
        break;
    default:
        break;
    }
}

int
main(void)
{
    char log_path[] = "/tmp/airbotz-ssh-eval.XXXXXX";
    int log_fd;
    struct confusion matrix[RULE_COUNT] = {{0}};
    unsigned int i, j, labelled_scenarios = 0;

    log_fd = mkstemp(log_path);
    if (log_fd < 0) {
        perror("mkstemp");
        return 1;
    }
    if (close(log_fd) != 0) {
        perror("close");
        (void)unlink(log_path);
        return 1;
    }
    if (logger_init(log_path) != 0) {
        perror("logger_init");
        (void)unlink(log_path);
        return 1;
    }

    (void)printf("SSH detection labelled scenario evaluation (synthetic only)\n");
    (void)printf("scenarios=%u rules=%u window_seconds=%u\n",
                 SCENARIO_COUNT, RULE_COUNT, SSH_DETECTION_WINDOW_SECONDS);
    (void)printf("Labels describe synthetic control/attack intent, not production ground truth.\n");
    (void)printf("Four operational-context candidates are UNLABELLED and excluded from confusion matrices.\n\n");

    for (i = 0; i < SCENARIO_COUNT; ++i) {
        unsigned int observed;

        run_scenario(i);
        observed = read_findings();
        if (scenarios[i].expected == SCENARIO_UNLABELLED) {
            (void)printf("scenario=%s expected=UNLABELLED observed_mask=0x%02x NOT_SCORED\n",
                         scenarios[i].name, observed);
            continue;
        }

        ++labelled_scenarios;
        (void)printf("scenario=%s expected_mask=0x%02x observed_mask=0x%02x %s\n",
                     scenarios[i].name, scenarios[i].expected, observed,
                     observed == scenarios[i].expected ? "MATCH" : "MISMATCH");

        for (j = 0; j < RULE_COUNT; ++j) {
            int expected = (scenarios[i].expected & rule_bits[j]) != 0;
            int detected = (observed & rule_bits[j]) != 0;

            if (expected && detected)
                ++matrix[j].tp;
            else if (expected)
                ++matrix[j].fn;
            else if (detected)
                ++matrix[j].fp;
            else
                ++matrix[j].tn;
        }
    }

    (void)printf("\nlabelled_scenarios=%u unlabelled_scenarios=%u\n",
                 labelled_scenarios, SCENARIO_COUNT - labelled_scenarios);
    (void)printf("rule confusion matrix (labelled scenarios only; scenario-level, not event-level)\n");
    for (j = 0; j < RULE_COUNT; ++j) {
        unsigned int positives = matrix[j].tp + matrix[j].fn;
        unsigned int negatives = matrix[j].tn + matrix[j].fp;
        double precision = matrix[j].tp + matrix[j].fp == 0 ? 0.0 :
            (double)matrix[j].tp / (double)(matrix[j].tp + matrix[j].fp);
        double recall = positives == 0 ? 0.0 :
            (double)matrix[j].tp / (double)positives;
        double fpr = negatives == 0 ? 0.0 :
            (double)matrix[j].fp / (double)negatives;

        (void)printf("rule=%s TP=%u FP=%u TN=%u FN=%u precision=%.3f recall=%.3f false_positive_rate=%.3f\n",
                     rule_names[j], matrix[j].tp, matrix[j].fp,
                     matrix[j].tn, matrix[j].fn, precision, recall, fpr);
    }

    logger_close();
    (void)unlink(log_path);
    (void)printf("\nEVALUATION COMPLETE: synthetic controls only; unlabelled operational candidates are excluded from rates.\n");
    return 0;
}
