#include <assert.h>
#include <string.h>
#include <stddef.h>
#include <stdio.h>
#include <limits.h>
#include "ssh_parser.h"

int ssh_extract_address(const char *, char *, size_t);
const char *ssh_classify(const char *);

int main(void) {
    char ip[64];
    char summary[256];

    assert(ssh_extract_address(
        "sshd: Failed password for root from 192.0.2.1 port 22 ssh2",
        ip, sizeof(ip)));
    assert(strcmp(ip, "192.0.2.1") == 0);

    assert(ssh_extract_address(
        "sshd: Failed password for root from 2001:db8::1 port 22 ssh2",
        ip, sizeof(ip)));
    assert(strcmp(ip, "2001:db8::1") == 0);

    assert(ssh_extract_address(
        "sshd-session: Connection closed by invalid user test ::1 port 46960 [preauth]",
        ip, sizeof(ip)));
    assert(strcmp(ip, "::1") == 0);

    assert(ssh_extract_address(
        "sshd-session: Connection closed by authenticating user test 192.0.2.8 port 22",
        ip, sizeof(ip)));
    assert(strcmp(ip, "192.0.2.8") == 0);

    assert(ssh_extract_address(
        "sshd-session: Connection closed by invalid user test, ::1 port 46960 [preauth]",
        ip, sizeof(ip)));
    assert(strcmp(ip, "::1") == 0);

    assert(!ssh_extract_address(
        "sshd: Failed password for root from not-an-ip port 22",
        ip, sizeof(ip)));

    /*
     * A trailing address marker is malformed but must not advance the
     * strstr() search pointer beyond the string's terminating NUL.
     */
    assert(!ssh_extract_address("sshd-session: Disconnected from ",
                                ip, sizeof(ip)));

    assert(strcmp(ssh_classify("Failed password"), "auth_failure") == 0);
    assert(strcmp(ssh_classify("Accepted publickey"), "auth_success") == 0);
    assert(strcmp(ssh_classify("Connection closed by invalid user test ::1"),
                  "connection_closed") == 0);


    {
        struct ssh_event event;
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user webmaster from 192.0.2.10 port 49811 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_FAILED_PASSWORD);
        assert(strcmp(event.timestamp, "Dec 10 06:55:46") == 0);
        assert(strcmp(event.hostname, "LabSZ") == 0);
        assert(strcmp(event.pid, "24200") == 0);
        assert(strcmp(event.username, "webmaster") == 0);
        assert(strcmp(event.address, "192.0.2.10") == 0);
        assert(event.port == 49811 && event.has_port);
        assert(event.invalid_user);
        assert(event.auth_phase == SSH_AUTH_PHASE_UNKNOWN);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 192.0.2.12 port 22 ssh2 [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_FAILED_PASSWORD);
        assert(event.auth_phase == SSH_AUTH_PHASE_PREAUTH);
        assert(strstr(event.message, "[preauth]") != NULL);

        /*
         * Malformed input must not underflow the username length when the
         * text is exactly "invalid user" without a following username.
         */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user from 192.0.2.11 port 22 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_FAILED_PASSWORD);
        assert(!event.invalid_user);
        assert(strcmp(event.username, "invalid user") == 0);

        assert(ssh_parse_record(
            "Jan 07 17:22:01 LabSZ sshd-session[314]: Accepted publickey for jmzhu from 2001:db8::1 port 22 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_ACCEPTED_PUBLICKEY);
        assert(strcmp(event.username, "jmzhu") == 0);
        assert(strcmp(event.address, "2001:db8::1") == 0);
        assert(event.has_pid && strcmp(event.pid, "314") == 0);
        assert(event.process_kind == SSH_PROCESS_SSHD_SESSION);
        assert(event.has_port && event.port == 22);

        /* FreeBSD emits the accepted PAM method with the /pam suffix. */
        assert(ssh_parse_record(
            "Nov 30 15:15:41 airzox sshd-session[19751]: Accepted keyboard-interactive/pam for warbotz from 10.26.48.66 port 42738 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_ACCEPTED_KEYBOARD_INTERACTIVE);
        assert(event.auth_result == SSH_AUTH_RESULT_ACCEPTED);
        assert(event.auth_method == SSH_AUTH_METHOD_KEYBOARD_INTERACTIVE);
        assert(event.has_username && strcmp(event.username, "warbotz") == 0);
        assert(event.has_address && strcmp(event.address, "10.26.48.66") == 0);
        assert(event.has_port && event.port == 42738);

        /* OpenSSH auth.c distinguishes partial and postponed methods from failures. */
        assert(ssh_parse_record(
            "Jan 07 17:22:09 LabSZ sshd-auth[315]: Partial publickey for deploy from 192.0.2.27 port 49158 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_PARTIAL_AUTH &&
               event.auth_result == SSH_AUTH_RESULT_PARTIAL &&
               event.auth_method == SSH_AUTH_METHOD_PUBLICKEY);
        assert(event.has_username && strcmp(event.username, "deploy") == 0);
        assert(event.has_address && strcmp(event.address, "192.0.2.27") == 0);
        assert(event.has_port && event.port == 49158);

        assert(ssh_parse_record(
            "Jan 07 17:22:10 LabSZ sshd-auth[315]: Postponed publickey for deploy from 192.0.2.28 port 49159 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_POSTPONED_AUTH &&
               event.auth_result == SSH_AUTH_RESULT_POSTPONED &&
               event.auth_method == SSH_AUTH_METHOD_PUBLICKEY);
        assert(event.has_username && strcmp(event.username, "deploy") == 0);
        assert(event.has_address && strcmp(event.address, "192.0.2.28") == 0);
        assert(event.has_port && event.port == 49159);

        /* OpenSSH 10.0 may emit authentication records as sshd-auth. */
        /* Additional OpenSSH authentication methods remain distinct events. */
        assert(ssh_parse_record(
            "Jan 07 17:22:04 LabSZ sshd-auth[315]: Failed publickey for deploy from 192.0.2.21 port 49152 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_FAILED_PUBLICKEY &&
               event.auth_method == SSH_AUTH_METHOD_PUBLICKEY);
        assert(event.has_username && strcmp(event.username, "deploy") == 0);
        assert(event.has_address && strcmp(event.address, "192.0.2.21") == 0);
        assert(event.has_port && event.port == 49152);

        assert(ssh_parse_record(
            "Jan 07 17:22:05 LabSZ sshd-auth[315]: Failed keyboard-interactive/pam for ops from 192.0.2.22 port 49153 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_FAILED_KEYBOARD_INTERACTIVE &&
               event.auth_method == SSH_AUTH_METHOD_KEYBOARD_INTERACTIVE);
        assert(event.has_username && strcmp(event.username, "ops") == 0);
        assert(event.has_address && strcmp(event.address, "192.0.2.22") == 0);

        assert(ssh_parse_record(
            "Jan 07 17:22:06 LabSZ sshd-auth[315]: Failed gssapi-with-mic for svc from 192.0.2.23 port 49154 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_FAILED_GSSAPI &&
               event.auth_method == SSH_AUTH_METHOD_GSSAPI);
        assert(event.has_username && strcmp(event.username, "svc") == 0);

        assert(ssh_parse_record(
            "Jan 07 17:22:06 LabSZ sshd-auth[315]: Failed hostbased for deploy from 192.0.2.26 port 49157 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_FAILED_HOSTBASED &&
               event.auth_method == SSH_AUTH_METHOD_HOSTBASED);
        assert(event.has_username && strcmp(event.username, "deploy") == 0);
        assert(event.has_address && strcmp(event.address, "192.0.2.26") == 0);
        assert(event.has_port && event.port == 49157);

        assert(ssh_parse_record(
            "Jan 07 17:22:07 LabSZ sshd-auth[315]: Accepted hostbased for deploy from 192.0.2.24 port 49155 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_ACCEPTED_HOSTBASED &&
               event.auth_method == SSH_AUTH_METHOD_HOSTBASED);
        assert(event.has_username && strcmp(event.username, "deploy") == 0);
        assert(event.has_address && strcmp(event.address, "192.0.2.24") == 0);

        assert(ssh_parse_record(
            "Jan 07 17:22:08 LabSZ sshd-auth[315]: Accepted gssapi-with-mic for svc from 192.0.2.25 port 49156 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_ACCEPTED_GSSAPI &&
               event.auth_method == SSH_AUTH_METHOD_GSSAPI);
        assert(event.has_username && strcmp(event.username, "svc") == 0);

        assert(ssh_parse_record(
            "Jan 07 17:22:02 LabSZ sshd-auth[315]: Failed password for jmzhu from 2001:db8::1 port 49152 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_FAILED_PASSWORD);
        assert(strcmp(event.username, "jmzhu") == 0);
        assert(strcmp(event.address, "2001:db8::1") == 0);
        assert(event.has_pid && strcmp(event.pid, "315") == 0);
        assert(event.process_kind == SSH_PROCESS_SSHD_AUTH);
        assert(event.has_port && event.port == 49152);

        assert(ssh_parse_record(
            "Jan 07 17:22:03 LabSZ sshd-auth[315]: Accepted publickey for jmzhu from 2001:db8::1 port 49152 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_ACCEPTED_PUBLICKEY);
        assert(strcmp(event.username, "jmzhu") == 0);
        assert(event.has_pid && strcmp(event.pid, "315") == 0);
        assert(event.has_port && event.port == 49152);

        /* Trailing " from " marker must fail closed without over-read. */
        assert(ssh_parse_record(
            "Jan 07 17:22:04 LabSZ sshd-session[316]: Disconnected from ",
            &event) == 0);
        assert(event.type == SSH_EVENT_CONNECTION_CLOSED);
        assert(!event.has_address);

        /* Authentication source ports must be complete, bounded tokens. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 192.0.2.13 port 22junk ssh2",
            &event) == 0);
        assert(!event.has_port);
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 192.0.2.13 port 123456 ssh2",
            &event) == 0);
        assert(!event.has_port);
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 192.0.2.13 port 65535 ssh2",
            &event) == 0);
        assert(event.has_port && event.port == 65535);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Failed none for invalid user test from 198.51.100.2 port 22 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_FAILED_NONE);
        assert(event.invalid_user);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Received disconnect from 203.0.113.8: 11: Bye Bye [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_RECEIVED_DISCONNECT);
        assert(strcmp(event.address, "203.0.113.8") == 0);
        assert(event.has_disconnect_reason_code);
        assert(event.disconnect_reason_code == 11);
        assert(event.has_disconnect_reason_text);
        assert(strcmp(event.disconnect_reason, "Bye Bye") == 0);
        assert(!event.has_port);

        /* [preauth] is a terminal marker, not a delimiter for ignored junk. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Received disconnect from 203.0.113.8: 11: Bye Bye [preauth] extra",
            &event) == 0);
        assert(event.type == SSH_EVENT_RECEIVED_DISCONNECT);
        assert(event.has_address && !event.has_disconnect_reason_code);
        assert(!event.has_disconnect_reason_text);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Received disconnect from 203.0.113.8: 11: Bye [preauth] trailing",
            &event) == 0);
        assert(event.type == SSH_EVENT_RECEIVED_DISCONNECT);
        assert(!event.has_disconnect_reason_code);
        assert(!event.has_disconnect_reason_text);

        /* Peer-supplied reason text must not override disconnect direction. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Received disconnect from 203.0.113.12: 2: Connection reset [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_RECEIVED_DISCONNECT);
        assert(event.has_disconnect_reason_text);
        assert(strcmp(event.disconnect_reason, "Connection reset") == 0);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Received disconnect from 2001:db8::8: 11: Bye Bye [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_RECEIVED_DISCONNECT);
        assert(strcmp(event.address, "2001:db8::8") == 0);
        assert(event.has_disconnect_reason_code);
        assert(event.disconnect_reason_code == 11);
        assert(strcmp(event.disconnect_reason, "Bye Bye") == 0);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Received disconnect from 203.0.113.9 port 49152: 3: Auth fail [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_RECEIVED_DISCONNECT);
        assert(strcmp(event.address, "203.0.113.9") == 0);
        assert(event.has_port && event.port == 49152);
        assert(event.has_disconnect_reason_code);
        assert(event.disconnect_reason_code == 3);
        assert(event.has_disconnect_reason_text);
        assert(strcmp(event.disconnect_reason, "Auth fail") == 0);

        /* A numeric prefix followed by junk is not a valid source-port token. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Received disconnect from 203.0.113.9 port 22junk: 3: Auth fail [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_RECEIVED_DISCONNECT);
        assert(!event.has_port);
        assert(!event.has_disconnect_reason_code);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: error: Received disconnect from 2001:db8::9 port 2222: 14: No more user authentication methods available [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_RECEIVED_DISCONNECT);
        assert(event.severity == SSH_LOG_SEVERITY_ERROR);
        assert(strcmp(event.address, "2001:db8::9") == 0);
        assert(event.has_port && event.port == 2222);
        assert(event.has_disconnect_reason_code);
        assert(event.disconnect_reason_code == 14);
        assert(strcmp(event.disconnect_reason,
                      "No more user authentication methods available") == 0);

        /* Malformed reason codes must not be partially accepted. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Received disconnect from 203.0.113.10: 999: Invalid reason [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_RECEIVED_DISCONNECT);
        assert(!event.has_disconnect_reason_code);
        assert(!event.has_disconnect_reason_text);

        /*
         * An invalid source port invalidates the combined endpoint/reason
         * suffix; do not salvage a reason code from a malformed endpoint.
         */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Received disconnect from 203.0.113.11 port 00000022: 11: Bye Bye [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_RECEIVED_DISCONNECT);
        assert(event.has_address);
        assert(!event.has_port);
        assert(!event.has_disconnect_reason_code);
        assert(!event.has_disconnect_reason_text);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Received disconnect from 203.0.113.11 port 0: 11: Bye Bye [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_RECEIVED_DISCONNECT);
        assert(event.has_address);
        assert(!event.has_port);
        assert(!event.has_disconnect_reason_code);
        assert(!event.has_disconnect_reason_text);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Received disconnect from 203.0.113.11 port 65536: 11: Bye Bye [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_RECEIVED_DISCONNECT);
        assert(event.has_address);
        assert(!event.has_port);
        assert(!event.has_disconnect_reason_code);
        assert(!event.has_disconnect_reason_text);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Disconnecting: Too many authentication failures for root [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_SERVER_DISCONNECT);

        /*
         * syslogd repeat summaries represent N additional copies of the
         * enclosed message. Their envelope timestamp is the summary time,
         * not a timestamp for each represented authentication attempt.
         */
        assert(ssh_parse_record(
            "Dec 10 07:13:56 LabSZ sshd[24227]: message repeated 5 times: [ Failed password for root from 5.36.59.76 port 42393 ssh2]",
            &event) == 0);
        assert(event.type == SSH_EVENT_FAILED_PASSWORD);
        assert(event.is_repetition_summary);
        assert(event.repetition_count == 5);
        assert(event.has_timestamp);
        assert(strcmp(event.timestamp, "Dec 10 07:13:56") == 0);
        assert(strcmp(event.hostname, "LabSZ") == 0);
        assert(strcmp(event.pid, "24227") == 0);
        assert(strcmp(event.username, "root") == 0);
        assert(strcmp(event.address, "5.36.59.76") == 0);
        assert(event.has_port && event.port == 42393);
        assert(strcmp(event.message,
                      "Failed password for root from 5.36.59.76 port 42393 ssh2") == 0);

        assert(ssh_parse_record(
            "Dec 10 07:13:56 LabSZ sshd[24227]: message repeated 12 times: [ Failed password for invalid user webmaster from 2001:db8::5 port 22 ssh2 [preauth]]",
            &event) == 0);
        assert(event.type == SSH_EVENT_FAILED_PASSWORD);
        assert(event.is_repetition_summary && event.repetition_count == 12);
        assert(event.invalid_user);
        assert(event.auth_phase == SSH_AUTH_PHASE_PREAUTH);
        assert(strcmp(event.address, "2001:db8::5") == 0);

        /* Malformed summary wrappers remain unknown; never guess a count. */
        assert(ssh_parse_record(
            "Dec 10 07:13:56 LabSZ sshd[24227]: message repeated 0 times: [ Failed password for root from 192.0.2.1 port 22 ssh2]",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);
        assert(!event.is_repetition_summary && event.repetition_count == 0);

        assert(ssh_parse_record(
            "Dec 10 07:13:56 LabSZ sshd[24227]: message repeated 42949672960 times: [ Failed password for root from 192.0.2.1 port 22 ssh2]",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);
        assert(!event.is_repetition_summary && event.repetition_count == 0);

        /* The largest representable unsigned summary count is accepted. */
        assert(snprintf(summary, sizeof(summary),
            "Dec 10 07:13:56 LabSZ sshd[24227]: message repeated %u times: [ Failed password for root from 192.0.2.1 port 22 ssh2]",
            UINT_MAX) > 0);
        assert(ssh_parse_record(summary, &event) == 0);
        assert(event.type == SSH_EVENT_FAILED_PASSWORD);
        assert(event.is_repetition_summary);
        assert(event.repetition_count == UINT_MAX);

        assert(ssh_parse_record(
            "Dec 10 07:13:56 LabSZ sshd[24227]: message repeated 5 times: Failed password for root from 192.0.2.1 port 22 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);
        assert(!event.is_repetition_summary);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.44",
            &event) == 0);
        assert(event.type == SSH_EVENT_PAM_AUTH_FAILURE);
        assert(strcmp(event.address, "192.0.2.44") == 0);

        /* rhost= must be a complete PAM field, not part of another value. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser=alice_rhost=192.0.2.77",
            &event) == 0);
        assert(event.type == SSH_EVENT_PAM_AUTH_FAILURE);
        assert(!event.has_address);

        /* A later, properly delimited rhost field must still be found. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser=alice_rhost=192.0.2.77 rhost=192.0.2.44",
            &event) == 0);
        assert(event.type == SSH_EVENT_PAM_AUTH_FAILURE);
        assert(event.has_address);
        assert(strcmp(event.address, "192.0.2.44") == 0);

        /*
         * OpenSSH may emit a successful method result before PAM account
         * policy denies the login. This is not a failed password attempt.
         */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd-auth[24200]: fatal: Access denied for user jmzhu by PAM account configuration [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_PAM_ACCOUNT_DENIED);
        assert(event.has_username && strcmp(event.username, "jmzhu") == 0);
        assert(event.auth_result == SSH_AUTH_RESULT_UNKNOWN);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd-auth[24200]: fatal: Access denied for user bad account by PAM account configuration [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_PAM_ACCOUNT_DENIED);
        assert(!event.has_username);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd-session[24200]: fatal: PAM: pam_open_session(): Permission denied",
            &event) == 0);
        assert(event.type == SSH_EVENT_PAM_SESSION_ERROR);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd-session[24200]: fatal: PAM: pam_setcred(): Critical error - immediate abort",
            &event) == 0);
        assert(event.type == SSH_EVENT_PAM_SESSION_ERROR);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:auth): check pass; user unknown",
            &event) == 0);
        assert(event.type == SSH_EVENT_PAM_CHECK_PASS);

        /* The PAM check-pass marker must begin the message, not appear in prose. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: diagnostic mentions pam_unix(sshd:auth): check pass; user unknown",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.45",
            &event) == 0);
        assert(event.type == SSH_EVENT_PAM_FAILURE_SUMMARY);

        /* The summary count must be decimal and the phrase source-anchored. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: PAM many more authentication failures; logname= uid=0",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: PAM 5x more authentication failures; logname= uid=0",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        /* Incidental prose must not be promoted to a PAM authentication event. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: error: diagnostic mentions authentication failure; rhost=192.0.2.45",
            &event) == 0);
        assert(event.type == SSH_EVENT_SSHD_ERROR);
        assert(event.severity == SSH_LOG_SEVERITY_ERROR);
        assert(!event.has_address);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: diagnostic mentions pam_unix(sshd:auth): authentication failure; rhost=192.0.2.45",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);
        assert(!event.has_address);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: PAM service(sshd) ignoring max retries; 6 > 3",
            &event) == 0);
        assert(event.type == SSH_EVENT_PAM_MAX_RETRIES);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for scanner.example [198.51.100.45] failed - POSSIBLE BREAK-IN ATTEMPT!",
            &event) == 0);
        assert(event.type == SSH_EVENT_REVERSE_DNS_WARNING);
        assert(strcmp(event.address, "198.51.100.45") == 0);

        /* FreeBSD 15.1 OpenSSH 10.0p2 source emits the shorter exact suffix. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for scanner.example [198.51.100.45] failed.",
            &event) == 0);
        assert(event.type == SSH_EVENT_REVERSE_DNS_WARNING);
        assert(event.has_address &&
               strcmp(event.address, "198.51.100.45") == 0);

        /* The complete reverse-mapping warning grammar is required. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for scanner.example [198.51.100.45]",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);
        assert(!event.has_address);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for [198.51.100.45] failed - POSSIBLE BREAK-IN ATTEMPT!",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for scanner example [198.51.100.45] failed - POSSIBLE BREAK-IN ATTEMPT!",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for scanner.example [not-an-ip] failed - POSSIBLE BREAK-IN ATTEMPT!",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for scanner.example [198.51.100.45] failed - POSSIBLE BREAK-IN ATTEMPT! extra",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        /* OpenSSH's alternate forward-confirmation mismatch wording. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Address 173.82.194.233 maps to 233-194-82-173-dedicated.multacom.com, but this does not map back to the address - POSSIBLE BREAK-IN ATTEMPT!",
            &event) == 0);
        assert(event.type == SSH_EVENT_REVERSE_DNS_WARNING);
        assert(event.has_address);
        assert(strcmp(event.address, "173.82.194.233") == 0);

        /* Similar wording without the complete warning suffix stays unknown. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Address 173.82.194.233 maps to example.invalid",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        /* A reverse-DNS warning needs a valid address and one mapped hostname token. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Address 173.82.194.233 maps to , but this does not map back to the address - POSSIBLE BREAK-IN ATTEMPT!",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);
        assert(!event.has_address);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Address 173.82.194.233 maps to host name, but this does not map back to the address - POSSIBLE BREAK-IN ATTEMPT!",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);
        assert(!event.has_address);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Address 173.0.2.999 maps to scanner.example, but this does not map back to the address - POSSIBLE BREAK-IN ATTEMPT!",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);
        assert(!event.has_address);

        /* input_userauth_request is a distinct record for the same invalid account. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: input_userauth_request: invalid user admin [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_INVALID_USER);
        assert(event.invalid_user && event.has_username);
        assert(strcmp(event.username, "admin") == 0);
        assert(event.auth_phase == SSH_AUTH_PHASE_PREAUTH);
        assert(!event.has_address && !event.has_port);

        /* The standalone Invalid user diagnostic carries the same flag. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user admin from 203.0.113.8 port 49152",
            &event) == 0);
        assert(event.type == SSH_EVENT_INVALID_USER);
        assert(event.invalid_user && event.has_username);
        assert(strcmp(event.username, "admin") == 0);
        assert(event.has_address && strcmp(event.address, "203.0.113.8") == 0);
        assert(event.has_port && event.port == 49152);

        /*
         * Malformed multi-token usernames must not become correlation
         * identities, but the independent source endpoint remains useful.
         */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root admin from 203.0.113.8 port 49152 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_FAILED_PASSWORD);
        assert(!event.has_username);
        assert(event.has_address && strcmp(event.address, "203.0.113.8") == 0);
        assert(event.has_port && event.port == 49152);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user bad account from 203.0.113.8 port 49152",
            &event) == 0);
        assert(event.type == SSH_EVENT_INVALID_USER && event.invalid_user);
        assert(!event.has_username);
        assert(event.has_address && strcmp(event.address, "203.0.113.8") == 0);
        assert(event.has_port && event.port == 49152);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: input_userauth_request: invalid user  [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_INVALID_USER);
        assert(event.invalid_user && !event.has_username);
        assert(event.auth_phase == SSH_AUTH_PHASE_PREAUTH);

        /* A malformed multi-token identity must not be truncated to its first token. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: input_userauth_request: invalid user bad account [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_INVALID_USER);
        assert(event.invalid_user && !event.has_username);
        assert(event.auth_phase == SSH_AUTH_PHASE_PREAUTH);

        /* The normal one-token identity remains available with the marker. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: input_userauth_request: invalid user admin [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_INVALID_USER);
        assert(event.invalid_user && event.has_username);
        assert(strcmp(event.username, "admin") == 0);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Did not receive identification string from 203.0.113.45",
            &event) == 0);
        assert(event.type == SSH_EVENT_IDENTIFICATION_MISSING);
        assert(event.has_address);
        assert(strcmp(event.address, "203.0.113.45") == 0);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Did not receive identification string from 2001:db8::45 port 22",
            &event) == 0);
        assert(event.type == SSH_EVENT_IDENTIFICATION_MISSING);
        assert(event.has_address);
        assert(strcmp(event.address, "2001:db8::45") == 0);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: error: Received disconnect from 203.0.113.46: 3: Auth fail [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_RECEIVED_DISCONNECT);
        assert(event.severity == SSH_LOG_SEVERITY_ERROR);
        assert(strcmp(event.address, "203.0.113.46") == 0);

        /* Incidental transport words in unrelated diagnostics are not enough. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: error: diagnostic text mentions Connection reset by peer as context",
            &event) == 0);
        assert(event.type == SSH_EVENT_SSHD_ERROR);
        assert(event.transport_operation == SSH_TRANSPORT_OP_UNKNOWN);
        assert(event.transport_cause == SSH_TRANSPORT_CAUSE_UNKNOWN);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: fatal: unrelated diagnostic mentions Broken pipe in peer text",
            &event) == 0);
        assert(event.type == SSH_EVENT_SSHD_FATAL);
        assert(event.transport_cause == SSH_TRANSPORT_CAUSE_UNKNOWN);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: fatal: Read from socket failed: Connection reset by peer [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_TRANSPORT_ERROR);
        assert(event.severity == SSH_LOG_SEVERITY_FATAL);
        assert(event.transport_operation == SSH_TRANSPORT_OP_READ);
        assert(event.transport_cause == SSH_TRANSPORT_CAUSE_CONNECTION_RESET);
        assert(event.auth_phase == SSH_AUTH_PHASE_PREAUTH);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: fatal: Write failed: Connection reset by peer [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_TRANSPORT_ERROR);
        assert(event.transport_operation == SSH_TRANSPORT_OP_WRITE);
        assert(event.transport_cause == SSH_TRANSPORT_CAUSE_CONNECTION_RESET);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: error: banner exchange: Connection timed out",
            &event) == 0);
        assert(event.type == SSH_EVENT_TRANSPORT_ERROR);
        assert(event.severity == SSH_LOG_SEVERITY_ERROR);
        assert(event.transport_operation == SSH_TRANSPORT_OP_IDENTIFICATION);
        assert(event.transport_cause == SSH_TRANSPORT_CAUSE_TIMEOUT);
        assert(event.auth_phase == SSH_AUTH_PHASE_UNKNOWN);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: error: kex_exchange_identification: Connection closed by remote host",
            &event) == 0);
        assert(event.type == SSH_EVENT_TRANSPORT_ERROR);
        assert(event.transport_operation == SSH_TRANSPORT_OP_KEY_EXCHANGE);
        assert(event.transport_cause == SSH_TRANSPORT_CAUSE_UNKNOWN);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: fatal: Write failed: Broken pipe",
            &event) == 0);
        assert(event.transport_cause == SSH_TRANSPORT_CAUSE_BROKEN_PIPE);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: fatal: Read from socket failed: unexpected EOF",
            &event) == 0);
        assert(event.transport_cause == SSH_TRANSPORT_CAUSE_EOF);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: fatal: Read from socket failed: Connection reset by peer",
            &event) == 0);
        assert(event.type == SSH_EVENT_TRANSPORT_ERROR);
        assert(event.transport_operation == SSH_TRANSPORT_OP_READ);
        assert(event.auth_phase == SSH_AUTH_PHASE_UNKNOWN);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:session): session opened for user jmzhu by (uid=0)",
            &event) == 0);
        assert(event.type == SSH_EVENT_SESSION_OPENED);
        assert(strcmp(event.username, "jmzhu") == 0);

        /* Session phrases embedded in unrelated diagnostics are not PAM events. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: error: unrelated diagnostic mentions pam_unix(sshd:session): session opened for user jmzhu by (uid=0)",
            &event) == 0);
        assert(event.type == SSH_EVENT_SSHD_ERROR);
        assert(!event.has_username);
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: error: unrelated diagnostic mentions pam_unix(sshd:session): session closed for user jmzhu by (uid=0)",
            &event) == 0);
        assert(event.type == SSH_EVENT_SSHD_ERROR);
        assert(!event.has_username);

        /* PAM session identities must be complete single tokens. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:session): session opened for user bad account by (uid=0)",
            &event) == 0);
        assert(event.type == SSH_EVENT_SESSION_OPENED);
        assert(!event.has_username);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:session): session closed for user bad account by (uid=1000)",
            &event) == 0);
        assert(event.type == SSH_EVENT_SESSION_CLOSED);
        assert(!event.has_username);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:session): session closed for user jmzhu by (uid=1000)",
            &event) == 0);
        assert(event.type == SSH_EVENT_SESSION_CLOSED);
        assert(event.has_username && strcmp(event.username, "jmzhu") == 0);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Server listening on 0.0.0.0 port 22.",
            &event) == 0);
        assert(event.type == SSH_EVENT_SERVER_LISTENING);
        assert(event.has_address && strcmp(event.address, "0.0.0.0") == 0);
        assert(event.has_port && event.port == 22);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Server listening on 0.0.0.0 port 22junk.",
            &event) == 0);
        assert(event.type == SSH_EVENT_SERVER_LISTENING);
        assert(event.has_address && !event.has_port);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Bad protocol version identification 'GET /' from 203.0.113.8 port 22junk",
            &event) == 0);
        assert(event.type == SSH_EVENT_BAD_PROTOCOL_VERSION);
        assert(event.has_address && !event.has_port);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Bad protocol version identification 'GET / HTTP/1.1' from 203.0.113.8 port 49152",
            &event) == 0);
        assert(event.type == SSH_EVENT_BAD_PROTOCOL_VERSION);
        assert(event.has_protocol_identification);
        assert(strcmp(event.protocol_identification, "GET / HTTP/1.1") == 0);
        assert(event.has_address && strcmp(event.address, "203.0.113.8") == 0);
        assert(event.has_port && event.port == 49152);

        /* Endpoint addresses are bare IP literals, not punctuation-trimmed text. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Bad protocol version identification 'GET /' from 203.0.113.8. port 49152",
            &event) == 0);
        assert(event.type == SSH_EVENT_BAD_PROTOCOL_VERSION);
        assert(!event.has_address && event.has_port && event.port == 49152);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Bad protocol version identification '' from 2001:db8::8 port 22",
            &event) == 0);
        assert(event.type == SSH_EVENT_BAD_PROTOCOL_VERSION);
        assert(event.has_protocol_identification && event.protocol_identification[0] == '\0');
        assert(event.has_address && strcmp(event.address, "2001:db8::8") == 0);

        /* FreeBSD 15.1 OpenSSH 10.0p2 kex.c source wording. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd-session[24200]: error: Bad remote protocol version identification: 'not-ssh'",
            &event) == 0);
        assert(event.type == SSH_EVENT_BAD_PROTOCOL_VERSION);
        assert(event.has_protocol_identification);
        assert(strcmp(event.protocol_identification, "not-ssh") == 0);
        assert(!event.has_address && !event.has_port);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd-session[24200]: error: Bad remote protocol version identification: 'unterminated",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Bad protocol version identification 'unterminated from 203.0.113.8 port 22",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Bad packet length 1819045217. [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_BAD_PACKET_LENGTH);
        assert(event.has_packet_length && event.packet_length == 1819045217U);
        assert(event.auth_phase == SSH_AUTH_PHASE_PREAUTH);

        /* A period is valid only as a complete punctuation token. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Bad packet length 1819045217.junk [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN && !event.has_packet_length);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Bad packet length 1819045217.",
            &event) == 0);
        assert(event.type == SSH_EVENT_BAD_PACKET_LENGTH);
        assert(event.has_packet_length && event.packet_length == 1819045217U);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Bad packet length 999999999999999999999999.",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN && !event.has_packet_length);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Corrupted MAC on input. [preauth]",
            &event) == 0);
        assert(event.type == SSH_EVENT_CORRUPTED_MAC);
        assert(event.auth_phase == SSH_AUTH_PHASE_PREAUTH);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Server listening on 0.0.0.0 port 22.",
            &event) == 0);
        assert(event.type == SSH_EVENT_SERVER_LISTENING);
        assert(event.has_address && strcmp(event.address, "0.0.0.0") == 0);
        assert(event.has_port && event.port == 22);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Server listening on 0.0.0.0. port 22.",
            &event) == 0);
        assert(event.type == SSH_EVENT_SERVER_LISTENING);
        assert(!event.has_address && event.has_port && event.port == 22);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Server listening on :: port 902.",
            &event) == 0);
        assert(event.type == SSH_EVENT_SERVER_LISTENING);
        assert(event.has_address && strcmp(event.address, "::") == 0);
        assert(event.has_port && event.port == 902);

        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: syslogin_perform_logout: logout() returned an error",
            &event) == 0);
        assert(event.type == SSH_EVENT_SYSLOGIN_LOGOUT_ERROR);

        /* OpenSSH sshd.c MaxStartups state and connection-drop diagnostics. */
        assert(ssh_parse_record(
            "Nov 30 16:00:00 airzox sshd[100]: error: beginning MaxStartups throttling",
            &event) == 0);
        assert(event.type == SSH_EVENT_MAXSTARTUPS_THROTTLING);
        assert(event.severity == SSH_LOG_SEVERITY_ERROR);

        assert(ssh_parse_record(
            "Nov 30 16:00:01 airzox sshd[100]: in MaxStartups throttling for 5m, 4 connections dropped",
            &event) == 0);
        assert(event.type == SSH_EVENT_MAXSTARTUPS_THROTTLING);

        assert(ssh_parse_record(
            "Nov 30 16:05:00 airzox sshd[100]: exited MaxStartups throttling after 5m, 4 connections dropped",
            &event) == 0);
        assert(event.type == SSH_EVENT_MAXSTARTUPS_RECOVERED);

        assert(ssh_parse_record(
            "Nov 30 16:00:02 airzox sshd[100]: drop connection #12 from [192.0.2.44]:54321 on [192.0.2.1]:2222 past MaxStartups",
            &event) == 0);
        assert(event.type == SSH_EVENT_MAXSTARTUPS_DROP);
        assert(event.has_address && strcmp(event.address, "192.0.2.44") == 0);
        assert(event.has_port && event.port == 54321);

        assert(ssh_parse_record(
            "Nov 30 16:00:03 airzox sshd[100]: drop connection #13 from [2001:db8::44]:54322 on [2001:db8::1]:2222 past MaxStartups",
            &event) == 0);
        assert(event.type == SSH_EVENT_MAXSTARTUPS_DROP);
        assert(event.has_address && strcmp(event.address, "2001:db8::44") == 0);
        assert(event.has_port && event.port == 54322);

        /* OpenSSH 10.0p2 uses the reason token "Maxstartups". */
        assert(ssh_parse_record(
            "Nov 30 16:00:03 airzox sshd[100]: drop connection #14 from [2001:db8::45]:54323 on [2001:db8::1]:2222 Maxstartups",
            &event) == 0);
        assert(event.type == SSH_EVENT_MAXSTARTUPS_DROP);
        assert(event.has_address && strcmp(event.address, "2001:db8::45") == 0);
        assert(event.has_port && event.port == 54323);

        /* PerSourcePenalties is a different policy and must not be conflated. */
        assert(ssh_parse_record(
            "Nov 30 16:00:04 airzox sshd[100]: drop connection #15 from [192.0.2.45]:54324 on [192.0.2.1]:2222 PerSourcePenalties",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);
        assert(!event.has_address && !event.has_port);

        /* OpenSSH PerSourcePenalties uses distinct penalty reasons. */
        assert(ssh_parse_record(
            "Nov 30 16:00:06 airzox sshd[100]: drop connection #0 from [192.0.2.46]:54325 on [192.0.2.1]:2222 penalty: failed authentication",
            &event) == 0);
        assert(event.type == SSH_EVENT_PERSOURCE_PENALTY_DROP);
        assert(event.has_address && strcmp(event.address, "192.0.2.46") == 0);
        assert(event.has_port && event.port == 54325);

        assert(ssh_parse_record(
            "Nov 30 16:00:07 airzox sshd[100]: drop connection #0 from [2001:db8::46]:54326 on [2001:db8::1]:2222 penalty: exceeded LoginGraceTime",
            &event) == 0);
        assert(event.type == SSH_EVENT_PERSOURCE_PENALTY_DROP);
        assert(event.has_address && strcmp(event.address, "2001:db8::46") == 0);
        assert(event.has_port && event.port == 54326);

        assert(ssh_parse_record(
            "Nov 30 16:00:08 airzox sshd[100]: PerSourcePenalties logging rate-limited: additional 82 connections dropped",
            &event) == 0);
        assert(event.type == SSH_EVENT_PERSOURCE_PENALTY_SUMMARY);
        assert(!event.has_address && !event.has_port);

        assert(ssh_parse_record(
            "Nov 30 16:00:08 airzox sshd[100]: PerSourcePenalties logging rate-limited: additional many connections dropped",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        assert(ssh_parse_record(
            "Nov 30 16:00:08 airzox sshd[100]: drop connection #0 from [192.0.2.46]:54325 on [192.0.2.1]:2222 penalty: arbitrary text",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);
        assert(!event.has_address && !event.has_port);

        /* srclimit_penalise deferred and activated state diagnostics. */
        assert(ssh_parse_record(
            "Nov 30 16:00:09 airzox sshd[100]: srclimit_penalise: ipv4: new 192.0.2.0/24 deferred penalty of 5 seconds for penalty: failed authentication",
            &event) == 0);
        assert(event.type == SSH_EVENT_PERSOURCE_PENALTY_DEFERRED);
        assert(!event.has_address && !event.has_port);

        assert(ssh_parse_record(
            "Nov 30 16:00:10 airzox sshd[100]: srclimit_penalise: ipv6: new 2001:db8::/64 deferred penalty of 1 seconds for penalty: connections without attempting authentication",
            &event) == 0);
        assert(event.type == SSH_EVENT_PERSOURCE_PENALTY_DEFERRED);

        assert(ssh_parse_record(
            "Nov 30 16:00:11 airzox sshd[100]: srclimit_penalise: ipv4: new 192.0.2.46/32 active penalty of 20 seconds for penalty: attempted authentication by invalid user",
            &event) == 0);
        assert(event.type == SSH_EVENT_PERSOURCE_PENALTY_ACTIVATED);

        /* The IPv6 CIDR contains colons; the parser must find the full delimiter. */
        assert(ssh_parse_record(
            "Nov 30 16:00:12 airzox sshd[100]: srclimit_penalise: 2001:db8::/64: activating ipv6 penalty of 20 seconds for penalty: exceeded LoginGraceTime",
            &event) == 0);
        assert(event.type == SSH_EVENT_PERSOURCE_PENALTY_ACTIVATED);

        assert(ssh_parse_record(
            "Nov 30 16:00:13 airzox sshd[100]: srclimit_penalise: 192.0.2.0/24: activating ipv4 penalty of 30 seconds for penalty: connection prohibited by RefuseConnection",
            &event) == 0);
        assert(event.type == SSH_EVENT_PERSOURCE_PENALTY_ACTIVATED);

        assert(ssh_parse_record(
            "Nov 30 16:00:14 airzox sshd[100]: srclimit_penalise: ipv4: new 192.0.2.0/24 deferred penalty of 2 seconds for penalty: caused crash",
            &event) == 0);
        assert(event.type == SSH_EVENT_PERSOURCE_PENALTY_DEFERRED);

        /* Unknown reasons, mismatched families, bad prefixes and durations stay unknown. */
        assert(ssh_parse_record(
            "Nov 30 16:00:15 airzox sshd[100]: srclimit_penalise: ipv4: new 2001:db8::/64 deferred penalty of 5 seconds for penalty: failed authentication",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        assert(ssh_parse_record(
            "Nov 30 16:00:16 airzox sshd[100]: srclimit_penalise: ipv4: new 192.0.2.0/33 deferred penalty of 5 seconds for penalty: failed authentication",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        assert(ssh_parse_record(
            "Nov 30 16:00:17 airzox sshd[100]: srclimit_penalise: ipv4: new 192.0.2.0/24 deferred penalty of 0 seconds for penalty: failed authentication",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        assert(ssh_parse_record(
            "Nov 30 16:00:18 airzox sshd[100]: srclimit_penalise: 192.0.2.0/24: activating ipv6 penalty of 20 seconds for penalty: failed authentication",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        assert(ssh_parse_record(
            "Nov 30 16:00:19 airzox sshd[100]: srclimit_penalise: ipv4: new 192.0.2.0/24 deferred penalty of 5 seconds for penalty: unknown reason",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        /* Malformed endpoint and malformed summary suffixes stay unclassified. */
        assert(ssh_parse_record(
            "Nov 30 16:00:04 airzox sshd[100]: drop connection #13 from [not-an-ip]:54322 on [192.0.2.1]:2222 past MaxStartups",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);
        assert(!event.has_address && !event.has_port);

        assert(ssh_parse_record(
            "Nov 30 16:00:05 airzox sshd[100]: exited MaxStartups throttling after 5m, four connections dropped",
            &event) == 0);
        assert(event.type == SSH_EVENT_UNKNOWN);

        assert(ssh_parse_record("not a syslog record", &event) == -1);

        /* Strict syslog envelope validation: month, day and clock ranges. */
        assert(ssh_parse_record(
            "Xan 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 192.0.2.1 port 22 ssh2",
            &event) == -1);
        assert(ssh_parse_record(
            "Dec 00 06:55:46 LabSZ sshd[24200]: Failed password for root from 192.0.2.1 port 22 ssh2",
            &event) == -1);
        assert(ssh_parse_record(
            "Dec 32 06:55:46 LabSZ sshd[24200]: Failed password for root from 192.0.2.1 port 22 ssh2",
            &event) == -1);
        assert(ssh_parse_record(
            "Feb 30 06:55:46 LabSZ sshd[24200]: Failed password for root from 192.0.2.1 port 22 ssh2",
            &event) == -1);
        assert(ssh_parse_record(
            "Apr 31 06:55:46 LabSZ sshd[24200]: Failed password for root from 192.0.2.1 port 22 ssh2",
            &event) == -1);
        assert(ssh_parse_record(
            "Feb 29 06:55:46 LabSZ sshd[24200]: Failed password for root from 192.0.2.1 port 22 ssh2",
            &event) == 0);
        assert(ssh_parse_record(
            "Dec 10 24:00:00 LabSZ sshd[24200]: Failed password for root from 192.0.2.1 port 22 ssh2",
            &event) == -1);
        assert(ssh_parse_record(
            "Dec 10 06:60:00 LabSZ sshd[24200]: Failed password for root from 192.0.2.1 port 22 ssh2",
            &event) == -1);
        assert(ssh_parse_record(
            "Dec 10 06:55:60 LabSZ sshd[24200]: Failed password for root from 192.0.2.1 port 22 ssh2",
            &event) == -1);

        /* The process token must have a numeric, non-zero PID and exact syntax. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd-auth[abc]: Failed password for root from 192.0.2.1 port 22 ssh2",
            &event) == -1);
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[0]: Failed password for root from 192.0.2.1 port 22 ssh2",
            &event) == -1);
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]junk: Failed password for root from 192.0.2.1 port 22 ssh2",
            &event) == -1);
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd-session[314]: Accepted publickey for jmzhu from 2001:db8::1 port 22 ssh2",
            &event) == 0);

        /* FreeBSD auth.log may omit the hostname before sshd-session[PID]. */
        assert(ssh_parse_record(
            "Nov 30 15:15:41 sshd-session[19751]: Accepted keyboard-interactive/pam for warbotz from 10.26.48.66 port 42738 ssh2",
            &event) == 0);
        assert(event.type == SSH_EVENT_ACCEPTED_KEYBOARD_INTERACTIVE);
        assert(event.auth_result == SSH_AUTH_RESULT_ACCEPTED);
        assert(event.has_username && strcmp(event.username, "warbotz") == 0);
        assert(event.has_address && strcmp(event.address, "10.26.48.66") == 0);
        assert(event.has_port && event.port == 42738);
        assert(event.hostname[0] == '\0');

        /*
         * FreeBSD's OpenSSH 10.0p2 split also emits auth records from
         * sshd-auth; hostname-less syslog envelopes must preserve that
         * process identity and the normalized authentication fields.
         */
        assert(ssh_parse_record(
            "Nov 30 15:15:42 sshd-auth[19752]: Failed keyboard-interactive/pam for invalid user guest from 2001:db8::66 port 42739 ssh2 [preauth]",
            &event) == 0);
        assert(event.process_kind == SSH_PROCESS_SSHD_AUTH);
        assert(event.hostname[0] == '\0');
        assert(event.type == SSH_EVENT_FAILED_KEYBOARD_INTERACTIVE);
        assert(event.auth_result == SSH_AUTH_RESULT_FAILED);
        assert(event.auth_method == SSH_AUTH_METHOD_KEYBOARD_INTERACTIVE);
        assert(event.invalid_user && event.has_username);
        assert(strcmp(event.username, "guest") == 0);
        assert(event.has_address && strcmp(event.address, "2001:db8::66") == 0);
        assert(event.has_port && event.port == 42739);
        assert(event.auth_phase == SSH_AUTH_PHASE_PREAUTH);

        /* Valid auth.log records from other services are ignored, not malformed. */
        assert(ssh_parse_record(
            "Nov 30 15:18:11 airzox sudo[22942]: warbotz : COMMAND=/bin/cat /var/log/auth.log",
            &event) == 1);
        assert(ssh_parse_record(
            "Nov 30 12:00:00 airzox newsyslog[16119]: logfile turned over due to size>1000K",
            &event) == 1);

        /* Length-aware parsing must reject binary NULs, not ignore suffix bytes. */
        {
            static const char binary_record[] =
                "Dec 10 06:55:46 LabSZ sshd[24200]: first\0hidden";
            static const char valid_record[] =
                "Dec 10 06:55:46 LabSZ sshd[24200]: first";
            assert(ssh_parse_record_n(binary_record,
                                      sizeof(binary_record) - 1, &event) == -1);
            assert(ssh_parse_record_n(valid_record,
                                      sizeof(valid_record) - 1, &event) == 0);
        }

        /* A decimal port with many digits must not wrap and become valid. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 192.0.2.1 port 999999999999999999999999999999999999999999 ssh2",
            &event) == 0);
        assert(!event.has_port);

        /* Oversized usernames are never silently truncated into an identity. */
        {
            char long_user[512];
            char long_session[512];
            const char *prefix =
                "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for ";
            const char *suffix = " from 192.0.2.1 port 22 ssh2";
            const char *open_prefix =
                "Dec 10 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:session): session opened for user ";
            const char *close_prefix =
                "Dec 10 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:session): session closed for user ";
            const char *session_suffix = " by (uid=0)";
            size_t pos = strlen(prefix);
            memcpy(long_user, prefix, pos);
            memset(long_user + pos, 'u', 200);
            pos += 200;
            memcpy(long_user + pos, suffix, strlen(suffix) + 1);
            assert(ssh_parse_record(long_user, &event) == 0);
            assert(!event.has_username);
            assert(event.has_address);

            pos = strlen(open_prefix);
            memcpy(long_session, open_prefix, pos);
            memset(long_session + pos, 's', 200);
            pos += 200;
            memcpy(long_session + pos, session_suffix,
                   strlen(session_suffix) + 1);
            assert(ssh_parse_record(long_session, &event) == 0);
            assert(event.type == SSH_EVENT_SESSION_OPENED);
            assert(!event.has_username);

            pos = strlen(close_prefix);
            memcpy(long_session, close_prefix, pos);
            memset(long_session + pos, 's', 200);
            pos += 200;
            memcpy(long_session + pos, session_suffix,
                   strlen(session_suffix) + 1);
            assert(ssh_parse_record(long_session, &event) == 0);
            assert(event.type == SSH_EVENT_SESSION_CLOSED);
            assert(!event.has_username);
        }

        /* Reject embedded line breaks and overlong message bodies, not truncate them. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: first line\nsecond line",
            &event) == -1);
        /* A newline in the envelope must not let token parsing cross records. */
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ\nsshd[24200]: first",
            &event) == -1);
        assert(ssh_parse_record(
            "Dec 10 06:55:46\nLabSZ sshd[24200]: first",
            &event) == -1);
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: first\rline",
            &event) == -1);
        assert(ssh_parse_record(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 192.0.2.1 port 22 ssh2\r\n",
            &event) == 0);
        {
            char oversized[1200];
            const char *prefix =
                "Dec 10 06:55:46 LabSZ sshd[24200]: ";
            size_t prefix_len = strlen(prefix);
            memcpy(oversized, prefix, prefix_len);
            memset(oversized + prefix_len, 'A',
                   sizeof(oversized) - prefix_len - 1);
            oversized[sizeof(oversized) - 1] = '\0';
            assert(ssh_parse_record(oversized, &event) == -1);
        }
    }

    return 0;
}
