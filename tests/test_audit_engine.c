#include "audit_engine.h"
#include "path_security.h"

#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>

#include <assert.h>
#include <stdio.h>
#include <string.h>

int
main(void)
{
    struct audit_check_result result;
    const struct audit_check_descriptor *check;

    {
        size_t count = 0;
        assert(audit_engine_test_bsm_count_auditd_processes(
            "PID COMM OSREL PATH\n"
            " 100 auditd 1501000 /usr/sbin/auditd\n"
            " 101 sshd 1501000 /usr/sbin/sshd\n"
            " 102 auditd 1501000 /usr/sbin/auditd\n", &count) == 0);
        assert(count == 2);
        assert(audit_engine_test_bsm_count_auditd_processes(
            "PID COMM OSREL PATH\n"
            " 100 auditd 1501000 /tmp/auditd\n", &count) == 0);
        assert(count == 0);
        assert(audit_engine_test_bsm_count_auditd_processes(
            "PID COMM OSREL PATH\n"
            " invalid auditd 1501000 /usr/sbin/auditd\n", &count) == -1);
        assert(audit_engine_test_bsm_count_auditd_processes(
            "unexpected header\n", &count) == -1);
        assert(audit_engine_test_bsm_count_auditd_processes(NULL, &count) == -1);
    }

    {
        const char *const hardened[6] = {
            "SMB3_11", "required", "ntlmv2-only", "No", "Never", "2"
        };
        const char *const legacy_ntlm[6] = {
            "SMB3_11", "required", "ntlmv1-permitted", "Yes", "Never", "2"
        };
        const char *const mschap[6] = {
            "SMB3_11", "required", "mschapv2-and-ntlmv2-only", "No", "Never", "2"
        };
        const char *const guest_mapping[6] = {
            "SMB3_11", "required", "ntlmv2-only", "No", "Bad User", "2"
        };
        size_t failures = 99, warnings = 99;

        assert(audit_engine_test_samba_effective_policy(
            hardened, &failures, &warnings) == AUDIT_STATUS_PASS);
        assert(failures == 0 && warnings == 0);
        assert(audit_engine_test_samba_effective_policy(
            legacy_ntlm, &failures, &warnings) == AUDIT_STATUS_FAIL);
        assert(failures == 2 && warnings == 0);
        assert(audit_engine_test_samba_effective_policy(
            mschap, &failures, &warnings) == AUDIT_STATUS_WARN);
        assert(failures == 0 && warnings == 1);
        assert(audit_engine_test_samba_effective_policy(
            guest_mapping, &failures, &warnings) == AUDIT_STATUS_FAIL);
        assert(failures == 1 && warnings == 0);
        assert(audit_engine_test_samba_effective_policy(
            NULL, &failures, &warnings) == AUDIT_STATUS_ERROR);
    }

    assert(audit_engine_test_authorized_key_noninteractive_shell("/sbin/nologin") == 1);
    assert(audit_engine_test_authorized_key_noninteractive_shell("/usr/sbin/nologin") == 1);
    assert(audit_engine_test_authorized_key_noninteractive_shell("/bin/false") == 1);
    assert(audit_engine_test_authorized_key_noninteractive_shell("/bin/sh") == 0);
    assert(audit_engine_test_authorized_key_noninteractive_shell("/bin/notnologin") == 0);
    assert(audit_engine_test_authorized_key_noninteractive_shell("") == 0);

    assert(audit_engine_test_ssh_weak_algorithms("aes128-cbc,aes256-gcm@openssh.com", 0) == 1);
    assert(audit_engine_test_ssh_weak_algorithms("aes256-gcm@openssh.com,chacha20-poly1305@openssh.com", 0) == 0);
    assert(audit_engine_test_ssh_weak_algorithms("hmac-sha1,hmac-sha2-256", 1) == 1);
    assert(audit_engine_test_ssh_weak_algorithms("hmac-sha1-etm@openssh.com", 1) == 1);
    assert(audit_engine_test_ssh_weak_algorithms("hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com", 1) == 0);
    assert(audit_engine_test_ssh_weak_algorithms("diffie-hellman-group1-sha1,curve25519-sha256", 2) == 1);
    assert(audit_engine_test_ssh_weak_algorithms("not-aes128-cbc", 0) == 0);
    assert(audit_engine_test_ssh_weak_algorithms("", 0) == -1);
    assert(audit_engine_test_ssh_weak_algorithms("aes128-cbc", 3) == -1);
    assert(audit_engine_test_ssh_access_list_count("") == 0);
    assert(audit_engine_test_ssh_access_list_count("alice bob group\tcarol") == 4);
    assert(audit_engine_test_ssh_access_list_count(NULL) == -1);
    assert(audit_engine_test_ssh_authentication_policy_needs_review(0, 0, 1, 0) == 0);
    assert(audit_engine_test_ssh_authentication_policy_needs_review(0, 0, 1, 1) == 1);
    assert(audit_engine_test_ssh_authentication_policy_needs_review(0, 1, 1, 0) == 1);
    assert(audit_engine_test_ssh_authentication_policy_needs_review(1, 0, 1, 0) == 1);
    assert(audit_engine_test_ssh_authentication_policy_needs_review(0, 0, 0, 0) == 1);
    assert(audit_engine_test_ssh_root_login_needs_review("no") == 0);
    assert(audit_engine_test_ssh_root_login_needs_review("prohibit-password") == 1);
    assert(audit_engine_test_ssh_root_login_needs_review("forced-commands-only") == 1);
    assert(audit_engine_test_ssh_root_login_needs_review("yes") == 1);
    assert(audit_engine_test_ssh_root_login_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_root_login_needs_review(NULL) == 1);

    assert(audit_engine_test_ssh_max_auth_tries_needs_review("4") == 0);
    assert(audit_engine_test_ssh_max_auth_tries_needs_review("6") == 1);
    assert(audit_engine_test_ssh_max_auth_tries_needs_review("0") == 1);
    assert(audit_engine_test_ssh_max_auth_tries_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_max_auth_tries_needs_review(NULL) == 1);
    assert(audit_engine_test_ssh_login_grace_time_needs_review("30s") == 0);
    assert(audit_engine_test_ssh_login_grace_time_needs_review("60s") == 0);
    assert(audit_engine_test_ssh_login_grace_time_needs_review("61s") == 1);
    assert(audit_engine_test_ssh_login_grace_time_needs_review("1m") == 0);
    assert(audit_engine_test_ssh_login_grace_time_needs_review("0") == 1);
    assert(audit_engine_test_ssh_login_grace_time_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_login_grace_time_needs_review(NULL) == 1);
    assert(audit_engine_test_ssh_forwarding_policy_needs_review(0, 0, 0) == 0);
    assert(audit_engine_test_ssh_forwarding_policy_needs_review(1, 0, 0) == 1);
    assert(audit_engine_test_ssh_forwarding_policy_needs_review(0, 1, 0) == 1);
    assert(audit_engine_test_ssh_forwarding_policy_needs_review(0, 0, 1) == 1);
    assert(audit_engine_test_ssh_forwarding_policy_needs_review(1, 1, 1) == 1);
    assert(audit_engine_test_ssh_gateway_ports_needs_review("no") == 0);
    assert(audit_engine_test_ssh_gateway_ports_needs_review("yes") == 1);
    assert(audit_engine_test_ssh_gateway_ports_needs_review("clientspecified") == 1);
    assert(audit_engine_test_ssh_gateway_ports_needs_review(NULL) == 1);
    assert(audit_engine_test_ssh_user_environment_needs_review("no") == 0);
    assert(audit_engine_test_ssh_user_environment_needs_review("yes") == 1);
    assert(audit_engine_test_ssh_user_environment_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_user_environment_needs_review(NULL) == 1);
    assert(audit_engine_test_ssh_user_rc_needs_review("no") == 0);
    assert(audit_engine_test_ssh_user_rc_needs_review("yes") == 1);
    assert(audit_engine_test_ssh_user_rc_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_user_rc_needs_review(NULL) == 1);
    assert(audit_engine_test_ssh_tunnel_needs_review("no") == 0);
    assert(audit_engine_test_ssh_tunnel_needs_review("yes") == 1);
    assert(audit_engine_test_ssh_tunnel_needs_review("point-to-point") == 1);
    assert(audit_engine_test_ssh_tunnel_needs_review("ethernet") == 1);
    assert(audit_engine_test_ssh_tunnel_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_tunnel_needs_review(NULL) == 1);
    assert(audit_engine_test_ssh_strict_modes_needs_review("yes") == 0);
    assert(audit_engine_test_ssh_strict_modes_needs_review("no") == 1);
    assert(audit_engine_test_ssh_strict_modes_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_strict_modes_needs_review(NULL) == 1);

    {
        char strict_modes[16];
        assert(audit_engine_test_sshd_strict_modes_value(
            "permitrootlogin no\nstrictmodes yes\n",
            strict_modes, sizeof(strict_modes)) == 0);
        assert(strcmp(strict_modes, "yes") == 0);
        assert(audit_engine_test_sshd_strict_modes_value(
            "permitrootlogin no\nstrictmodes no\n",
            strict_modes, sizeof(strict_modes)) == 0);
        assert(strcmp(strict_modes, "no") == 0);
        assert(audit_engine_test_sshd_strict_modes_value(
            "permitrootlogin no\n",
            strict_modes, sizeof(strict_modes)) == -1);
    }

    assert(audit_engine_test_ssh_max_sessions_needs_review("10") == 0);
    assert(audit_engine_test_ssh_max_sessions_needs_review("1") == 0);
    assert(audit_engine_test_ssh_max_sessions_needs_review("11") == 1);
    assert(audit_engine_test_ssh_max_sessions_needs_review("0") == 1);
    assert(audit_engine_test_ssh_max_sessions_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_max_sessions_needs_review(NULL) == 1);

    assert(audit_engine_test_ssh_log_level_needs_review("VERBOSE") == 0);
    assert(audit_engine_test_ssh_log_level_needs_review("INFO") == 1);
    assert(audit_engine_test_ssh_log_level_needs_review("DEBUG") == 1);
    assert(audit_engine_test_ssh_log_level_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_log_level_needs_review(NULL) == 1);

    assert(audit_engine_test_ssh_accept_env_needs_review("") == 0);
    assert(audit_engine_test_ssh_accept_env_needs_review("LANG LC_*") == 1);
    assert(audit_engine_test_ssh_accept_env_needs_review("FOO") == 1);
    assert(audit_engine_test_ssh_accept_env_needs_review(NULL) == 1);

    assert(audit_engine_test_ssh_expose_auth_info_needs_review("no") == 0);
    assert(audit_engine_test_ssh_expose_auth_info_needs_review("yes") == 1);
    assert(audit_engine_test_ssh_expose_auth_info_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_expose_auth_info_needs_review(NULL) == 1);

    assert(audit_engine_test_ssh_permit_open_needs_review("none") == 0);
    assert(audit_engine_test_ssh_permit_open_needs_review("any") == 1);
    assert(audit_engine_test_ssh_permit_open_needs_review("host.example:22") == 0);
    assert(audit_engine_test_ssh_permit_open_needs_review(NULL) == 1);
    assert(audit_engine_test_ssh_permit_open_needs_review("") == 1);

    assert(audit_engine_test_ssh_permit_listen_needs_review("none") == 0);
    assert(audit_engine_test_ssh_permit_listen_needs_review("any") == 1);
    assert(audit_engine_test_ssh_permit_listen_needs_review("127.0.0.1:8080") == 0);
    assert(audit_engine_test_ssh_permit_listen_needs_review(NULL) == 1);
    assert(audit_engine_test_ssh_permit_listen_needs_review("") == 1);

    assert(audit_engine_test_ssh_disable_forwarding_needs_review("yes") == 0);
    assert(audit_engine_test_ssh_disable_forwarding_needs_review("no") == 1);
    assert(audit_engine_test_ssh_disable_forwarding_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_disable_forwarding_needs_review(NULL) == 1);
    assert(audit_engine_test_ssh_disable_forwarding_is_effective("yes") == 1);
    assert(audit_engine_test_ssh_disable_forwarding_is_effective("no") == 0);
    assert(audit_engine_test_ssh_disable_forwarding_is_effective("invalid") == 0);
    assert(audit_engine_test_ssh_disable_forwarding_is_effective(NULL) == 0);





    assert(audit_engine_test_ssh_authentication_methods_needs_review("publickey,keyboard-interactive") == 0);
    assert(audit_engine_test_ssh_authentication_methods_needs_review("any") == 1);
    assert(audit_engine_test_ssh_authentication_methods_needs_review("invalid!") == 1);
    assert(audit_engine_test_ssh_authentication_methods_needs_review(NULL) == 1);

    assert(audit_engine_test_ssh_keyboard_interactive_authentication_needs_review("no") == 0);
    assert(audit_engine_test_ssh_keyboard_interactive_authentication_needs_review("yes") == 1);
    assert(audit_engine_test_ssh_keyboard_interactive_authentication_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_keyboard_interactive_authentication_needs_review(NULL) == 1);

    assert(audit_engine_test_ssh_gssapi_authentication_needs_review("no") == 0);
    assert(audit_engine_test_ssh_gssapi_authentication_needs_review("yes") == 1);
    assert(audit_engine_test_ssh_gssapi_authentication_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_gssapi_authentication_needs_review(NULL) == 1);

    assert(audit_engine_test_ssh_hostbased_authentication_needs_review("no") == 0);
    assert(audit_engine_test_ssh_hostbased_authentication_needs_review("yes") == 1);
    assert(audit_engine_test_ssh_hostbased_authentication_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_hostbased_authentication_needs_review(NULL) == 1);

    assert(audit_engine_test_ssh_max_startups_needs_review("10:30:100") == 0);
    assert(audit_engine_test_ssh_max_startups_needs_review("5:20:50") == 0);
    assert(audit_engine_test_ssh_max_startups_needs_review("11:30:100") == 1);
    assert(audit_engine_test_ssh_max_startups_needs_review("10:31:100") == 1);
    assert(audit_engine_test_ssh_max_startups_needs_review("10:30:101") == 1);
    assert(audit_engine_test_ssh_max_startups_needs_review("20:30:10") == 1);
    assert(audit_engine_test_ssh_max_startups_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_max_startups_needs_review("10:30") == 1);
    assert(audit_engine_test_ssh_max_startups_needs_review(NULL) == 1);

    assert(audit_engine_test_ssh_stream_local_forwarding_needs_review("no") == 0);
    assert(audit_engine_test_ssh_stream_local_forwarding_needs_review("yes") == 1);
    assert(audit_engine_test_ssh_stream_local_forwarding_needs_review("all") == 1);
    assert(audit_engine_test_ssh_stream_local_forwarding_needs_review("local") == 1);
    assert(audit_engine_test_ssh_stream_local_forwarding_needs_review("remote") == 1);
    assert(audit_engine_test_ssh_stream_local_forwarding_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_stream_local_forwarding_needs_review(NULL) == 1);

    assert(audit_engine_test_ssh_client_alive_interval_needs_review("300") == 0);
    assert(audit_engine_test_ssh_client_alive_interval_needs_review("1") == 0);
    assert(audit_engine_test_ssh_client_alive_interval_needs_review("0") == 1);
    assert(audit_engine_test_ssh_client_alive_interval_needs_review("901") == 1);
    assert(audit_engine_test_ssh_client_alive_interval_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_client_alive_interval_needs_review(NULL) == 1);
    assert(audit_engine_test_ssh_client_alive_count_max_needs_review("3") == 0);
    assert(audit_engine_test_ssh_client_alive_count_max_needs_review("1") == 0);
    assert(audit_engine_test_ssh_client_alive_count_max_needs_review("0") == 1);
    assert(audit_engine_test_ssh_client_alive_count_max_needs_review("4") == 1);
    assert(audit_engine_test_ssh_client_alive_count_max_needs_review("invalid") == 1);
    assert(audit_engine_test_ssh_client_alive_count_max_needs_review(NULL) == 1);

    assert(audit_engine_test_authorized_key_options(
        "command=\"/usr/bin/id\" ssh-ed25519 AAAA") == 1);
    assert(audit_engine_test_authorized_key_options(
        "environment=\"FOO=bar\" ssh-ed25519 AAAA") == 1);
    assert(audit_engine_test_authorized_key_options(
        "from=\"command=echo,10.0.0.0/8\" ssh-ed25519 AAAA") == 0);
    assert(audit_engine_test_authorized_key_options(
        "permitopen=\"host:22\",no-pty ssh-ed25519 AAAA") == 0);
    assert(audit_engine_test_authorized_key_options(
        "commandish=\"value\" ssh-ed25519 AAAA") == 0);
    assert(audit_engine_test_authorized_key_options(
        "environmental=\"value\" ssh-ed25519 AAAA") == 0);
    assert(audit_engine_test_authorized_key_options(
        "ssh-ed25519 AAAA") == 0);
    assert(audit_engine_test_authorized_key_options(
        "command=\"unterminated ssh-ed25519 AAAA") == -1);

    assert(audit_engine_check_count() == 64);
    check = audit_engine_check_at(0);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-PLATFORM-001") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_NONE);
    check = audit_engine_check_at(1);
    assert(check != NULL);
    assert(strcmp(check->check_id, "AUTH-ACCOUNTS-001") == 0);
    assert(strcmp(check->category, "accounts") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_NONE);
    check = audit_engine_check_at(2);
    assert(check != NULL);
    assert(strcmp(check->check_id, "AUTH-ACCOUNTS-002") == 0);
    assert(strcmp(check->category, "accounts") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_NONE);
    check = audit_engine_check_at(3);
    assert(check != NULL);
    assert(strcmp(check->check_id, "AUTH-ACCOUNTS-003") == 0);
    assert(strcmp(check->category, "accounts") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_NONE);
    check = audit_engine_check_at(4);
    assert(check != NULL);
    assert(strcmp(check->check_id, "AUTH-ACCOUNTS-004") == 0);
    assert(strcmp(check->category, "accounts") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_NONE);
    check = audit_engine_check_at(5);
    assert(check != NULL);
    assert(strcmp(check->check_id, "AUTH-ACCOUNTS-005") == 0);
    assert(strcmp(check->category, "accounts") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_NONE);
    check = audit_engine_check_at(6);
    assert(check != NULL);
    assert(strcmp(check->check_id, "AUTH-ACCOUNTS-006") == 0);
    assert(strcmp(check->category, "accounts") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_NONE);
    check = audit_engine_check_at(32);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-BOOT-003") == 0);
    check = audit_engine_check_at(33);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-KERNEL-013") == 0);
    check = audit_engine_check_at(34);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-BOOT-004") == 0);
    check = audit_engine_check_at(35);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-STORAGE-001") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_NONE);
    check = audit_engine_check_at(36);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-STORAGE-002") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_NONE);
    check = audit_engine_check_at(37);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-STORAGE-003") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_NONE);
    check = audit_engine_check_at(38);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-STORAGE-004") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_NONE);
    check = audit_engine_check_at(39);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-STORAGE-005") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    check = audit_engine_check_at(40);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-001") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    check = audit_engine_check_at(41);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-002") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    check = audit_engine_check_at(42);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-003") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    check = audit_engine_check_at(43);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-004") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(44, "system", NULL));
    assert(audit_engine_selection_matches(44, NULL, "SYS-FILES-005"));
    check = audit_engine_check_at(45);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-006") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(45, "system", NULL));
    assert(audit_engine_selection_matches(45, NULL, "SYS-FILES-006"));
    {
        int rc = audit_engine_run_check(44, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-FILES-005") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "files_checked=") != NULL);
            assert(strstr(result.evidence, "immutable_files=") != NULL);
            assert(strstr(result.evidence, "append_only_files=") != NULL);
            assert(strcmp(result.source,
                          "path_open_file+fstat:st_flags") == 0);
        }
    }

    check = audit_engine_check_at(45);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-006") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);

    {
        int rc = audit_engine_run_check(45, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-FILES-006") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "files_checked=") != NULL);
            assert(strstr(result.evidence, "extended_acl_files=") != NULL);
            assert(strcmp(result.source,
                          "path_open_file+fstat+acl_get_fd_np+acl_is_trivial_np") == 0);
        }
    }

    check = audit_engine_check_at(46);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-007") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    check = audit_engine_check_at(53);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-INTEGRITY-001") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    check = audit_engine_check_at(54);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-SERVICES-001") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    check = audit_engine_check_at(55);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-AUDIT-001") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(55, "system", NULL));
    assert(audit_engine_selection_matches(55, NULL, "SYS-AUDIT-001"));
    {
        int rc = audit_engine_run_check(55, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-AUDIT-001") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status == AUDIT_STATUS_INFO ||
            result.status == AUDIT_STATUS_WARN) {
            assert(strstr(result.evidence, "auditd_boot_enabled=") != NULL);
            assert(strstr(result.evidence, "audit_control_present=") != NULL);
            assert(strstr(result.evidence, "kernel_audit_condition=") != NULL);
            assert(strstr(result.evidence, "audit_runtime_query_error=0") != NULL);
            assert(strstr(result.evidence, "auditd_process_state=not_queried") != NULL);
            assert(strstr(result.evidence, "trail_contents=not_read") != NULL);
            if (strstr(result.evidence, "auditd_boot_enabled=0") != NULL &&
                strstr(result.evidence, "kernel_audit_condition=noaudit") != NULL) {
                assert(strcmp(result.summary,
                    "bsm_auditing_not_enabled_configuration_inventory_completed") == 0);
                assert(strcmp(result.recommendation,
                    "bsm_is_not_active_review_whether_auditd_should_be_enabled_for_host_role") == 0);
            }
        }
    }
    check = audit_engine_check_at(56);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-AUDIT-002") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(56, "system", NULL));
    assert(audit_engine_selection_matches(56, NULL, "SYS-AUDIT-002"));
    {
        int rc = audit_engine_run_check(56, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-AUDIT-002") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status == AUDIT_STATUS_INFO ||
            result.status == AUDIT_STATUS_WARN) {
            assert(strstr(result.evidence, "kernel_audit_condition=") != NULL);
            assert(strstr(result.evidence, "auditd_processes=") != NULL);
            assert(strstr(result.evidence, "trail_regular_files=") != NULL);
            assert(strstr(result.evidence, "trail_directories=") != NULL);
            assert(strstr(result.evidence, "trail_symlinks=") != NULL);
            assert(strstr(result.evidence, "trail_special_entries=") != NULL);
            assert(strstr(result.evidence, "trail_nonregular_entries=") != NULL);
            assert(strstr(result.evidence, "trail_contents=not_read") != NULL);
            assert(strstr(result.evidence, "trail_names=not_disclosed") != NULL);
            if (strstr(result.evidence, "kernel_audit_condition=noaudit") != NULL &&
                strstr(result.evidence, "auditd_processes=0") != NULL) {
                assert(strcmp(result.summary,
                    "bsm_auditing_not_active_runtime_inventory_completed") == 0);
                assert(strcmp(result.recommendation,
                    "bsm_is_not_active_review_whether_auditd_should_be_enabled_for_host_role") == 0);
            }
        }
    }
    check = audit_engine_check_at(57);
    assert(check != NULL);
    assert(strcmp(check->check_id, "NET-PF-001") == 0);
    assert(strcmp(check->category, "network") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(57, "network", NULL));
    assert(audit_engine_selection_matches(57, NULL, "NET-PF-001"));
    check = audit_engine_check_at(58);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-PKG-002") == 0);
    assert(strcmp(check->category, "vulnerability") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(58, "vulnerability", NULL));
    assert(!audit_engine_selection_matches(58, "system", NULL));
    assert(audit_engine_selection_matches(58, NULL, "SYS-PKG-002"));
    check = audit_engine_check_at(59);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-PKG-003") == 0);
    assert(strcmp(check->category, "vulnerability") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(59, "vulnerability", NULL));
    assert(!audit_engine_selection_matches(59, "system", NULL));
    assert(audit_engine_selection_matches(59, NULL, "SYS-PKG-003"));

    assert(audit_engine_selection_matches(0, "system", NULL));
    assert(audit_engine_selection_matches(1, "accounts", NULL));
    assert(audit_engine_selection_matches(1, NULL, "AUTH-ACCOUNTS-001"));
    assert(!audit_engine_selection_matches(0, "network", NULL));
    assert(!audit_engine_selection_matches(1, "system", NULL));
    assert(audit_engine_selection_matches(2, "accounts", NULL));
    assert(audit_engine_selection_matches(2, NULL, "AUTH-ACCOUNTS-002"));
    assert(audit_engine_selection_matches(3, "accounts", NULL));
    assert(audit_engine_selection_matches(3, NULL, "AUTH-ACCOUNTS-003"));
    assert(audit_engine_selection_matches(4, "accounts", NULL));
    assert(audit_engine_selection_matches(4, NULL, "AUTH-ACCOUNTS-004"));
    assert(audit_engine_selection_matches(5, "accounts", NULL));
    assert(audit_engine_selection_matches(5, NULL, "AUTH-ACCOUNTS-005"));
    assert(audit_engine_selection_matches(6, "accounts", NULL));
    assert(audit_engine_selection_matches(6, NULL, "AUTH-ACCOUNTS-006"));
    assert(audit_engine_selection_matches(7, "accounts", NULL));
    assert(audit_engine_selection_matches(7, NULL, "AUTH-ACCOUNTS-007"));
    check = audit_engine_check_at(11);
    assert(check != NULL);
    assert(strcmp(check->check_id, "AUTH-ACCOUNTS-011") == 0);
    assert(strcmp(check->category, "accounts") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(11, "accounts", NULL));
    assert(audit_engine_selection_matches(11, NULL, "AUTH-ACCOUNTS-011"));
    assert(audit_engine_selection_matches(12, "ssh", NULL));
    assert(audit_engine_selection_matches(12, NULL, "AUTH-SSH-001"));
    assert(audit_engine_selection_matches(12, "ssh", NULL));
    assert(audit_engine_selection_matches(13, NULL, "AUTH-SSH-002"));
    assert(audit_engine_selection_matches(14, "ssh", NULL));
    assert(audit_engine_selection_matches(17, "ssh", NULL));
    assert(audit_engine_selection_matches(17, NULL, "AUTH-SSH-006"));
    assert(audit_engine_selection_matches(14, NULL, "AUTH-SSH-003"));
    assert(!audit_engine_selection_matches(0, NULL, "UNKNOWN-CHECK"));

    assert(audit_engine_run_check(0, &result) == 0);
    assert(result.schema_version == AUDIT_SCHEMA_VERSION);
    assert(strcmp(result.check_id, "SYS-PLATFORM-001") == 0);
    assert(result.status == AUDIT_STATUS_INFO);
    assert(result.severity == AUDIT_SEVERITY_INFO);
    assert(result.evidence[0] != '\0');
    assert(result.source[0] != '\0');
    assert(result.platform[0] != '\0');
    assert(result.timestamp[0] != '\0');
    assert(result.duration_ms >= 0);

    assert(audit_engine_run_check(1, &result) == 0);
    assert(strcmp(result.check_id, "AUTH-ACCOUNTS-001") == 0);
    assert(result.category[0] != '\0');
    assert(result.status == AUDIT_STATUS_PASS ||
           result.status == AUDIT_STATUS_WARN);
    assert(strstr(result.evidence, "accounts=") != NULL);
    assert(strstr(result.evidence, "unexpected_duplicate_uid_groups=") != NULL);
    assert(strcmp(result.source, "getpwent") == 0);
    assert(result.duration_ms >= 0);

    assert(audit_engine_run_check(2, &result) == 0);
    assert(strcmp(result.check_id, "AUTH-ACCOUNTS-002") == 0);
    assert(result.status == AUDIT_STATUS_PASS ||
           result.status == AUDIT_STATUS_WARN);
    assert(strstr(result.evidence, "root_uid_zero_entries=") != NULL);
    assert(strstr(result.evidence, "other_uid_zero_entries=") != NULL);
    assert(strcmp(result.source, "getpwent+getpwnam") == 0);

    assert(audit_engine_run_check(3, &result) == 0);
    assert(strcmp(result.check_id, "AUTH-ACCOUNTS-003") == 0);
    assert(result.status == AUDIT_STATUS_INFO);
    assert(strstr(result.evidence, "wheel_present=") != NULL);
    assert(strstr(result.evidence, "wheel_explicit_members=") != NULL);
    assert(strstr(result.evidence, "wheel_primary_gid_accounts=") != NULL);
    assert(strstr(result.evidence, "operator_present=") != NULL);
    assert(strstr(result.evidence, "operator_explicit_members=") != NULL);
    assert(strstr(result.evidence, "operator_primary_gid_accounts=") != NULL);
    assert(strcmp(result.source, "getgrnam+getpwent") == 0);

    assert(audit_engine_run_check(4, &result) == 0);
    assert(strcmp(result.check_id, "AUTH-ACCOUNTS-004") == 0);
    assert(result.status == AUDIT_STATUS_INFO);
    assert(strstr(result.evidence, "etc_shells_accounts=") != NULL);
    assert(strstr(result.evidence, "other_or_empty_shell_accounts=") != NULL);
    assert(strcmp(result.source, "getpwent+getusershell") == 0);

    assert(audit_engine_run_check(5, &result) == 0);
    assert(strcmp(result.check_id, "AUTH-ACCOUNTS-005") == 0);
    assert(result.status == AUDIT_STATUS_INFO);
    assert(strstr(result.evidence, "uid_zero=") != NULL);
    assert(strstr(result.evidence, "home_configured=") != NULL);
    assert(strstr(result.evidence, "shell_listed_in_etc_shells=") != NULL);
    assert(strcmp(result.source, "getpwnam+getusershell") == 0);

    assert(audit_engine_run_check(6, &result) == 0);
    assert(strcmp(result.check_id, "AUTH-ACCOUNTS-006") == 0);
    assert(result.status == AUDIT_STATUS_INFO || result.status == AUDIT_STATUS_WARN);
    assert(strstr(result.evidence, "password_change_metadata_set=") != NULL);
    assert(strstr(result.evidence, "account_expiry_metadata_set=") != NULL);
    assert(strstr(result.evidence, "accounts_past_expiry=") != NULL);
    assert(strcmp(result.source, "getpwent+time") == 0);

    assert(audit_engine_run_check(7, &result) == 0);
    assert(strcmp(result.check_id, "AUTH-ACCOUNTS-007") == 0);
    assert(result.status == AUDIT_STATUS_INFO);
    assert(strstr(result.evidence, "explicit_login_class=") != NULL);
    assert(strstr(result.evidence, "default_login_class=") != NULL);
    assert(strcmp(result.source, "getpwent") == 0);

    assert(audit_engine_run_check(8, &result) == 0);
    assert(strcmp(result.check_id, "AUTH-ACCOUNTS-008") == 0);
    assert(result.status == AUDIT_STATUS_INFO || result.status == AUDIT_STATUS_WARN ||
           result.status == AUDIT_STATUS_SKIP);
    assert(strstr(result.evidence, "class_records_resolved=") != NULL ||
           result.status == AUDIT_STATUS_SKIP);
    assert(strstr(result.evidence, "configured_limit_fields=") != NULL ||
           result.status == AUDIT_STATUS_SKIP);
    assert(strcmp(result.source, "getpwent+login_getpwclass+login_getcapnum") == 0 ||
           result.status == AUDIT_STATUS_SKIP);

    assert(audit_engine_run_check(9, &result) == 0);
    assert(strcmp(result.check_id, "AUTH-ACCOUNTS-009") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
    assert(result.status == AUDIT_STATUS_INFO || result.status == AUDIT_STATUS_WARN ||
           result.status == AUDIT_STATUS_SKIP);
    if (result.status != AUDIT_STATUS_SKIP) {
        assert(strstr(result.evidence, "locked_accounts=") != NULL);
        assert(strstr(result.evidence, "password_auth_disabled=") != NULL);
        assert(strstr(result.evidence, "empty_password_fields=") != NULL);
        assert(strstr(result.evidence, "password_fields_set=") != NULL);
        assert(strcmp(result.source, "getpwent.pw_passwd") == 0);
    } else {
        assert(strcmp(result.source, "privilege_guard") == 0 ||
               strcmp(result.source, "FreeBSD_master_passwd") == 0);
    }

    assert(audit_engine_run_check(10, &result) == 0);
    assert(strcmp(result.check_id, "AUTH-ACCOUNTS-010") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_NONE);
    assert(result.status == AUDIT_STATUS_INFO || result.status == AUDIT_STATUS_WARN ||
           result.status == AUDIT_STATUS_SKIP);
    assert(strstr(result.evidence, "accounts_with_session_policy=") != NULL ||
           result.status == AUDIT_STATUS_SKIP);
    assert(strstr(result.evidence, "configured_time_fields=") != NULL ||
           result.status == AUDIT_STATUS_SKIP);
    assert(strcmp(result.source,
                  "getpwent+login_getpwclass+login_getcaptime") == 0 ||
           result.status == AUDIT_STATUS_SKIP);

    {
        int rc = audit_engine_run_check(11, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "AUTH-ACCOUNTS-011") == 0);
        assert(strcmp(result.category, "accounts") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP ||
               result.status == AUDIT_STATUS_INFO);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_INFO &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "policy_files_checked=") != NULL);
            assert(strcmp(result.source, "path_open_file+fstat") == 0);
        }
    }

    assert(audit_engine_run_check(12, &result) == 0);
    assert(strcmp(result.check_id, "AUTH-SSH-001") == 0);
    assert(strcmp(result.category, "ssh") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
    assert(result.status == AUDIT_STATUS_INFO || result.status == AUDIT_STATUS_WARN ||
           result.status == AUDIT_STATUS_SKIP);
    if (result.status != AUDIT_STATUS_SKIP) {
        assert(strstr(result.evidence, "root_login=") != NULL);
        assert(strstr(result.evidence, "password_auth=") != NULL);
        assert(strstr(result.evidence, "publickey_auth=") != NULL);
        assert(strstr(result.evidence, "max_auth_tries=") != NULL);
        assert(strcmp(result.source, "sshd_-T") == 0);
    }

    {
        int ssh_config_rc = audit_engine_run_check(13, &result);
        assert(ssh_config_rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "AUTH-SSH-002") == 0);
        assert(strcmp(result.category, "ssh") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP) {
            assert(strstr(result.evidence, "files_checked=") != NULL ||
                   result.status == AUDIT_STATUS_ERROR);
            assert(strcmp(result.source, "path_open_file+fstat+Include") == 0 ||
                   strcmp(result.source, "path_open_file+fstat") == 0 ||
                   result.status == AUDIT_STATUS_ERROR);
        }
    }

    {
        int rc = audit_engine_run_check(14, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "AUTH-SSH-003") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP) {
            assert(strstr(result.evidence, "files_checked=") != NULL ||
                   result.status == AUDIT_STATUS_ERROR);
            assert(strcmp(result.source, "getpwent+getusershell+openat+fstat") == 0 ||
                   result.status == AUDIT_STATUS_ERROR);
        }
    }
    {
        int rc = audit_engine_run_check(15, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "AUTH-SSH-004") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "weak_ciphers=") != NULL);
            assert(strstr(result.evidence, "weak_macs=") != NULL);
            assert(strstr(result.evidence, "weak_kex_algorithms=") != NULL);
            assert(strcmp(result.source, "sshd_-T") == 0);
        }
    }
    {
        int rc = audit_engine_run_check(16, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "AUTH-SSH-005") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP ||
               result.status == AUDIT_STATUS_INFO);
    }
    {
        int rc = audit_engine_run_check(17, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "AUTH-SSH-006") == 0);
        assert(strcmp(result.category, "ssh") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP ||
               result.status == AUDIT_STATUS_INFO);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "use_pam=") != NULL ||
                   strstr(result.evidence, "pam_service_file") != NULL);
            assert(result.source[0] != '\0');
        }
    }
    assert(audit_engine_selection_matches(18, "system", NULL));
    assert(audit_engine_selection_matches(18, NULL, "SYS-KERNEL-001"));
    assert(audit_engine_run_check(18, &result) == 0);
    assert(strcmp(result.check_id, "SYS-KERNEL-001") == 0);
    assert(strcmp(result.category, "system") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_NONE);
    assert(result.status == AUDIT_STATUS_INFO ||
           result.status == AUDIT_STATUS_SKIP ||
           result.status == AUDIT_STATUS_ERROR);
    if (result.status == AUDIT_STATUS_INFO) {
        assert(strstr(result.evidence, "securelevel_value=") != NULL);
        assert(strstr(result.evidence, "securelevel_positive=") != NULL);
        assert(strcmp(result.source, "sysctlbyname:kern.securelevel") == 0);
    }
    assert(audit_engine_selection_matches(19, "system", NULL));
    assert(audit_engine_selection_matches(19, NULL, "SYS-KERNEL-002"));
    assert(audit_engine_run_check(19, &result) == 0 ||
           result.status == AUDIT_STATUS_ERROR);
    assert(strcmp(result.check_id, "SYS-KERNEL-002") == 0);
    assert(strcmp(result.category, "system") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_NONE);
    assert(result.status == AUDIT_STATUS_INFO ||
           result.status == AUDIT_STATUS_WARN ||
           result.status == AUDIT_STATUS_SKIP ||
           result.status == AUDIT_STATUS_ERROR);
    if (result.status == AUDIT_STATUS_INFO ||
        result.status == AUDIT_STATUS_WARN) {
        assert(strstr(result.evidence, "runtime_securelevel=") != NULL);
        assert(strstr(result.evidence, "boot_configuration_complete=") != NULL);
        assert(strstr(result.source, "sysctlbyname:kern.securelevel") != NULL);
    }
    assert(audit_engine_selection_matches(20, "system", NULL));
    assert(audit_engine_selection_matches(20, NULL, "SYS-KERNEL-003"));
    assert(audit_engine_run_check(20, &result) == 0 ||
           result.status == AUDIT_STATUS_ERROR);
    assert(strcmp(result.check_id, "SYS-KERNEL-003") == 0);
    assert(strcmp(result.category, "system") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_NONE);
    assert(result.status == AUDIT_STATUS_INFO ||
           result.status == AUDIT_STATUS_SKIP ||
           result.status == AUDIT_STATUS_ERROR);
    if (result.status == AUDIT_STATUS_INFO) {
        assert(strstr(result.evidence, "available=") != NULL);
        assert(strstr(result.evidence, "see_other_uids=") != NULL);
        assert(strcmp(result.source, "sysctlbyname:security.bsd") == 0);
    }
    assert(audit_engine_selection_matches(21, "system", NULL));
    assert(audit_engine_selection_matches(21, NULL, "SYS-KERNEL-004"));
    assert(audit_engine_run_check(21, &result) == 0 ||
           result.status == AUDIT_STATUS_ERROR);
    assert(strcmp(result.check_id, "SYS-KERNEL-004") == 0);
    assert(strcmp(result.category, "system") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_NONE);
    assert(result.status == AUDIT_STATUS_INFO ||
           result.status == AUDIT_STATUS_SKIP ||
           result.status == AUDIT_STATUS_ERROR);
    if (result.status == AUDIT_STATUS_INFO) {
        assert(strstr(result.evidence, "available=") != NULL);
        assert(strstr(result.evidence, "elf64_aslr=") != NULL);
        assert(strcmp(result.source, "sysctlbyname:kern.elf") == 0);
    }

    assert(audit_engine_selection_matches(22, "system", NULL));
    assert(audit_engine_selection_matches(22, NULL, "SYS-KERNEL-005"));
    assert(audit_engine_run_check(22, &result) == 0 ||
           result.status == AUDIT_STATUS_ERROR);
    assert(strcmp(result.check_id, "SYS-KERNEL-005") == 0);
    assert(strcmp(result.category, "system") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_NONE);
    assert(result.status == AUDIT_STATUS_INFO ||
           result.status == AUDIT_STATUS_SKIP ||
           result.status == AUDIT_STATUS_ERROR);
    if (result.status == AUDIT_STATUS_INFO) {
        assert(strstr(result.evidence, "available=") != NULL);
        assert(strstr(result.evidence, "conservative_signals=") != NULL);
        assert(strcmp(result.source, "sysctlbyname:kernel_mitigations") == 0);
    }
    assert(audit_engine_selection_matches(23, "system", NULL));
    assert(audit_engine_selection_matches(23, NULL, "SYS-KERNEL-006"));
    assert(audit_engine_run_check(23, &result) == 0 ||
           result.status == AUDIT_STATUS_ERROR);
    assert(strcmp(result.check_id, "SYS-KERNEL-006") == 0);
    assert(strcmp(result.category, "system") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_NONE);
    assert(result.status == AUDIT_STATUS_INFO ||
           result.status == AUDIT_STATUS_SKIP ||
           result.status == AUDIT_STATUS_ERROR);
    if (result.status == AUDIT_STATUS_INFO) {
        assert(strstr(result.evidence, "available=") != NULL);
        assert(strstr(result.evidence, "block_seeded_status=") != NULL);
        assert(strcmp(result.source, "sysctlbyname:kern.random") == 0);
    }
    assert(audit_engine_selection_matches(24, "system", NULL));
    assert(audit_engine_selection_matches(24, NULL, "SYS-KERNEL-007"));
    assert(audit_engine_run_check(24, &result) == 0 ||
           result.status == AUDIT_STATUS_ERROR);
    assert(strcmp(result.check_id, "SYS-KERNEL-007") == 0);
    assert(strcmp(result.category, "system") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_NONE);
    assert(result.status == AUDIT_STATUS_INFO ||
           result.status == AUDIT_STATUS_SKIP ||
           result.status == AUDIT_STATUS_ERROR);
    if (result.status == AUDIT_STATUS_INFO) {
        assert(strstr(result.evidence, "available=") != NULL);
        assert(strstr(result.evidence, "coredump_enabled=") != NULL);
        assert(strcmp(result.source, "sysctlbyname:kern.core_dump") == 0);
    }
    assert(audit_engine_selection_matches(25, "system", NULL));
    assert(audit_engine_selection_matches(25, NULL, "SYS-KERNEL-008"));
    assert(audit_engine_run_check(25, &result) == 0 ||
           result.status == AUDIT_STATUS_ERROR);
    assert(strcmp(result.check_id, "SYS-KERNEL-008") == 0);
    assert(strcmp(result.category, "system") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_NONE);
    assert(result.status == AUDIT_STATUS_INFO ||
           result.status == AUDIT_STATUS_SKIP ||
           result.status == AUDIT_STATUS_ERROR);
    if (result.status == AUDIT_STATUS_INFO) {
        assert(strstr(result.evidence, "available=") != NULL);
        assert(strstr(result.evidence, "max_processes=") != NULL);
        assert(strcmp(result.source, "sysctlbyname:kern.resource_limits") == 0);
    }
    assert(audit_engine_selection_matches(26, "system", NULL));
    assert(audit_engine_selection_matches(26, NULL, "SYS-KERNEL-009"));
    assert(audit_engine_run_check(26, &result) == 0 ||
           result.status == AUDIT_STATUS_ERROR);
    assert(strcmp(result.check_id, "SYS-KERNEL-009") == 0);
    assert(strcmp(result.category, "system") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_NONE);
    assert(result.status == AUDIT_STATUS_INFO ||
           result.status == AUDIT_STATUS_SKIP ||
           result.status == AUDIT_STATUS_ERROR);
    if (result.status == AUDIT_STATUS_INFO) {
        assert(strstr(result.evidence, "available=") != NULL);
        assert(strstr(result.evidence, "ipv4_forwarding=") != NULL);
        assert(strcmp(result.source, "sysctlbyname:net.inet") == 0);
    }
    assert(audit_engine_selection_matches(27, "system", NULL));
    assert(audit_engine_selection_matches(27, NULL, "SYS-KERNEL-010"));
    assert(audit_engine_run_check(27, &result) == 0 ||
           result.status == AUDIT_STATUS_ERROR);
    assert(strcmp(result.check_id, "SYS-KERNEL-010") == 0);
    assert(strcmp(result.category, "system") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_NONE);
    assert(result.status == AUDIT_STATUS_INFO ||
           result.status == AUDIT_STATUS_SKIP ||
           result.status == AUDIT_STATUS_ERROR);
    if (result.status == AUDIT_STATUS_INFO) {
        assert(strstr(result.evidence, "available=") != NULL);
        assert(strstr(result.evidence, "tcp_syncookies=") != NULL);
        assert(strcmp(result.source, "sysctlbyname:net.inet.tcp_udp") == 0);
    }
    assert(audit_engine_selection_matches(28, "system", NULL));
    assert(audit_engine_selection_matches(28, NULL, "SYS-KERNEL-011"));
    assert(audit_engine_run_check(28, &result) == 0 ||
           result.status == AUDIT_STATUS_ERROR);
    assert(strcmp(result.check_id, "SYS-KERNEL-011") == 0);
    assert(strcmp(result.category, "system") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_NONE);
    assert(result.status == AUDIT_STATUS_INFO ||
           result.status == AUDIT_STATUS_SKIP ||
           result.status == AUDIT_STATUS_ERROR);
    if (result.status == AUDIT_STATUS_INFO) {
        assert(strstr(result.evidence, "available=") != NULL);
        assert(strstr(result.evidence, "broadcast_multicast_echo=") != NULL);
        assert(strcmp(result.source, "sysctlbyname:net.inet.icmp") == 0);
    }
    assert(audit_engine_run_check(29, &result) == 0 ||
           result.status == AUDIT_STATUS_ERROR);
    assert(strcmp(result.check_id, "SYS-KERNEL-012") == 0);
    assert(strcmp(result.category, "system") == 0);
    assert(result.privilege == AUDIT_PRIVILEGE_NONE);
    assert(result.status == AUDIT_STATUS_INFO ||
           result.status == AUDIT_STATUS_SKIP ||
           result.status == AUDIT_STATUS_ERROR);
    if (result.status == AUDIT_STATUS_INFO) {
        assert(strstr(result.evidence, "suser_enabled=") != NULL);
        assert(strcmp(result.source,
                      "sysctlbyname:security.bsd.suser_enabled") == 0 ||
               strcmp(result.source, "platform_guard") == 0);
    }

    {
        int rc = audit_engine_run_check(30, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-BOOT-001") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP ||
               result.status == AUDIT_STATUS_INFO);
        if (result.status != AUDIT_STATUS_SKIP) {
            assert(strstr(result.evidence, "files_checked=") != NULL ||
                   result.status == AUDIT_STATUS_ERROR);
        }
    }

    {
        int rc = audit_engine_run_check(31, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "SYS-BOOT-002") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_NONE);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP ||
               result.status == AUDIT_STATUS_INFO);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "remote_terminals=") != NULL);
            assert(strstr(result.evidence,
                          "root_login_enabled_remote_terminals=") != NULL);
            assert(strcmp(result.source, "getttyent:/etc/ttys") == 0);
        }
    }

    {
        int rc = audit_engine_run_check(32, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "SYS-BOOT-003") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_NONE);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status == AUDIT_STATUS_INFO) {
            assert(strstr(result.evidence, "console_entries=") != NULL);
            assert(strstr(result.evidence,
                          "root_login_enabled_console_entries=") != NULL);
            assert(strcmp(result.source, "getttyent:/etc/ttys") == 0);
        }
    }

    assert(audit_engine_selection_matches(33, "system", NULL));
    assert(audit_engine_selection_matches(33, NULL, "SYS-KERNEL-013"));
    {
        int rc = audit_engine_run_check(33, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "SYS-KERNEL-013") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_NONE);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status == AUDIT_STATUS_INFO) {
            assert(strstr(result.evidence, "loaded_kld_files=") != NULL);
            assert(strstr(result.evidence, "loaded_dynamic_kld_files=") != NULL);
            assert(strstr(result.evidence, "kld_module_references=") != NULL);
            assert(strcmp(result.source, "kldnext+kldstat") == 0);
        }
    }

    assert(audit_engine_selection_matches(34, "system", NULL));
    assert(audit_engine_selection_matches(34, NULL, "SYS-BOOT-004"));
    {
        int rc = audit_engine_run_check(34, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-BOOT-004") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP ||
               result.status == AUDIT_STATUS_INFO);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR)
            assert(strstr(result.evidence, "files_checked=") != NULL);
    }

    assert(audit_engine_selection_matches(35, "system", NULL));
    assert(audit_engine_selection_matches(35, NULL, "SYS-STORAGE-001"));
    {
        int rc = audit_engine_run_check(35, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "SYS-STORAGE-001") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_NONE);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status == AUDIT_STATUS_INFO) {
            assert(strstr(result.evidence, "mounts_total=") != NULL);
            assert(strstr(result.evidence, "network_filesystems=") != NULL);
            assert(strcmp(result.source, "getmntinfo:MNT_NOWAIT") == 0);
        }
    }
    {
        int rc = audit_engine_run_check(36, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "SYS-STORAGE-002") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_NONE);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status == AUDIT_STATUS_INFO) {
            assert(strstr(result.evidence, "mounts_noexec=") != NULL);
            assert(strstr(result.evidence, "mounts_nosuid=") != NULL);
            assert(strcmp(result.source, "getmntinfo:MNT_NOWAIT") == 0);
        }
    }
    assert(audit_engine_selection_matches(37, "system", NULL));
    assert(audit_engine_selection_matches(37, NULL, "SYS-STORAGE-003"));
    {
        int rc = audit_engine_run_check(37, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "SYS-STORAGE-003") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_NONE);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status == AUDIT_STATUS_INFO) {
            assert(strstr(result.evidence, "tmp_mounted=") != NULL);
            assert(strstr(result.evidence, "var_separate=") != NULL);
            assert(strstr(result.evidence, "home_separate=") != NULL);
            assert(strcmp(result.source, "getmntinfo:MNT_NOWAIT") == 0);
        }
    }

    assert(audit_engine_selection_matches(38, "system", NULL));
    assert(audit_engine_selection_matches(38, NULL, "SYS-STORAGE-004"));
    {
        int rc = audit_engine_run_check(38, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "SYS-STORAGE-004") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_NONE);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status == AUDIT_STATUS_INFO ||
            result.status == AUDIT_STATUS_WARN) {
            assert(strstr(result.evidence, "block_metrics_checked=") != NULL);
            assert(strstr(result.evidence, "inode_metrics_checked=") != NULL);
            assert(strcmp(result.source, "getmntinfo:MNT_NOWAIT") == 0);
        }
    }

    assert(audit_engine_selection_matches(39, "system", NULL));
    assert(audit_engine_selection_matches(39, NULL, "SYS-STORAGE-005"));
    assert(audit_engine_selection_matches(40, "system", NULL));
    assert(audit_engine_selection_matches(40, NULL, "SYS-FILES-001"));
    assert(audit_engine_selection_matches(41, "system", NULL));
    assert(audit_engine_selection_matches(41, NULL, "SYS-FILES-002"));
    assert(audit_engine_selection_matches(42, "system", NULL));
    assert(audit_engine_selection_matches(42, NULL, "SYS-FILES-003"));
    assert(audit_engine_selection_matches(43, "system", NULL));
    assert(audit_engine_selection_matches(43, NULL, "SYS-FILES-004"));
    {
        int rc = audit_engine_run_check(39, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "SYS-STORAGE-005") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status == AUDIT_STATUS_INFO) {
            assert(strstr(result.evidence, "swap_total_pages=") != NULL);
            assert(strstr(result.evidence, "swap_used_pages=") != NULL);
            assert(strstr(result.evidence, "swap_available_pages=") != NULL);
            assert(strcmp(result.source, "kvm_getswapinfo") == 0);
        }
    }

    {
        int rc = audit_engine_run_check(40, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-FILES-001") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "directories_checked=") != NULL);
            assert(strstr(result.evidence, "unsafe_directories=") != NULL);
            assert(strcmp(result.source, "path_open_file+fstat") == 0);
        }
    }

    {
        int rc = audit_engine_run_check(41, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-FILES-002") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "files_checked=") != NULL);
            assert(strstr(result.evidence, "unsafe_files=") != NULL);
            assert(strcmp(result.source, "path_open_file+fstat") == 0);
        }
    }

    {
        int rc = audit_engine_run_check(42, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-FILES-003") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "files_checked=") != NULL);
            assert(strstr(result.evidence, "unsafe_files=") != NULL);
            assert(strcmp(result.source, "path_open_file+fstat") == 0);
        }
    }


    {
        int rc = audit_engine_run_check(43, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-FILES-004") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "entries_scanned=") != NULL);
            assert(strstr(result.evidence, "suid_files=") != NULL);
            assert(strstr(result.evidence, "sgid_files=") != NULL);
            assert(strcmp(result.source,
                          "fts_physical+fts_xdev+fts_stat") == 0);
        }
    }

    check = audit_engine_check_at(44);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-005") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    check = audit_engine_check_at(45);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-006") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    check = audit_engine_check_at(46);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-007") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    /* Index 54 is SYS-SERVICES-001; catalog boundary is checked above. */

    {
        char template[] = "/tmp/airbotz-path-lstat.XXXXXX";
        char *directory = mkdtemp(template);
        char link_path[512];
        struct stat st;
        assert(directory != NULL);
        assert(snprintf(link_path, sizeof(link_path), "%s/link", directory) > 0);
        assert(symlink("not-followed", link_path) == 0);
        assert(path_lstat(link_path, &st) == 0);
        assert(S_ISLNK(st.st_mode));
        assert(unlink(link_path) == 0);
        assert(rmdir(directory) == 0);
    }

    check = audit_engine_check_at(47);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-008") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);

    {
        char template[] = "/tmp/airbotz-hardlink.XXXXXX";
        char link_path[512];
        struct stat st;
        int fd = mkstemp(template);
        int check_fd;

        assert(fd >= 0);
        close(fd);
        assert(snprintf(link_path, sizeof(link_path), "%s.link", template) > 0);
        assert(link(template, link_path) == 0);
        check_fd = path_open_file(template, O_RDONLY, 0);
        assert(check_fd >= 0);
        assert(fstat(check_fd, &st) == 0);
        assert(st.st_nlink == 2);
        close(check_fd);
        assert(unlink(link_path) == 0);
        assert(unlink(template) == 0);
    }

    {
        int rc = audit_engine_run_check(47, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-FILES-008") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "multiply_linked_files=") != NULL);
            assert(strstr(result.evidence, "extra_hard_links=") != NULL);
            assert(strcmp(result.source, "path_open_file+fstat:st_nlink") == 0);
        }
    }

    check = audit_engine_check_at(48);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-009") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    check = audit_engine_check_at(49);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-010") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    check = audit_engine_check_at(50);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-011") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    check = audit_engine_check_at(51);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-FILES-012") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    check = audit_engine_check_at(52);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-PKG-001") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(52, "system", NULL));
    assert(audit_engine_selection_matches(52, NULL, "SYS-PKG-001"));
    assert(audit_engine_selection_matches(53, "system", NULL));
    assert(audit_engine_selection_matches(53, NULL, "SYS-INTEGRITY-001"));
    check = audit_engine_check_at(58);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-PKG-002") == 0);
    assert(strcmp(check->category, "vulnerability") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(58, "vulnerability", NULL));
    assert(!audit_engine_selection_matches(58, "system", NULL));
    assert(audit_engine_selection_matches(58, NULL, "SYS-PKG-002"));
    {
        int rc = audit_engine_run_check(58, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-PKG-002") == 0);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status == AUDIT_STATUS_PASS ||
            result.status == AUDIT_STATUS_WARN) {
            assert(strstr(result.evidence, "database_available=1") != NULL);
            assert(strstr(result.evidence, "cve_count=") != NULL);
            assert(strstr(result.evidence, "cve_unique_count=") != NULL);
            assert(strstr(result.evidence, "packages=") != NULL);
            assert(strstr(result.evidence, "cves=") != NULL);
            assert(strstr(result.evidence, "package_advisories=") != NULL);
            assert(strstr(result.evidence, "package_advisories_truncated=") != NULL);
            assert(strstr(result.evidence, "cve_samples_truncated=") != NULL);
            assert(strstr(result.evidence, "package_samples_truncated=") != NULL);
        }
    }
    check = audit_engine_check_at(59);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-PKG-003") == 0);
    assert(strcmp(check->category, "vulnerability") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(59, "vulnerability", NULL));
    assert(!audit_engine_selection_matches(59, "system", NULL));
    assert(audit_engine_selection_matches(59, NULL, "SYS-PKG-003"));
    {
        int rc = audit_engine_run_check(59, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-PKG-003") == 0);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status == AUDIT_STATUS_PASS ||
            result.status == AUDIT_STATUS_WARN)
            assert(strstr(result.evidence, "catalog_available=1") != NULL);
    }
    {
        int rc = audit_engine_run_check(51, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-FILES-012") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "log_checked=") != NULL);
            assert(strstr(result.evidence, "unsafe_logs=") != NULL);
            assert(strcmp(result.source,
                          "path_open_file+fstat:configured_log_path") == 0);
        }
    }

    {
        int rc = audit_engine_run_check(50, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-FILES-011") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "directories_checked=") != NULL);
            assert(strstr(result.evidence, "unsafe_directories=") != NULL);
            assert(strcmp(result.source,
                          "path_open_file+fstat:installation_directories") == 0);
        }
    }

    {
        int rc = audit_engine_run_check(49, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-FILES-010") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "socket_checked=") != NULL);
            assert(strstr(result.evidence, "lock_checked=") != NULL);
            assert(strstr(result.evidence, "missing_files=") != NULL);
            assert(strcmp(result.source,
                "path_lstat+fstatat:AT_SYMLINK_NOFOLLOW;configured_socket_path") == 0);
        }
    }

    {
        int rc = audit_engine_run_check(48, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-FILES-009") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "private_keys_checked=") != NULL);
            assert(strstr(result.evidence, "public_keys_checked=") != NULL);
            assert(strcmp(result.source, "path_open_file+fstat:uid_mode") == 0);
        }
    }

    {
        int rc = audit_engine_run_check(46, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        assert(strcmp(result.check_id, "SYS-FILES-007") == 0);
        assert(strcmp(result.category, "system") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_ERROR ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status != AUDIT_STATUS_SKIP &&
            result.status != AUDIT_STATUS_ERROR) {
            assert(strstr(result.evidence, "symlink_files=") != NULL);
            assert(strstr(result.evidence, "unsafe_paths=") != NULL);
            assert(strcmp(result.source,
                          "path_lstat+fstatat:AT_SYMLINK_NOFOLLOW") == 0);
        }
    }

    check = audit_engine_check_at(54);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-SERVICES-001") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(54, "system", NULL));
    assert(audit_engine_selection_matches(54, NULL, "SYS-SERVICES-001"));
    {
        int rc = audit_engine_run_check(54, &result);
        assert(rc == 0);
        assert(strcmp(result.check_id, "SYS-SERVICES-001") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_SKIP);
        if (result.status == AUDIT_STATUS_INFO) {
            assert(strstr(result.evidence, "base_scripts=") != NULL);
            assert(strstr(result.evidence, "optional_scripts=") != NULL);
            assert(strstr(result.evidence, "optional_rc_directory_present=") != NULL);
            assert(strstr(result.evidence, "base_enabled=") != NULL);
            assert(strstr(result.evidence, "optional_enabled=") != NULL);
            assert(strstr(result.evidence, "listening_sockets=") != NULL);
            assert(strstr(result.evidence, "listener_processes=") != NULL);
            assert(strstr(result.evidence, "unattributed_listener_rows=") != NULL);
            assert(strstr(result.evidence, "listener_exec_resolved=") != NULL);
            assert(strstr(result.evidence, "listener_exec_unresolved=") != NULL);
            assert(strstr(result.evidence, "listener_exec_base=") != NULL);
            assert(strstr(result.evidence, "listener_exec_optional=") != NULL);
            assert(strstr(result.evidence, "listener_exec_other=") != NULL);
            assert(strstr(result.evidence, "rc_service_attribution=not_performed") != NULL);
            assert(strstr(result.evidence, "running_service_state=not_inferred") != NULL);
            assert(strcmp(result.source,
                          "fstatat_rc.d+service_-e+sockstat_-46l+procstat_-b_-a") == 0);
        }
    }

    check = audit_engine_check_at(audit_engine_check_count() - 4);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SVC-SAMBA-001") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(audit_engine_check_count() - 4,
                                          "system", "SVC-SAMBA-001"));
    {
        int rc = audit_engine_run_check(audit_engine_check_count() - 4, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "SVC-SAMBA-001") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_SKIP ||
               result.status == AUDIT_STATUS_ERROR);
        if (result.status == AUDIT_STATUS_INFO ||
            result.status == AUDIT_STATUS_WARN) {
            assert(strstr(result.evidence, "server_executable=") != NULL);
            assert(strstr(result.evidence,
                          "client_libraries_used_as_server_evidence=0") != NULL);
            assert(strstr(result.evidence, "runtime_state=not_assessed") != NULL);
            assert(strstr(result.evidence, "effective_policy=not_assessed") != NULL);
        }
    }

    check = audit_engine_check_at(audit_engine_check_count() - 3);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SVC-SAMBA-002") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(audit_engine_check_count() - 3,
                                          "system", "SVC-SAMBA-002"));
    {
        int rc = audit_engine_run_check(audit_engine_check_count() - 3, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "SVC-SAMBA-002") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_FAIL ||
               result.status == AUDIT_STATUS_SKIP ||
               result.status == AUDIT_STATUS_ERROR);
        if (result.status == AUDIT_STATUS_PASS ||
            result.status == AUDIT_STATUS_WARN ||
            result.status == AUDIT_STATUS_FAIL) {
            assert(strstr(result.evidence, "owner_uid=") != NULL);
            assert(strstr(result.evidence, "mode=") != NULL);
            assert(strstr(result.evidence, "symlink_followed=0") != NULL);
        }
    }

    check = audit_engine_check_at(audit_engine_check_count() - 2);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SVC-SAMBA-003") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(audit_engine_check_count() - 2,
                                          "system", "SVC-SAMBA-003"));
    {
        int rc = audit_engine_run_check(audit_engine_check_count() - 2, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "SVC-SAMBA-003") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_INFO ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_SKIP ||
               result.status == AUDIT_STATUS_ERROR);
        if (result.status == AUDIT_STATUS_INFO || result.status == AUDIT_STATUS_WARN) {
            assert(strstr(result.evidence, "smbd_listener_processes=") != NULL);
            assert(strstr(result.evidence, "jails_inspected=0") != NULL);
        }
    }

    check = audit_engine_check_at(audit_engine_check_count() - 1);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SVC-SAMBA-004") == 0);
    assert(strcmp(check->category, "system") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_ROOT);
    assert(audit_engine_selection_matches(audit_engine_check_count() - 1,
                                          "system", "SVC-SAMBA-004"));
    {
        int rc = audit_engine_run_check(audit_engine_check_count() - 1, &result);
        assert(rc == 0 || result.status == AUDIT_STATUS_ERROR);
        assert(strcmp(result.check_id, "SVC-SAMBA-004") == 0);
        assert(result.privilege == AUDIT_PRIVILEGE_ROOT);
        assert(result.status == AUDIT_STATUS_PASS ||
               result.status == AUDIT_STATUS_WARN ||
               result.status == AUDIT_STATUS_FAIL ||
               result.status == AUDIT_STATUS_SKIP ||
               result.status == AUDIT_STATUS_ERROR);
        if (result.status == AUDIT_STATUS_PASS ||
            result.status == AUDIT_STATUS_WARN ||
            result.status == AUDIT_STATUS_FAIL) {
            assert(strstr(result.evidence, "server_min_protocol=") != NULL);
            assert(strstr(result.evidence, "configuration_contents_exposed=0") != NULL);
        }
    }

    assert(strcmp(audit_privilege_name(AUDIT_PRIVILEGE_NONE), "none") == 0);
    assert(strcmp(audit_privilege_name(AUDIT_PRIVILEGE_ROOT), "root") == 0);

    puts("PASS: audit catalog, platform metadata, account, SSH, kernel, storage and filesystem, service, BSM audit configuration, PF control, Samba metadata, runtime attribution and effective-policy checks");
    return 0;
}
