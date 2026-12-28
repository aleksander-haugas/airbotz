#ifndef AIRBOTZ_AUDIT_ENGINE_H
#define AIRBOTZ_AUDIT_ENGINE_H

#include <stddef.h>

#define AUDIT_SCHEMA_VERSION 1
#define AUDIT_CHECK_ID_SIZE 32
#define AUDIT_TEXT_SIZE 256
#define AUDIT_EVIDENCE_SIZE 65536

enum audit_status {
    AUDIT_STATUS_PASS,
    AUDIT_STATUS_WARN,
    AUDIT_STATUS_FAIL,
    AUDIT_STATUS_INFO,
    AUDIT_STATUS_SKIP,
    AUDIT_STATUS_ERROR
};

enum audit_severity {
    AUDIT_SEVERITY_CRITICAL,
    AUDIT_SEVERITY_HIGH,
    AUDIT_SEVERITY_MEDIUM,
    AUDIT_SEVERITY_LOW,
    AUDIT_SEVERITY_INFO
};

enum audit_privilege {
    AUDIT_PRIVILEGE_NONE,
    AUDIT_PRIVILEGE_USER,
    AUDIT_PRIVILEGE_ROOT
};

struct audit_check_result {
    unsigned int schema_version;
    char check_id[AUDIT_CHECK_ID_SIZE];
    char category[32];
    char title[AUDIT_TEXT_SIZE];
    enum audit_status status;
    enum audit_severity severity;
    char summary[AUDIT_TEXT_SIZE];
    char evidence[AUDIT_EVIDENCE_SIZE];
    char expected[AUDIT_TEXT_SIZE];
    char recommendation[AUDIT_TEXT_SIZE];
    enum audit_privilege privilege;
    char source[64];
    char platform[96];
    char timestamp[32];
    long duration_ms;
};

typedef int (*audit_check_fn)(struct audit_check_result *result);

struct audit_check_descriptor {
    const char *check_id;
    const char *category;
    const char *title;
    enum audit_privilege privilege;
    audit_check_fn run;
};

int audit_engine_set_ipc_socket_path(const char *path);
int audit_engine_set_log_file_path(const char *path);
int audit_engine_set_storage_dir_path(const char *path);
int audit_engine_set_integrity_signature(int required, const char *public_key_path);
size_t audit_engine_check_count(void);
const struct audit_check_descriptor *audit_engine_check_at(size_t index);
int audit_engine_run_check(size_t index, struct audit_check_result *result);
int audit_engine_selection_matches(size_t index, const char *category,
                                   const char *check_id);
const char *audit_status_name(enum audit_status status);
const char *audit_severity_name(enum audit_severity severity);
const char *audit_privilege_name(enum audit_privilege privilege);

#ifdef AUDIT_ENGINE_TESTING
int audit_engine_test_bsm_count_auditd_processes(const char *input, size_t *count);
int audit_engine_test_samba_effective_policy(const char *const values[6], size_t *failures, size_t *warnings);
int audit_engine_test_authorized_key_options(const char *line);
int audit_engine_test_authorized_key_noninteractive_shell(const char *shell);
int audit_engine_test_ssh_weak_algorithms(const char *list, int kind);
int audit_engine_test_ssh_access_list_count(const char *list);
int audit_engine_test_ssh_authentication_policy_needs_review(int root_login, int password_auth, int publickey_auth, int empty_passwords);
int audit_engine_test_ssh_root_login_needs_review(const char *value);
int audit_engine_test_ssh_max_auth_tries_needs_review(const char *value);
int audit_engine_test_ssh_login_grace_time_needs_review(const char *value);
int audit_engine_test_ssh_forwarding_policy_needs_review(int tcp, int agent, int x11);
int audit_engine_test_ssh_gateway_ports_needs_review(const char *value);
int audit_engine_test_ssh_user_environment_needs_review(const char *value);
int audit_engine_test_ssh_user_rc_needs_review(const char *value);
int audit_engine_test_ssh_tunnel_needs_review(const char *value);
int audit_engine_test_ssh_strict_modes_needs_review(const char *value);
int audit_engine_test_sshd_strict_modes_value(const char *output, char *value, size_t value_size);
int audit_engine_test_ssh_max_sessions_needs_review(const char *value);
int audit_engine_test_ssh_log_level_needs_review(const char *value);
int audit_engine_test_ssh_accept_env_needs_review(const char *value);
int audit_engine_test_ssh_expose_auth_info_needs_review(const char *value);
int audit_engine_test_ssh_permit_open_needs_review(const char *value);
int audit_engine_test_ssh_permit_listen_needs_review(const char *value);
int audit_engine_test_ssh_disable_forwarding_needs_review(const char *value);
int audit_engine_test_ssh_disable_forwarding_is_effective(const char *value);
int audit_engine_test_ssh_authentication_methods_needs_review(const char *value);
int audit_engine_test_ssh_keyboard_interactive_authentication_needs_review(const char *value);
int audit_engine_test_ssh_gssapi_authentication_needs_review(const char *value);
int audit_engine_test_ssh_hostbased_authentication_needs_review(const char *value);
int audit_engine_test_ssh_max_startups_needs_review(const char *value);
int audit_engine_test_ssh_stream_local_forwarding_needs_review(const char *value);
int audit_engine_test_ssh_client_alive_interval_needs_review(const char *value);
int audit_engine_test_ssh_client_alive_count_max_needs_review(const char *value);
#endif

#endif
