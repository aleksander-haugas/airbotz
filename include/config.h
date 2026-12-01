#ifndef AIRBOTZ_CONFIG_H
#define AIRBOTZ_CONFIG_H
struct ab_config {
    char ssh_log[512];
    char log_file[512];
    char storage_dir[512];
    char socket_path[104];
    char pf_temp_table[64];
    char pf_perm_table[64];
    unsigned poll_interval;
    unsigned ssh_block_threshold;
    unsigned ssh_block_window_seconds;
    unsigned ssh_block_temp_seconds;
    unsigned ssh_block_temp_level2_seconds;
    unsigned ssh_block_temp_level3_seconds;
    unsigned ssh_block_promotion_window_seconds;
    unsigned ssh_block_permanent_after;
    unsigned ssh_detection_window_seconds;
    unsigned ssh_bruteforce_window_seconds;
    unsigned ssh_spray_window_seconds;
    unsigned ssh_distributed_bruteforce_window_seconds;
    unsigned ssh_distributed_spray_window_seconds;
    unsigned ssh_invalid_account_window_seconds;
    unsigned ssh_success_after_failures_window_seconds;
    unsigned ssh_bruteforce_threshold;
    unsigned ssh_spray_attempt_threshold;
    unsigned ssh_spray_account_threshold;
    unsigned ssh_spray_per_account_max;
    unsigned ssh_distributed_bruteforce_attempt_threshold;
    unsigned ssh_distributed_bruteforce_source_threshold;
    unsigned ssh_distributed_bruteforce_per_source_max;
    unsigned ssh_distributed_spray_attempt_threshold;
    unsigned ssh_distributed_spray_account_threshold;
    unsigned ssh_distributed_spray_source_threshold;
    unsigned ssh_distributed_spray_per_account_max;
    unsigned ssh_distributed_spray_per_source_max;
    unsigned ssh_invalid_account_attempt_threshold;
    unsigned ssh_invalid_account_threshold;
    unsigned ssh_invalid_account_per_account_max;
    unsigned ssh_success_after_failures_threshold;
    int enable_pf;
    int automatic_blocking;
    unsigned ssh_block_exempt_count;
    char ssh_block_exempt_addresses[16][46];
};
int config_load(const char *path, struct ab_config *cfg);
#endif
