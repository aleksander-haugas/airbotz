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
    int enable_pf;
    int automatic_blocking;
    unsigned ssh_block_exempt_count;
    char ssh_block_exempt_addresses[16][46];
};
int config_load(const char *path, struct ab_config *cfg);
#endif
