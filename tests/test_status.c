#include "core.h"
#include "ipc.h"

#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <signal.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>

static int
write_text_file(const char *path, const char *contents)
{
    FILE *file = fopen(path, "w");
    int rc;

    if (!file)
        return -1;
    rc = fputs(contents, file) < 0 ? -1 : 0;
    if (fclose(file) != 0)
        rc = -1;
    return rc;
}

static int
contains_all_status_fields(const char *response)
{
    static const char *const fields[] = {
        "OK running permanent=0 temporary=0 overlap=0 pf=not-configured",
        "ssh_auto_blocking=disabled",
        "pf_temp_entries=unavailable pf_perm_entries=unavailable",
        "ssh_source=available",
        "ssh_seen=0 ssh_parsed=0 ssh_classified=0 ssh_unknown=0 ssh_ignored=0",
        "ssh_malformed=0 ssh_oversized=0 ssh_read_errors=0",
        "ssh_rotations=0 ssh_missing=0 ssh_recovered=0",
        "ssh_auth_failures=0 ssh_auth_failures_represented=0",
        "ssh_bruteforce_findings=0",
        "ssh_password_spray_findings=0",
        "ssh_distributed_bruteforce_findings=0",
        "ssh_distributed_password_spray_findings=0",
        "ssh_invalid_account_enumeration_findings=0",
        "ssh_success_after_failure_findings=0",
        "ssh_detection_active=0",
        "ssh_detection_evictions=0",
        "ssh_detection_partial=0",
        "network_ipv6_udp_scan_observations=0",
        "network_ipv6_udp_scan_campaigns_started=0",
        "network_ipv6_udp_scan_campaigns_expired=0",
        "network_ipv6_udp_scan_evictions=0",
        "network_ipv6_udp_scan_mac_resets=0",
        "network_ipv6_udp_scan_threshold_alerts=0",
        "network_ipv6_udp_scan_active=0",
        "network_context_interface=",
        "network_context_ipv4=",
        "network_context_network=",
        "network_context_prefix=",
        "network_context_ssid_hex=",
        "network_context_bssid=",
        "network_context_wireless="
    };
    size_t i;

    for (i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        if (!strstr(response, fields[i]))
            return 0;
    }
    /* Detailed LAN inventory belongs to ARP inventory queries, not STATUS. */
    if (strstr(response, "network_lan_device_groups=") ||
        strstr(response, "network_lan_records=") ||
        strstr(response, "network_lan_devices="))
        return 0;
    return 1;
}

static int
log_contains_stop_record(const char *path)
{
    FILE *file = fopen(path, "r");
    char line[512];
    int found = 0;

    if (!file)
        return 0;
    while (fgets(line, sizeof(line), file)) {
        if (strstr(line, "AirBotz stopped") != NULL) {
            found = 1;
            break;
        }
    }
    if (fclose(file) != 0)
        return 0;
    return found;
}

static void
cleanup_test_files(const char *base, const char *config, const char *ssh_log,
                   const char *log_file, const char *storage,
                   const char *socket_path)
{
    char lock_path[256], storage_file[512];

    if (config[0]) (void)unlink(config);
    if (ssh_log[0]) (void)unlink(ssh_log);
    if (log_file[0]) (void)unlink(log_file);
    if (storage[0]) {
        if (snprintf(storage_file, sizeof(storage_file),
                     "%s/permanent.list", storage) > 0)
            (void)unlink(storage_file);
        if (snprintf(storage_file, sizeof(storage_file),
                     "%s/temporary.list", storage) > 0)
            (void)unlink(storage_file);
        (void)rmdir(storage);
    }
    if (socket_path[0] &&
        snprintf(lock_path, sizeof(lock_path), "%s.lock", socket_path) > 0 &&
        strlen(socket_path) + sizeof(".lock") <= sizeof(lock_path))
        (void)unlink(lock_path);
    if (socket_path[0]) (void)unlink(socket_path);
    (void)rmdir(base);
}

int
main(void)
{
    char base[] = "/tmp/airbotz-status.XXXXXX";
    char config[256] = {0}, ssh_log[256] = {0}, log_file[256] = {0};
    char storage[256] = {0}, socket_path[104] = {0};
    char config_text[1200], response[IPC_RESPONSE_SIZE];
    pid_t child = -1;
    struct timespec pause = {0, 20000000L};
    int status, attempt, rc = 1, child_started = 0;

    if (geteuid() != 0) {
        puts("SKIP: isolated STATUS integration test requires root");
        return 0;
    }
    if (!mkdtemp(base)) {
        perror("mkdtemp");
        return 1;
    }
    if (snprintf(config, sizeof(config), "%s/airbotz.conf", base) >=
            (int)sizeof(config) ||
        snprintf(ssh_log, sizeof(ssh_log), "%s/auth.log", base) >=
            (int)sizeof(ssh_log) ||
        snprintf(log_file, sizeof(log_file), "%s/airbotz.log", base) >=
            (int)sizeof(log_file) ||
        snprintf(storage, sizeof(storage), "%s/db", base) >=
            (int)sizeof(storage) ||
        snprintf(socket_path, sizeof(socket_path), "%s/control.sock", base) >=
            (int)sizeof(socket_path))
        goto cleanup;

    if (mkdir(storage, 0700) != 0 ||
        write_text_file(ssh_log, "") != 0)
        goto cleanup;

    if (snprintf(config_text, sizeof(config_text),
            "ssh_log=%s\n"
            "log_file=%s\n"
            "storage_dir=%s\n"
            "socket_path=%s\n"
            "pf_temp_table=airbotz_test_temp\n"
            "pf_perm_table=airbotz_test_perm\n"
            "poll_interval=1\n"
            "enable_pf=false\n"
            "automatic_blocking=false\n",
            ssh_log, log_file, storage, socket_path) >=
            (int)sizeof(config_text) ||
        write_text_file(config, config_text) != 0)
        goto cleanup;

    child = fork();
    if (child < 0)
        goto cleanup;
    if (child == 0) {
        if (core_init(config) != 0)
            _exit(2);
        /* Duplicate init must fail without disturbing the live daemon. */
        if (core_init(config) == 0)
            _exit(3);
        (void)core_run();
        core_shutdown();
        _exit(0);
    }
    child_started = 1;

    for (attempt = 0; attempt < 250; attempt++) {
        if (ipc_client_request(socket_path, "STATUS", response,
                               sizeof(response)) == 0) {
            rc = contains_all_status_fields(response) ? 0 : 1;
            break;
        }
        if (errno != ENOENT && errno != ECONNREFUSED && errno != EAGAIN)
            break;
        (void)nanosleep(&pause, NULL);
    }

    /* The dashboard LAN page has an explicit, versioned schema. */
    if (rc == 0) {
        static const char expected_lan[] =
            "OK schema=3 lan_offset=0 lan_matched=0 lan_ip_records=0 "
            "lan_next=end lan_records=\n";
        if (ipc_client_request(socket_path, "LAN_PAGE 0", response,
                               sizeof(response)) != 0 ||
            strcmp(response, expected_lan) != 0)
            rc = 1;
    }

    /* Grouped and per-MAC inventory queries are read-only and bounded. */
    if (rc == 0) {
        if (ipc_client_request(socket_path, "ARP_DEVICES_GROUPED 0", response,
                               sizeof(response)) != 0 ||
            strncmp(response, "OK devices=0 ip_records=0 offset=0 next=end\n",
                    strlen("OK devices=0 ip_records=0 offset=0 next=end\n")) != 0)
            rc = 1;
        if (ipc_client_request(socket_path,
                "ARP_DEVICES_SHOW_MAC 02:00:00:00:00:01 0", response,
                sizeof(response)) != 0 ||
            strncmp(response, "OK mac=02:00:00:00:00:01 ip_records=0 offset=0 next=end\n",
                    strlen("OK mac=02:00:00:00:00:01 ip_records=0 offset=0 next=end\n")) != 0 ||
            !strstr(response, "No inventory entries for MAC"))
            rc = 1;
        if (ipc_client_request(socket_path, "ARP_DEVICES_SHOW_MAC invalid 0",
                               response, sizeof(response)) != 0 ||
            strncmp(response, "ERROR invalid MAC address",
                    strlen("ERROR invalid MAC address")) != 0)
            rc = 1;
    }

    /* Monitor-only must reject all PF/address-management mutations. */
    if (rc == 0) {
        static const char *const mutations[] = {
            "ADD_PERM 192.0.2.77 permanent",
            "DEL_PERM 192.0.2.77 permanent",
            "ADD_TEMP 192.0.2.78 temporary 60",
            "DEL_TEMP 192.0.2.78 temporary"
        };
        size_t i;
        for (i = 0; i < sizeof(mutations) / sizeof(mutations[0]); i++) {
            if (ipc_client_request(socket_path, mutations[i], response,
                                   sizeof(response)) != 0 ||
                strncmp(response, "ERROR address management is disabled", 36) != 0)
                rc = 1;
        }
        if (ipc_client_request(socket_path, "LIST", response,
                               sizeof(response)) != 0 ||
            strcmp(response, "OK\n") != 0)
            rc = 1;
    }

    (void)kill(child, SIGTERM);
    if (waitpid(child, &status, 0) != child ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        rc = 1;
    child_started = 0;

    /*
     * SIGTERM must reach the normal shutdown path: the listener is removed
     * and the logger records the final stop message before the child exits.
     */
    {
        struct stat socket_stat;
        if (lstat(socket_path, &socket_stat) == 0 || errno != ENOENT ||
            !log_contains_stop_record(log_file))
            rc = 1;
    }

    if (rc == 0)
        puts("PASS: isolated STATUS, SIGTERM shutdown and IPC/logger cleanup");

cleanup:
    if (child_started) {
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
    }
    cleanup_test_files(base, config, ssh_log, log_file, storage, socket_path);
    if (rc != 0)
        fprintf(stderr, "FAIL: isolated daemon STATUS integration (errno=%d: %s)\n",
                errno, strerror(errno));
    return rc;
}
