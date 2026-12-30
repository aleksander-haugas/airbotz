#include "core.h"
#include "ipc.h"
#include "pf.h"

#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <signal.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>

#define TEST_READONLY_UID ((uid_t)65534)

static int
readonly_child_request(const char *path, const char *request,
                       const char *expected)
{
    pid_t child;
    int status;

    child = fork();
    if (child < 0)
        return -1;
    if (child == 0) {
        struct sockaddr_un address;
        char response[1024];
        size_t used = 0;
        int fd;
        ssize_t n;

        if (setgid((gid_t)65534) != 0 || setuid(TEST_READONLY_UID) != 0)
            _exit(10);
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0)
            _exit(11);
        memset(&address, 0, sizeof(address));
        address.sun_family = AF_UNIX;
        if (snprintf(address.sun_path, sizeof(address.sun_path), "%s", path) >=
                (int)sizeof(address.sun_path) ||
            connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
            write(fd, request, strlen(request)) != (ssize_t)strlen(request) ||
            shutdown(fd, SHUT_WR) != 0) {
            close(fd);
            _exit(12);
        }
        while ((n = read(fd, response + used,
                         sizeof(response) - 1U - used)) > 0) {
            used += (size_t)n;
            if (used >= sizeof(response) - 1U) {
                close(fd);
                _exit(13);
            }
        }
        close(fd);
        if (n < 0)
            _exit(14);
        response[used] = '\0';
        {
            int mismatch = 0;
            if (strncmp(expected, "PREFIX:", 7) == 0) {
                mismatch = strncmp(response, expected + 7,
                                   strlen(expected + 7)) != 0;
            } else if (strncmp(expected, "CONTAINS:", 9) == 0) {
                char required[1024];
                char *save = NULL;
                char *part;
                if (snprintf(required, sizeof(required), "%s",
                             expected + 9) >= (int)sizeof(required)) {
                    mismatch = 1;
                } else {
                    for (part = strtok_r(required, ";", &save);
                         part != NULL;
                         part = strtok_r(NULL, ";", &save)) {
                        if (strstr(response, part) == NULL) {
                            mismatch = 1;
                            break;
                        }
                    }
                }
            } else {
                mismatch = strcmp(response, expected) != 0;
            }
            if (mismatch) {
                fprintf(stderr, "read-only IPC actual:   [%s]\nread-only IPC expected: [%s]\n",
                        response, expected);
                _exit(15);
            }
        }
        _exit(0);
    }
    if (waitpid(child, &status, 0) != child)
        return 20;
    if (!WIFEXITED(status))
        return 21;
    return WEXITSTATUS(status);
}

static int
readonly_partial_client_start(const char *path, pid_t *client_pid)
{
    int ready_pipe[2];
    pid_t pid;
    char ready;
    ssize_t n;

    if (!path || !client_pid || pipe(ready_pipe) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        close(ready_pipe[0]);
        close(ready_pipe[1]);
        return -1;
    }
    if (pid == 0) {
        struct sockaddr_un address;
        struct timespec hold = {2, 0};
        int fd;

        close(ready_pipe[0]);
        if (setgid((gid_t)65534) != 0 ||
            setuid(TEST_READONLY_UID) != 0)
            _exit(20);
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0)
            _exit(21);
        memset(&address, 0, sizeof(address));
        address.sun_family = AF_UNIX;
        if (snprintf(address.sun_path, sizeof(address.sun_path), "%s", path) >=
                (int)sizeof(address.sun_path) ||
            connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
            write(fd, "STATUS", 6) != 6 ||
            write(ready_pipe[1], "R", 1) != 1) {
            close(fd);
            _exit(22);
        }
        close(ready_pipe[1]);
        (void)nanosleep(&hold, NULL);
        close(fd);
        _exit(0);
    }

    close(ready_pipe[1]);
    n = read(ready_pipe[0], &ready, 1);
    close(ready_pipe[0]);
    if (n != 1 || ready != 'R') {
        (void)waitpid(pid, NULL, 0);
        return -1;
    }
    *client_pid = pid;
    return 0;
}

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
                     "%s/network_devices.list", storage) > 0)
            (void)unlink(storage_file);
        if (snprintf(storage_file, sizeof(storage_file),
                     "%s/permanent.list", storage) > 0)
            (void)unlink(storage_file);
        if (snprintf(storage_file, sizeof(storage_file),
                     "%s/temporary.list", storage) > 0)
            (void)unlink(storage_file);
        if (snprintf(storage_file, sizeof(storage_file),
                     "%s/package-inventory.db", storage) > 0)
            (void)unlink(storage_file);
        if (snprintf(storage_file, sizeof(storage_file),
                     "%s/vulnerability-report.db", storage) > 0)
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
    char pfctl_fixture[256] = {0};
    char readonly_path[104] = {0}, readonly_lock_path[112] = {0};
    char config_text[1200], response[IPC_RESPONSE_SIZE];
    char inventory_path[512], inventory_fixture[1024], expected_lan[1024];
    char vuln_inventory_path[512], vuln_report_path[512];
    time_t test_now;
    struct stat readonly_stat;
    int readonly_paths_reserved = 0;
    pid_t child = -1, partial_client = -1;
    struct timespec pause = {0, 20000000L};
    int status, attempt, rc = 1, child_started = 0;
    const char *failure_stage = "setup";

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
            (int)sizeof(socket_path) ||
        snprintf(readonly_path, sizeof(readonly_path),
            "/var/run/airbotz-readonly-%u.sock", (unsigned)TEST_READONLY_UID) >=
            (int)sizeof(readonly_path) ||
        snprintf(readonly_lock_path, sizeof(readonly_lock_path), "%s.lock",
            readonly_path) >= (int)sizeof(readonly_lock_path))
        goto cleanup;
    if (lstat(readonly_path, &readonly_stat) == 0 || errno != ENOENT ||
        lstat(readonly_lock_path, &readonly_stat) == 0 || errno != ENOENT)
        goto cleanup;
    readonly_paths_reserved = 1;

    if (snprintf(pfctl_fixture, sizeof(pfctl_fixture), "%s/pfctl-fixture", base) >=
            (int)sizeof(pfctl_fixture) ||
        write_text_file(pfctl_fixture,
            "#!/bin/sh\n"
            "printf '%s\n' "
            "'@7 pass in quick on lo0 inet from any to any' "
            "' [ Evaluations: 100 Packets: 42 Bytes: 4096 States: 0 ]'\n") != 0 ||
        chmod(pfctl_fixture, 0700) != 0 ||
        mkdir(storage, 0700) != 0 ||
        write_text_file(ssh_log, "") != 0)
        goto cleanup;
    test_now = time(NULL);
    if (test_now <= 90000 ||
        snprintf(inventory_path, sizeof(inventory_path),
            "%s/network_devices.list", storage) >= (int)sizeof(inventory_path) ||
        snprintf(vuln_inventory_path, sizeof(vuln_inventory_path),
            "%s/package-inventory.db", storage) >= (int)sizeof(vuln_inventory_path) ||
        snprintf(vuln_report_path, sizeof(vuln_report_path),
            "%s/vulnerability-report.db", storage) >= (int)sizeof(vuln_report_path) ||
        snprintf(inventory_fixture, sizeof(inventory_fixture),
            "wlan0 10.26.48.23 02:00:00:00:00:01 %lld %lld 4 4c64485f47617374656e 10.26.48.0 23 observed 0\n"
            "wlan0 10.26.48.24 02:00:00:00:00:01 %lld %lld 6 4c64485f47617374656e 10.26.48.0 23 observed 0\n"
            "wlan0 192.0.2.10 02:00:00:00:00:01 %lld %lld 3 4f74686572 192.0.2.0 24 observed 1\n"
            "wlan0 10.26.48.25 02:00:00:00:00:02 %lld %lld 2 4c64485f47617374656e 10.26.48.0 23 observed 0\n",
            (long long)(test_now - 3600), (long long)(test_now - 600),
            (long long)(test_now - 1800), (long long)(test_now - 120),
            (long long)(test_now - 3000), (long long)(test_now - 700),
            (long long)(test_now - 90000), (long long)(test_now - 600)) >=
            (int)sizeof(inventory_fixture) ||
        write_text_file(inventory_path, inventory_fixture) != 0 ||
        chmod(inventory_path, 0600) != 0)
        goto cleanup;
    if (snprintf(expected_lan, sizeof(expected_lan),
            "OK schema=4 lan_offset=0 lan_matched=2 lan_ip_records=4 lan_online=1 lan_offline=1 lan_next=end lan_records="
            "02:00:00:00:00:01@10.26.48.24@%lld@%lld@13@3@ONLINE@3@2@1@REAPPEARED;"
            "02:00:00:00:00:02@10.26.48.25@%lld@%lld@2@1@OFFLINE@1@1@0@KNOWN\n",
            (long long)(test_now - 3600), (long long)(test_now - 120),
            (long long)(test_now - 90000), (long long)(test_now - 600)) >=
            (int)sizeof(expected_lan))
        goto cleanup;

    if (snprintf(config_text, sizeof(config_text),
            "ssh_log=%s\n"
            "log_file=%s\n"
            "storage_dir=%s\n"
            "socket_path=%s\n"
            "readonly_socket_uid=%u\n"
            "pf_temp_table=airbotz_test_temp\n"
            "pf_perm_table=airbotz_test_perm\n"
            "poll_interval=1\n"
            "enable_pf=false\n"
            "automatic_blocking=false\n",
            ssh_log, log_file, storage, socket_path,
            (unsigned)TEST_READONLY_UID) >=
            (int)sizeof(config_text) ||
        write_text_file(config, config_text) != 0)
        goto cleanup;

    child = fork();
    if (child < 0)
        goto cleanup;
    if (child == 0) {
        pf_test_set_command_path(pfctl_fixture);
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
    failure_stage = "STATUS readiness/validation";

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

    /* Grouped and per-MAC inventory queries are read-only and bounded. */
    if (rc == 0) failure_stage = "admin inventory grouping/show-MAC";
    if (rc == 0) {
        if (ipc_client_request(socket_path, "ARP_DEVICES_GROUPED 0", response,
                               sizeof(response)) != 0 ||
            strncmp(response, "OK devices=2 ip_records=4 offset=0 next=end\n",
                    strlen("OK devices=2 ip_records=4 offset=0 next=end\n")) != 0 ||
            !strstr(response, "mac=02:00:00:00:00:01") ||
            !strstr(response, "ip_count=3") ||
            !strstr(response, "network_count=2 network_changed=yes") ||
            !strstr(response, "reappearances=1 classification=REAPPEARED"))
            rc = 1;
        if (ipc_client_request(socket_path,
                "ARP_DEVICES_SHOW_MAC 02:00:00:00:00:01 0", response,
                sizeof(response)) != 0 ||
            strncmp(response, "OK mac=02:00:00:00:00:01 ip_records=3 offset=0 next=end\n",
                    strlen("OK mac=02:00:00:00:00:01 ip_records=3 offset=0 next=end\n")) != 0 ||
            !strstr(response, "ipv4=10.26.48.23") ||
            !strstr(response, "ipv4=10.26.48.24") ||
            !strstr(response, "ipv4=192.0.2.10"))
            rc = 1;
        if (ipc_client_request(socket_path, "ARP_DEVICES_SHOW_MAC invalid 0",
                               response, sizeof(response)) != 0 ||
            strncmp(response, "ERROR invalid MAC address",
                    strlen("ERROR invalid MAC address")) != 0)
            rc = 1;
    }

    /* Wait until core_init has finished creating the dashboard endpoint. */
    if (rc == 0) failure_stage = "read-only socket creation/permissions";
    if (rc == 0) {
        int ready = 0;
        for (attempt = 0; attempt < 250; attempt++) {
            if (lstat(readonly_path, &readonly_stat) == 0) {
                if (!S_ISSOCK(readonly_stat.st_mode) ||
                    readonly_stat.st_uid != TEST_READONLY_UID ||
                    (readonly_stat.st_mode & 0777) != 0600)
                    rc = 1;
                else
                    ready = 1;
                break;
            }
            if (errno != ENOENT) {
                rc = 1;
                break;
            }
            (void)nanosleep(&pause, NULL);
        }
        if (!ready)
            rc = 1;
    }

    /*
     * Exercise the real CLEANUP_DISTFILE_DELETE dispatch over the dashboard
     * socket. A forged payload UID must be rejected before path resolution;
     * the configured UID reaches canonical-path validation. Both requests
     * use a nonexistent path, so this test never deletes or moves a file.
     */
    if (rc == 0) failure_stage = "distfile cleanup payload UID authorization";
    if (rc == 0 &&
        (readonly_child_request(readonly_path,
             "CLEANUP_DISTFILE_DELETE 0 0 0 0 0 0 0 0 /airbotz-test-no-such-distfile\n",
             "ERROR cleanup request UID does not match the dashboard owner\n") != 0 ||
         readonly_child_request(readonly_path,
             "CLEANUP_DISTFILE_DELETE 0 0 0 0 0 0 0 65534 /airbotz-test-no-such-distfile\n",
             "ERROR distfile path is not a canonical regular file\n") != 0))
        rc = 1;

    /*
     * Tor directory status is a read-only local lookup. Public IPv4 and IPv6
     * requests must reach the handler even when no cached directory is ready;
     * malformed and non-public addresses must be rejected.
     */
    if (rc == 0) failure_stage = "read-only Tor directory IPv4/IPv6 status";
    if (rc == 0 &&
        (readonly_child_request(readonly_path, "TOR_DIRECTORY_STATUS 8.8.8.8\n",
             "PREFIX:OK provider=tor_directory state=") != 0 ||
         readonly_child_request(readonly_path,
             "TOR_DIRECTORY_STATUS 2606:4700:4700::1111\n",
             "PREFIX:OK provider=tor_directory state=") != 0))
        rc = 1;
    if (rc == 0) failure_stage = "read-only Tor directory address validation";
    if (rc == 0 &&
        (readonly_child_request(readonly_path,
             "TOR_DIRECTORY_STATUS not-an-ip\n",
             "ERROR invalid Tor directory address\n") != 0 ||
         readonly_child_request(readonly_path,
             "TOR_DIRECTORY_STATUS 192.0.2.1\n",
             "ERROR invalid Tor directory address\n") != 0))
        rc = 1;

    /* The multisource endpoint is a local read-only aggregation of persisted
     * observations; an empty history must report zero evaluated providers. */
    if (rc == 0) failure_stage = "read-only multisource reputation summary";
    if (rc == 0 &&
        (readonly_child_request(readonly_path,
             "IP_REPUTATION_SUMMARY 8.8.8.8\n",
             "CONTAINS:OK provider=multisource category=malicious listed=0 evaluated=0 scope_listed=0 errors=0 stale=0 unsupported=0;spamcop_scbl=NEVER;dronebl=NEVER;psbl=NEVER;uceprotect_l1=NEVER;uceprotect_l2=NEVER;uceprotect_l3=NEVER;abuseipdb=NEVER") != 0 ||
         readonly_child_request(readonly_path,
             "IP_REPUTATION_SUMMARY 2606:4700:4700::1111\n",
             "PREFIX:OK provider=multisource category=malicious listed=0 evaluated=0") != 0 ||
         readonly_child_request(readonly_path,
             "IP_REPUTATION_SUMMARY invalid\n",
             "ERROR invalid IP reputation summary address\n") != 0))
        rc = 1;

    /* PF_RULES_PAGE returns a real parsed rule snapshot from an isolated pfctl fixture. */
    if (rc == 0) failure_stage = "read-only PF rules page positive snapshot";
    if (rc == 0 &&
        readonly_child_request(readonly_path, "PF_RULES_PAGE 0\n",
            "OK schema=1 rules_total=1 rules_offset=0 rules_count=1 rules_next=end rules_b64=N3xwYXNzfGlufGluZXR8NDJ8NDA5NnxwYXNzIGluIHF1aWNrIG9uIGxvMCBpbmV0IGZyb20gYW55IHRvIGFueQo=\n") != 0)
        rc = 1;

    /* PF_RULES_PAGE rejects malformed offsets before any pfctl snapshot is attempted. */
    if (rc == 0) failure_stage = "read-only PF rules page request validation";
    if (rc == 0 &&
        (readonly_child_request(readonly_path, "PF_RULES_PAGE -1\n",
            "ERROR invalid PF rules page request\n") != 0 ||
         readonly_child_request(readonly_path, "PF_RULES_PAGE 1junk\n",
            "ERROR invalid PF rules page request\n") != 0 ||
         readonly_child_request(readonly_path, "PF_RULES_PAGE 999999999999999999999999\n",
            "ERROR invalid PF rules page request\n") != 0))
        rc = 1;

    /* VULN_PAGE exposes only bounded, validated local snapshots over read-only IPC. */
    if (rc == 0) failure_stage = "read-only vulnerability report and inventory pages";
    if (rc == 0) {
        static const char package_inventory_fixture[] =
            "AIRBOTZ_PACKAGE_INVENTORY|1|123|2|complete\n"
            "samplepkg|1.0|devel/samplepkg\n"
            "secondpkg|2.0|misc/secondpkg\n";
        static const char vulnerability_report_fixture[] =
            "vulnerability_correlation=local generated_at=123 inventory_packages=2 unique_cves=1 unique_packages=1 matches=1 kev_catalog=available epss_catalog=available priority_known_exploited=1\n"
            "AFFECTED cve=CVE-2026-123456 vuxml=11111111-2222-3333-4444-555555555555 package=samplepkg version=1.0 origin=devel/samplepkg range=lt:2.0 kev=listed epss=0.8 epss_percentile=0.9 epss_date=2026-12-10 priority=known_exploited topic=sample security fix\n"
            "PACKAGE_SUMMARY package=samplepkg version=1.0 affected_cves=1 kev_cves=1 epss_scored_cves=1 max_epss=0.8 top_cve=CVE-2026-123456 top_priority=known_exploited top_kev=listed top_epss=0.8 top_vuxml=11111111-2222-3333-4444-555555555555 top_range=lt:2.0\n";
        if (write_text_file(vuln_inventory_path, package_inventory_fixture) != 0 ||
            chmod(vuln_inventory_path, 0600) != 0 ||
            write_text_file(vuln_report_path, vulnerability_report_fixture) != 0 ||
            chmod(vuln_report_path, 0600) != 0 ||
            readonly_child_request(readonly_path, "VULN_PAGE summary 0\n",
                "OK schema=1 vuln_state=available vulnerability_correlation=local generated_at=123 inventory_packages=2 unique_cves=1 unique_packages=1 matches=1 kev_catalog=available epss_catalog=available priority_known_exploited=1\n") != 0 ||
            readonly_child_request(readonly_path, "VULN_PAGE packages 0\n",
                "OK schema=1 vuln_state=available vuln_type=packages vuln_total=1 vuln_offset=0 vuln_count=1\n"
                "PACKAGE_SUMMARY package=samplepkg version=1.0 affected_cves=1 kev_cves=1 epss_scored_cves=1 max_epss=0.8 top_cve=CVE-2026-123456 top_priority=known_exploited top_kev=listed top_epss=0.8 top_vuxml=11111111-2222-3333-4444-555555555555 top_range=lt:2.0\n") != 0 ||
            readonly_child_request(readonly_path, "VULN_PAGE findings 0\n",
                "OK schema=1 vuln_state=available vuln_type=findings vuln_total=1 vuln_offset=0 vuln_count=1\n"
                "AFFECTED cve=CVE-2026-123456 vuxml=11111111-2222-3333-4444-555555555555 package=samplepkg version=1.0 origin=devel/samplepkg range=lt:2.0 kev=listed epss=0.8 epss_percentile=0.9 epss_date=2026-12-10 priority=known_exploited topic=sample security fix\n") != 0 ||
            readonly_child_request(readonly_path, "VULN_PAGE inventory 0\n",
                "OK schema=1 vuln_state=available vuln_type=inventory vuln_total=2 vuln_offset=0 vuln_count=2\n"
                "samplepkg|1.0|devel/samplepkg\n"
                "secondpkg|2.0|misc/secondpkg\n") != 0 ||
            readonly_child_request(readonly_path, "VULN_PAGE packages 1\n",
                "OK schema=1 vuln_state=available vuln_type=packages vuln_total=1 vuln_offset=1 vuln_count=0\n") != 0 ||
            readonly_child_request(readonly_path, "VULN_PAGE invalid 0\n",
                "ERROR invalid vulnerability page request\n") != 0)
            rc = 1;
    }

    /* Exercise the real core LAN_PAGE handler over its separate UID socket. */
    if (rc == 0) failure_stage = "real schema-3 LAN_PAGE response";
    if (rc == 0) {
        int lan_rc = readonly_child_request(readonly_path, "LAN_PAGE 0\n",
            "PREFIX:OK schema=4 lan_offset=0 lan_matched=2 lan_total=2 lan_ip_records=4 lan_online=1 lan_offline=1 lan_next=end lan_records=");
        if (lan_rc != 0) {
            fprintf(stderr, "LAN_PAGE test client failed (stage code %d)\n", lan_rc);
            rc = 1;
        }
        if (rc == 0) {
            static const char page_one[] =
                "OK schema=4 lan_offset=1 lan_matched=2 lan_total=2 lan_ip_records=4 lan_online=1 lan_offline=1 lan_next=end lan_records="
                "02:00:00:00:00:02@10.26.48.25@%lld@%lld@2@1@OFFLINE@1@1@0@KNOWN\n";
            char expected_page_one[512];
            if (snprintf(expected_page_one, sizeof(expected_page_one),
                    page_one, (long long)(test_now - 90000),
                    (long long)(test_now - 600)) >= (int)sizeof(expected_page_one) ||
                readonly_child_request(readonly_path, "LAN_PAGE 1\n",
                    expected_page_one) != 0 ||
                readonly_child_request(readonly_path, "LAN_PAGE 2\n",
                    "OK schema=4 lan_offset=2 lan_matched=2 lan_total=2 lan_ip_records=4 lan_online=1 lan_offline=1 lan_next=end lan_records=\n") != 0)
                rc = 1;
            if (rc == 0) {
                char expected_device[2048];
                if (snprintf(expected_device, sizeof(expected_device),
                    "OK schema=1 device_mac=02:00:00:00:00:01 device_records=3 device_offset=0 device_next=end device_rows="
                    "wlan0@10.26.48.23@%lld@%lld@4@4c64485f47617374656e@10.26.48.0@23@observed@0;"
                    "wlan0@10.26.48.24@%lld@%lld@6@4c64485f47617374656e@10.26.48.0@23@observed@0;"
                    "wlan0@192.0.2.10@%lld@%lld@3@4f74686572@192.0.2.0@24@observed@1\n",
                    (long long)(test_now - 3600), (long long)(test_now - 600),
                    (long long)(test_now - 1800), (long long)(test_now - 120),
                    (long long)(test_now - 3000), (long long)(test_now - 700)) >=
                        (int)sizeof(expected_device) ||
                    readonly_child_request(readonly_path,
                        "LAN_DEVICE 02:00:00:00:00:01 0\n",
                        expected_device) != 0 ||
                    readonly_child_request(readonly_path,
                        "LAN_DEVICE 02:00:00:00:00:01 3\n",
                        "OK schema=1 device_mac=02:00:00:00:00:01 device_records=3 device_offset=3 device_next=end device_rows=\n") != 0 ||
                    readonly_child_request(readonly_path,
                        "LAN_DEVICE 02:00:00:00:00:01 4\n",
                        "ERROR LAN device offset exceeds record count 3\n") != 0 ||
                    readonly_child_request(readonly_path,
                        "LAN_DEVICE invalid 0\n",
                        "ERROR invalid LAN device request or MAC address\n") != 0)
                    rc = 1;
            }
        }
    }

    /* AUDIT_PAGE is a separate read-only query and never starts an audit. */
    if (rc == 0) failure_stage = "read-only AUDIT_PAGE idle state";
    if (rc == 0 &&
        readonly_child_request(readonly_path, "AUDIT_PAGE 0\n",
            "OK schema=1 audit_state=none audit_total=0 audit_offset=0 audit_count=0\n") != 0)
        rc = 1;

    /* Monitor-only must reject all PF/address-management mutations. */
    if (rc == 0) failure_stage = "monitor-only mutation rejection";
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

    /*
     * A dashboard client that sends an incomplete frame must not hold the
     * daemon's main loop inside IPC. SIGTERM should still reach shutdown
     * promptly while that client remains connected.
     */
    if (rc == 0) {
        struct timespec start, finish, settle = {0, 250000000L};
        int elapsed_ms = 0;
        int exited = 0;

        failure_stage = "nonblocking incomplete dashboard IPC client";
        if (readonly_partial_client_start(readonly_path, &partial_client) != 0) {
            rc = 1;
        } else {
            (void)nanosleep(&settle, NULL);
            if (clock_gettime(CLOCK_MONOTONIC, &start) != 0 ||
                kill(child, SIGTERM) != 0) {
                rc = 1;
            } else {
                for (attempt = 0; attempt < 100; attempt++) {
                    pid_t waited = waitpid(child, &status, WNOHANG);
                    if (waited == child) {
                        exited = 1;
                        break;
                    }
                    if (waited < 0 && errno != EINTR)
                        break;
                    (void)nanosleep(&pause, NULL);
                }
                if (!exited) {
                    (void)waitpid(child, &status, 0);
                    rc = 1;
                }
                child_started = 0;
                if (clock_gettime(CLOCK_MONOTONIC, &finish) == 0) {
                    elapsed_ms = (int)((finish.tv_sec - start.tv_sec) * 1000L +
                        (finish.tv_nsec - start.tv_nsec) / 1000000L);
                    if (elapsed_ms < 0 || elapsed_ms >= 500)
                        rc = 1;
                } else {
                    rc = 1;
                }
                if (exited && (!WIFEXITED(status) || WEXITSTATUS(status) != 0))
                    rc = 1;
            }
        }
    }

    if (partial_client > 0) {
        (void)kill(partial_client, SIGTERM);
        (void)waitpid(partial_client, NULL, 0);
        partial_client = -1;
    }

    /*
     * SIGTERM must reach the normal shutdown path: the listener is removed
     * and the logger records the final stop message before the child exits.
     */
    {
        struct stat socket_stat;
        if (lstat(socket_path, &socket_stat) == 0 || errno != ENOENT ||
            lstat(readonly_path, &socket_stat) == 0 || errno != ENOENT ||
            !log_contains_stop_record(log_file))
            rc = 1;
    }

    if (rc == 0)
        puts("PASS: isolated STATUS, LAN grouping/pagination, distfile cleanup UID authorization and nonblocking partial-client handling over read-only IPC, Tor directory IPv4/IPv6 read-only IPC, active PF rules snapshot IPC, read-only vulnerability report/inventory IPC, SIGTERM shutdown and IPC/logger cleanup");

cleanup:
    if (partial_client > 0) {
        (void)kill(partial_client, SIGTERM);
        (void)waitpid(partial_client, NULL, 0);
    }
    if (child_started) {
        (void)kill(child, SIGTERM);
        (void)waitpid(child, NULL, 0);
    }
    if (pfctl_fixture[0]) (void)unlink(pfctl_fixture);
    cleanup_test_files(base, config, ssh_log, log_file, storage, socket_path);
    if (readonly_paths_reserved) {
        (void)unlink(readonly_path);
        (void)unlink(readonly_lock_path);
    }
    if (rc != 0)
        fprintf(stderr, "FAIL: isolated daemon STATUS integration at %s (errno=%d: %s)\n",
                failure_stage, errno, strerror(errno));
    return rc;
}
