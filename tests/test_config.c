#include "config.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

static int
load_text_raw(const void *data, size_t length, struct ab_config *cfg)
{
    char path[] = "/tmp/airbotz-config.XXXXXX";
    const char *p = data;
    size_t written = 0;
    int fd, rc;

    fd = mkstemp(path);
    if (fd < 0)
        return -2;
    while (written < length) {
        ssize_t n = write(fd, p + written, length - written);
        if (n <= 0) {
            close(fd);
            unlink(path);
            return -2;
        }
        written += (size_t)n;
    }
    if (close(fd) != 0) {
        unlink(path);
        return -2;
    }
    rc = config_load(path, cfg);
    if (unlink(path) != 0)
        return -2;
    return rc;
}


/* Legacy partial-setting cases inherit explicit false values for both
 * operational switches; missing-key cases use load_text_raw(). */
static int
has_key(const char *input, size_t length, const char *key)
{
    size_t i, key_length = strlen(key);
    for (i = 0; i + key_length <= length; i++) {
        if ((i == 0 || input[i - 1] == '\n') &&
            memcmp(input + i, key, key_length) == 0)
            return 1;
    }
    return 0;
}

static int
load_text(const void *data, size_t length, struct ab_config *cfg)
{
    const char *input = data;
    char combined[8192];
    size_t used = 0;

    if (!has_key(input, length, "enable_pf="))
        used += (size_t)snprintf(combined + used, sizeof(combined) - used,
                                 "enable_pf=false\n");
    if (!has_key(input, length, "automatic_blocking="))
        used += (size_t)snprintf(combined + used, sizeof(combined) - used,
                                 "automatic_blocking=false\n");
    if (length > sizeof(combined) - used)
        return -2;
    memcpy(combined + used, input, length);
    return load_text_raw(combined, used + length, cfg);
}

int
main(void)
{
    static const char valid[] =
        "ssh_log=/tmp/auth.log\n"
        "log_file=/tmp/airbotz.log\n"
        "storage_dir=/tmp/airbotz-data\n"
        "socket_path=/tmp/airbotz.sock\n"
        "pf_temp_table=airbotz_temp\n"
        "pf_perm_table=airbotz_perm\n"
        "poll_interval=60\n"
        "enable_pf=false\n"
        "automatic_blocking=false";
    static const char *const duplicates[] = {
        "ssh_log=/tmp/a\nssh_log=/tmp/b\n",
        "log_file=/tmp/a\nlog_file=/tmp/b\n",
        "storage_dir=/tmp/a\nstorage_dir=/tmp/b\n",
        "socket_path=/tmp/a\nsocket_path=/tmp/b\n",
        "pf_temp_table=airbotz_a\npf_temp_table=airbotz_b\n",
        "pf_perm_table=airbotz_a\npf_perm_table=airbotz_b\n",
        "poll_interval=2\npoll_interval=3\n",
        "enable_pf=true\nenable_pf=false\n",
        "automatic_blocking=true\nautomatic_blocking=false\n",
        "desktop_notifications_enabled=true\ndesktop_notifications_enabled=false\n",
        "notification_uid=1001\nnotification_uid=1002\n",
        "readonly_socket_uid=1001\nreadonly_socket_uid=1002\n",
        "feed_admin_uid=1001\nfeed_admin_uid=1002\n",
        "ssh_block_exempt_addresses=192.0.2.1\nssh_block_exempt_addresses=192.0.2.2\n",
        "ssh_block_threshold=8\nssh_block_threshold=9\n",
        "ssh_block_window_seconds=300\nssh_block_window_seconds=400\n",
        "ssh_block_temp_seconds=600\nssh_block_temp_seconds=700\n",
        "ssh_block_temp_level2_seconds=3600\nssh_block_temp_level2_seconds=3601\n",
        "ssh_block_temp_level3_seconds=86400\nssh_block_temp_level3_seconds=86401\n",
        "ssh_block_promotion_window_seconds=604800\nssh_block_promotion_window_seconds=604801\n",
        "ssh_block_permanent_after=4\nssh_block_permanent_after=5\n"
    };
    struct ab_config cfg;
    char oversized[2100];
    size_t i;

    /*
     * The final configuration path component must be a regular file and
     * must not be a symlink. These tests use disposable paths only.
     */
    {
        char target[] = "/tmp/airbotz-config-target.XXXXXX";
        char linkpath[] = "/tmp/airbotz-config-link.XXXXXX";
        char directory[] = "/tmp/airbotz-config-dir.XXXXXX";
        int fd = mkstemp(target);
        int linkfd;
        assert(fd >= 0);
        assert(write(fd, valid, sizeof(valid) - 1) ==
               (ssize_t)(sizeof(valid) - 1));
        assert(close(fd) == 0);

        linkfd = mkstemp(linkpath);
        assert(linkfd >= 0);
        assert(close(linkfd) == 0);
        assert(unlink(linkpath) == 0);
        assert(symlink(target, linkpath) == 0);
        assert(config_load(linkpath, &cfg) == -1);
        assert(unlink(linkpath) == 0);
        assert(unlink(target) == 0);

        assert(mkdtemp(directory) != NULL);
        assert(config_load(directory, &cfg) == -1);
        assert(rmdir(directory) == 0);
    }

    /* Config must be owned by this UID and not writable by group/other.
     * The packaged 0640 mode remains acceptable. */
    {
        char path[] = "/tmp/airbotz-config-mode.XXXXXX";
        int fd = mkstemp(path);
        assert(fd >= 0);
        assert(write(fd, valid, sizeof(valid) - 1) ==
               (ssize_t)(sizeof(valid) - 1));
        assert(fchmod(fd, 0660) == 0);
        assert(close(fd) == 0);
        assert(config_load(path, &cfg) == -1);
        assert(chmod(path, 0640) == 0);
        assert(config_load(path, &cfg) == 0);
        assert(unlink(path) == 0);
    }

    /* Reject a valid config file beneath a group/other-writable parent. */
    {
        char directory[] = "/tmp/airbotz-config-parent.XXXXXX";
        char path[512];
        int fd;
        assert(mkdtemp(directory) != NULL);
        assert(chmod(directory, 0777) == 0);
        assert(snprintf(path, sizeof(path), "%s/airbotz.conf", directory) > 0);
        fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        assert(fd >= 0);
        assert(write(fd, valid, sizeof(valid) - 1) ==
               (ssize_t)(sizeof(valid) - 1));
        assert(close(fd) == 0);
        assert(config_load(path, &cfg) == -1);
        assert(chmod(directory, 0700) == 0);
        assert(config_load(path, &cfg) == 0);
        assert(unlink(path) == 0);
        assert(rmdir(directory) == 0);
    }

    /* Operational switches are mandatory; no implicit false fallback. */
    assert(load_text_raw("", 0, &cfg) == -1);
    assert(load_text_raw("enable_pf=true\n", sizeof("enable_pf=true\n") - 1, &cfg) == -1);
    assert(load_text_raw("automatic_blocking=false\n", sizeof("automatic_blocking=false\n") - 1, &cfg) == -1);
    /* Other documented defaults remain available once both switches are explicit. */
    assert(load_text(" ", 1, &cfg) == 0);
    assert(strcmp(cfg.ssh_log, "/var/log/auth.log") == 0);
    assert(strcmp(cfg.log_file, "/var/log/airbotz.log") == 0);
    assert(strcmp(cfg.storage_dir, "/var/db/airbotz") == 0);
    assert(strcmp(cfg.socket_path, "/var/run/airbotz.sock") == 0);
    assert(strcmp(cfg.pf_temp_table, "airbotz_temp") == 0);
    assert(strcmp(cfg.pf_perm_table, "airbotz_perm") == 0);
    assert(cfg.poll_interval == 1 && cfg.enable_pf == 0 &&
           cfg.automatic_blocking == 0);
    assert(cfg.network_device_active_seconds == 300);
    assert(cfg.integrity_signature_required == 0 &&
           cfg.integrity_public_key[0] == '\0');
    assert(cfg.desktop_notifications_enabled == 0 &&
           cfg.notification_fifo_path[0] == '\0' &&
           cfg.notification_uid == 0);
    assert(cfg.readonly_socket_uid == 0);
    assert(cfg.feed_admin_uid == 0);
    assert(load_text("feed_admin_uid=1001\n",
                     sizeof("feed_admin_uid=1001\n") - 1, &cfg) == 0);
    assert(cfg.feed_admin_uid == 1001);
    assert(load_text("feed_admin_uid=0\n",
                     sizeof("feed_admin_uid=0\n") - 1, &cfg) == 0);
    assert(cfg.feed_admin_uid == 0);

    /* These independent options previously shared seen bit 61. */
    assert(load_text("ipv6_send_trusted_keys=em0@fe80::1=00112233445566778899aabbccddeeff\n"
                     "feed_admin_uid=1001\n",
                     sizeof("ipv6_send_trusted_keys=em0@fe80::1=00112233445566778899aabbccddeeff\n"
                            "feed_admin_uid=1001\n") - 1, &cfg) == 0);
    assert(cfg.ipv6_send_trusted_key_count == 1 &&
           cfg.feed_admin_uid == 1001);
    assert(load_text("feed_admin_uid=1001\n"
                     "ipv6_send_trusted_keys=em0@fe80::1=00112233445566778899aabbccddeeff\n",
                     sizeof("feed_admin_uid=1001\n"
                            "ipv6_send_trusted_keys=em0@fe80::1=00112233445566778899aabbccddeeff\n") - 1,
                     &cfg) == 0);
    assert(cfg.feed_admin_uid == 1001 &&
           cfg.ipv6_send_trusted_key_count == 1);
    assert(load_text("feed_admin_uid=4294967296\n",
                     sizeof("feed_admin_uid=4294967296\n") - 1,
                     &cfg) == -1);
    assert(load_text("desktop_notifications_enabled=true\n",
                     sizeof("desktop_notifications_enabled=true\n") - 1,
                     &cfg) == -1);
    assert(load_text("desktop_notifications_enabled=true\n"
                     "notification_fifo_path=/var/run/xdg/test/airbotz-notify.fifo\n"
                     "notification_uid=1001\n",
                     sizeof("desktop_notifications_enabled=true\n"
                            "notification_fifo_path=/var/run/xdg/test/airbotz-notify.fifo\n"
                            "notification_uid=1001\n") - 1, &cfg) == -1);
    assert(load_text("network_capture_enabled=true\n"
                     "network_interfaces=em0\n"
                     "network_capture_buffer_bytes=65535\n"
                     "network_scan_detection_enabled=true\n"
                     "network_scan_window_seconds=60\n"
                     "network_scan_unique_ports_threshold=8\n"
                     "network_scan_unique_hosts_threshold=8\n"
                     "network_scan_unique_sources_threshold=5\n"
                     "desktop_notifications_enabled=true\n"
                     "notification_fifo_path=/var/run/xdg/test/airbotz-notify.fifo\n"
                     "notification_uid=1001\n",
                     sizeof("network_capture_enabled=true\n"
                            "network_interfaces=em0\n"
                            "network_capture_buffer_bytes=65535\n"
                            "network_scan_detection_enabled=true\n"
                            "network_scan_window_seconds=60\n"
                            "network_scan_unique_ports_threshold=8\n"
                            "network_scan_unique_hosts_threshold=8\n"
                            "network_scan_unique_sources_threshold=5\n"
                            "desktop_notifications_enabled=true\n"
                            "notification_fifo_path=/var/run/xdg/test/airbotz-notify.fifo\n"
                            "notification_uid=1001\n") - 1, &cfg) == 0);
    assert(cfg.desktop_notifications_enabled == 1 &&
           cfg.notification_uid == 1001 &&
           strcmp(cfg.notification_fifo_path,
                  "/var/run/xdg/test/airbotz-notify.fifo") == 0);
    assert(load_text("desktop_notifications_enabled=false\n"
                     "notification_fifo_path=relative/fifo\n",
                     sizeof("desktop_notifications_enabled=false\n"
                            "notification_fifo_path=relative/fifo\n") - 1,
                     &cfg) == -1);
    assert(load_text("notification_fifo_path=/var/run/xdg/user/../other/airbotz-notify.fifo\n",
                     sizeof("notification_fifo_path=/var/run/xdg/user/../other/airbotz-notify.fifo\n") - 1,
                     &cfg) == -1);
    assert(load_text("notification_fifo_path=/var/run/xdg/user/./airbotz-notify.fifo\n",
                     sizeof("notification_fifo_path=/var/run/xdg/user/./airbotz-notify.fifo\n") - 1,
                     &cfg) == -1);
    assert(load_text("notification_fifo_path=/var/run/xdg/user/events.fifo\n",
                     sizeof("notification_fifo_path=/var/run/xdg/user/events.fifo\n") - 1,
                     &cfg) == -1);
    assert(load_text("notification_uid=0\n",
                     sizeof("notification_uid=0\n") - 1, &cfg) == -1);
    assert(load_text("readonly_socket_uid=1001\n",
                     sizeof("readonly_socket_uid=1001\n") - 1, &cfg) == 0);
    assert(cfg.readonly_socket_uid == 1001);
    assert(load_text("readonly_socket_uid=0\n",
                     sizeof("readonly_socket_uid=0\n") - 1, &cfg) == 0);
    assert(cfg.readonly_socket_uid == 0);
    assert(load_text("notification_uid=4294967296\n",
                     sizeof("notification_uid=4294967296\n") - 1,
                     &cfg) == -1);
    assert(load_text("readonly_socket_uid=4294967296\n",
                     sizeof("readonly_socket_uid=4294967296\n") - 1,
                     &cfg) == -1);
    assert(load_text("integrity_signature_required=true\nintegrity_public_key=/usr/local/etc/airbotz/integrity-public.pem\n",
                     sizeof("integrity_signature_required=true\nintegrity_public_key=/usr/local/etc/airbotz/integrity-public.pem\n") - 1,
                     &cfg) == 0);
    assert(cfg.integrity_signature_required == 1 &&
           strcmp(cfg.integrity_public_key,
                  "/usr/local/etc/airbotz/integrity-public.pem") == 0);
    assert(load_text("integrity_signature_required=true\n",
                     sizeof("integrity_signature_required=true\n") - 1,
                     &cfg) == -1);
    assert(load_text("integrity_signature_required=yes\n",
                     sizeof("integrity_signature_required=yes\n") - 1,
                     &cfg) == -1);
    assert(load_text("integrity_public_key=relative.pem\n",
                     sizeof("integrity_public_key=relative.pem\n") - 1,
                     &cfg) == -1);

    /* SEND trust settings and integrity-signature settings are independent. */
    assert(load_text("ipv6_send_trusted_keys=em0@fe80::1=00112233445566778899aabbccddeeff\n"
                     "ipv6_send_trust_store=/usr/local/etc/airbotz/send-trust.pem\n"
                     "integrity_signature_required=true\n"
                     "integrity_public_key=/usr/local/etc/airbotz/integrity-public.pem\n",
                     sizeof("ipv6_send_trusted_keys=em0@fe80::1=00112233445566778899aabbccddeeff\n"
                            "ipv6_send_trust_store=/usr/local/etc/airbotz/send-trust.pem\n"
                            "integrity_signature_required=true\n"
                            "integrity_public_key=/usr/local/etc/airbotz/integrity-public.pem\n") - 1,
                     &cfg) == 0);
    assert(cfg.ipv6_send_trusted_key_count == 1 &&
           cfg.ipv6_send_trust_store[0] != '\0' &&
           cfg.integrity_signature_required == 1 &&
           cfg.integrity_public_key[0] != '\0');
    assert(load_text("ipv6_send_trusted_keys=em0@fe80::1=00112233445566778899aabbccddeeff\n"
                     "ipv6_send_trusted_keys=em0@fe80::2=00112233445566778899aabbccddeeff\n",
                     sizeof("ipv6_send_trusted_keys=em0@fe80::1=00112233445566778899aabbccddeeff\n"
                            "ipv6_send_trusted_keys=em0@fe80::2=00112233445566778899aabbccddeeff\n") - 1,
                     &cfg) == -1);
    assert(load_text("ipv6_send_trust_store=/tmp/a.pem\n"
                     "ipv6_send_trust_store=/tmp/b.pem\n",
                     sizeof("ipv6_send_trust_store=/tmp/a.pem\n"
                            "ipv6_send_trust_store=/tmp/b.pem\n") - 1,
                     &cfg) == -1);
    assert(load_text(" ", 1, &cfg) == 0);
    assert(cfg.ssh_detection_window_seconds==300 && cfg.ssh_bruteforce_window_seconds==300 &&
           cfg.ssh_spray_window_seconds==600 && cfg.ssh_distributed_bruteforce_window_seconds==900 &&
           cfg.ssh_distributed_spray_window_seconds==1800 && cfg.ssh_invalid_account_window_seconds==600 &&
           cfg.ssh_success_after_failures_window_seconds==300 && cfg.ssh_bruteforce_threshold==8 &&
           cfg.ssh_spray_attempt_threshold==8 && cfg.ssh_spray_account_threshold==5 &&
           cfg.ssh_spray_per_account_max==2 && cfg.ssh_distributed_bruteforce_attempt_threshold==8 &&
           cfg.ssh_distributed_bruteforce_source_threshold==5 && cfg.ssh_distributed_bruteforce_per_source_max==2 &&
           cfg.ssh_distributed_spray_attempt_threshold==8 && cfg.ssh_distributed_spray_account_threshold==5 &&
           cfg.ssh_distributed_spray_source_threshold==5 && cfg.ssh_distributed_spray_per_account_max==2 &&
           cfg.ssh_distributed_spray_per_source_max==4 && cfg.ssh_invalid_account_attempt_threshold==8 &&
           cfg.ssh_invalid_account_threshold==5 && cfg.ssh_invalid_account_per_account_max==2 &&
           cfg.ssh_success_after_failures_threshold==3);
    assert(cfg.ssh_block_threshold == 8 && cfg.ssh_block_window_seconds == 300 &&
           cfg.ssh_block_temp_seconds == 600 &&
           cfg.ssh_block_temp_level2_seconds == 3600 &&
           cfg.ssh_block_temp_level3_seconds == 86400 &&
           cfg.ssh_block_promotion_window_seconds == 604800 &&
           cfg.ssh_block_permanent_after == 4);

    /* Detection policy values are parsed independently and reject duplicates/range errors. */
    assert(load_text("ssh_detection_window_seconds=120\nssh_bruteforce_threshold=4\nssh_spray_account_threshold=3\n",
                     sizeof("ssh_detection_window_seconds=120\nssh_bruteforce_threshold=4\nssh_spray_account_threshold=3\n") - 1,
                     &cfg) == 0);
    assert(cfg.ssh_detection_window_seconds == 120 &&
           cfg.ssh_bruteforce_window_seconds == 120 &&
           cfg.ssh_spray_window_seconds == 120 &&
           cfg.ssh_distributed_bruteforce_window_seconds == 120 &&
           cfg.ssh_distributed_spray_window_seconds == 120 &&
           cfg.ssh_invalid_account_window_seconds == 120 &&
           cfg.ssh_success_after_failures_window_seconds == 120 &&
           cfg.ssh_bruteforce_threshold == 4 &&
           cfg.ssh_spray_account_threshold == 3);
    assert(load_text("ssh_detection_window_seconds=120\nssh_bruteforce_window_seconds=45\nssh_distributed_spray_window_seconds=900\nssh_success_after_failures_window_seconds=75\n",
                     sizeof("ssh_detection_window_seconds=120\nssh_bruteforce_window_seconds=45\nssh_distributed_spray_window_seconds=900\nssh_success_after_failures_window_seconds=75\n") - 1,
                     &cfg) == 0);
    assert(cfg.ssh_bruteforce_window_seconds == 45 &&
           cfg.ssh_spray_window_seconds == 120 &&
           cfg.ssh_distributed_spray_window_seconds == 900 &&
           cfg.ssh_success_after_failures_window_seconds == 75);
    assert(load_text("ssh_detection_window_seconds=0\n",
                     sizeof("ssh_detection_window_seconds=0\n") - 1, &cfg) == -1);
    assert(load_text("ssh_spray_window_seconds=0\n",
                     sizeof("ssh_spray_window_seconds=0\n") - 1, &cfg) == -1);
    assert(load_text("ssh_success_after_failures_window_seconds=86401\n",
                     sizeof("ssh_success_after_failures_window_seconds=86401\n") - 1,
                     &cfg) == -1);
    assert(load_text("ssh_bruteforce_threshold=4\nssh_bruteforce_threshold=5\n",
                     sizeof("ssh_bruteforce_threshold=4\nssh_bruteforce_threshold=5\n") - 1,
                     &cfg) == -1);

    /* A complete configuration may end at EOF without a newline. */
    assert(load_text(valid, sizeof(valid) - 1, &cfg) == 0);
    assert(strcmp(cfg.ssh_log, "/tmp/auth.log") == 0);
    assert(strcmp(cfg.log_file, "/tmp/airbotz.log") == 0);
    assert(strcmp(cfg.storage_dir, "/tmp/airbotz-data") == 0);
    assert(strcmp(cfg.socket_path, "/tmp/airbotz.sock") == 0);
    assert(strcmp(cfg.pf_temp_table, "airbotz_temp") == 0);
    assert(strcmp(cfg.pf_perm_table, "airbotz_perm") == 0);
    assert(cfg.poll_interval == 60 && cfg.enable_pf == 0 &&
           cfg.automatic_blocking == 0);
    assert(cfg.ssh_block_threshold == 8 && cfg.ssh_block_window_seconds == 300 &&
           cfg.ssh_block_temp_seconds == 600);

    for (i = 0; i < sizeof(duplicates) / sizeof(duplicates[0]); i++)
        assert(load_text(duplicates[i], strlen(duplicates[i]), &cfg) == -1);

    assert(load_text("automatic_blocking=true\n",
                     sizeof("automatic_blocking=true\n") - 1, &cfg) == -1);
    /* Automatic blocking requires PF, but trusted-source exemptions are optional. */
    assert(load_text("enable_pf=true\nautomatic_blocking=true\n",
                     sizeof("enable_pf=true\nautomatic_blocking=true\n") - 1,
                     &cfg) == 0);
    assert(cfg.enable_pf == 1 && cfg.automatic_blocking == 1 &&
           cfg.ssh_block_exempt_count == 0);
    assert(load_text("enable_pf=true\nautomatic_blocking=true\nssh_block_exempt_addresses=\n",
                     sizeof("enable_pf=true\nautomatic_blocking=true\nssh_block_exempt_addresses=\n") - 1,
                     &cfg) == 0);
    assert(cfg.ssh_block_exempt_count == 0);
    assert(load_text("enable_pf=true\nautomatic_blocking=true\nssh_block_exempt_addresses=198.51.100.10,2001:db8::10\n",
                     sizeof("enable_pf=true\nautomatic_blocking=true\nssh_block_exempt_addresses=198.51.100.10,2001:db8::10\n") - 1,
                     &cfg) == 0);
    assert(cfg.enable_pf == 1 && cfg.automatic_blocking == 1);
    assert(cfg.ssh_block_exempt_count == 2);
    assert(strcmp(cfg.ssh_block_exempt_addresses[0], "198.51.100.10") == 0);
    assert(strcmp(cfg.ssh_block_exempt_addresses[1], "2001:db8::10") == 0);
    assert(load_text("ssh_block_exempt_addresses=not-an-ip\n",
                     sizeof("ssh_block_exempt_addresses=not-an-ip\n") - 1, &cfg) == -1);
    assert(load_text("ssh_block_exempt_addresses=192.0.2.1,192.0.2.1\n",
                     sizeof("ssh_block_exempt_addresses=192.0.2.1,192.0.2.1\n") - 1, &cfg) == -1);

    assert(load_text("ssh_block_threshold=0\n", sizeof("ssh_block_threshold=0\n") - 1, &cfg) == -1);
    assert(load_text("ssh_block_window_seconds=86401\n", sizeof("ssh_block_window_seconds=86401\n") - 1, &cfg) == -1);
    assert(load_text("ssh_block_temp_seconds=-1\n", sizeof("ssh_block_temp_seconds=-1\n") - 1, &cfg) == -1);
    assert(load_text("ssh_block_permanent_after=1\n", sizeof("ssh_block_permanent_after=1\n") - 1, &cfg) == -1);

    /* Trusted-router MAC octets must contain exactly two hexadecimal digits. */
    assert(load_text("ipv6_trusted_routers=fe80::1=02:02:03:04:05:06\n",
                     sizeof("ipv6_trusted_routers=fe80::1=02:02:03:04:05:06\n") - 1,
                     &cfg) == 0);
    assert(cfg.ipv6_trusted_router_count == 1 &&
           cfg.ipv6_trusted_router_mac[0][0] == 0x02 &&
           cfg.ipv6_trusted_router_mac[0][5] == 0x06);
    assert(load_text("ipv6_trusted_routers=fe80::1=+2:02:03:04:05:06\n",
                     sizeof("ipv6_trusted_routers=fe80::1=+2:02:03:04:05:06\n") - 1,
                     &cfg) == -1);

    /* ARP mappings share the same strict unicast MAC validation. */
    assert(load_text("arp_trusted_mappings=192.0.2.1=02:02:03:04:05:06\n",
                     sizeof("arp_trusted_mappings=192.0.2.1=02:02:03:04:05:06\n") - 1,
                     &cfg) == 0);
    assert(cfg.arp_trusted_mapping_count == 1 &&
           cfg.arp_trusted_mapping_mac[0][0] == 0x02 &&
           cfg.arp_trusted_mapping_mac[0][5] == 0x06);
    assert(load_text("arp_trusted_mappings=192.0.2.1=+2:02:03:04:05:06\n",
                     sizeof("arp_trusted_mappings=192.0.2.1=+2:02:03:04:05:06\n") - 1,
                     &cfg) == -1);
    assert(load_text("arp_trusted_mappings=192.0.2.1=01:02:03:04:05:06\n",
                     sizeof("arp_trusted_mappings=192.0.2.1=01:02:03:04:05:06\n") - 1,
                     &cfg) == -1);
    assert(load_text("arp_trusted_mappings=192.0.2.1=00:00:00:00:00:00\n",
                     sizeof("arp_trusted_mappings=192.0.2.1=00:00:00:00:00:00\n") - 1,
                     &cfg) == -1);

    /* Limited broadcast is rejected by the reserved-address range check. */
    assert(load_text("arp_trusted_mappings=255.255.255.255=02:02:03:04:05:06\n",
                     sizeof("arp_trusted_mappings=255.255.255.255=02:02:03:04:05:06\n") - 1,
                     &cfg) == -1);

    assert(load_text("unknown_key=value\n", sizeof("unknown_key=value\n") - 1,
                     &cfg) == -1);
    assert(load_text("poll_interval=0\n", sizeof("poll_interval=0\n") - 1,
                     &cfg) == -1);
    assert(load_text("poll_interval=61\n", sizeof("poll_interval=61\n") - 1,
                     &cfg) == -1);
    /* 2^64 + 1 wrapped to 1 in the old unchecked accumulator. */
    assert(load_text("poll_interval=18446744073709551617\n",
                     sizeof("poll_interval=18446744073709551617\n") - 1,
                     &cfg) == -1);
    /* Capture buffer upper bound is enforced while parsing each digit. */
    assert(load_text("network_capture_buffer_bytes=1048576\n",
                     sizeof("network_capture_buffer_bytes=1048576\n") - 1,
                     &cfg) == 0);
    assert(cfg.network_capture_buffer_bytes == 1048576);
    assert(load_text("network_capture_buffer_bytes=1048577\n",
                     sizeof("network_capture_buffer_bytes=1048577\n") - 1,
                     &cfg) == -1);
    assert(load_text("network_device_active_seconds=2592000\n",
                     sizeof("network_device_active_seconds=2592000\n") - 1,
                     &cfg) == 0);
    assert(cfg.network_device_active_seconds == 2592000);
    assert(load_text("network_device_active_seconds=2592001\n",
                     sizeof("network_device_active_seconds=2592001\n") - 1,
                     &cfg) == -1);
    assert(load_text("network_risk_decay_half_life_seconds=31536000\n",
                     sizeof("network_risk_decay_half_life_seconds=31536000\n") - 1,
                     &cfg) == 0);
    assert(cfg.network_risk_decay_half_life_seconds == 31536000);
    assert(load_text("network_risk_decay_half_life_seconds=31536001\n",
                     sizeof("network_risk_decay_half_life_seconds=31536001\n") - 1,
                     &cfg) == -1);
    assert(load_text("storage_dir=relative\n",
                     sizeof("storage_dir=relative\n") - 1, &cfg) == -1);

    /* Numeric settings accept decimal digits only, not signs or empty input. */
    assert(load_text("poll_interval=+1\n",
                     sizeof("poll_interval=+1\n") - 1, &cfg) == -1);
    assert(load_text("poll_interval=-1\n",
                     sizeof("poll_interval=-1\n") - 1, &cfg) == -1);
    assert(load_text("poll_interval=\n",
                     sizeof("poll_interval=\n") - 1, &cfg) == -1);

    /* PF table names must match the identifier grammar used by pf.c. */
    assert(load_text("pf_temp_table=bad-name\n",
                     sizeof("pf_temp_table=bad-name\n") - 1, &cfg) == -1);
    assert(load_text("pf_perm_table=bad.name\n",
                     sizeof("pf_perm_table=bad.name\n") - 1, &cfg) == -1);
    assert(load_text("pf_temp_table=same\npf_perm_table=same\n",
                     sizeof("pf_temp_table=same\npf_perm_table=same\n") - 1,
                     &cfg) == -1);

    /* Embedded NUL must not hide trailing bytes from the parser. */
    {
        static const char nul_line[] = {
            'e','n','a','b','l','e','_','p','f','=','t','r','u','e',
            '\0','x','\n'
        };
        assert(load_text(nul_line, sizeof(nul_line), &cfg) == -1);
    }
    assert(load_text("ssh_log=\n", sizeof("ssh_log=\n") - 1, &cfg) == -1);
    assert(load_text("log_file=\n", sizeof("log_file=\n") - 1, &cfg) == -1);

    /* A long comment used to be split into harmless-looking fragments. */
    memset(oversized, '#', sizeof(oversized));
    oversized[sizeof(oversized) - 1] = '\n';
    assert(load_text(oversized, sizeof(oversized), &cfg) == -1);

    puts("PASS: mandatory operational flags, configuration defaults, duplicate keys, NUL/line bounds, numeric syntax and PF table validation");
    return 0;
}
