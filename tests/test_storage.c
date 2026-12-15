#include "storage.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <dirent.h>


static void write_bytes(const char *path, const void *data, size_t length)
{
    FILE *f = fopen(path, "wb");
    assert(f != NULL);
    assert(fwrite(data, 1, length, f) == length);
    assert(fclose(f) == 0);
}

int main(void)
{
    char dir[] = "/tmp/airbotz-storage.XXXXXX";
    char ips[4][STORAGE_IP_LEN], loaded[4][STORAGE_IP_LEN];
    struct storage_temporary temp[2], got[2];
    size_t count = 0;
    struct stat st;

    assert(mkdtemp(dir) != NULL);
    assert(rmdir(dir) == 0);
    /* In particular, root must never chmod a shared sticky directory. */
    assert(storage_init("/tmp") == -1);

    /*
     * Every storage path component must be a real directory, not a symlink.
     * A symlink in an ancestor must not redirect initialization elsewhere.
     */
    {
        char parent[] = "/tmp/airbotz-storage-parent.XXXXXX";
        char real_dir[512], alias[512], redirected[512];

        assert(mkdtemp(parent) != NULL);
        assert(snprintf(real_dir, sizeof(real_dir), "%s/real", parent) <
               (int)sizeof(real_dir));
        assert(mkdir(real_dir, 0700) == 0);
        assert(snprintf(alias, sizeof(alias), "%s/alias", parent) <
               (int)sizeof(alias));
        assert(symlink(real_dir, alias) == 0);
        assert(snprintf(redirected, sizeof(redirected), "%s/data", alias) <
               (int)sizeof(redirected));
        assert(storage_init(redirected) == -1);
        assert(snprintf(redirected, sizeof(redirected), "%s/data", real_dir) <
               (int)sizeof(redirected));
        assert(access(redirected, F_OK) != 0);
        assert(unlink(alias) == 0);
        assert(rmdir(real_dir) == 0);
        assert(rmdir(parent) == 0);
    }

    /* Parent traversal components must not accept "..". */
    {
        char traversal[512];
        assert(snprintf(traversal, sizeof(traversal), "%s/../outside", dir) <
               (int)sizeof(traversal));
        assert(storage_init(traversal) == -1);
    }

    assert(storage_init(dir) == 0);
    assert(stat(dir, &st) == 0 && (st.st_mode & 0777) == 0700);

    /* Public trust-store writers must reject unterminated fixed-size fields. */
    {
        struct storage_arp_trusted_mapping arp;
        struct storage_ipv6_trusted_router ipv6;

        memset(&arp, 'A', sizeof(arp));
        assert(storage_save_arp_trusted(&arp, 1) == -1);

        memset(&ipv6, 'A', sizeof(ipv6));
        assert(storage_save_ipv6_trusted_routers(&ipv6, 1) == -1);

        memset(&arp, 0, sizeof(arp));
        snprintf(arp.ipv4, sizeof(arp.ipv4), "192.0.2.1");
        memset(arp.mac, 'A', sizeof(arp.mac));
        assert(storage_save_arp_trusted(&arp, 1) == -1);

        memset(&ipv6, 0, sizeof(ipv6));
        snprintf(ipv6.address, sizeof(ipv6.address), "fe80::1");
        memset(ipv6.mac, 'A', sizeof(ipv6.mac));
        assert(storage_save_ipv6_trusted_routers(&ipv6, 1) == -1);
    }

    /* Equivalent IPv6 spellings must not create duplicate trusted routers. */
    {
        struct storage_ipv6_trusted_router duplicate[2];
        memset(duplicate, 0, sizeof(duplicate));
        snprintf(duplicate[0].address, sizeof(duplicate[0].address), "fe80::1");
        snprintf(duplicate[1].address, sizeof(duplicate[1].address),
                 "fe80:0:0:0:0:0:0:1");
        snprintf(duplicate[0].mac, sizeof(duplicate[0].mac),
                 "02:00:00:00:00:01");
        snprintf(duplicate[1].mac, sizeof(duplicate[1].mac),
                 "02:00:00:00:00:02");
        assert(storage_save_ipv6_trusted_routers(duplicate, 2) == -1);
    }

    /* Trusted MAC fields accept only two ASCII hex digits per octet. */
    {
        struct storage_arp_trusted_mapping arp;
        struct storage_ipv6_trusted_router ipv6;

        memset(&arp, 0, sizeof(arp));
        snprintf(arp.ipv4, sizeof(arp.ipv4), "192.0.2.10");
        snprintf(arp.mac, sizeof(arp.mac), " 2:00:00:00:00:01");
        assert(storage_save_arp_trusted(&arp, 1) == -1);
        snprintf(arp.mac, sizeof(arp.mac), "+2:00:00:00:00:01");
        assert(storage_save_arp_trusted(&arp, 1) == -1);

        memset(&ipv6, 0, sizeof(ipv6));
        snprintf(ipv6.address, sizeof(ipv6.address), "fe80::10");
        snprintf(ipv6.mac, sizeof(ipv6.mac), " 2:00:00:00:00:01");
        assert(storage_save_ipv6_trusted_routers(&ipv6, 1) == -1);
        snprintf(ipv6.mac, sizeof(ipv6.mac), "+2:00:00:00:00:01");
        assert(storage_save_ipv6_trusted_routers(&ipv6, 1) == -1);
    }

    /* Gateway baselines must contain unicast IPv4 and MAC identities. */
    {
        struct storage_arp_gateway gateway, loaded_gateway;
        char path[512];

        memset(&gateway, 'A', sizeof(gateway));
        assert(storage_save_arp_gateway(&gateway) == -1);

        memset(&gateway, 0, sizeof(gateway));
        memset(gateway.interface_name, 'A', sizeof(gateway.interface_name));
        snprintf(gateway.ipv4, sizeof(gateway.ipv4), "192.0.2.1");
        snprintf(gateway.mac, sizeof(gateway.mac), "02:00:00:00:00:01");
        assert(storage_save_arp_gateway(&gateway) == -1);

        memset(&gateway, 0, sizeof(gateway));
        snprintf(gateway.interface_name, sizeof(gateway.interface_name), "em0");
        memset(gateway.ipv4, 'A', sizeof(gateway.ipv4));
        snprintf(gateway.mac, sizeof(gateway.mac), "02:00:00:00:00:01");
        assert(storage_save_arp_gateway(&gateway) == -1);

        memset(&gateway, 0, sizeof(gateway));
        snprintf(gateway.interface_name, sizeof(gateway.interface_name), "em0");
        snprintf(gateway.ipv4, sizeof(gateway.ipv4), "192.0.2.1");
        memset(gateway.mac, 'A', sizeof(gateway.mac));
        assert(storage_save_arp_gateway(&gateway) == -1);

        memset(&gateway, 0, sizeof(gateway));
        snprintf(gateway.interface_name, sizeof(gateway.interface_name), "em0");
        snprintf(gateway.ipv4, sizeof(gateway.ipv4), "192.0.2.1");
        snprintf(gateway.mac, sizeof(gateway.mac), "02:00:00:00:00:01");
        assert(storage_save_arp_gateway(&gateway) == 0);
        assert(storage_load_arp_gateway(&loaded_gateway) == 0);
        assert(strcmp(loaded_gateway.ipv4, gateway.ipv4) == 0);
        assert(strcmp(loaded_gateway.mac, gateway.mac) == 0);

        snprintf(gateway.mac, sizeof(gateway.mac), "01:00:00:00:00:01");
        assert(storage_save_arp_gateway(&gateway) == -1);
        snprintf(gateway.mac, sizeof(gateway.mac), "00:00:00:00:00:00");
        assert(storage_save_arp_gateway(&gateway) == -1);
        snprintf(gateway.mac, sizeof(gateway.mac), "02:00:00:00:00:01");
        snprintf(gateway.ipv4, sizeof(gateway.ipv4), "224.0.0.1");
        assert(storage_save_arp_gateway(&gateway) == -1);
        snprintf(gateway.ipv4, sizeof(gateway.ipv4), "192.0.2.1");

        snprintf(path, sizeof(path), "%s/arp_gateway.baseline", dir);
        write_bytes(path, "em0 192.0.2.1 01:00:00:00:00:01 1\n",
                    sizeof("em0 192.0.2.1 01:00:00:00:00:01 1\n") - 1);
        assert(storage_load_arp_gateway(&loaded_gateway) == -1);
        write_bytes(path, "em0 192.0.2.1 00:00:00:00:00:00 0\n",
                    sizeof("em0 192.0.2.1 00:00:00:00:00:00 0\n") - 1);
        assert(storage_load_arp_gateway(&loaded_gateway) == -1);
        write_bytes(path, "em0 224.0.0.1 02:00:00:00:00:01 0\n",
                    sizeof("em0 224.0.0.1 02:00:00:00:00:01 0\n") - 1);
        assert(storage_load_arp_gateway(&loaded_gateway) == -1);
        write_bytes(path, "em0 192.0.2.1 02:00:00:00:00:01 -1\n",
                    sizeof("em0 192.0.2.1 02:00:00:00:00:01 -1\n") - 1);
        assert(storage_load_arp_gateway(&loaded_gateway) == -1);
        write_bytes(path, "em0 192.0.2.1 02:00:00:00:00:01 +1\n",
                    sizeof("em0 192.0.2.1 02:00:00:00:00:01 +1\n") - 1);
        assert(storage_load_arp_gateway(&loaded_gateway) == -1);
        write_bytes(path, "em0 192.0.2.1 02:00:00:00:00:01 2\n",
                    sizeof("em0 192.0.2.1 02:00:00:00:00:01 2\n") - 1);
        assert(storage_load_arp_gateway(&loaded_gateway) == -1);
        write_bytes(path, "em0 192.0.2.1 02:00:00:00:00:01 18446744073709551616\n",
                    sizeof("em0 192.0.2.1 02:00:00:00:00:01 18446744073709551616\n") - 1);
        assert(storage_load_arp_gateway(&loaded_gateway) == -1);
        assert(unlink(path) == 0);
    }


    /* IP reputation history preserves repeated checks and validates every
     * source/status/timestamp before committing an atomic snapshot. */
    {
        struct storage_ip_reputation_observation history[3], loaded_history[3];
        char path[512];
        size_t history_count = 0;
        struct stat history_stat;

        memset(history, 0, sizeof(history));
        snprintf(history[0].ip, sizeof(history[0].ip), "8.8.8.8");
        snprintf(history[0].source_id, sizeof(history[0].source_id), "spamcop_scbl");
        snprintf(history[0].status, sizeof(history[0].status), "LISTED");
        history[0].checked_at = 1795737600;
        history[0].fresh_until = 1795738500;
        history[0].last_seen = history[0].checked_at;
        history[1] = history[0];
        snprintf(history[1].status, sizeof(history[1].status), "NOT_LISTED");
        history[1].checked_at = 1795824000;
        history[1].fresh_until = 1795824900;
        history[1].last_seen = history[1].checked_at;
        snprintf(history[2].ip, sizeof(history[2].ip), "2001:4860:4860::8888");
        snprintf(history[2].source_id, sizeof(history[2].source_id), "abuseipdb");
        snprintf(history[2].status, sizeof(history[2].status), "ERROR");
        history[2].checked_at = 1795824000;
        history[2].fresh_until = 0;
        history[2].last_seen = history[2].checked_at;

        assert(storage_save_ip_reputation_history(history, 3) == 0);
        assert(storage_load_ip_reputation_history(loaded_history, 3,
            &history_count) == 0 && history_count == 3);
        assert(strcmp(loaded_history[0].ip, "8.8.8.8") == 0);
        assert(strcmp(loaded_history[0].status, "LISTED") == 0);
        assert(strcmp(loaded_history[1].status, "NOT_LISTED") == 0);
        assert(loaded_history[1].checked_at > loaded_history[0].checked_at);
        assert(strcmp(loaded_history[2].ip, "2001:4860:4860::8888") == 0);
        assert(strcmp(loaded_history[2].status, "ERROR") == 0);
        memset(&history[2], 0, sizeof(history[2]));
        snprintf(history[2].ip, sizeof(history[2].ip), "2001:4860:4860::8888");
        snprintf(history[2].source_id, sizeof(history[2].source_id), "abuseipdb");
        snprintf(history[2].status, sizeof(history[2].status), "ASSESSED");
        history[2].checked_at = 1795824000;
        history[2].fresh_until = 1798416000;
        history[2].last_seen = history[2].checked_at;
        history[2].abuse_metrics_present = 1;
        history[2].abuse_confidence_score = 87;
        history[2].abuse_total_reports = 123;
        snprintf(history[2].abuse_last_reported_at,
            sizeof(history[2].abuse_last_reported_at), "2026-12-14T12:34:56Z");
        assert(storage_save_ip_reputation_history(history, 3) == 0);
        memset(loaded_history, 0, sizeof(loaded_history));
        assert(storage_load_ip_reputation_history(loaded_history, 3,
            &history_count) == 0 && history_count == 3);
        assert(!loaded_history[0].abuse_metrics_present);
        assert(loaded_history[2].abuse_metrics_present);
        assert(loaded_history[2].abuse_confidence_score == 87);
        assert(loaded_history[2].abuse_total_reports == 123);
        assert(strcmp(loaded_history[2].abuse_last_reported_at,
            "2026-12-14T12:34:56Z") == 0);
        snprintf(path, sizeof(path), "%s/ip_reputation_history.list", dir);
        assert(stat(path, &history_stat) == 0);
        assert((history_stat.st_mode & 0777) == 0600);

        history[0].status[0] = 'X';
        assert(storage_save_ip_reputation_history(history, 3) == -1);
        history[0].status[0] = 'L';
        snprintf(history[0].source_id, sizeof(history[0].source_id), "../bad");
        assert(storage_save_ip_reputation_history(history, 3) == -1);
        snprintf(history[0].source_id, sizeof(history[0].source_id), "spamcop_scbl");
        snprintf(history[0].ip, sizeof(history[0].ip), "08.8.8.8");
        assert(storage_save_ip_reputation_history(history, 3) == -1);
        snprintf(history[0].ip, sizeof(history[0].ip), "8.8.8.8");
        history[0].fresh_until = history[0].checked_at - 1;
        assert(storage_save_ip_reputation_history(history, 3) == -1);
        assert(storage_load_ip_reputation_history(loaded_history, 3,
            &history_count) == 0 && history_count == 3);

        write_bytes(path, "8.8.8.8 spamcop_scbl LISTED 1795737600 1795738500 extra\n",
            sizeof("8.8.8.8 spamcop_scbl LISTED 1795737600 1795738500 extra\n") - 1);
        assert(storage_load_ip_reputation_history(loaded_history, 3,
            &history_count) == -1);
        write_bytes(path, "8.8.8.8 spamcop_scbl LISTED 1795737600 1795738500\n",
            sizeof("8.8.8.8 spamcop_scbl LISTED 1795737600 1795738500\n") - 1);
        assert(storage_load_ip_reputation_history(NULL, 0,
            &history_count) == -1);
        assert(unlink(path) == 0);
    }

    snprintf(ips[0], sizeof(ips[0]), "192.0.2.10");
    snprintf(ips[1], sizeof(ips[1]), "2001:db8::10");
    assert(storage_save_permanent((const char (*)[STORAGE_IP_LEN])ips, 2) == 0);
    assert(storage_load_permanent(loaded, 4, &count) == 0 && count == 2);
    assert(strcmp(loaded[0], ips[0]) == 0 && strcmp(loaded[1], ips[1]) == 0);

    /* A failed reinitialization must leave the previously active directory
     * usable rather than publishing a partially validated replacement. */
    {
        char failed_dir[] = "/tmp/airbotz-storage-reinit.XXXXXX";
        char path[512];
        assert(mkdtemp(failed_dir) != NULL);
        assert(rmdir(failed_dir) == 0);
        storage_test_fail_stage(STORAGE_TEST_FAIL_INIT_CLOSE);
        assert(storage_init(failed_dir) == -1);
        storage_test_fail_stage(STORAGE_TEST_FAIL_NONE);
        assert(storage_load_permanent(loaded, 4, &count) == 0 && count == 2);
        assert(strcmp(loaded[0], ips[0]) == 0 &&
               strcmp(loaded[1], ips[1]) == 0);
        assert(snprintf(path, sizeof(path), "%s/permanent.list", failed_dir) <
               (int)sizeof(path));
        assert(unlink(path) == 0);
        assert(rmdir(failed_dir) == 0);
    }

    snprintf(temp[0].ip, sizeof(temp[0].ip), "198.51.100.7");
    temp[0].expires_at = 1795737600; /* 2026-11-27T00:00:00Z */
    snprintf(temp[1].ip, sizeof(temp[1].ip), "2001:db8::20");
    temp[1].expires_at = 1795824000;
    assert(storage_save_temporary(temp, 2) == 0);
    /* A successful read followed by a close error must not be reported
     * as a successful load or publish a new count. */
    storage_test_fail_stage(STORAGE_TEST_FAIL_READ_CLOSE);
    assert(storage_load_permanent(loaded, 4, &count) == -1);
    storage_test_fail_stage(STORAGE_TEST_FAIL_NONE);
    assert(storage_load_permanent(loaded, 4, &count) == 0 && count == 2);

    storage_test_fail_stage(STORAGE_TEST_FAIL_READ_CLOSE);
    assert(storage_load_temporary(got, 2, &count) == -1);
    storage_test_fail_stage(STORAGE_TEST_FAIL_NONE);
    assert(storage_load_temporary(got, 2, &count) == 0 && count == 2);
    assert(strcmp(got[0].ip, temp[0].ip) == 0);
    assert(got[0].expires_at == temp[0].expires_at);
    assert(strcmp(got[1].ip, temp[1].ip) == 0);
    assert(got[1].expires_at == temp[1].expires_at);


    /* Every injected pre-rename failure must preserve the old destination. */
    {
        char candidate[1][STORAGE_IP_LEN];
        int stage;
        snprintf(candidate[0], sizeof(candidate[0]), "203.0.113.77");
        for (stage = STORAGE_TEST_FAIL_WRITE; stage <= STORAGE_TEST_FAIL_RENAME; stage++) {
            storage_test_fail_stage(stage);
            assert(storage_save_permanent((const char (*)[STORAGE_IP_LEN])candidate, 1) == -1);
            storage_test_fail_stage(STORAGE_TEST_FAIL_NONE);
            assert(storage_load_permanent(loaded, 4, &count) == 0 && count == 2);
            assert(strcmp(loaded[0], ips[0]) == 0 && strcmp(loaded[1], ips[1]) == 0);
        }

        /* Directory fsync/close errors occur after rename: the replacement is
         * visible, but the result must explicitly report uncertain durability. */
        storage_test_fail_stage(STORAGE_TEST_FAIL_DIRECTORY_FSYNC);
        assert(storage_save_permanent((const char (*)[STORAGE_IP_LEN])candidate, 1) == -2);
        storage_test_fail_stage(STORAGE_TEST_FAIL_NONE);
        assert(storage_load_permanent(loaded, 4, &count) == 0 && count == 1);
        assert(strcmp(loaded[0], candidate[0]) == 0);

        snprintf(ips[0], sizeof(ips[0]), "192.0.2.10");
        snprintf(ips[1], sizeof(ips[1]), "2001:db8::10");
        assert(storage_save_permanent((const char (*)[STORAGE_IP_LEN])ips, 2) == 0);

        storage_test_fail_stage(STORAGE_TEST_FAIL_DIRECTORY_CLOSE);
        assert(storage_save_permanent((const char (*)[STORAGE_IP_LEN])candidate, 1) == -2);
        storage_test_fail_stage(STORAGE_TEST_FAIL_NONE);
        assert(storage_load_permanent(loaded, 4, &count) == 0 && count == 1);
        assert(strcmp(loaded[0], candidate[0]) == 0);
    }


    /* Simulate abrupt process termination at the two commit boundaries.
     * Before rename, the previous destination must survive; after rename,
     * the replacement must be visible. */
    {
        char candidate[1][STORAGE_IP_LEN];
        pid_t child;
        int status;
        DIR *dp;
        struct dirent *de;
        size_t orphan_count = 0;

        snprintf(candidate[0], sizeof(candidate[0]), "203.0.113.88");
        child = fork();
        assert(child >= 0);
        if (child == 0) {
            storage_test_crash_stage(STORAGE_TEST_CRASH_BEFORE_RENAME);
            (void)storage_save_permanent((const char (*)[STORAGE_IP_LEN])candidate, 1);
            _exit(1);
        }
        assert(waitpid(child, &status, 0) == child);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 86);
        /* Reinitialize the storage layer as a fresh daemon startup would. */
        assert(storage_init(dir) == 0);
        assert(storage_load_permanent(loaded, 4, &count) == 0 && count == 1);
        assert(strcmp(loaded[0], "203.0.113.77") == 0);

        /* The interrupted writer leaves only its uniquely named temporary
         * file. It must not be mistaken for the committed destination. */
        dp = opendir(dir);
        assert(dp != NULL);
        while ((de = readdir(dp)) != NULL) {
            if (strncmp(de->d_name, ".permanent.list.", 16) == 0)
                orphan_count++;
        }
        assert(closedir(dp) == 0);
        assert(orphan_count == 1);

        snprintf(candidate[0], sizeof(candidate[0]), "203.0.113.99");
        child = fork();
        assert(child >= 0);
        if (child == 0) {
            storage_test_crash_stage(STORAGE_TEST_CRASH_AFTER_RENAME);
            (void)storage_save_permanent((const char (*)[STORAGE_IP_LEN])candidate, 1);
            _exit(1);
        }
        assert(waitpid(child, &status, 0) == child);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 86);
        /* A second fresh-start pass verifies the post-rename committed file. */
        assert(storage_init(dir) == 0);
        assert(storage_load_permanent(loaded, 4, &count) == 0 && count == 1);
        assert(strcmp(loaded[0], candidate[0]) == 0);

        /* Remove the simulated orphan so the test fixture can be cleaned. */
        dp = opendir(dir);
        assert(dp != NULL);
        while ((de = readdir(dp)) != NULL) {
            char orphan[512];
            if (strncmp(de->d_name, ".permanent.list.", 16) == 0) {
                assert(snprintf(orphan, sizeof(orphan), "%s/%s", dir, de->d_name)
                       < (int)sizeof(orphan));
                assert(unlink(orphan) == 0);
            }
        }
        assert(closedir(dp) == 0);
    }


    /* Unsigned observation counters must not accept scanf's signed forms. */
    {
        struct storage_network_device network[1];
        struct storage_ipv6_device ipv6[1];
        char path[512];
        size_t loaded_count = 99;

        snprintf(path, sizeof(path), "%s/network_devices.list", dir);
        write_bytes(path,
            "em0 192.0.2.20 02:00:00:00:00:01 1 2 -1\n",
            sizeof("em0 192.0.2.20 02:00:00:00:00:01 1 2 -1\n") - 1);
        assert(storage_load_network_devices(network, 1, &loaded_count) == -1);
        assert(loaded_count == 99);
        assert(unlink(path) == 0);

        snprintf(path, sizeof(path), "%s/network_devices.list", dir);
        write_bytes(path,
            "em0 192.0.2.20 02:00:00:00:00:01 1 2 3 - - 0 unknown -1\n",
            sizeof("em0 192.0.2.20 02:00:00:00:00:01 1 2 3 - - 0 unknown -1\n") - 1);
        assert(storage_load_network_devices(network, 1, &loaded_count) == -1);
        assert(loaded_count == 99);
        assert(unlink(path) == 0);

        snprintf(path, sizeof(path), "%s/ipv6_devices.list", dir);
        write_bytes(path,
            "em0 2001:db8::20 02:00:00:00:00:01 1 2 -1\n",
            sizeof("em0 2001:db8::20 02:00:00:00:00:01 1 2 -1\n") - 1);
        assert(storage_load_ipv6_devices(ipv6, 1, &loaded_count) == -1);
        assert(loaded_count == 99);
        assert(unlink(path) == 0);
    }

    /* Persisted unsigned fields reject signs and decimal overflow. */
    {
        struct storage_network_device network[1];
        struct storage_blocking_state blocking[1];
        char path[512];
        size_t loaded_count = 77;
        const char *bad_prefixes[] = { "-1", "+1", "33",
                                       "18446744073709551616" };
        const char *bad_levels[] = { "-1", "+1", "0", "17",
                                     "18446744073709551616" };
        size_t i;

        assert(snprintf(path, sizeof(path), "%s/network_devices.list", dir) <
               (int)sizeof(path));
        for (i = 0; i < sizeof(bad_prefixes) / sizeof(bad_prefixes[0]); i++) {
            char record[256];
            assert(snprintf(record, sizeof(record),
                "em0 192.0.2.20 02:00:00:00:00:01 1 2 3 - - %s unknown\n",
                bad_prefixes[i]) < (int)sizeof(record));
            write_bytes(path, record, strlen(record));
            assert(storage_load_network_devices(network, 1, &loaded_count) == -1);
            assert(loaded_count == 77);
        }
        assert(unlink(path) == 0);

        assert(snprintf(path, sizeof(path), "%s/ssh_blocking.list", dir) <
               (int)sizeof(path));
        write_bytes(path, "192.0.2.90 2 1700000000\n",
                    sizeof("192.0.2.90 2 1700000000\n") - 1);
        loaded_count = 0;
        assert(storage_load_blocking_state(blocking, 1, &loaded_count) == 0);
        assert(loaded_count == 1 && blocking[0].escalation_level == 2);
        for (i = 0; i < sizeof(bad_levels) / sizeof(bad_levels[0]); i++) {
            char record[128];
            assert(snprintf(record, sizeof(record),
                "192.0.2.90 %s 1700000000\n", bad_levels[i]) <
                (int)sizeof(record));
            write_bytes(path, record, strlen(record));
            loaded_count = 77;
            assert(storage_load_blocking_state(blocking, 1, &loaded_count) == -1);
            assert(loaded_count == 77);
        }
        assert(unlink(path) == 0);
    }

    /* Persisted finding MACs require exact ASCII hexadecimal octets. */
    {
        struct storage_network_finding finding[1];
        struct storage_ipv6_network_finding finding6[1];
        char path[512];
        size_t loaded_count = 77;
        const char *bad_macs[] = {
            " 2:00:00:00:00:01",
            "+2:00:00:00:00:01"
        };
        size_t i;

        assert(snprintf(path, sizeof(path), "%s/network_findings.list", dir) <
               (int)sizeof(path));
        for (i = 0; i < sizeof(bad_macs) / sizeof(bad_macs[0]); i++) {
            char record[256];
            assert(snprintf(record, sizeof(record),
                "1700000000 em0 192.0.2.20 %s rule low low\n",
                bad_macs[i]) < (int)sizeof(record));
            write_bytes(path, record, strlen(record));
            assert(storage_load_network_findings(finding, 1, &loaded_count) == -1);
            assert(loaded_count == 77);
        }
        assert(unlink(path) == 0);

        assert(snprintf(path, sizeof(path), "%s/ipv6_network_findings.list", dir) <
               (int)sizeof(path));
        for (i = 0; i < sizeof(bad_macs) / sizeof(bad_macs[0]); i++) {
            char record[256];
            assert(snprintf(record, sizeof(record),
                "1700000000 em0 2001:db8::20 %s rule low low\n",
                bad_macs[i]) < (int)sizeof(record));
            write_bytes(path, record, strlen(record));
            assert(storage_load_ipv6_network_findings(finding6, 1, &loaded_count) == -1);
            assert(loaded_count == 77);
        }
        assert(unlink(path) == 0);
    }

    /* Persisted timestamps reject signs and values outside time_t/long long. */
    {
        struct storage_blocking_state blocking[1];
        struct storage_network_finding finding[1];
        struct storage_ipv6_network_finding finding6[1];
        struct storage_network_device network[1];
        struct storage_ipv6_device ipv6[1];
        const char *bad_timestamps[] = {
            "-1", "+1", "9223372036854775808",
            "18446744073709551616"
        };
        char path[512], record[256];
        size_t loaded_count, i;

        assert(snprintf(path, sizeof(path), "%s/ssh_blocking.list", dir) <
               (int)sizeof(path));
        for (i = 0; i < sizeof(bad_timestamps) / sizeof(bad_timestamps[0]); i++) {
            assert(snprintf(record, sizeof(record), "192.0.2.90 2 %s\n",
                            bad_timestamps[i]) < (int)sizeof(record));
            write_bytes(path, record, strlen(record));
            loaded_count = 77;
            assert(storage_load_blocking_state(blocking, 1, &loaded_count) == -1);
            assert(loaded_count == 77);
        }
        assert(unlink(path) == 0);

        assert(snprintf(path, sizeof(path), "%s/network_findings.list", dir) <
               (int)sizeof(path));
        for (i = 0; i < sizeof(bad_timestamps) / sizeof(bad_timestamps[0]); i++) {
            assert(snprintf(record, sizeof(record),
                "%s em0 192.0.2.20 02:00:00:00:00:01 rule low low\n",
                bad_timestamps[i]) < (int)sizeof(record));
            write_bytes(path, record, strlen(record));
            loaded_count = 77;
            assert(storage_load_network_findings(finding, 1, &loaded_count) == -1);
            assert(loaded_count == 77);
        }
        assert(unlink(path) == 0);

        assert(snprintf(path, sizeof(path), "%s/ipv6_network_findings.list", dir) <
               (int)sizeof(path));
        for (i = 0; i < sizeof(bad_timestamps) / sizeof(bad_timestamps[0]); i++) {
            assert(snprintf(record, sizeof(record),
                "%s em0 2001:db8::20 02:00:00:00:00:01 rule low low\n",
                bad_timestamps[i]) < (int)sizeof(record));
            write_bytes(path, record, strlen(record));
            loaded_count = 77;
            assert(storage_load_ipv6_network_findings(finding6, 1, &loaded_count) == -1);
            assert(loaded_count == 77);
        }
        assert(unlink(path) == 0);

        assert(snprintf(path, sizeof(path), "%s/network_devices.list", dir) <
               (int)sizeof(path));
        for (i = 0; i < sizeof(bad_timestamps) / sizeof(bad_timestamps[0]); i++) {
            assert(snprintf(record, sizeof(record),
                "em0 192.0.2.20 02:00:00:00:00:01 %s 2 3\n",
                bad_timestamps[i]) < (int)sizeof(record));
            write_bytes(path, record, strlen(record));
            loaded_count = 77;
            assert(storage_load_network_devices(network, 1, &loaded_count) == -1);
            assert(loaded_count == 77);
        }
        assert(unlink(path) == 0);

        assert(snprintf(path, sizeof(path), "%s/ipv6_devices.list", dir) <
               (int)sizeof(path));
        for (i = 0; i < sizeof(bad_timestamps) / sizeof(bad_timestamps[0]); i++) {
            assert(snprintf(record, sizeof(record),
                "em0 2001:db8::20 02:00:00:00:00:01 %s 2 3\n",
                bad_timestamps[i]) < (int)sizeof(record));
            write_bytes(path, record, strlen(record));
            loaded_count = 77;
            assert(storage_load_ipv6_devices(ipv6, 1, &loaded_count) == -1);
            assert(loaded_count == 77);
        }
        assert(unlink(path) == 0);
    }

    /* Device inventory and labels require exact ASCII hexadecimal MAC octets. */
    {
        struct storage_network_device network;
        struct storage_ipv6_device ipv6;
        struct storage_device_label label;

        memset(&network, 0, sizeof(network));
        snprintf(network.interface_name, sizeof(network.interface_name), "em0");
        snprintf(network.ipv4, sizeof(network.ipv4), "192.0.2.20");
        snprintf(network.mac, sizeof(network.mac), " 2:00:00:00:00:01");
        snprintf(network.network_ssid_hex, sizeof(network.network_ssid_hex), "-");
        snprintf(network.network_ipv4, sizeof(network.network_ipv4), "-");
        snprintf(network.network_source, sizeof(network.network_source), "unknown");
        network.first_seen = 1;
        network.last_seen = 2;
        network.observations = 1;
        assert(storage_save_network_devices(&network, 1) == -1);
        snprintf(network.mac, sizeof(network.mac), "+2:00:00:00:00:01");
        assert(storage_save_network_devices(&network, 1) == -1);

        memset(&ipv6, 0, sizeof(ipv6));
        snprintf(ipv6.interface_name, sizeof(ipv6.interface_name), "em0");
        snprintf(ipv6.ipv6, sizeof(ipv6.ipv6), "2001:db8::20");
        snprintf(ipv6.mac, sizeof(ipv6.mac), " 2:00:00:00:00:01");
        ipv6.first_seen = 1;
        ipv6.last_seen = 2;
        ipv6.observations = 1;
        assert(storage_save_ipv6_devices(&ipv6, 1) == -1);
        snprintf(ipv6.mac, sizeof(ipv6.mac), "+2:00:00:00:00:01");
        assert(storage_save_ipv6_devices(&ipv6, 1) == -1);

        memset(&label, 0, sizeof(label));
        snprintf(label.interface_name, sizeof(label.interface_name), "em0");
        snprintf(label.ipv4, sizeof(label.ipv4), "192.0.2.20");
        snprintf(label.mac, sizeof(label.mac), " 2:00:00:00:00:01");
        snprintf(label.label, sizeof(label.label), "router");
        assert(storage_save_device_labels(&label, 1) == -1);
        snprintf(label.mac, sizeof(label.mac), "+2:00:00:00:00:01");
        assert(storage_save_device_labels(&label, 1) == -1);
    }

    /* ARP inventory persists the network identity and still reads legacy rows. */
    {
        struct storage_network_device devices[1], loaded_devices[1];
        size_t device_count = 0;
        char path[512];
        memset(devices, 0, sizeof(devices));
        snprintf(devices[0].interface_name, sizeof(devices[0].interface_name), "wlan0");
        snprintf(devices[0].ipv4, sizeof(devices[0].ipv4), "10.26.48.23");
        snprintf(devices[0].mac, sizeof(devices[0].mac), "02:00:00:00:00:23");
        snprintf(devices[0].network_ssid_hex, sizeof(devices[0].network_ssid_hex),
                 "4c64485f47617374656e");
        snprintf(devices[0].network_ipv4, sizeof(devices[0].network_ipv4), "10.26.48.0");
        devices[0].network_prefix = 23;
        snprintf(devices[0].network_source, sizeof(devices[0].network_source), "observed");
        devices[0].reappearances = 7;
        devices[0].first_seen = 1000;
        devices[0].last_seen = 2000;
        devices[0].observations = 4;
        assert(storage_save_network_devices(devices, 1) == 0);
        assert(storage_load_network_devices(loaded_devices, 1, &device_count) == 0);
        assert(device_count == 1);
        assert(strcmp(loaded_devices[0].network_ssid_hex,
                      "4c64485f47617374656e") == 0);
        assert(strcmp(loaded_devices[0].network_ipv4, "10.26.48.0") == 0);
        assert(loaded_devices[0].network_prefix == 23);
        assert(strcmp(loaded_devices[0].network_source, "observed") == 0);
        assert(loaded_devices[0].reappearances == 7);

        snprintf(path, sizeof(path), "%s/network_devices.list", dir);
        write_bytes(path,
            "wlan0 10.26.48.23 02:00:00:00:00:23 1000 2000 4\n",
            sizeof("wlan0 10.26.48.23 02:00:00:00:00:23 1000 2000 4\n") - 1);
        device_count = 0;
        assert(storage_load_network_devices(loaded_devices, 1, &device_count) == 0);
        assert(device_count == 1);
        assert(strcmp(loaded_devices[0].network_source, "unknown") == 0);
        assert(strcmp(loaded_devices[0].network_ipv4, "-") == 0);
        assert(loaded_devices[0].reappearances == 0);

        /* The intermediate 10-field network-aware format remains readable. */
        write_bytes(path,
            "wlan0 10.26.48.23 02:00:00:00:00:23 1000 2000 4 4c64485f47617374656e 10.26.48.0 23 observed\n",
            sizeof("wlan0 10.26.48.23 02:00:00:00:00:23 1000 2000 4 4c64485f47617374656e 10.26.48.0 23 observed\n") - 1);
        device_count = 0;
        assert(storage_load_network_devices(loaded_devices, 1, &device_count) == 0);
        assert(device_count == 1);
        assert(strcmp(loaded_devices[0].network_source, "observed") == 0);
        assert(loaded_devices[0].reappearances == 0);
        assert(unlink(path) == 0);
    }

    assert(storage_save_permanent(NULL, 0) == 0);
    assert(storage_load_permanent(loaded, 4, &count) == 0 && count == 0);
    assert(storage_save_temporary(NULL, 0) == 0);
    assert(storage_load_temporary(got, 2, &count) == 0 && count == 0);

    {
        char path[512];
        FILE *f;
        snprintf(path, sizeof(path), "%s/permanent.list", dir);
        f = fopen(path, "w");
        assert(f != NULL);
        fputs("not-an-ip\n", f);
        fclose(f);
        assert(storage_load_permanent(loaded, 4, &count) == -1);
    }

    /* Reject truncated, overlong and binary records in both persistence files.
     * Writers always emit newline-terminated text records. */
    {
        char path[512];
        char oversized[300];
        const char valid_perm[] = "192.0.2.55\n";
        const char truncated_perm[] = "192.0.2.55";
        const char binary_perm[] = {'1','9','2','.','0','.','2','.','5','5','\0','\n'};
        const char valid_temp[] = "192.0.2.56 2026-11-27T00:00:00Z\n";
        const char truncated_temp[] = "192.0.2.56 2026-11-27T00:00:00Z";
        const char binary_temp[] = {'1','9','2','.','0','.','2','.','5','6',' ',
                                    '2','0','2','6','-','1','1','-','2','7','T',
                                    '0','0',':','0','0',':','0','0','Z','\0','\n'};

        memset(oversized, '7', sizeof(oversized));
        snprintf(path, sizeof(path), "%s/permanent.list", dir);
        write_bytes(path, valid_perm, sizeof(valid_perm) - 1);
        count = 99;
        assert(storage_load_permanent(loaded, 4, &count) == 0 && count == 1);
        write_bytes(path, truncated_perm, sizeof(truncated_perm) - 1);
        count = 99;
        assert(storage_load_permanent(loaded, 4, &count) == -1 && count == 99);
        write_bytes(path, oversized, sizeof(oversized));
        assert(storage_load_permanent(loaded, 4, &count) == -1);
        write_bytes(path, binary_perm, sizeof(binary_perm));
        assert(storage_load_permanent(loaded, 4, &count) == -1);

        snprintf(path, sizeof(path), "%s/temporary.list", dir);
        write_bytes(path, valid_temp, sizeof(valid_temp) - 1);
        count = 99;
        assert(storage_load_temporary(got, 2, &count) == 0 && count == 1);
        write_bytes(path, truncated_temp, sizeof(truncated_temp) - 1);
        count = 99;
        assert(storage_load_temporary(got, 2, &count) == -1 && count == 99);
        write_bytes(path, oversized, sizeof(oversized));
        assert(storage_load_temporary(got, 2, &count) == -1);
        write_bytes(path, binary_temp, sizeof(binary_temp));
        assert(storage_load_temporary(got, 2, &count) == -1);
        write_bytes(path, "192.0.2.56 2026-02-30T00:00:00Z\n",
                    sizeof("192.0.2.56 2026-02-30T00:00:00Z\n") - 1);
        assert(storage_load_temporary(got, 2, &count) == -1);
    }

    {
        char path[512];
        snprintf(path, sizeof(path), "%s/permanent.list", dir);
        assert(unlink(path) == 0);
        snprintf(path, sizeof(path), "%s/temporary.list", dir);
        assert(unlink(path) == 0);
    }
    assert(rmdir(dir) == 0);

    /* Initialization must surface close failures instead of silently
     * claiming that both persistence files were initialized successfully. */
    {
        char init_dir[] = "/tmp/airbotz-storage-init.XXXXXX";
        char path[512];
        assert(mkdtemp(init_dir) != NULL);
        assert(rmdir(init_dir) == 0);
        storage_test_fail_stage(STORAGE_TEST_FAIL_INIT_CLOSE);
        assert(storage_init(init_dir) == -1);
        storage_test_fail_stage(STORAGE_TEST_FAIL_NONE);

        /* A failed initialization must not publish a new directory fd. */
        assert(storage_shutdown() == 0);
        assert(storage_load_permanent(loaded, 4, &count) == -1);
        assert(storage_init(init_dir) == 0);
        assert(storage_shutdown() == 0);
        assert(storage_shutdown() == 0);
        assert(storage_load_permanent(loaded, 4, &count) == -1);

        snprintf(path, sizeof(path), "%s/permanent.list", init_dir);
        assert(unlink(path) == 0);
        snprintf(path, sizeof(path), "%s/temporary.list", init_dir);
        assert(unlink(path) == 0);
        assert(rmdir(init_dir) == 0);
    }
    puts("PASS: storage permissions, IPv4/IPv6 lists, UTC expiry, atomic replacement and validation");
    return 0;
}
