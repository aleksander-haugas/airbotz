#include "config.h"
#include "path_security.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <limits.h>

static int valid_pf_table(const char *s) {
    size_t i, n;

    if (!s || !(n = strlen(s)) || n >= 64)
        return 0;
    for (i = 0; i < n; i++) {
        if (!((s[i] >= 'a' && s[i] <= 'z') ||
              (s[i] >= 'A' && s[i] <= 'Z') ||
              (s[i] >= '0' && s[i] <= '9') || s[i] == '_'))
            return 0;
    }
    return 1;
}

static char *trim(char *s);

#define SSH_BLOCK_EXEMPT_MAX 16U
static int
parse_exempt_addresses(const char *value, struct ab_config *cfg)
{
    char copy[768], *cursor, *comma;
    unsigned char binary[16];
    size_t i;

    if (!value || strlen(value) >= sizeof(copy))
        return -1;
    if (!*value)
        return 0;
    snprintf(copy, sizeof(copy), "%s", value);
    cursor = copy;
    while (cursor && *cursor) {
        char *address;
        comma = strchr(cursor, ',');
        if (comma)
            *comma = '\0';
        address = trim(cursor);
        if (!*address || strlen(address) >= 46 ||
            (inet_pton(AF_INET, address, binary) != 1 &&
             inet_pton(AF_INET6, address, binary) != 1) ||
            cfg->ssh_block_exempt_count >= SSH_BLOCK_EXEMPT_MAX)
            return -1;
        for (i = 0; i < cfg->ssh_block_exempt_count; i++)
            if (strcmp(cfg->ssh_block_exempt_addresses[i], address) == 0)
                return -1;
        snprintf(cfg->ssh_block_exempt_addresses[cfg->ssh_block_exempt_count],
                 46, "%s", address);
        cfg->ssh_block_exempt_count++;
        cursor = comma ? comma + 1 : NULL;
        if (cursor && !*cursor)
            return -1;
    }
    return cfg->ssh_block_exempt_count ? 0 : -1;
}

static char *trim(char *s) {
    char *e;
    while (isspace((unsigned char)*s)) s++;
    e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) *--e = '\0';
    return s;
}

#define IPV6_SEND_TRUSTED_KEY_MAX 32U

static int
hex_value(unsigned char ch)
{
    if (ch >= '0' && ch <= '9') return (int)(ch - '0');
    if (ch >= 'a' && ch <= 'f') return (int)(ch - 'a') + 10;
    if (ch >= 'A' && ch <= 'F') return (int)(ch - 'A') + 10;
    return -1;
}

/* Entries are interface@IPv6-address=32-hex-digit-RSA-Key-Hash. */
static int
parse_ipv6_send_trusted_keys(const char *value, struct ab_config *cfg)
{
    char copy[2048], *cursor, *comma;

    if (!value || strlen(value) >= sizeof(copy))
        return -1;
    if (!*value)
        return 0;
    snprintf(copy, sizeof(copy), "%s", value);
    cursor = copy;
    while (cursor && *cursor) {
        char *entry, *at, *equals;
        unsigned char address[16], key_hash[16];
        size_t i, interface_length;
        comma = strchr(cursor, ',');
        if (comma) *comma = '\0';
        entry = trim(cursor);
        at = strchr(entry, '@');
        equals = at ? strchr(at + 1, '=') : NULL;
        if (!at || !equals || strchr(equals + 1, '=') ||
            strchr(at + 1, '@'))
            return -1;
        *at++ = '\0';
        *equals++ = '\0';
        entry = trim(entry);
        at = trim(at);
        equals = trim(equals);
        interface_length = strlen(entry);
        if (interface_length == 0 || interface_length >= 16 ||
            strlen(equals) != 32 ||
            inet_pton(AF_INET6, at, address) != 1 ||
            cfg->ipv6_send_trusted_key_count >= IPV6_SEND_TRUSTED_KEY_MAX)
            return -1;
        for (i = 0; i < interface_length; i++) {
            unsigned char ch = (unsigned char)entry[i];
            if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.'))
                return -1;
        }
        for (i = 0; i < 16; i++) {
            int high = hex_value((unsigned char)equals[i * 2]);
            int low = hex_value((unsigned char)equals[i * 2 + 1]);
            if (high < 0 || low < 0)
                return -1;
            key_hash[i] = (unsigned char)((high << 4) | low);
        }
        for (i = 0; i < cfg->ipv6_send_trusted_key_count; i++) {
            if (strcmp(cfg->ipv6_send_trusted_key_interface[i], entry) == 0 &&
                memcmp(cfg->ipv6_send_trusted_key_address[i], address, 16) == 0)
                return -1;
        }
        snprintf(cfg->ipv6_send_trusted_key_interface[
            cfg->ipv6_send_trusted_key_count], 16, "%s", entry);
        memcpy(cfg->ipv6_send_trusted_key_address[
            cfg->ipv6_send_trusted_key_count], address, 16);
        memcpy(cfg->ipv6_send_trusted_key_hash[
            cfg->ipv6_send_trusted_key_count], key_hash, 16);
        cfg->ipv6_send_trusted_key_count++;
        cursor = comma ? comma + 1 : NULL;
        if (cursor && !*cursor)
            return -1;
    }
    return 0;
}

#define IPV6_TRUSTED_ROUTER_MAX 32U
static int
parse_ipv6_trusted_routers(const char *value, struct ab_config *cfg)
{
    char copy[2048], *cursor, *comma;
    if (!value || strlen(value) >= sizeof(copy))
        return -1;
    if (!*value)
        return 0;
    snprintf(copy, sizeof(copy), "%s", value);
    cursor = copy;
    while (cursor && *cursor) {
        char *entry, *equals;
        unsigned char address[16], mac[6];
        unsigned int octets[6];
        char extra;
        size_t i;
        comma = strchr(cursor, ',');
        if (comma) *comma = '\0';
        entry = trim(cursor);
        equals = strchr(entry, '=');
        if (!equals || strchr(equals + 1, '='))
            return -1;
        *equals++ = '\0';
        entry = trim(entry);
        equals = trim(equals);
        if (inet_pton(AF_INET6, entry, address) != 1 ||
            address[0] != 0xfe || (address[1] & 0xc0U) != 0x80U ||
            strlen(equals) != 17 || equals[2] != ':' || equals[5] != ':' ||
            equals[8] != ':' || equals[11] != ':' || equals[14] != ':' ||
            !isxdigit((unsigned char)equals[0]) ||
            !isxdigit((unsigned char)equals[1]) ||
            !isxdigit((unsigned char)equals[3]) ||
            !isxdigit((unsigned char)equals[4]) ||
            !isxdigit((unsigned char)equals[6]) ||
            !isxdigit((unsigned char)equals[7]) ||
            !isxdigit((unsigned char)equals[9]) ||
            !isxdigit((unsigned char)equals[10]) ||
            !isxdigit((unsigned char)equals[12]) ||
            !isxdigit((unsigned char)equals[13]) ||
            !isxdigit((unsigned char)equals[15]) ||
            !isxdigit((unsigned char)equals[16]) ||
            sscanf(equals, "%2x:%2x:%2x:%2x:%2x:%2x%c",
                &octets[0], &octets[1], &octets[2],
                &octets[3], &octets[4], &octets[5], &extra) != 6 ||
            cfg->ipv6_trusted_router_count >= IPV6_TRUSTED_ROUTER_MAX)
            return -1;
        for (i = 0; i < 6; i++) {
            if (octets[i] > 255) return -1;
            mac[i] = (unsigned char)octets[i];
        }
        if ((mac[0] & 1U) || !(mac[0] | mac[1] | mac[2] |
            mac[3] | mac[4] | mac[5]))
            return -1;
        for (i = 0; i < cfg->ipv6_trusted_router_count; i++)
            if (memcmp(cfg->ipv6_trusted_router_address[i], address, 16) == 0)
                return -1;
        memcpy(cfg->ipv6_trusted_router_address[cfg->ipv6_trusted_router_count],
               address, 16);
        memcpy(cfg->ipv6_trusted_router_mac[cfg->ipv6_trusted_router_count],
               mac, 6);
        cfg->ipv6_trusted_router_count++;
        cursor = comma ? comma + 1 : NULL;
        if (cursor && !*cursor) return -1;
    }
    return cfg->ipv6_trusted_router_count ? 0 : -1;
}

#define ARP_TRUSTED_MAPPING_MAX 32U
static int
parse_arp_trusted_mappings(const char *value, struct ab_config *cfg)
{
    char copy[2048], *cursor, *comma;
    if (!value || strlen(value) >= sizeof(copy))
        return -1;
    if (!*value)
        return 0;
    snprintf(copy, sizeof(copy), "%s", value);
    cursor = copy;
    while (cursor && *cursor) {
        char *entry, *equals;
        char trailing;
        unsigned char ip[4], mac[6];
        unsigned int octets[6];
        size_t i, mac_length;
        comma = strchr(cursor, ',');
        if (comma)
            *comma = '\0';
        entry = trim(cursor);
        equals = strchr(entry, '=');
        if (!equals || strchr(equals + 1, '='))
            return -1;
        *equals++ = '\0';
        entry = trim(entry);
        equals = trim(equals);
        mac_length = strlen(equals);
        if (inet_pton(AF_INET, entry, ip) != 1 ||
            ip[0] == 0 || ip[0] >= 224 ||
            (ip[0] == 255 && ip[1] == 255 && ip[2] == 255 && ip[3] == 255) ||
            mac_length != 17 ||
            equals[2] != ':' || equals[5] != ':' ||
            equals[8] != ':' || equals[11] != ':' || equals[14] != ':' ||
            !isxdigit((unsigned char)equals[0]) ||
            !isxdigit((unsigned char)equals[1]) ||
            !isxdigit((unsigned char)equals[3]) ||
            !isxdigit((unsigned char)equals[4]) ||
            !isxdigit((unsigned char)equals[6]) ||
            !isxdigit((unsigned char)equals[7]) ||
            !isxdigit((unsigned char)equals[9]) ||
            !isxdigit((unsigned char)equals[10]) ||
            !isxdigit((unsigned char)equals[12]) ||
            !isxdigit((unsigned char)equals[13]) ||
            !isxdigit((unsigned char)equals[15]) ||
            !isxdigit((unsigned char)equals[16]) ||
            sscanf(equals, "%2x:%2x:%2x:%2x:%2x:%2x%c",
                &octets[0], &octets[1], &octets[2],
                &octets[3], &octets[4], &octets[5], &trailing) != 6 ||
            cfg->arp_trusted_mapping_count >= ARP_TRUSTED_MAPPING_MAX)
            return -1;
        for (i = 0; i < 6; i++) {
            if (octets[i] > 255)
                return -1;
            mac[i] = (unsigned char)octets[i];
        }
        if ((mac[0] & 1U) != 0 ||
            (mac[0] == 0 && mac[1] == 0 && mac[2] == 0 &&
             mac[3] == 0 && mac[4] == 0 && mac[5] == 0))
            return -1;
        for (i = 0; i < cfg->arp_trusted_mapping_count; i++)
            if (memcmp(cfg->arp_trusted_mapping_ipv4[i], ip, 4) == 0)
                return -1;
        memcpy(cfg->arp_trusted_mapping_ipv4[cfg->arp_trusted_mapping_count], ip, 4);
        memcpy(cfg->arp_trusted_mapping_mac[cfg->arp_trusted_mapping_count], mac, 6);
        cfg->arp_trusted_mapping_count++;
        cursor = comma ? comma + 1 : NULL;
        if (cursor && !*cursor)
            return -1;
    }
    return cfg->arp_trusted_mapping_count ? 0 : -1;
}

static int
valid_interface_list(const char *value)
{
    char copy[256], *save = NULL, *name;
    char names[16][16];
    unsigned count = 0;
    size_t i;

    if (!value || !*value || strlen(value) >= sizeof(copy) ||
        value[0] == ',' || value[strlen(value) - 1] == ',' ||
        strstr(value, ",,") != NULL)
        return 0;
    snprintf(copy, sizeof(copy), "%s", value);
    for (name = strtok_r(copy, ",", &save); name;
         name = strtok_r(NULL, ",", &save)) {
        size_t n;
        name = trim(name);
        n = strlen(name);
        if (!n || n >= sizeof(names[0]) || count >= 16)
            return 0;
        for (i = 0; i < n; i++) {
            unsigned char ch = (unsigned char)name[i];
            if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.'))
                return 0;
        }
        for (i = 0; i < count; i++)
            if (strcmp(names[i], name) == 0)
                return 0;
        snprintf(names[count++], sizeof(names[0]), "%s", name);
    }
    return count != 0;
}

int config_load(const char *path, struct ab_config *c) {
    FILE *f;
    struct stat st;
    int fd;
    char line[2048];
    uint64_t seen = 0;

    if (!path || !c) return -1;
    memset(c, 0, sizeof(*c));
    snprintf(c->ssh_log, sizeof(c->ssh_log), "/var/log/auth.log");
    snprintf(c->log_file, sizeof(c->log_file), "/var/log/airbotz.log");
    snprintf(c->storage_dir, sizeof(c->storage_dir), "/var/db/airbotz");
    snprintf(c->socket_path, sizeof(c->socket_path), "/var/run/airbotz.sock");
    snprintf(c->pf_temp_table, sizeof(c->pf_temp_table), "airbotz_temp");
    snprintf(c->pf_perm_table, sizeof(c->pf_perm_table), "airbotz_perm");
    c->poll_interval = 1;
    c->network_capture_enabled = 0;
    c->arp_gateway_monitor_enabled = 0;
    c->network_capture_buffer_bytes = 65535;
    c->network_scan_detection_enabled = 0;
    c->network_scan_window_seconds = 60;
    c->network_slow_scan_window_seconds = 7200;
    c->network_slow_scan_unique_ports_threshold = 8;
    c->network_scan_unique_ports_threshold = 8;
    c->network_scan_unique_hosts_threshold = 8;
    c->network_scan_unique_sources_threshold = 5;
    c->network_device_active_seconds = 300;
    c->network_risk_decay_half_life_seconds = 604800;
    c->integrity_signature_required = 0;
    c->integrity_public_key[0] = '\0';
    c->ssh_block_threshold = 8;
    c->ssh_block_window_seconds = 300;
    c->ssh_block_temp_seconds = 600;
    c->ssh_block_temp_level2_seconds = 3600;
    c->ssh_block_temp_level3_seconds = 86400;
    c->ssh_block_promotion_window_seconds = 604800;
    c->ssh_block_permanent_after = 4;
    c->ssh_detection_window_seconds=300;
    c->ssh_bruteforce_window_seconds=300;
    c->ssh_spray_window_seconds=600;
    c->ssh_distributed_bruteforce_window_seconds=900;
    c->ssh_distributed_spray_window_seconds=1800;
    c->ssh_invalid_account_window_seconds=600;
    c->ssh_success_after_failures_window_seconds=300;
    c->ssh_bruteforce_threshold=8;
    c->ssh_spray_attempt_threshold=8; c->ssh_spray_account_threshold=5;
    c->ssh_spray_per_account_max=2;
    c->ssh_distributed_bruteforce_attempt_threshold=8;
    c->ssh_distributed_bruteforce_source_threshold=5;
    c->ssh_distributed_bruteforce_per_source_max=2;
    c->ssh_distributed_spray_attempt_threshold=8;
    c->ssh_distributed_spray_account_threshold=5;
    c->ssh_distributed_spray_source_threshold=5;
    c->ssh_distributed_spray_per_account_max=2;
    c->ssh_distributed_spray_per_source_max=4;
    c->ssh_invalid_account_attempt_threshold=8;
    c->ssh_invalid_account_threshold=5;
    c->ssh_invalid_account_per_account_max=2;
    c->ssh_success_after_failures_threshold=3;

    /*
     * Open the final path component without following a symlink, then
     * validate the object actually opened (not a prior pathname stat).
     * Require ownership by the daemon's effective UID and prohibit group
     * or other write access. The file may remain group-readable (0640).
     */
    fd = path_open_file(path, O_RDONLY, 0);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0022) != 0) {
        close(fd);
        return -1;
    }
    f = fdopen(fd, "r");
    if (!f) {
        close(fd);
        return -1;
    }

    for (;;) {
        char *p, *eq, *k, *v;
        uint64_t bit;
        size_t length = 0;
        int ch;

        /*
         * Read physical lines byte-by-byte so embedded NULs cannot hide
         * trailing configuration data from string-based parsing.
         */
        while ((ch = fgetc(f)) != EOF && ch != '\n') {
            if (ch == '\0' || length >= sizeof(line) - 1) {
                while (ch != '\n' && ch != EOF)
                    ch = fgetc(f);
                fclose(f);
                return -1;
            }
            line[length++] = (char)ch;
        }
        if (ch == EOF) {
            if (ferror(f)) {
                fclose(f);
                return -1;
            }
            if (length == 0)
                break;
        }
        line[length] = '\0';
        p = trim(line);
        if (!*p || *p == '#') continue;
        eq = strchr(p, '=');
        if (!eq) { fclose(f); return -1; }
        *eq = '\0';
        k = trim(p);
        v = trim(eq + 1);

        if (!strcmp(k, "ssh_log")) {
            bit = 1u << 0;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (!*v || strlen(v) >= sizeof(c->ssh_log)) { fclose(f); return -1; }
            snprintf(c->ssh_log, sizeof(c->ssh_log), "%s", v);
        } else if (!strcmp(k, "log_file")) {
            bit = 1u << 1;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (!*v || strlen(v) >= sizeof(c->log_file)) { fclose(f); return -1; }
            snprintf(c->log_file, sizeof(c->log_file), "%s", v);
        } else if (!strcmp(k, "storage_dir")) {
            bit = 1u << 2;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (strlen(v) >= sizeof(c->storage_dir) || v[0] != '/') { fclose(f); return -1; }
            snprintf(c->storage_dir, sizeof(c->storage_dir), "%s", v);
        } else if (!strcmp(k, "socket_path")) {
            bit = 1u << 3;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (strlen(v) >= sizeof(c->socket_path) || v[0] != '/') { fclose(f); return -1; }
            snprintf(c->socket_path, sizeof(c->socket_path), "%s", v);
        } else if (!strcmp(k, "pf_temp_table")) {
            bit = 1u << 4;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (!valid_pf_table(v)) { fclose(f); return -1; }
            snprintf(c->pf_temp_table, sizeof(c->pf_temp_table), "%s", v);
        } else if (!strcmp(k, "pf_perm_table")) {
            bit = 1u << 5;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (!valid_pf_table(v)) { fclose(f); return -1; }
            snprintf(c->pf_perm_table, sizeof(c->pf_perm_table), "%s", v);
        } else if (!strcmp(k, "poll_interval")) {
            const char *digit;
            unsigned long x = 0;

            bit = 1u << 6;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (!*v) { fclose(f); return -1; }
            for (digit = v; *digit; digit++) {
                if (*digit < '0' || *digit > '9') {
                    fclose(f);
                    return -1;
                }
                if (x > (60UL - (unsigned long)(*digit - '0')) / 10UL) {
                    fclose(f);
                    return -1;
                }
                x = x * 10 + (unsigned long)(*digit - '0');
            }
            if (x < 1) { fclose(f); return -1; }
            c->poll_interval = (unsigned)x;
        } else if (!strcmp(k, "enable_pf")) {
            bit = 1u << 7;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (!strcmp(v, "true")) c->enable_pf = 1;
            else if (!strcmp(v, "false")) c->enable_pf = 0;
            else { fclose(f); return -1; }
        } else if (!strcmp(k, "automatic_blocking")) {
            bit = 1u << 8;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (!strcmp(v, "true")) c->automatic_blocking = 1;
            else if (!strcmp(v, "false")) c->automatic_blocking = 0;
            else { fclose(f); return -1; }
        } else if (!strcmp(k, "ssh_block_threshold") ||
                   !strcmp(k, "ssh_block_window_seconds") ||
                   !strcmp(k, "ssh_block_temp_seconds") ||
                   !strcmp(k, "ssh_block_temp_level2_seconds") ||
                   !strcmp(k, "ssh_block_temp_level3_seconds") ||
                   !strcmp(k, "ssh_block_promotion_window_seconds") ||
                   !strcmp(k, "ssh_block_permanent_after")) {
            const char *digit;
            unsigned long x = 0;
            unsigned long maximum = !strcmp(k, "ssh_block_threshold") ? 1000UL :
                (!strcmp(k, "ssh_block_window_seconds") ? 86400UL :
                (!strcmp(k, "ssh_block_permanent_after") ? 16UL : 31536000UL));
            bit = !strcmp(k, "ssh_block_threshold") ? (1u << 10) :
                (!strcmp(k, "ssh_block_window_seconds") ? (1u << 11) :
                (!strcmp(k, "ssh_block_temp_seconds") ? (1u << 12) :
                (!strcmp(k, "ssh_block_temp_level2_seconds") ? (1u << 13) :
                (!strcmp(k, "ssh_block_temp_level3_seconds") ? (1u << 14) :
                (!strcmp(k, "ssh_block_promotion_window_seconds") ? (1u << 15) :
                (1u << 16))))));
            if (seen & bit || !*v) { fclose(f); return -1; }
            seen |= bit;
            for (digit = v; *digit; digit++) {
                if (*digit < '0' || *digit > '9') { fclose(f); return -1; }
                if (x > (maximum - (unsigned long)(*digit - '0')) / 10UL) {
                    fclose(f);
                    return -1;
                }
                x = x * 10 + (unsigned long)(*digit - '0');
            }
            if (x == 0 || (!strcmp(k, "ssh_block_permanent_after") && x < 2)) {
                fclose(f);
                return -1;
            }
            if (!strcmp(k, "ssh_block_threshold"))
                c->ssh_block_threshold = (unsigned)x;
            else if (!strcmp(k, "ssh_block_window_seconds"))
                c->ssh_block_window_seconds = (unsigned)x;
            else if (!strcmp(k, "ssh_block_temp_seconds"))
                c->ssh_block_temp_seconds = (unsigned)x;
            else if (!strcmp(k, "ssh_block_temp_level2_seconds"))
                c->ssh_block_temp_level2_seconds = (unsigned)x;
            else if (!strcmp(k, "ssh_block_temp_level3_seconds"))
                c->ssh_block_temp_level3_seconds = (unsigned)x;
            else if (!strcmp(k, "ssh_block_promotion_window_seconds"))
                c->ssh_block_promotion_window_seconds = (unsigned)x;
            else
                c->ssh_block_permanent_after = (unsigned)x;
        } else if (!strncmp(k, "ssh_detection_", 14) || !strncmp(k, "ssh_bruteforce_", 15) ||
                   !strncmp(k, "ssh_spray_", 10) || !strncmp(k, "ssh_distributed_", 16) ||
                   !strncmp(k, "ssh_invalid_account_", 20) || !strcmp(k, "ssh_success_after_failures_threshold") ||
                   !strcmp(k, "ssh_success_after_failures_window_seconds")) {
            static const char *const names[] = {
                "ssh_detection_window_seconds","ssh_bruteforce_threshold",
                "ssh_spray_attempt_threshold","ssh_spray_account_threshold","ssh_spray_per_account_max",
                "ssh_distributed_bruteforce_attempt_threshold","ssh_distributed_bruteforce_source_threshold",
                "ssh_distributed_bruteforce_per_source_max","ssh_distributed_spray_attempt_threshold",
                "ssh_distributed_spray_account_threshold","ssh_distributed_spray_source_threshold",
                "ssh_distributed_spray_per_account_max","ssh_distributed_spray_per_source_max",
                "ssh_invalid_account_attempt_threshold","ssh_invalid_account_threshold",
                "ssh_invalid_account_per_account_max","ssh_success_after_failures_threshold",
                "ssh_bruteforce_window_seconds","ssh_spray_window_seconds",
                "ssh_distributed_bruteforce_window_seconds","ssh_distributed_spray_window_seconds",
                "ssh_invalid_account_window_seconds","ssh_success_after_failures_window_seconds"
            };
            unsigned *values[] = {&c->ssh_detection_window_seconds,&c->ssh_bruteforce_threshold,
                &c->ssh_spray_attempt_threshold,&c->ssh_spray_account_threshold,&c->ssh_spray_per_account_max,
                &c->ssh_distributed_bruteforce_attempt_threshold,&c->ssh_distributed_bruteforce_source_threshold,
                &c->ssh_distributed_bruteforce_per_source_max,&c->ssh_distributed_spray_attempt_threshold,
                &c->ssh_distributed_spray_account_threshold,&c->ssh_distributed_spray_source_threshold,
                &c->ssh_distributed_spray_per_account_max,&c->ssh_distributed_spray_per_source_max,
                &c->ssh_invalid_account_attempt_threshold,&c->ssh_invalid_account_threshold,
                &c->ssh_invalid_account_per_account_max,&c->ssh_success_after_failures_threshold,
                &c->ssh_bruteforce_window_seconds,&c->ssh_spray_window_seconds,
                &c->ssh_distributed_bruteforce_window_seconds,&c->ssh_distributed_spray_window_seconds,
                &c->ssh_invalid_account_window_seconds,&c->ssh_success_after_failures_window_seconds};
            size_t index; const char *digit; unsigned long x=0, maximum;
            uint64_t bit;
            for(index=0; index<sizeof(names)/sizeof(names[0]); ++index) if(!strcmp(k,names[index])) break;
            if(index==sizeof(names)/sizeof(names[0])) { fclose(f); return -1; }
            bit=UINT64_C(1) << (17U+(unsigned)index);
            maximum=(index==0 || index>=17) ? 86400UL : 1000UL;
            if((seen&bit)||!*v) { fclose(f); return -1; }
            seen|=bit;
            for(digit=v; *digit; ++digit) {
                if(*digit<'0'||*digit>'9'||x>(maximum-(unsigned long)(*digit-'0'))/10UL) { fclose(f); return -1; }
                x=x*10UL+(unsigned long)(*digit-'0');
            }
            if(x==0 || ((index==3||index==6||index==9||index==10||index==14)&&x<2)) { fclose(f); return -1; }
            *values[index]=(unsigned)x;
        } else if (!strcmp(k, "ssh_block_exempt_addresses")) {
            bit = 1u << 9;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (parse_exempt_addresses(v, c) != 0) {
                fclose(f);
                return -1;
            }
        } else if (!strcmp(k, "ipv6_send_trusted_keys")) {
            bit = UINT64_C(1) << 61;
            if ((seen & bit) || parse_ipv6_send_trusted_keys(v, c) != 0) {
                fclose(f);
                return -1;
            }
            seen |= bit;
        } else if (!strcmp(k, "ipv6_send_trust_store")) {
            bit = UINT64_C(1) << 62;
            if ((seen & bit) || !*v || v[0] != '/' ||
                strlen(v) >= sizeof(c->ipv6_send_trust_store)) {
                fclose(f);
                return -1;
            }
            seen |= bit;
            snprintf(c->ipv6_send_trust_store,
                sizeof(c->ipv6_send_trust_store), "%s", v);
        } else if (!strcmp(k, "ipv6_trusted_routers")) {
            bit = UINT64_C(1) << 50;
            if ((seen & bit) || parse_ipv6_trusted_routers(v, c) != 0) {
                fclose(f);
                return -1;
            }
            seen |= bit;
        } else if (!strcmp(k, "arp_trusted_mappings")) {
            bit = UINT64_C(1) << 49;
            if ((seen & bit) || parse_arp_trusted_mappings(v, c) != 0) {
                fclose(f);
                return -1;
            }
            seen |= bit;
        } else if (!strcmp(k, "network_scan_detection_enabled")) {
            bit = UINT64_C(1) << 44;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (!strcmp(v, "true")) c->network_scan_detection_enabled = 1;
            else if (!strcmp(v, "false")) c->network_scan_detection_enabled = 0;
            else { fclose(f); return -1; }
        } else if (!strcmp(k, "network_scan_window_seconds") ||
                   !strcmp(k, "network_scan_unique_ports_threshold") ||
                   !strcmp(k, "network_scan_unique_hosts_threshold") ||
                   !strcmp(k, "network_scan_unique_sources_threshold") ||
                   !strcmp(k, "network_slow_scan_window_seconds") ||
                   !strcmp(k, "network_slow_scan_unique_ports_threshold")) {
            const char *digit;
            unsigned long x = 0, maximum;
            if (!strcmp(k, "network_scan_window_seconds")) {
                bit = UINT64_C(1) << 45; maximum = 3600;
            } else if (!strcmp(k, "network_scan_unique_ports_threshold")) {
                bit = UINT64_C(1) << 46; maximum = 64;
            } else if (!strcmp(k, "network_scan_unique_hosts_threshold")) {
                bit = UINT64_C(1) << 47; maximum = 64;
            } else if (!strcmp(k, "network_scan_unique_sources_threshold")) {
                bit = UINT64_C(1) << 48; maximum = 64;
            } else if (!strcmp(k, "network_slow_scan_window_seconds")) {
                bit = UINT64_C(1) << 51; maximum = 604800;
            } else {
                bit = UINT64_C(1) << 52; maximum = 64;
            }
            if ((seen & bit) || !*v) { fclose(f); return -1; }
            seen |= bit;
            for (digit = v; *digit; digit++) {
                if (*digit < '0' || *digit > '9' ||
                    x > (maximum - (unsigned long)(*digit - '0')) / 10UL) {
                    fclose(f); return -1;
                }
                x = x * 10UL + (unsigned long)(*digit - '0');
            }
            if (x < 2) { fclose(f); return -1; }
            if (bit == (UINT64_C(1) << 45)) c->network_scan_window_seconds = (unsigned)x;
            else if (bit == (UINT64_C(1) << 46)) c->network_scan_unique_ports_threshold = (unsigned)x;
            else if (bit == (UINT64_C(1) << 47)) c->network_scan_unique_hosts_threshold = (unsigned)x;
            else if (bit == (UINT64_C(1) << 48)) c->network_scan_unique_sources_threshold = (unsigned)x;
            else if (bit == (UINT64_C(1) << 51)) c->network_slow_scan_window_seconds = (unsigned)x;
            else c->network_slow_scan_unique_ports_threshold = (unsigned)x;
        } else if (!strcmp(k, "network_risk_decay_half_life_seconds")) {
            const char *digit;
            unsigned long x = 0;
            bit = UINT64_C(1) << 54;
            if ((seen & bit) || !*v) { fclose(f); return -1; }
            seen |= bit;
            for (digit = v; *digit; digit++) {
                if (*digit < '0' || *digit > '9' ||
                    x > (31536000UL - (unsigned long)(*digit - '0')) / 10UL) {
                    fclose(f); return -1;
                }
                x = x * 10UL + (unsigned long)(*digit - '0');
            }
            if (x < 3600 || x > 31536000) { fclose(f); return -1; }
            c->network_risk_decay_half_life_seconds = (unsigned)x;
        } else if (!strcmp(k, "network_device_active_seconds")) {
            const char *digit;
            unsigned long x = 0;
            bit = UINT64_C(1) << 53;
            if ((seen & bit) || !*v) { fclose(f); return -1; }
            seen |= bit;
            for (digit = v; *digit; digit++) {
                if (*digit < '0' || *digit > '9' ||
                    x > (2592000UL - (unsigned long)(*digit - '0')) / 10UL) {
                    fclose(f); return -1;
                }
                x = x * 10UL + (unsigned long)(*digit - '0');
            }
            if (x < 60 || x > 2592000) { fclose(f); return -1; }
            c->network_device_active_seconds = (unsigned)x;
        } else if (!strcmp(k, "network_capture_enabled")) {
            bit = UINT64_C(1) << 40;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (!strcmp(v, "true")) c->network_capture_enabled = 1;
            else if (!strcmp(v, "false")) c->network_capture_enabled = 0;
            else { fclose(f); return -1; }
        } else if (!strcmp(k, "arp_gateway_monitor_enabled")) {
            bit = UINT64_C(1) << 43;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (!strcmp(v, "true")) c->arp_gateway_monitor_enabled = 1;
            else if (!strcmp(v, "false")) c->arp_gateway_monitor_enabled = 0;
            else { fclose(f); return -1; }
        } else if (!strcmp(k, "network_interfaces")) {
            bit = UINT64_C(1) << 41;
            if ((seen & bit) || !valid_interface_list(v)) {
                fclose(f);
                return -1;
            }
            seen |= bit;
            snprintf(c->network_interfaces, sizeof(c->network_interfaces), "%s", v);
        } else if (!strcmp(k, "network_capture_buffer_bytes")) {
            const char *digit;
            unsigned long x = 0;
            bit = UINT64_C(1) << 42;
            if ((seen & bit) || !*v) { fclose(f); return -1; }
            seen |= bit;
            for (digit = v; *digit; digit++) {
                if (*digit < '0' || *digit > '9' ||
                    x > (1048576UL - (unsigned long)(*digit - '0')) / 10UL) {
                    fclose(f);
                    return -1;
                }
                x = x * 10UL + (unsigned long)(*digit - '0');
            }
            if (x < 4096 || x > 1048576) { fclose(f); return -1; }
            c->network_capture_buffer_bytes = (unsigned)x;
        } else if (!strcmp(k, "desktop_notifications_enabled")) {
            bit = UINT64_C(1) << 57;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (!strcmp(v, "true")) c->desktop_notifications_enabled = 1;
            else if (!strcmp(v, "false")) c->desktop_notifications_enabled = 0;
            else { fclose(f); return -1; }
        } else if (!strcmp(k, "notification_fifo_path")) {
            bit = UINT64_C(1) << 58;
            if ((seen & bit) || !*v || v[0] != '/' ||
                v[strlen(v) - 1] == '/' ||
                strlen(v) < sizeof("/airbotz-notify.fifo") - 1 ||
                strcmp(v + strlen(v) - (sizeof("/airbotz-notify.fifo") - 1),
                       "/airbotz-notify.fifo") != 0 ||
                strstr(v, "/../") != NULL || strstr(v, "/./") != NULL ||
                strlen(v) >= sizeof(c->notification_fifo_path)) {
                fclose(f);
                return -1;
            }
            seen |= bit;
            snprintf(c->notification_fifo_path,
                     sizeof(c->notification_fifo_path), "%s", v);
        } else if (!strcmp(k, "notification_uid")) {
            const char *digit;
            unsigned long x = 0;
            bit = UINT64_C(1) << 59;
            if ((seen & bit) || !*v) { fclose(f); return -1; }
            seen |= bit;
            for (digit = v; *digit; digit++) {
                if (*digit < '0' || *digit > '9' ||
                    x > (UINT_MAX - (unsigned long)(*digit - '0')) / 10UL) {
                    fclose(f);
                    return -1;
                }
                x = x * 10UL + (unsigned long)(*digit - '0');
            }
            if (x == 0) { fclose(f); return -1; }
            c->notification_uid = (unsigned)x;
        } else if (!strcmp(k, "readonly_socket_uid")) {
            const char *digit;
            unsigned long x = 0;
            bit = UINT64_C(1) << 60;
            if ((seen & bit) || !*v) { fclose(f); return -1; }
            seen |= bit;
            for (digit = v; *digit; digit++) {
                if (*digit < '0' || *digit > '9' ||
                    x > (UINT_MAX - (unsigned long)(*digit - '0')) / 10UL) {
                    fclose(f);
                    return -1;
                }
                x = x * 10UL + (unsigned long)(*digit - '0');
            }
            c->readonly_socket_uid = (unsigned)x;
        } else if (!strcmp(k, "integrity_signature_required")) {
            bit = UINT64_C(1) << 55;
            if (seen & bit) { fclose(f); return -1; }
            seen |= bit;
            if (!strcmp(v, "true")) c->integrity_signature_required = 1;
            else if (!strcmp(v, "false")) c->integrity_signature_required = 0;
            else { fclose(f); return -1; }
        } else if (!strcmp(k, "integrity_public_key")) {
            bit = UINT64_C(1) << 56;
            if ((seen & bit) || !*v || v[0] != '/' ||
                strlen(v) >= sizeof(c->integrity_public_key)) {
                fclose(f);
                return -1;
            }
            seen |= bit;
            snprintf(c->integrity_public_key, sizeof(c->integrity_public_key),
                     "%s", v);
        } else {
            fclose(f);
            return -1;
        }
    }

    if (ferror(f)) { fclose(f); return -1; }
    /* A successful parse also requires a successful stream close. */
    if (fclose(f) != 0) return -1;
    if (c->network_slow_scan_window_seconds <= c->network_scan_window_seconds)
        return -1;
    if (seen & (UINT64_C(1) << 17)) {
        const unsigned global_window = c->ssh_detection_window_seconds;
        if (!(seen & (UINT64_C(1) << 34))) c->ssh_bruteforce_window_seconds = global_window;
        if (!(seen & (UINT64_C(1) << 35))) c->ssh_spray_window_seconds = global_window;
        if (!(seen & (UINT64_C(1) << 36))) c->ssh_distributed_bruteforce_window_seconds = global_window;
        if (!(seen & (UINT64_C(1) << 37))) c->ssh_distributed_spray_window_seconds = global_window;
        if (!(seen & (UINT64_C(1) << 38))) c->ssh_invalid_account_window_seconds = global_window;
        if (!(seen & (UINT64_C(1) << 39))) c->ssh_success_after_failures_window_seconds = global_window;
    }

    if (c->network_scan_detection_enabled &&
        (!(seen & (UINT64_C(1) << 45)) || !(seen & (UINT64_C(1) << 46)) ||
         !(seen & (UINT64_C(1) << 47)) || !(seen & (UINT64_C(1) << 48))))
        return -1;

    if (c->network_capture_enabled &&
        (!(seen & (UINT64_C(1) << 41)) || !c->network_interfaces[0] ||
         !(seen & (UINT64_C(1) << 42))))
        return -1;

    if (c->integrity_signature_required &&
        (!(seen & (UINT64_C(1) << 56)) || !c->integrity_public_key[0]))
        return -1;

    if (c->desktop_notifications_enabled &&
        (!c->network_capture_enabled || !c->network_scan_detection_enabled ||
         !(seen & (UINT64_C(1) << 58)) || !c->notification_fifo_path[0] ||
         !(seen & (UINT64_C(1) << 59)) || c->notification_uid == 0))
        return -1;

    /* These operational switches must come from the active config file. */
    if ((seen & ((UINT64_C(1) << 7) | (UINT64_C(1) << 8))) !=
        ((UINT64_C(1) << 7) | (UINT64_C(1) << 8)))
        return -1;

    return c->ssh_log[0] && c->log_file[0] && c->storage_dir[0] &&
           c->socket_path[0] && valid_pf_table(c->pf_temp_table) &&
           valid_pf_table(c->pf_perm_table) &&
           strcmp(c->pf_temp_table, c->pf_perm_table) != 0 &&
           (!c->automatic_blocking || c->enable_pf) ? 0 : -1;
}
