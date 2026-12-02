#define _POSIX_C_SOURCE 200809L
#include "arp_gateway.h"
#include "storage.h"
#include "logger.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <errno.h>

static struct storage_arp_gateway baseline;
static int baseline_loaded;
static char state[24] = "disabled";
static char current_ip[16] = "-";
static char current_mac[18] = "-";
static char last_alert[96];
static uint64_t changes;
static uint64_t mismatch_findings;
static time_t last_poll;
static time_t last_packet_alert_time;
static char last_packet_alert[96];

static int
valid_mac(const char *text)
{
    unsigned v[6];
    char extra;
    return text && sscanf(text, "%2x:%2x:%2x:%2x:%2x:%2x%c",
        &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &extra) == 6 &&
        v[0] <= 255 && v[1] <= 255 && v[2] <= 255 &&
        v[3] <= 255 && v[4] <= 255 && v[5] <= 255;
}

static int
discover_default_route(char *gateway, size_t gateway_size,
                       char *interface_name, size_t interface_size)
{
    FILE *pipe;
    char line[256];
    int have_gateway = 0, have_interface = 0;
    unsigned char address[4];

    pipe = popen("/sbin/route -n get -inet default", "r");
    if (!pipe)
        return -1;
    while (fgets(line, sizeof(line), pipe)) {
        char *p = line;
        while (isspace((unsigned char)*p))
            p++;
        if (strncmp(p, "gateway:", 8) == 0) {
            char value[64];
            if (sscanf(p + 8, "%63s", value) == 1 &&
                inet_pton(AF_INET, value, address) == 1 &&
                inet_ntop(AF_INET, address, gateway, (socklen_t)gateway_size))
                have_gateway = 1;
        } else if (strncmp(p, "interface:", 10) == 0) {
            char value[32];
            if (sscanf(p + 10, "%31s", value) == 1 &&
                strlen(value) < interface_size) {
                snprintf(interface_name, interface_size, "%s", value);
                have_interface = 1;
            }
        }
    }
    if (pclose(pipe) != 0)
        return -1;
    return have_gateway && have_interface ? 0 : -1;
}

static int
lookup_gateway_mac(const char *gateway, const char *expected_interface,
                   char *mac, size_t mac_size)
{
    char command[96], line[256], found_interface[32];
    FILE *pipe;
    char *at;
    int found = 0;

    /* gateway has already been canonicalized by inet_ntop: no shell metacharacters. */
    if (snprintf(command, sizeof(command), "/usr/sbin/arp -n %s", gateway) >=
        (int)sizeof(command))
        return -1;
    pipe = popen(command, "r");
    if (!pipe)
        return -1;
    while (fgets(line, sizeof(line), pipe)) {
        at = strstr(line, " at ");
        if (!at)
            continue;
        found_interface[0] = '\0';
        if (sscanf(at + 4, "%17s on %31s", mac, found_interface) == 2 &&
            valid_mac(mac) && strcmp(found_interface, expected_interface) == 0 &&
            strlen(mac) < mac_size) {
            size_t i;
            for (i = 0; mac[i]; i++)
                mac[i] = (char)tolower((unsigned char)mac[i]);
            found = 1;
            break;
        }
    }
    (void)pclose(pipe);
    return found ? 0 : -1;
}

int
arp_gateway_init(void)
{
    int rc;
    memset(&baseline, 0, sizeof(baseline));
    baseline_loaded = 0;
    changes = 0;
    mismatch_findings = 0;
    last_poll = 0;
    last_packet_alert_time = 0;
    last_packet_alert[0] = '\0';
    last_alert[0] = '\0';
    snprintf(state, sizeof(state), "unresolved");
    snprintf(current_ip, sizeof(current_ip), "-");
    snprintf(current_mac, sizeof(current_mac), "-");
    rc = storage_load_arp_gateway(&baseline);
    if (rc == 0) {
        baseline_loaded = 1;
        logger_log("INFO",
            "ARP gateway baseline loaded interface=%s ipv4=%s mac=%s trust=%s",
            baseline.interface_name, baseline.ipv4, baseline.mac,
            baseline.confirmed ? "confirmed" : "learned_unconfirmed");
    } else if (rc == 1) {
        logger_log("INFO", "ARP gateway baseline not present; first resolved gateway will be learned as unconfirmed");
    } else {
        logger_log("ERROR", "ARP gateway baseline is invalid or unreadable; monitoring will not replace it");
        baseline_loaded = -1;
        snprintf(state, sizeof(state), "baseline_error");
        return -1;
    }
    return 0;
}


int
arp_gateway_observe_claim(const char *interface_name,
    const uint8_t ipv4[4], const uint8_t mac[6])
{
    char ip[INET_ADDRSTRLEN], observed_mac[18], key[96];
    time_t now = time(NULL);

    if (baseline_loaded != 1 || !interface_name || !ipv4 || !mac ||
        strcmp(interface_name, baseline.interface_name) != 0 ||
        inet_ntop(AF_INET, ipv4, ip, sizeof(ip)) == NULL ||
        strcmp(ip, baseline.ipv4) != 0)
        return 0;

    (void)snprintf(observed_mac, sizeof(observed_mac),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    if (strcmp(observed_mac, baseline.mac) == 0)
        return 0;

    (void)snprintf(key, sizeof(key), "%s|%s|%s", interface_name, ip,
                   observed_mac);
    if (strcmp(last_packet_alert, key) == 0 && now >= last_packet_alert_time &&
        now - last_packet_alert_time < 30)
        return 0;
    (void)snprintf(last_packet_alert, sizeof(last_packet_alert), "%s", key);
    last_packet_alert_time = now;
    mismatch_findings++;
    logger_log("WARN",
        "ARP_ALERT rule=gateway_ip_mac_mismatch severity=high confidence=%s interface=%s gateway_ipv4=%s trusted_baseline_mac=%s observed_sender_mac=%s baseline_trust=%s action=alert_only",
        baseline.confirmed ? "strong" : "moderate", interface_name, ip,
        baseline.mac, observed_mac,
        baseline.confirmed ? "confirmed" : "learned_unconfirmed");
    return baseline.confirmed ? 2 : 1;
}


/*
 * Operator actions are accepted only when the supplied IPv4/MAC pair matches
 * the gateway and neighbor currently observed by the host. This prevents a
 * stale or mistyped command from blessing an unrelated ARP identity.
 */
static int
resolve_operator_gateway(const char *requested_ip, const char *requested_mac,
                         char *interface_name, size_t interface_size,
                         char *canonical_ip, size_t ip_size,
                         char *canonical_mac, size_t mac_size)
{
    unsigned char address[4];
    unsigned octets[6];
    char gateway[16], observed_mac[18];
    char extra;
    size_t i;

    if (!requested_ip || !requested_mac ||
        inet_pton(AF_INET, requested_ip, address) != 1 ||
        !inet_ntop(AF_INET, address, canonical_ip, (socklen_t)ip_size) ||
        sscanf(requested_mac, "%2x:%2x:%2x:%2x:%2x:%2x%c",
               &octets[0], &octets[1], &octets[2], &octets[3],
               &octets[4], &octets[5], &extra) != 6)
        return -1;
    for (i = 0; i < 6; i++)
        if (octets[i] > 255)
            return -1;
    if (snprintf(canonical_mac, mac_size,
            "%02x:%02x:%02x:%02x:%02x:%02x",
            octets[0], octets[1], octets[2], octets[3],
            octets[4], octets[5]) >= (int)mac_size)
        return -1;

    if (discover_default_route(gateway, sizeof(gateway),
            interface_name, interface_size) != 0 ||
        lookup_gateway_mac(gateway, interface_name,
            observed_mac, sizeof(observed_mac)) != 0 ||
        strcmp(gateway, canonical_ip) != 0 ||
        strcmp(observed_mac, canonical_mac) != 0)
        return -1;
    return 0;
}

int
arp_gateway_confirm_baseline(const char *ipv4, const char *mac)
{
    struct storage_arp_gateway candidate;
    char interface_name[16], canonical_ip[16], canonical_mac[18];

    if (resolve_operator_gateway(ipv4, mac, interface_name,
            sizeof(interface_name), canonical_ip, sizeof(canonical_ip),
            canonical_mac, sizeof(canonical_mac)) != 0 ||
        baseline_loaded != 1 ||
        strcmp(baseline.interface_name, interface_name) != 0 ||
        strcmp(baseline.ipv4, canonical_ip) != 0 ||
        strcmp(baseline.mac, canonical_mac) != 0)
        return -1;

    candidate = baseline;
    candidate.confirmed = 1;
    {
        int save_rc = storage_save_arp_gateway(&candidate);
        if (save_rc != 0 && save_rc != -2)
            return -1;
        baseline = candidate;
        snprintf(state, sizeof(state), "monitoring");
        last_alert[0] = '\0';
        logger_log("WARN",
            "ARP_GATEWAY_BASELINE_CONFIRMED interface=%s ipv4=%s mac=%s trust=operator_confirmed durability=%s",
            candidate.interface_name, candidate.ipv4, candidate.mac,
            save_rc == 0 ? "durable" : "uncertain");
        return save_rc;
    }
}

int
arp_gateway_reset_baseline(const char *ipv4, const char *mac)
{
    struct storage_arp_gateway candidate;
    char interface_name[16], canonical_ip[16], canonical_mac[18];

    if (resolve_operator_gateway(ipv4, mac, interface_name,
            sizeof(interface_name), canonical_ip, sizeof(canonical_ip),
            canonical_mac, sizeof(canonical_mac)) != 0)
        return -1;

    memset(&candidate, 0, sizeof(candidate));
    snprintf(candidate.interface_name, sizeof(candidate.interface_name),
             "%s", interface_name);
    snprintf(candidate.ipv4, sizeof(candidate.ipv4), "%s", canonical_ip);
    snprintf(candidate.mac, sizeof(candidate.mac), "%s", canonical_mac);
    candidate.confirmed = 0;
    {
        int save_rc = storage_save_arp_gateway(&candidate);
        if (save_rc != 0 && save_rc != -2)
            return -1;
        baseline = candidate;
        baseline_loaded = 1;
        snprintf(current_ip, sizeof(current_ip), "%s", canonical_ip);
        snprintf(current_mac, sizeof(current_mac), "%s", canonical_mac);
        snprintf(state, sizeof(state), "monitoring");
        last_alert[0] = '\0';
        logger_log("WARN",
            "ARP_GATEWAY_BASELINE_RESET interface=%s ipv4=%s mac=%s trust=learned_unconfirmed durability=%s",
            candidate.interface_name, candidate.ipv4, candidate.mac,
            save_rc == 0 ? "durable" : "uncertain");
        return save_rc;
    }
}

void
arp_gateway_poll(void)
{
    char gateway[16], interface_name[16], mac[18], alert_key[96];
    time_t now = time(NULL);
    struct storage_arp_gateway candidate;
    int rc;

    if (baseline_loaded < 0)
        return;
    if (last_poll && now >= last_poll && now - last_poll < 5)
        return;
    last_poll = now;
    if (discover_default_route(gateway, sizeof(gateway),
                               interface_name, sizeof(interface_name)) != 0) {
        snprintf(state, sizeof(state), "no_default_route");
        return;
    }
    snprintf(current_ip, sizeof(current_ip), "%s", gateway);
    if (lookup_gateway_mac(gateway, interface_name, mac, sizeof(mac)) != 0) {
        snprintf(state, sizeof(state), "neighbor_unresolved");
        snprintf(current_mac, sizeof(current_mac), "-");
        return;
    }
    snprintf(current_mac, sizeof(current_mac), "%s", mac);
    snprintf(state, sizeof(state), "monitoring");

    if (!baseline_loaded) {
        memset(&candidate, 0, sizeof(candidate));
        snprintf(candidate.interface_name, sizeof(candidate.interface_name), "%s", interface_name);
        snprintf(candidate.ipv4, sizeof(candidate.ipv4), "%s", gateway);
        snprintf(candidate.mac, sizeof(candidate.mac), "%s", mac);
        candidate.confirmed = 0;
        rc = storage_save_arp_gateway(&candidate);
        if (rc == 0 || rc == -2) {
            baseline = candidate;
            baseline_loaded = 1;
            logger_log("WARN",
                "ARP_GATEWAY_BASELINE_LEARNED interface=%s ipv4=%s mac=%s trust=unconfirmed; verify against router administration before trusting",
                interface_name, gateway, mac);
        } else {
            snprintf(state, sizeof(state), "baseline_save_error");
            logger_log("ERROR", "Could not persist initial ARP gateway baseline");
        }
        return;
    }

    if (strcmp(baseline.interface_name, interface_name) != 0 ||
        strcmp(baseline.ipv4, gateway) != 0 ||
        strcmp(baseline.mac, mac) != 0) {
        snprintf(alert_key, sizeof(alert_key), "%s|%s|%s", interface_name, gateway, mac);
        if (strcmp(last_alert, alert_key) != 0) {
            snprintf(last_alert, sizeof(last_alert), "%s", alert_key);
            changes++;
            logger_log("WARN",
                "ARP_GATEWAY_CHANGE severity=high confidence=%s interface=%s baseline_interface=%s ipv4=%s baseline_ipv4=%s baseline_mac=%s observed_mac=%s baseline_trust=%s action=alert_only",
                baseline.confirmed ? "strong" : "moderate",
                interface_name, baseline.interface_name, gateway,
                baseline.ipv4, baseline.mac, mac,
                baseline.confirmed ? "confirmed" : "learned_unconfirmed");
        }
        snprintf(state, sizeof(state), "gateway_changed");
    } else {
        last_alert[0] = '\0';
    }
}

const char *arp_gateway_state(void) { return state; }
const char *arp_gateway_ip(void) { return current_ip; }
const char *arp_gateway_mac(void) { return current_mac; }
uint64_t arp_gateway_changes(void) { return changes; }
uint64_t arp_gateway_mismatch_findings(void) { return mismatch_findings; }
void arp_gateway_shutdown(void) { baseline_loaded = 0; last_poll = 0; }
