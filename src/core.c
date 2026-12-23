#ifdef _POSIX_C_SOURCE
#undef _POSIX_C_SOURCE
#endif

#include "core.h"
#include "audit_engine.h"
#include "address_manager.h"
#include "ipc.h"
#include "readonly_ipc.h"
#include "feed_admin_ipc.h"
#include "logger.h"
#include "pf.h"
#include "ssh.h"
#include "ssh_detection.h"
#include "ssh_blocking.h"
#include "storage.h"
#include "net_capture.h"
#include "net_packet.h"
#include "network_ipv6_udp_scan.h"
#include "network_context.h"
#include "arp_gateway.h"
#include "path_security.h"
#include "notify_publisher.h"
#include "integrity_baseline.h"
#include "integrity_db.h"
#include "abuseipdb_worker.h"
#include "spamhaus_dqs_worker.h"
#include "spamcop_worker.h"
#include "dronebl_worker.h"
#include "psbl_worker.h"
#include "uceprotect_worker.h"
#include "ip_reputation.h"
#include "ip_reputation_history.h"
#include "ip_reputation_scheduler.h"
#include "ip_reputation_pending.h"
#include "ip_reputation_discovery.h"
#include "ip_reputation_feed_recovery.h"
#include "tor_directory_runtime.h"
#include "tor_directory.h"
#include "ip_reputation_feed_catalog.h"
#include "ip_reputation_feed_approval.h"
#include "ip_reputation_feed_approval_store.h"
#include "ip_reputation_feed_approval_audit.h"
#include "ip_reputation_feed_approval_transition.h"
#include "ip_reputation_feed_batch.h"
#include "abuseipdb_parse.h"
#include "rc_dependencies_scan.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <poll.h>
#include <fts.h>
#include <pwd.h>
#include <dirent.h>
#include <signal.h>
#include <unistd.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <errno.h>
#include <stdint.h>
#include <limits.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static struct ab_config cfg;
static struct address_manager addresses;
static volatile sig_atomic_t stopping;
#ifdef AIRBOTZ_NOTIFICATION_TESTING
static int notification_test_last_publish_result = -99;
#endif
static int logger_ready;
static int storage_ready;
static int ip_rep_history_ready;
static int pf_ready;
static int ssh_ready;
static int ipc_ready;
static int readonly_ipc_ready;
static int feed_admin_ipc_ready;
static int abuseipdb_worker_ready;
static int spamhaus_dqs_worker_ready;
static int spamcop_worker_ready;
static int dronebl_worker_ready;
static int psbl_worker_ready;
static int uceprotect_worker_ready;
static struct ip_rep_pending ip_rep_pending_jobs;
static struct ip_rep_feed_recovery ip_rep_feed_recovery;
static int ip_rep_feed_recovery_ready;
static int ip_rep_feed_policy_restored;
static struct timespec ip_rep_feed_last_tick;
static int ip_rep_feed_tick_started;
static size_t ip_rep_feed_cursor;
static char ip_rep_spamcop_cursor[STORAGE_IP_LEN];
static char ip_rep_dronebl_cursor[STORAGE_IP_LEN];
static char ip_rep_psbl_cursor[STORAGE_IP_LEN];
static char ip_rep_uceprotect_cursor[STORAGE_IP_LEN];
static char ip_rep_abuseipdb_cursor[STORAGE_IP_LEN];
static time_t ip_rep_spamcop_last_dispatch;
static time_t ip_rep_dronebl_last_dispatch;
static time_t ip_rep_psbl_last_dispatch;
static time_t ip_rep_uceprotect_last_dispatch;
static time_t ip_rep_abuseipdb_last_dispatch;
static long ip_rep_abuseipdb_quota_limit;
static long ip_rep_abuseipdb_quota_remaining;
static time_t ip_rep_abuseipdb_quota_reset;
static unsigned ip_rep_abuseipdb_quota_headers;
static time_t ip_rep_abuseipdb_quota_pause_last_log;
static time_t ip_rep_discovery_last_run;

struct network_capture_slot {
    int descriptor;
    size_t read_buffer_size;
    char name[16];
    struct airbotz_network_context network_context;
    struct timespec network_context_refresh_after;
    struct timespec retry_after;
    struct timespec state_check_after;
    int interface_state_known;
    int interface_up;
    struct timespec last_packet_at;
    int has_last_packet;
    uint64_t reopen_count;
    struct net_capture_stats stats;
    uint64_t arp_packets;
    uint64_t arp_malformed_packets;
    uint64_t ipv4_packets;
    uint64_t ipv6_packets;
    uint64_t ipv6_udp_parse_valid;
    uint64_t ipv6_udp_parse_other;
    uint64_t ipv6_udp_parse_malformed;
    uint64_t ipv6_udp_scan_disabled;
    uint64_t ipv6_udp_scan_address_excluded;
    uint64_t ipv6_udp_scan_source_multicast;
    uint64_t ipv6_udp_scan_destination_multicast;
    uint64_t ipv6_udp_scan_mdns_multicast;
    uint64_t ipv6_udp_scan_other_multicast;
    uint64_t ipv6_udp_scan_source_unspecified;
    uint64_t ipv6_udp_scan_destination_unspecified;
    uint64_t ipv6_udp_scan_invalid_ports;
    uint64_t ipv6_udp_scan_invalid_mac;
    uint64_t ipv6_udp_scan_invalid_config;
    uint64_t ipv6_udp_scan_clock_errors;
    uint64_t ipv6_nd_packets;
    uint64_t ipv6_nd_malformed;
    uint64_t tcp_packets;
    uint64_t udp_packets;
};

/*
 * Desktop notifications are an optional, one-way presentation channel.
 * Packet addresses are taken from the observed event; no local DHCP address
 * or LAN membership is treated as a trust decision.
 */
static void
network_scan_notification_publish(const char *rule, const char *severity,
    const char *source, const char *destination, unsigned port,
    const char *protocol, const char *interface_name)
{
    char record[512];
    int length;

    if (!cfg.desktop_notifications_enabled || !rule || !severity ||
        !source || !destination || !protocol || !interface_name ||
        port > 65535)
        return;
    length = snprintf(record, sizeof(record),
        "SCAN_ALERT|%s|%s|%s|%s|%u|%s|%s",
        rule, severity, source, destination, port, protocol, interface_name);
    if (length < 0 || (size_t)length >= sizeof(record))
        return;
    {
        int publish_result = notify_publisher_send(cfg.notification_fifo_path,
            (uid_t)cfg.notification_uid, record);
#ifdef AIRBOTZ_NOTIFICATION_TESTING
        notification_test_last_publish_result = publish_result;
#else
        (void)publish_result;
#endif
    }
}

static struct network_capture_slot network_slots[NET_CAPTURE_INTERFACE_MAX];
/* Reused by the single-threaded capture callback; TLS avoids a 65 KB stack
 * allocation on every IPv6 packet and remains isolated if callbacks move to
 * separate worker threads in the future. */
static _Thread_local unsigned char network_ipv6_reassembly_buffer[65601];
static size_t network_slot_count;
static size_t network_configured_count;

#define NETWORK_ARP_NEIGHBOR_MAX 256
struct network_arp_neighbor {
    int used;
    char interface_name[16];
    unsigned char ipv4[4];
    unsigned char baseline_mac[6];
    unsigned char last_conflict_mac[6];
    unsigned observations;
    unsigned conflicts;
    unsigned mac_flips;
    unsigned char previous_mac[6];
    struct timespec flip_window_start;
    struct timespec first_seen;
    struct timespec last_seen;
};
static struct network_arp_neighbor arp_neighbors[NETWORK_ARP_NEIGHBOR_MAX];
static uint64_t arp_conflict_findings;
static uint64_t arp_neighbor_evictions;

#define NETWORK_IPV6_ND_SUPPRESS_SECONDS 30
#define NETWORK_IPV6_DAD_STATE_MAX 128
#define NETWORK_IPV6_DAD_WINDOW_SECONDS 60
#define NETWORK_IPV6_DAD_PROBE_MAC_MAX 8
struct network_ipv6_dad_state {
    int used;
    char interface_name[16];
    unsigned char target[16];
    unsigned char probe_mac[6];
    unsigned char probe_macs[NETWORK_IPV6_DAD_PROBE_MAC_MAX][6];
    unsigned char responder_mac[6];
    unsigned probe_mac_count;
    unsigned probe_count;
    struct timespec first_seen;
    struct timespec last_seen;
    struct timespec last_alert;
    int conflict_reported;
};
static struct network_ipv6_dad_state network_ipv6_dad_states[NETWORK_IPV6_DAD_STATE_MAX];
static int timespec_is_earlier(const struct timespec *, const struct timespec *);
static int network_ipv6_is_unspecified(const unsigned char address[16]);
static void network_ipv6_finding_record(const char *, const unsigned char [16], const unsigned char [6], const char *, const char *, const char *);
static uint64_t network_ipv6_dad_conflicts;
static uint64_t network_ipv6_dad_evictions;

/*
 * RFC 3971 timestamp replay state. Only messages whose RSA signature was
 * verified can create or advance an entry. Full cache refuses new peers
 * rather than evicting an established sender under cache-pressure attacks.
 */
#define NETWORK_IPV6_SEND_TIMESTAMP_CACHE_MAX 256
#define NETWORK_IPV6_SEND_TIMESTAMP_DELTA_SECONDS 300
#define NETWORK_IPV6_SEND_TIMESTAMP_FUZZ_SECONDS 1
#define NETWORK_IPV6_SEND_TIMESTAMP_DRIFT 0.01L
struct network_ipv6_send_timestamp_entry {
    int used;
    int proxy;
    char interface_name[16];
    unsigned char source[16];
    unsigned char key_hash[16];
    long double timestamp;
    struct timespec received_at;
};
static struct network_ipv6_send_timestamp_entry
    network_ipv6_send_timestamp_cache[NETWORK_IPV6_SEND_TIMESTAMP_CACHE_MAX];

static const char *
network_ipv6_send_identity_trust(const char *interface_name,
    const struct net_ipv6_nd_observation *nd)
{
    static const unsigned char unspecified[16] = { 0 };
    const unsigned char *claimed_address;
    size_t i;

    if (!interface_name || !nd)
        return "not_applicable";
    if ((nd->send_option_flags & NET_IPV6_ND_SEND_RSA_SIGNATURE) == 0)
        return "not_applicable";
    /* RFC 3971: a standard NA must claim its source as its target. */
    if (nd->icmpv6_type == 136 &&
        memcmp(nd->source, nd->target, 16) != 0)
        return "na_source_target_mismatch";
    if ((nd->send_option_flags & NET_IPV6_ND_SEND_SIGNATURE_INVALID) != 0)
        return "invalid_signature";
    if ((nd->send_option_flags & NET_IPV6_ND_SEND_SIGNATURE_VERIFIED) == 0)
        return "unverified_signature";
    if ((nd->send_option_flags & NET_IPV6_ND_SEND_CGA) == 0)
        return "untrusted_missing_cga";

    /* A DAD NS claims its Target Address; other ND messages claim Source. */
    claimed_address = nd->icmpv6_type == 135 &&
        memcmp(nd->source, unspecified, sizeof(unspecified)) == 0 ?
        nd->target : nd->source;

    for (i = 0; i < cfg.ipv6_send_trusted_key_count; i++) {
        if (strcmp(cfg.ipv6_send_trusted_key_interface[i],
                interface_name) == 0 &&
            memcmp(cfg.ipv6_send_trusted_key_address[i],
                claimed_address, 16) == 0 &&
            memcmp(cfg.ipv6_send_trusted_key_hash[i],
                nd->send_key_hash, 16) == 0)
            return "trusted_pinned_key";
    }
    return "untrusted_no_pin";
}

static const char *
network_ipv6_send_timestamp_observe(const char *interface_name,
    const struct net_ipv6_nd_observation *nd, const char *nonce_state)
{
    struct network_ipv6_send_timestamp_entry *entry = NULL, *free_slot = NULL;
    struct timespec realtime_now, monotonic_now;
    const unsigned char *peer_address;
    int proxy_message;
    static const unsigned char unspecified[16] = { 0 };
    long double received_timestamp, received_clock, elapsed, expected;
    size_t i;

    if (!interface_name || !nd ||
        !((nd->send_option_flags &
           (NET_IPV6_ND_SEND_RSA_SIGNATURE |
            NET_IPV6_ND_SEND_SIGNATURE_VERIFIED)) ==
              (NET_IPV6_ND_SEND_RSA_SIGNATURE |
               NET_IPV6_ND_SEND_SIGNATURE_VERIFIED) ||
          (nd->send_proxy_flags &
           (NET_IPV6_ND_SEND_PROXY_SIGNATURE |
            NET_IPV6_ND_SEND_PROXY_VERIFIED)) ==
              (NET_IPV6_ND_SEND_PROXY_SIGNATURE |
               NET_IPV6_ND_SEND_PROXY_VERIFIED)) ||
        (nd->send_option_flags & NET_IPV6_ND_SEND_TIMESTAMP) == 0)
        return "not_verified";

    /*
     * RFC 3971: solicitations need their Nonce; a solicited RA/NA carrying
     * an unknown Nonce is not accepted and must not advance replay state.
     * An RA/NA without a Nonce may still be treated as unsolicited.
     */
    if ((nd->icmpv6_type == 133 || nd->icmpv6_type == 135) &&
        nonce_state && strcmp(nonce_state, "solicitation_cached") != 0)
        return "nonce_not_accepted";
    if ((nd->icmpv6_type == 134 || nd->icmpv6_type == 136) &&
        (nd->send_option_flags & NET_IPV6_ND_SEND_NONCE) != 0 &&
        (!nonce_state || strcmp(nonce_state, "matched") != 0))
        return "nonce_unmatched";

    proxy_message = (nd->send_proxy_flags &
        NET_IPV6_ND_SEND_PROXY_SIGNATURE) != 0;

    /*
     * RFC 6496 keeps Timestamp state per proxy Key Hash, independently of
     * the proxied source address. Standard SEND continues to key by address.
     */
    peer_address = nd->icmpv6_type == 135 &&
        memcmp(nd->source, unspecified, sizeof(unspecified)) == 0 ?
        nd->target : nd->source;

    if (clock_gettime(CLOCK_REALTIME, &realtime_now) != 0 ||
        clock_gettime(CLOCK_MONOTONIC, &monotonic_now) != 0)
        return "clock_unavailable";

    received_timestamp = (long double)nd->send_timestamp_seconds +
        (long double)nd->send_timestamp_fraction / 65536.0L;
    received_clock = (long double)realtime_now.tv_sec +
        (long double)realtime_now.tv_nsec / 1000000000.0L;

    for (i = 0; i < NETWORK_IPV6_SEND_TIMESTAMP_CACHE_MAX; i++) {
        struct network_ipv6_send_timestamp_entry *candidate =
            &network_ipv6_send_timestamp_cache[i];
        if (!candidate->used) {
            if (!free_slot) free_slot = candidate;
            continue;
        }
        if (strcmp(candidate->interface_name, interface_name) == 0 &&
            candidate->proxy == proxy_message &&
            (proxy_message ||
             memcmp(candidate->source, peer_address, 16) == 0) &&
            memcmp(candidate->key_hash, nd->send_key_hash, 16) == 0) {
            entry = candidate;
            break;
        }
    }

    if (!entry) {
        long double difference = received_clock - received_timestamp;
        if (difference <=
                -(long double)NETWORK_IPV6_SEND_TIMESTAMP_DELTA_SECONDS ||
            difference >=
                (long double)NETWORK_IPV6_SEND_TIMESTAMP_DELTA_SECONDS)
            return "outside_delta";
        if (!free_slot)
            return "cache_full";
        entry = free_slot;
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        entry->proxy = proxy_message;
        snprintf(entry->interface_name, sizeof(entry->interface_name),
                 "%s", interface_name);
        memcpy(entry->source, peer_address, 16);
        memcpy(entry->key_hash, nd->send_key_hash, 16);
        entry->timestamp = received_timestamp;
        entry->received_at = monotonic_now;
        return "new_peer";
    }

    elapsed = (long double)(monotonic_now.tv_sec -
                            entry->received_at.tv_sec) +
        (long double)(monotonic_now.tv_nsec -
                      entry->received_at.tv_nsec) / 1000000000.0L;
    if (elapsed < 0.0L)
        return "clock_unavailable";

    expected = entry->timestamp +
        elapsed * (1.0L - NETWORK_IPV6_SEND_TIMESTAMP_DRIFT) -
        (long double)NETWORK_IPV6_SEND_TIMESTAMP_FUZZ_SECONDS;
    if (received_timestamp +
            (long double)NETWORK_IPV6_SEND_TIMESTAMP_FUZZ_SECONDS <= expected)
        return "stale_or_replayed";

    if (received_timestamp > entry->timestamp) {
        entry->timestamp = received_timestamp;
        entry->received_at = monotonic_now;
        return "advanced";
    }
    return "not_advanced";
}

/*
 * RFC 3971 Nonce correlation. Entries represent signed RS/NS solicitations
 * awaiting a matching signed RA/NA. A response consumes the entry once.
 * The nonce itself is never retained; only its SHA-256 digest is stored.
 */
#define NETWORK_IPV6_SEND_NONCE_CACHE_MAX 256
#define NETWORK_IPV6_SEND_NONCE_LIFETIME_SECONDS 300
struct network_ipv6_send_nonce_entry {
    int used;
    uint8_t proxy;
    char interface_name[16];
    uint8_t solicitation_type;
    uint8_t source[16];
    uint8_t target[16];
    uint8_t digest[32];
    uint16_t nonce_length;
    struct timespec created_at;
};
static struct network_ipv6_send_nonce_entry
    network_ipv6_send_nonce_cache[NETWORK_IPV6_SEND_NONCE_CACHE_MAX];

static const char *
network_ipv6_send_nonce_observe(const char *interface_name,
    const struct net_ipv6_nd_observation *nd, int consume_response)
{
    struct timespec now;
    struct network_ipv6_send_nonce_entry *free_slot = NULL;
    size_t i;

    if (!interface_name || !nd ||
        !((nd->send_option_flags &
           (NET_IPV6_ND_SEND_RSA_SIGNATURE |
            NET_IPV6_ND_SEND_SIGNATURE_VERIFIED)) ==
              (NET_IPV6_ND_SEND_RSA_SIGNATURE |
               NET_IPV6_ND_SEND_SIGNATURE_VERIFIED) ||
          (nd->send_proxy_flags &
           (NET_IPV6_ND_SEND_PROXY_SIGNATURE |
            NET_IPV6_ND_SEND_PROXY_VERIFIED)) ==
              (NET_IPV6_ND_SEND_PROXY_SIGNATURE |
               NET_IPV6_ND_SEND_PROXY_VERIFIED)) ||
        (nd->send_option_flags & NET_IPV6_ND_SEND_NONCE) == 0)
        return "not_verified";
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return "clock_unavailable";

    for (i = 0; i < NETWORK_IPV6_SEND_NONCE_CACHE_MAX; i++) {
        struct network_ipv6_send_nonce_entry *entry =
            &network_ipv6_send_nonce_cache[i];
        time_t age;
        if (!entry->used) {
            if (!free_slot) free_slot = entry;
            continue;
        }
        age = now.tv_sec - entry->created_at.tv_sec;
        if (age > NETWORK_IPV6_SEND_NONCE_LIFETIME_SECONDS) {
            memset(entry, 0, sizeof(*entry));
            if (!free_slot) free_slot = entry;
            continue;
        }
        if (strcmp(entry->interface_name, interface_name) != 0 ||
            entry->proxy != ((nd->send_proxy_flags &
                NET_IPV6_ND_SEND_PROXY_SIGNATURE) != 0))
            continue;
        if (nd->icmpv6_type == 133 || nd->icmpv6_type == 135) {
            if (entry->solicitation_type == nd->icmpv6_type &&
                memcmp(entry->source, nd->source, 16) == 0 &&
                entry->nonce_length == nd->send_nonce_length &&
                memcmp(entry->digest, nd->send_nonce_digest, 32) == 0)
                return "duplicate_solicitation_nonce";
        } else if ((nd->icmpv6_type == 134 &&
                    entry->solicitation_type == 133) ||
                   (nd->icmpv6_type == 136 &&
                    entry->solicitation_type == 135)) {
            static const unsigned char unspecified[16] = { 0 };
            if (entry->nonce_length == nd->send_nonce_length &&
                memcmp(entry->digest, nd->send_nonce_digest, 32) == 0 &&
                (entry->solicitation_type != 135 ||
                 memcmp(entry->target, nd->target, 16) == 0) &&
                (memcmp(entry->source, unspecified, 16) == 0 ||
                 memcmp(entry->source, nd->destination, 16) == 0)) {
                if (consume_response)
                    memset(entry, 0, sizeof(*entry));
                return "matched";
            }
        }
    }

    if (nd->icmpv6_type == 134 || nd->icmpv6_type == 136)
        return "unmatched_response";
    if (nd->icmpv6_type != 133 && nd->icmpv6_type != 135)
        return "not_applicable";
    if (!free_slot)
        return "cache_full";

    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = 1;
    free_slot->proxy = (nd->send_proxy_flags &
        NET_IPV6_ND_SEND_PROXY_SIGNATURE) != 0;
    snprintf(free_slot->interface_name, sizeof(free_slot->interface_name),
             "%s", interface_name);
    free_slot->solicitation_type = nd->icmpv6_type;
    memcpy(free_slot->source, nd->source, 16);
    memcpy(free_slot->target, nd->target, 16);
    memcpy(free_slot->digest, nd->send_nonce_digest, 32);
    free_slot->nonce_length = nd->send_nonce_length;
    free_slot->created_at = now;
    return "solicitation_cached";
}

#define NETWORK_IPV6_SEND_CERT_SESSION_MAX 8
#define NETWORK_IPV6_SEND_CERT_COMPONENT_MAX 16
#define NETWORK_IPV6_SEND_CERT_LIFETIME_SECONDS 300

struct network_ipv6_send_cert_component {
    int used;
    uint16_t der_length;
    unsigned char der[NET_IPV6_SEND_CERT_DER_MAX];
};

struct network_ipv6_send_cert_session {
    int used;
    int conflicted;
    char interface_name[16];
    unsigned char source[16];
    unsigned char destination[16];
    uint16_t identifier;
    uint16_t all_components;
    uint32_t verified_links;
    uint32_t invalid_links;
    uint8_t trust_anchor_list_seen;
    uint8_t trust_anchor_count;
    uint8_t trust_anchor_overflow;
    uint8_t trust_checked;
    char trust_state[64];
    uint8_t trust_anchor_name_type[NET_IPV6_SEND_TRUST_ANCHOR_MAX];
    uint16_t trust_anchor_name_length[NET_IPV6_SEND_TRUST_ANCHOR_MAX];
    unsigned char trust_anchor_name[NET_IPV6_SEND_TRUST_ANCHOR_MAX]
        [NET_IPV6_SEND_TRUST_ANCHOR_NAME_MAX];
    struct timespec created_at;
    struct network_ipv6_send_cert_component
        components[NETWORK_IPV6_SEND_CERT_COMPONENT_MAX];
};

static struct network_ipv6_send_cert_session
    network_ipv6_send_cert_sessions[NETWORK_IPV6_SEND_CERT_SESSION_MAX];

#define NETWORK_IPV6_SEND_CERT_IDENTITY_CACHE_MAX 256
#define NETWORK_IPV6_SEND_CERT_IDENTITY_LIFETIME_SECONDS 300
#define NETWORK_IPV6_SEND_CERT_EKU_ROUTER        0x01U
#define NETWORK_IPV6_SEND_CERT_EKU_PROXIED_ROUTER 0x02U
#define NETWORK_IPV6_SEND_CERT_EKU_OWNER         0x04U
#define NETWORK_IPV6_SEND_CERT_EKU_PROXIED_OWNER 0x08U

#define NETWORK_IPV6_SEND_CERT_RESOURCE_MAX 64U

struct network_ipv6_send_cert_resource {
    unsigned char minimum[16];
    unsigned char maximum[16];
};

struct network_ipv6_send_cert_identity {
    int used;
    int resources_inherit;
    uint8_t resource_count;
    unsigned char key_hash[16];
    unsigned int eku_mask;
    struct timespec validated_at;
    time_t expires_at;
    struct network_ipv6_send_cert_resource
        resources[NETWORK_IPV6_SEND_CERT_RESOURCE_MAX];
};

static struct network_ipv6_send_cert_identity
    network_ipv6_send_cert_identity_cache[NETWORK_IPV6_SEND_CERT_IDENTITY_CACHE_MAX];

static int
network_ipv6_send_cert_ipv6_resources_valid(X509 *certificate)
{
    X509_EXTENSION *extension;
    IPAddrBlocks *address_blocks = NULL;
    int extension_index, i, has_ipv6 = 0, valid = 0;

    if (!certificate)
        return 0;
    extension_index = X509_get_ext_by_NID(certificate,
        NID_sbgp_ipAddrBlock, -1);
    if (extension_index < 0 ||
        X509_get_ext_by_NID(certificate, NID_sbgp_ipAddrBlock,
            extension_index) >= 0)
        return 0;

    extension = X509_get_ext(certificate, extension_index);
    if (!extension || X509_EXTENSION_get_critical(extension) == 0)
        return 0;

    address_blocks = X509V3_EXT_d2i(extension);
    if (!address_blocks)
        return 0;
    if (X509v3_addr_is_canonical(address_blocks) != 1)
        goto done;

    for (i = 0; i < sk_IPAddressFamily_num(address_blocks); i++) {
        IPAddressFamily *family =
            sk_IPAddressFamily_value(address_blocks, i);
        if (family && X509v3_addr_get_afi(family) == 2U) {
            has_ipv6 = 1;
            break;
        }
    }
    valid = has_ipv6;

done:
    sk_IPAddressFamily_pop_free(address_blocks, IPAddressFamily_free);
    return valid;
}

static unsigned int
network_ipv6_send_cert_eku_mask(X509 *certificate)
{
    EXTENDED_KEY_USAGE *usage = NULL;
    X509_EXTENSION *extension;
    int extension_index, i;
    unsigned int mask = 0;

    if (!certificate)
        return 0;
    extension_index = X509_get_ext_by_NID(certificate,
        NID_ext_key_usage, -1);
    if (extension_index < 0 ||
        X509_get_ext_by_NID(certificate, NID_ext_key_usage,
            extension_index) >= 0)
        return 0;
    extension = X509_get_ext(certificate, extension_index);
    /* RFC 6494 requires EKU to be present and non-critical. */
    if (!extension || X509_EXTENSION_get_critical(extension) != 0)
        return 0;
    usage = X509_get_ext_d2i(certificate, NID_ext_key_usage, NULL, NULL);
    if (!usage)
        return 0;

    for (i = 0; i < sk_ASN1_OBJECT_num(usage); i++) {
        char oid[80];
        ASN1_OBJECT *object = sk_ASN1_OBJECT_value(usage, i);
        int length = OBJ_obj2txt(oid, sizeof(oid), object, 1);

        if (length <= 0 || (size_t)length >= sizeof(oid))
            continue;
        if (strcmp(oid, "1.3.6.1.5.5.7.3.23") == 0)
            mask |= NETWORK_IPV6_SEND_CERT_EKU_ROUTER;
        else if (strcmp(oid, "1.3.6.1.5.5.7.3.24") == 0)
            mask |= NETWORK_IPV6_SEND_CERT_EKU_PROXIED_ROUTER;
        else if (strcmp(oid, "1.3.6.1.5.5.7.3.25") == 0)
            mask |= NETWORK_IPV6_SEND_CERT_EKU_OWNER;
        else if (strcmp(oid, "1.3.6.1.5.5.7.3.26") == 0)
            mask |= NETWORK_IPV6_SEND_CERT_EKU_PROXIED_OWNER;
    }
    EXTENDED_KEY_USAGE_free(usage);
    return mask;
}

static int
network_ipv6_send_cert_resources_extract(X509 *certificate,
    struct network_ipv6_send_cert_resource *resources,
    uint8_t *resource_count, int *inherits)
{
    X509_EXTENSION *extension;
    IPAddrBlocks *address_blocks = NULL;
    IPAddressFamily *ipv6_family = NULL;
    IPAddressOrRanges *ranges;
    int extension_index, i, result = 0;

    if (!certificate || !resources || !resource_count || !inherits)
        return 0;
    *resource_count = 0;
    *inherits = 0;
    extension_index = X509_get_ext_by_NID(certificate,
        NID_sbgp_ipAddrBlock, -1);
    if (extension_index < 0 ||
        X509_get_ext_by_NID(certificate, NID_sbgp_ipAddrBlock,
            extension_index) >= 0)
        return 0;
    extension = X509_get_ext(certificate, extension_index);
    if (!extension || X509_EXTENSION_get_critical(extension) == 0)
        return 0;
    address_blocks = X509V3_EXT_d2i(extension);
    if (!address_blocks ||
        X509v3_addr_is_canonical(address_blocks) != 1)
        goto done;

    for (i = 0; i < sk_IPAddressFamily_num(address_blocks); i++) {
        IPAddressFamily *family =
            sk_IPAddressFamily_value(address_blocks, i);
        if (family && X509v3_addr_get_afi(family) == IANA_AFI_IPV6) {
            if (ipv6_family)
                goto done;
            ipv6_family = family;
        }
    }
    if (!ipv6_family || !ipv6_family->ipAddressChoice)
        goto done;
    if (ipv6_family->ipAddressChoice->type == IPAddressChoice_inherit) {
        *inherits = 1;
        result = 1;
        goto done;
    }
    if (ipv6_family->ipAddressChoice->type !=
        IPAddressChoice_addressesOrRanges)
        goto done;
    ranges = ipv6_family->ipAddressChoice->u.addressesOrRanges;
    if (!ranges || sk_IPAddressOrRange_num(ranges) <= 0 ||
        (unsigned int)sk_IPAddressOrRange_num(ranges) >
            NETWORK_IPV6_SEND_CERT_RESOURCE_MAX)
        goto done;
    for (i = 0; i < sk_IPAddressOrRange_num(ranges); i++) {
        IPAddressOrRange *range = sk_IPAddressOrRange_value(ranges, i);
        struct network_ipv6_send_cert_resource *resource = &resources[i];
        if (!range ||
            X509v3_addr_get_range(range, IANA_AFI_IPV6,
                resource->minimum, resource->maximum, 16) != 16)
            goto done;
    }
    *resource_count = (uint8_t)sk_IPAddressOrRange_num(ranges);
    result = 1;

done:
    sk_IPAddressFamily_pop_free(address_blocks, IPAddressFamily_free);
    return result;
}

static int
network_ipv6_send_cert_resource_range_covers(
    const struct network_ipv6_send_cert_identity *identity,
    const unsigned char minimum[16], const unsigned char maximum[16])
{
    size_t i;

    if (!identity || !minimum || !maximum)
        return 0;
    for (i = 0; i < (size_t)identity->resource_count; i++) {
        const struct network_ipv6_send_cert_resource *resource =
            &identity->resources[i];
        if (memcmp(resource->minimum, minimum, 16) <= 0 &&
            memcmp(resource->maximum, maximum, 16) >= 0)
            return 1;
    }
    return 0;
}

static int
network_ipv6_send_cert_resource_address_covers(
    const struct network_ipv6_send_cert_identity *identity,
    const unsigned char address[16])
{
    return network_ipv6_send_cert_resource_range_covers(identity,
        address, address);
}

static int
network_ipv6_send_cert_resource_prefix_covers(
    const struct network_ipv6_send_cert_identity *identity,
    const struct net_ipv6_nd_prefix *prefix)
{
    unsigned char minimum[16], maximum[16];
    unsigned int whole_bytes, remaining_bits;
    size_t i;

    if (!identity || !prefix || (unsigned int)prefix->length > 128U)
        return 0;
    memcpy(minimum, prefix->address, 16);
    memcpy(maximum, prefix->address, 16);
    whole_bytes = (unsigned int)prefix->length / 8U;
    remaining_bits = (unsigned int)prefix->length % 8U;
    if (remaining_bits != 0U) {
        unsigned char mask = (unsigned char)(0xffU << (8U - remaining_bits));
        minimum[whole_bytes] &= mask;
        maximum[whole_bytes] = (unsigned char)(minimum[whole_bytes] |
            (unsigned char)~mask);
        whole_bytes++;
    }
    for (i = whole_bytes; i < 16U; i++) {
        minimum[i] = 0;
        maximum[i] = 0xffU;
    }
    return network_ipv6_send_cert_resource_range_covers(identity,
        minimum, maximum);
}

static const char *
network_ipv6_send_cert_resource_authorization(
    const struct network_ipv6_send_cert_identity *identity,
    const struct net_ipv6_nd_observation *nd)
{
    static const unsigned char unspecified[16] = { 0 };
    size_t i;

    if (!identity || !nd)
        return "resource_context_unavailable";
    if (identity->resources_inherit)
        return "resource_inheritance_unresolved";
    switch (nd->icmpv6_type) {
    case 134: /* Router Advertisement: authorize every advertised prefix. */
        if (nd->ra_prefix_overflow)
            return "resource_prefix_limit_exceeded";
        for (i = 0; i < (size_t)nd->ra_prefix_count; i++) {
            if (!network_ipv6_send_cert_resource_prefix_covers(identity,
                    &nd->ra_prefixes[i]))
                return "certificate_resource_prefix_mismatch";
        }
        return "certificate_resource_prefixes_match";
    case 133: /* Router Solicitation. */
        return network_ipv6_send_cert_resource_address_covers(identity,
            nd->source) ? "certificate_resource_address_match" :
            "certificate_resource_address_mismatch";
    case 135: /* DAD NS claims the target; ordinary NS uses its source. */
        return network_ipv6_send_cert_resource_address_covers(identity,
            memcmp(nd->source, unspecified, sizeof(unspecified)) == 0 ?
                nd->target : nd->source) ?
            "certificate_resource_address_match" :
            "certificate_resource_address_mismatch";
    case 136: /* Neighbor Advertisement claims its target address. */
        return network_ipv6_send_cert_resource_address_covers(identity,
            nd->target) ? "certificate_resource_address_match" :
            "certificate_resource_address_mismatch";
    case 137: /* Redirect: RFC 3971 section 7.2. */
        if (memcmp(nd->redirect_target, nd->redirect_destination, 16) == 0)
            return network_ipv6_send_cert_resource_address_covers(identity,
                nd->redirect_destination) ?
                "certificate_resource_redirect_onlink_match" :
                "certificate_resource_redirect_onlink_mismatch";
        /*
         * A Redirect to a better first-hop router must name a link-local
         * Target Address. The router certificate authorizes the sender;
         * the destination is not required to be in its address resources.
         */
        if (nd->redirect_target[0] != 0xfeU ||
            (nd->redirect_target[1] & 0xc0U) != 0x80U)
            return "resource_redirect_target_invalid";
        return "certificate_resource_redirect_router_target";
    default:
        return "resource_message_type_not_applicable";
    }
}

static int
network_ipv6_send_cert_identity_cache_store(X509 *leaf,
    X509_STORE_CTX *store_context, time_t revocation_expires_at)
{
    struct network_ipv6_send_cert_identity *slot = NULL;
    STACK_OF(X509) *validated_chain = NULL;
    X509 *resource_certificate = NULL;
    EVP_PKEY *public_key = NULL;
    unsigned char *der = NULL, *cursor;
    unsigned char digest[EVP_MAX_MD_SIZE];
    struct network_ipv6_send_cert_resource resources[
        NETWORK_IPV6_SEND_CERT_RESOURCE_MAX];
    uint8_t resource_count = 0;
    unsigned int digest_length = 0, eku_mask;
    int der_length, i, resources_inherit = 0, resources_resolved = 0;
    int result = 0;
    struct timespec now;
    ASN1_TIME *current_time = NULL;
    time_t expires_at = 0;

    if (!leaf || !store_context ||
        (eku_mask = network_ipv6_send_cert_eku_mask(leaf)) == 0 ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return 0;

    /*
     * RFC 6487 resource inheritance is resolved from the validated
     * certification path. OpenSSL has already checked resource nesting
     * during X509_verify_cert(); use the first explicit IPv6 resource set
     * walking from the leaf toward the trust anchor.
     */
    validated_chain = X509_STORE_CTX_get1_chain(store_context);
    if (!validated_chain)
        return 0;
    current_time = X509_gmtime_adj(NULL, 0);
    if (!current_time)
        goto done;
    expires_at = now.tv_sec + NETWORK_IPV6_SEND_CERT_IDENTITY_LIFETIME_SECONDS;
    if (revocation_expires_at < expires_at)
        expires_at = revocation_expires_at;
    for (i = 0; i < sk_X509_num(validated_chain); i++) {
        X509 *path_certificate = sk_X509_value(validated_chain, i);
        int days = 0, seconds = 0;
        if (ASN1_TIME_diff(&days, &seconds, current_time,
                X509_get0_notAfter(path_certificate)) != 1 ||
            days < 0 || (days == 0 && seconds <= 0))
            goto done;
        {
            time_t remaining = (time_t)days * 86400 + (time_t)seconds;
            time_t certificate_expiry = now.tv_sec + remaining;
            if (certificate_expiry < expires_at)
                expires_at = certificate_expiry;
        }
        if (!resources_resolved) {
            resource_certificate = path_certificate;
            if (!network_ipv6_send_cert_resources_extract(
                    resource_certificate, resources, &resource_count,
                    &resources_inherit))
                goto done;
            if (!resources_inherit)
                resources_resolved = 1;
        }
    }
    if (!resources_resolved)
        goto done;
    public_key = X509_get_pubkey(leaf);
    if (!public_key || EVP_PKEY_base_id(public_key) != EVP_PKEY_RSA)
        goto done;
    der_length = i2d_PUBKEY(public_key, NULL);
    if (der_length <= 0 || (size_t)der_length >
        (size_t)NET_IPV6_SEND_CERT_DER_MAX)
        goto done;
    der = OPENSSL_malloc((size_t)der_length);
    if (!der)
        goto done;
    cursor = der;
    if (i2d_PUBKEY(public_key, &cursor) != der_length ||
        EVP_Digest(der, (size_t)der_length, digest, &digest_length,
            EVP_sha1(), NULL) != 1 || digest_length < 16)
        goto done;

    /*
     * The certification path has already passed X509_verify_cert() before
     * this routine is called. Make its RSA key available to the packet
     * parser so RFC 6496 Proxy Signature options can be verified.
     */
    net_packet_ipv6_send_trusted_key_store(der, (size_t)der_length, digest);

    for (i = 0; i < NETWORK_IPV6_SEND_CERT_IDENTITY_CACHE_MAX; i++) {
        struct network_ipv6_send_cert_identity *entry =
            &network_ipv6_send_cert_identity_cache[i];
        if (entry->used && now.tv_sec >= entry->expires_at) {
            memset(entry, 0, sizeof(*entry));
        }
        if (!entry->used) {
            if (!slot)
                slot = entry;
        } else if (memcmp(entry->key_hash, digest, 16) == 0) {
            slot = entry;
            break;
        }
    }
    if (!slot)
        goto done;
    memset(slot, 0, sizeof(*slot));
    slot->used = 1;
    slot->resources_inherit = resources_inherit;
    slot->resource_count = resource_count;
    if (resource_count != 0)
        memcpy(slot->resources, resources,
            (size_t)resource_count * sizeof(resources[0]));
    memcpy(slot->key_hash, digest, 16);
    slot->eku_mask = eku_mask;
    slot->validated_at = now;
    slot->expires_at = expires_at;
    result = 1;

done:
    ASN1_TIME_free(current_time);
    sk_X509_pop_free(validated_chain, X509_free);
    OPENSSL_free(der);
    EVP_PKEY_free(public_key);
    return result;
}

static const char *
network_ipv6_send_cert_proxy_resource_authorization(
    const struct network_ipv6_send_cert_identity *identity,
    const struct net_ipv6_nd_observation *nd)
{
    size_t i;

    if (!identity || !nd)
        return "proxy_resource_context_unavailable";
    switch (nd->icmpv6_type) {
    case 134: /* RFC 6496: every advertised RA prefix must be delegated. */
        if (nd->ra_prefix_overflow)
            return "proxy_resource_prefix_limit_exceeded";
        for (i = 0; i < (size_t)nd->ra_prefix_count; i++) {
            if (!network_ipv6_send_cert_resource_prefix_covers(identity,
                    &nd->ra_prefixes[i]))
                return "proxy_certificate_resource_prefix_mismatch";
        }
        return "proxy_certificate_resource_prefixes_match";
    case 137: /* The Redirect Target Address must be in proxy resources. */
        return network_ipv6_send_cert_resource_address_covers(identity,
            nd->redirect_target) ?
            "proxy_certificate_resource_target_match" :
            "proxy_certificate_resource_target_mismatch";
    case 135: /* RFC 6496 authorizes the proxy NS source address. */
        return network_ipv6_send_cert_resource_address_covers(identity,
            nd->source) ?
            "proxy_certificate_resource_source_match" :
            "proxy_certificate_resource_source_mismatch";
    case 133:
    case 136: /* RFC 6496 requires the message source address to be covered. */
        return network_ipv6_send_cert_resource_address_covers(identity,
            nd->source) ?
            "proxy_certificate_resource_source_match" :
            "proxy_certificate_resource_source_mismatch";
    default:
        return "proxy_resource_message_type_not_applicable";
    }
}

static const char *
network_ipv6_send_cert_identity_observe(
    const struct net_ipv6_nd_observation *nd)
{
    struct timespec now;
    unsigned int required_eku = 0;
    size_t i;

    int proxy_message;

    if (!nd)
        return "not_applicable";
    proxy_message = (nd->send_proxy_flags &
        NET_IPV6_ND_SEND_PROXY_SIGNATURE) != 0;
    /*
     * RFC 3971 requires source == target for standard Neighbor
     * Advertisements. RFC 6496 proxy advertisements are exempt.
     */
    if (!proxy_message && nd->icmpv6_type == 136 &&        memcmp(nd->source, nd->target, 16) != 0)
        return "na_source_target_mismatch";
    if (proxy_message) {
        if ((nd->send_proxy_flags &
             NET_IPV6_ND_SEND_PROXY_VERIFIED) == 0)
            return "proxy_signature_unverified";
        switch (nd->icmpv6_type) {
        case 134:
        case 137:
            required_eku = NETWORK_IPV6_SEND_CERT_EKU_PROXIED_ROUTER;
            break;
        case 133:
        case 135:
        case 136:
            required_eku = NETWORK_IPV6_SEND_CERT_EKU_PROXIED_OWNER;
            break;
        default:
            return "proxy_message_type_not_applicable";
        }
    } else {
        if ((nd->send_option_flags & NET_IPV6_ND_SEND_RSA_SIGNATURE) == 0)
            return "not_applicable";
        if ((nd->send_option_flags &
             NET_IPV6_ND_SEND_SIGNATURE_INVALID) != 0)
            return "invalid_signature";
        if ((nd->send_option_flags &
             NET_IPV6_ND_SEND_SIGNATURE_VERIFIED) == 0)
            return "unverified_signature";

        /*
         * Do not require CGA here. RFC 3971 permits the trust-anchor
         * authorization method independently of CGA verification. The
         * certificate identity cache below supplies the alternative proof:
         * a validated path, matching RSA Key Hash, SEND EKU and RFC 3779
         * address resources. CGA-based authorization remains available
         * separately through network_ipv6_send_identity_trust().
         */

        /* Standard (non-proxied) SEND message-to-EKU mapping, RFC 6494. */
        switch (nd->icmpv6_type) {
        case 134:
        case 137:
            required_eku = NETWORK_IPV6_SEND_CERT_EKU_ROUTER;
            break;
        case 133:
        case 135:
        case 136:
            required_eku = NETWORK_IPV6_SEND_CERT_EKU_OWNER;
            break;
        default:
            return "message_type_not_applicable";
        }
    }
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return "clock_unavailable";

    for (i = 0; i < NETWORK_IPV6_SEND_CERT_IDENTITY_CACHE_MAX; i++) {
        struct network_ipv6_send_cert_identity *entry =
            &network_ipv6_send_cert_identity_cache[i];
        if (!entry->used)
            continue;
        if (now.tv_sec >= entry->expires_at) {
            memset(entry, 0, sizeof(*entry));
            continue;
        }
        if (memcmp(entry->key_hash, nd->send_key_hash, 16) == 0) {
            const char *resource_state;
            if ((entry->eku_mask & required_eku) == 0)
                return "certificate_eku_mismatch";
            resource_state = proxy_message ?
                network_ipv6_send_cert_proxy_resource_authorization(entry, nd) :
                network_ipv6_send_cert_resource_authorization(entry, nd);
            if ((!proxy_message &&
                 (strcmp(resource_state,
                     "certificate_resource_address_match") == 0 ||
                  strcmp(resource_state,
                     "certificate_resource_prefixes_match") == 0 ||
                  strcmp(resource_state,
                     "certificate_resource_redirect_onlink_match") == 0 ||
                  strcmp(resource_state,
                     "certificate_resource_redirect_router_target") == 0)) ||
                (proxy_message &&
                 (strcmp(resource_state,
                     "proxy_certificate_resource_prefixes_match") == 0 ||
                  strcmp(resource_state,
                     "proxy_certificate_resource_target_match") == 0 ||
                  strcmp(resource_state,
                     "proxy_certificate_resource_source_match") == 0)))
                return proxy_message ?
                    "trusted_proxy_certificate_key_eku_and_resources_match" :
                    "trusted_certificate_key_eku_and_resources_match";
            return resource_state;
        }
    }
    return "trusted_certificate_not_found";
}

static int
network_ipv6_send_cert_link_verify(const unsigned char *child_der,
    size_t child_length, const unsigned char *issuer_der,
    size_t issuer_length)
{
    const unsigned char *cursor;
    X509 *child = NULL, *issuer = NULL;
    EVP_PKEY *issuer_key = NULL;
    int result = 0;

    if (!child_der || !issuer_der || child_length == 0 ||
        issuer_length == 0 || child_length > LONG_MAX ||
        issuer_length > LONG_MAX)
        return 0;
    cursor = child_der;
    child = d2i_X509(NULL, &cursor, (long)child_length);
    if (!child || cursor != child_der + child_length)
        goto done;
    cursor = issuer_der;
    issuer = d2i_X509(NULL, &cursor, (long)issuer_length);
    if (!issuer || cursor != issuer_der + issuer_length ||
        X509_NAME_cmp(X509_get_issuer_name(child),
            X509_get_subject_name(issuer)) != 0 ||
        X509_check_ca(issuer) <= 0)
        goto done;
    issuer_key = X509_get_pubkey(issuer);
    if (!issuer_key)
        goto done;
    result = X509_verify(child, issuer_key) == 1;

done:
    EVP_PKEY_free(issuer_key);
    X509_free(issuer);
    X509_free(child);
    return result;
}

/*
 * RFC 3971 Trust Anchor FQDN values use DNS wire format. Match the exact
 * ASCII FQDN against a dNSName entry in the trust-anchor certificate SAN.
 * Wildcards are deliberately not expanded: the advertised name must equal
 * an FQDN in subjectAltName.
 */
static int
network_ipv6_send_cert_anchor_fqdn_matches(X509 *certificate,
    const unsigned char *wire_name, size_t wire_length)
{
    GENERAL_NAMES *names = NULL;
    char fqdn[256];
    size_t input = 0, output = 0;
    int i, matched = 0;

    if (!certificate || !wire_name || wire_length < 2 ||
        wire_length > 255)
        return 0;
    while (input < wire_length) {
        size_t label_length = wire_name[input++];
        if (label_length == 0) {
            if (input != wire_length || output == 0)
                return 0;
            break;
        }
        if (label_length > 63 || label_length > wire_length - input ||
            output + label_length + (output != 0 ? 1U : 0U) >=
                sizeof(fqdn))
            return 0;
        if (output != 0)
            fqdn[output++] = '.';
        memcpy(fqdn + output, wire_name + input, label_length);
        output += label_length;
        input += label_length;
    }
    if (input != wire_length || output == 0)
        return 0;
    fqdn[output] = '\0';

    names = X509_get_ext_d2i(certificate, NID_subject_alt_name, NULL, NULL);
    if (!names)
        return 0;
    for (i = 0; i < sk_GENERAL_NAME_num(names); i++) {
        GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
        const unsigned char *dns_data;
        int dns_length;

        if (!name || name->type != GEN_DNS || !name->d.dNSName)
            continue;
        dns_length = ASN1_STRING_length(name->d.dNSName);
        dns_data = ASN1_STRING_get0_data(name->d.dNSName);
        if (dns_length <= 0 || !dns_data ||
            memchr(dns_data, '\0', (size_t)dns_length) != NULL ||
            (size_t)dns_length != output)
            continue;
        if (strncasecmp((const char *)dns_data, fqdn, output) == 0) {
            matched = 1;
            break;
        }
    }
    GENERAL_NAMES_free(names);
    return matched;
}

/*
 * Verify the complete CPA path against only the explicitly configured PEM
 * trust store. The Trust Anchor option, when present, must name a subject in
 * that store; a network-supplied certificate is never promoted to a root.
 */
static int
network_ipv6_send_cert_sia_valid(X509 *certificate, int is_ca)
{
    AUTHORITY_INFO_ACCESS *access = NULL;
    ACCESS_DESCRIPTION *description;
    GENERAL_NAME *location;
    ASN1_OBJECT *ca_repository = NULL, *rpki_manifest = NULL;
    ASN1_OBJECT *signed_object = NULL;
    X509_EXTENSION *extension;
    int extension_index, i, repo_seen = 0, manifest_seen = 0;
    int repo_rsync = 0, manifest_rsync = 0, signed_seen = 0;
    int signed_rsync = 0, valid = 0;

    if (!certificate)
        return 0;
    extension_index = X509_get_ext_by_NID(certificate,
        NID_sinfo_access, -1);
    if (extension_index < 0 ||
        X509_get_ext_by_NID(certificate, NID_sinfo_access,
            extension_index) >= 0)
        return 0;
    extension = X509_get_ext(certificate, extension_index);
    if (!extension || X509_EXTENSION_get_critical(extension) != 0)
        return 0;

    ca_repository = OBJ_txt2obj("1.3.6.1.5.5.7.48.5", 1);
    rpki_manifest = OBJ_txt2obj("1.3.6.1.5.5.7.48.10", 1);
    signed_object = OBJ_txt2obj("1.3.6.1.5.5.7.48.11", 1);
    access = X509_get_ext_d2i(certificate, NID_sinfo_access, NULL, NULL);
    if (!ca_repository || !rpki_manifest || !signed_object ||
        !access || sk_ACCESS_DESCRIPTION_num(access) == 0)
        goto done;

    for (i = 0; i < sk_ACCESS_DESCRIPTION_num(access); i++) {
        const unsigned char *uri_data;
        int uri_length, method;

        description = sk_ACCESS_DESCRIPTION_value(access, i);
        if (!description || !description->method ||
            !description->location ||
            description->location->type != GEN_URI)
            goto done;
        method = OBJ_cmp(description->method, ca_repository) == 0 ? 1 :
            OBJ_cmp(description->method, rpki_manifest) == 0 ? 2 :
            OBJ_cmp(description->method, signed_object) == 0 ? 3 : 0;
        if ((is_ca && method != 1 && method != 2) ||
            (!is_ca && method != 3))
            goto done;

        location = description->location;
        if (!location->d.uniformResourceIdentifier)
            goto done;
        uri_data = ASN1_STRING_get0_data(
            location->d.uniformResourceIdentifier);
        uri_length = ASN1_STRING_length(
            location->d.uniformResourceIdentifier);
        if (!uri_data || uri_length <= 0 ||
            memchr(uri_data, '\0', (size_t)uri_length) != NULL)
            goto done;

        if (method == 1)
            repo_seen = 1;
        else if (method == 2)
            manifest_seen = 1;
        else
            signed_seen = 1;

        if (uri_length > 8 && memcmp(uri_data, "rsync://", 8) == 0) {
            if (method == 1)
                repo_rsync = 1;
            else if (method == 2)
                manifest_rsync = 1;
            else
                signed_rsync = 1;
        }
    }

    valid = is_ca ?
        (repo_seen && manifest_seen && repo_rsync && manifest_rsync) :
        (signed_seen && signed_rsync);

done:
    AUTHORITY_INFO_ACCESS_free(access);
    ASN1_OBJECT_free(ca_repository);
    ASN1_OBJECT_free(rpki_manifest);
    ASN1_OBJECT_free(signed_object);
    return valid;
}

static int
network_ipv6_send_cert_policy_valid(X509 *certificate)
{
    CERTIFICATEPOLICIES *policies = NULL;
    POLICYINFO *policy;
    POLICYQUALINFO *qualifier;
    ASN1_OBJECT *expected_policy = NULL;
    X509_EXTENSION *extension;
    int extension_index, valid = 0;

    if (!certificate)
        return 0;
    extension_index = X509_get_ext_by_NID(certificate,
        NID_certificate_policies, -1);
    if (extension_index < 0 ||
        X509_get_ext_by_NID(certificate, NID_certificate_policies,
            extension_index) >= 0)
        return 0;
    extension = X509_get_ext(certificate, extension_index);
    if (!extension || X509_EXTENSION_get_critical(extension) == 0)
        return 0;

    expected_policy = OBJ_txt2obj("1.3.6.1.5.5.7.14.2", 1);
    policies = X509_get_ext_d2i(certificate,
        NID_certificate_policies, NULL, NULL);
    if (!expected_policy || !policies ||
        sk_POLICYINFO_num(policies) != 1)
        goto done;

    policy = sk_POLICYINFO_value(policies, 0);
    if (!policy || !policy->policyid ||
        OBJ_cmp(policy->policyid, expected_policy) != 0)
        goto done;
    if (policy->qualifiers) {
        if (sk_POLICYQUALINFO_num(policy->qualifiers) != 1)
            goto done;
        qualifier = sk_POLICYQUALINFO_value(policy->qualifiers, 0);
        if (!qualifier || !qualifier->pqualid ||
            OBJ_obj2nid(qualifier->pqualid) != NID_id_qt_cps ||
            !qualifier->d.cpsuri ||
            ASN1_STRING_length(qualifier->d.cpsuri) <= 0)
            goto done;
    }
    valid = 1;

done:
    CERTIFICATEPOLICIES_free(policies);
    ASN1_OBJECT_free(expected_policy);
    return valid;
}

static int
network_ipv6_send_cert_key_identifiers_valid(X509 *certificate,
    int allow_self_issued_without_aki)
{
    ASN1_OCTET_STRING *subject_key_id = NULL;
    AUTHORITY_KEYID *authority_key_id = NULL;
    X509_EXTENSION *extension;
    int index, valid = 0, self_issued;

    if (!certificate)
        return 0;
    index = X509_get_ext_by_NID(certificate, NID_subject_key_identifier, -1);
    if (index < 0 ||
        X509_get_ext_by_NID(certificate, NID_subject_key_identifier,
            index) >= 0)
        return 0;
    extension = X509_get_ext(certificate, index);
    if (!extension || X509_EXTENSION_get_critical(extension) != 0)
        return 0;
    subject_key_id = X509_get_ext_d2i(certificate,
        NID_subject_key_identifier, NULL, NULL);
    if (!subject_key_id || ASN1_STRING_length(subject_key_id) != 20)
        goto done;

    index = X509_get_ext_by_NID(certificate,
        NID_authority_key_identifier, -1);
    self_issued = X509_NAME_cmp(X509_get_subject_name(certificate),
        X509_get_issuer_name(certificate)) == 0;
    if (index < 0) {
        valid = allow_self_issued_without_aki && self_issued;
        goto done;
    }
    if (X509_get_ext_by_NID(certificate, NID_authority_key_identifier,
            index) >= 0)
        goto done;
    extension = X509_get_ext(certificate, index);
    if (!extension || X509_EXTENSION_get_critical(extension) != 0)
        goto done;
    authority_key_id = X509_get_ext_d2i(certificate,
        NID_authority_key_identifier, NULL, NULL);
    if (!authority_key_id || !authority_key_id->keyid ||
        ASN1_STRING_length(authority_key_id->keyid) != 20 ||
        authority_key_id->issuer != NULL ||
        authority_key_id->serial != NULL ||
        (self_issued &&
         ASN1_STRING_cmp(authority_key_id->keyid, subject_key_id) != 0))
        goto done;
    valid = 1;

done:
    ASN1_OCTET_STRING_free(subject_key_id);
    AUTHORITY_KEYID_free(authority_key_id);
    return valid;
}

static int
network_ipv6_send_cert_basic_constraints_valid(X509 *certificate, int is_ca)
{
    BASIC_CONSTRAINTS *constraints = NULL;
    X509_EXTENSION *extension;
    int extension_index, valid = 0;

    if (!certificate)
        return 0;
    extension_index = X509_get_ext_by_NID(certificate,
        NID_basic_constraints, -1);
    if (extension_index >= 0 &&
        X509_get_ext_by_NID(certificate, NID_basic_constraints,
            extension_index) >= 0)
        return 0;

    if (!is_ca)
        return extension_index < 0;

    if (extension_index < 0)
        return 0;
    extension = X509_get_ext(certificate, extension_index);
    if (!extension || X509_EXTENSION_get_critical(extension) == 0)
        return 0;
    constraints = X509_get_ext_d2i(certificate,
        NID_basic_constraints, NULL, NULL);
    if (constraints && constraints->ca != 0 &&
        constraints->pathlen == NULL)
        valid = 1;
    BASIC_CONSTRAINTS_free(constraints);
    return valid;
}

static int
network_ipv6_send_cert_ca_eku_absent(X509 *certificate)
{
    return certificate &&
        X509_get_ext_by_NID(certificate, NID_ext_key_usage, -1) < 0;
}

static int
network_ipv6_send_rpki_rsa_key_valid(EVP_PKEY *public_key)
{
    BIGNUM *exponent = NULL;
    int valid = 0;

    if (!public_key || EVP_PKEY_base_id(public_key) != EVP_PKEY_RSA ||
        EVP_PKEY_bits(public_key) != 2048 ||
        EVP_PKEY_get_bn_param(public_key, OSSL_PKEY_PARAM_RSA_E,
            &exponent) != 1)
        return 0;
    valid = BN_is_word(exponent, RSA_F4);
    BN_free(exponent);
    return valid;
}

static int
network_ipv6_send_rpki_certificate_algorithm_valid(X509 *certificate)
{
    EVP_PKEY *public_key;
    int valid;

    if (!certificate ||
        X509_get_signature_nid(certificate) != NID_sha256WithRSAEncryption)
        return 0;
    public_key = X509_get_pubkey(certificate);
    if (!public_key)
        return 0;
    valid = network_ipv6_send_rpki_rsa_key_valid(public_key);
    EVP_PKEY_free(public_key);
    return valid;
}

static int
network_ipv6_send_cert_key_usage_valid(X509 *certificate, int is_ca)
{
    ASN1_BIT_STRING *usage = NULL;
    X509_EXTENSION *extension;
    int extension_index, bit, usage_length, valid = 0;
    unsigned int required = is_ca ?
        ((1U << 5) | (1U << 6)) : (1U << 0);

    if (!certificate)
        return 0;
    extension_index = X509_get_ext_by_NID(certificate,
        NID_key_usage, -1);
    if (extension_index < 0 ||
        X509_get_ext_by_NID(certificate, NID_key_usage,
            extension_index) >= 0)
        return 0;
    extension = X509_get_ext(certificate, extension_index);
    if (!extension || X509_EXTENSION_get_critical(extension) == 0)
        return 0;
    usage = X509_get_ext_d2i(certificate, NID_key_usage, NULL, NULL);
    if (!usage)
        goto done;
    usage_length = ASN1_STRING_length(usage);
    if (usage_length < 0 || usage_length > 2)
        goto done;
    for (bit = 9; bit < usage_length * 8; bit++) {
        if (ASN1_BIT_STRING_get_bit(usage, bit) != 0)
            goto done;
    }

    for (bit = 0; bit <= 8; bit++) {
        int set = ASN1_BIT_STRING_get_bit(usage, bit);
        if (set < 0)
            goto done;
        if (set != ((required & (1U << bit)) != 0))
            goto done;
    }
    valid = 1;

done:
    ASN1_BIT_STRING_free(usage);
    return valid;
}

static int
network_ipv6_send_cert_crl_distribution_points_valid(X509 *certificate)
{
    CRL_DIST_POINTS *points = NULL;
    DIST_POINT *point;
    GENERAL_NAME *general_name;
    ASN1_IA5STRING *uri;
    const unsigned char *uri_data;
    int uri_length;
    X509_EXTENSION *extension;
    int extension_index, i, rsync_found = 0, valid = 0;

    if (!certificate)
        return 0;
    extension_index = X509_get_ext_by_NID(certificate,
        NID_crl_distribution_points, -1);
    if (extension_index < 0 ||
        X509_get_ext_by_NID(certificate, NID_crl_distribution_points,
            extension_index) >= 0)
        return 0;
    extension = X509_get_ext(certificate, extension_index);
    if (!extension || X509_EXTENSION_get_critical(extension) != 0)
        return 0;

    points = X509_get_ext_d2i(certificate,
        NID_crl_distribution_points, NULL, NULL);
    if (!points || sk_DIST_POINT_num(points) != 1)
        goto done;

    point = sk_DIST_POINT_value(points, 0);
    if (!point || !point->distpoint || point->distpoint->type != 0 ||
        point->CRLissuer != NULL || point->reasons != NULL ||
        !point->distpoint->name.fullname)
        goto done;

    for (i = 0; i < sk_GENERAL_NAME_num(point->distpoint->name.fullname);
         i++) {
        general_name = sk_GENERAL_NAME_value(
            point->distpoint->name.fullname, i);
        if (!general_name || general_name->type != GEN_URI)
            goto done;
        uri = general_name->d.uniformResourceIdentifier;
        if (!uri)
            goto done;
        uri_data = ASN1_STRING_get0_data(uri);
        uri_length = ASN1_STRING_length(uri);
        if (!uri_data || uri_length <= 0 ||
            memchr(uri_data, '\0', (size_t)uri_length) != NULL)
            goto done;
        if (uri_length > 8 && memcmp(uri_data, "rsync://", 8) == 0)
            rsync_found = 1;
    }
    valid = rsync_found;

done:
    CRL_DIST_POINTS_free(points);
    return valid;
}

static int
network_ipv6_send_crl_profile_valid(X509_CRL *crl)
{
    STACK_OF(X509_REVOKED) *revoked;
    AUTHORITY_KEYID *authority_key_id = NULL;
    ASN1_INTEGER *crl_number = NULL, *zero = NULL;
    int aki_index, number_index, i, valid = 0;

    if (!crl || X509_CRL_get_version(crl) != 1 ||
        X509_CRL_get_signature_nid(crl) != NID_sha256WithRSAEncryption)
        return 0; /* RPKI requires v2 CRLs signed with RSA/SHA-256. */

    aki_index = X509_CRL_get_ext_by_NID(crl,
        NID_authority_key_identifier, -1);
    number_index = X509_CRL_get_ext_by_NID(crl,
        NID_crl_number, -1);
    if (aki_index < 0 || number_index < 0 ||
        X509_CRL_get_ext_by_NID(crl, NID_authority_key_identifier,
            aki_index) >= 0 ||
        X509_CRL_get_ext_by_NID(crl, NID_crl_number,
            number_index) >= 0 ||
        X509_CRL_get_ext_count(crl) != 2)
        return 0;
    /*
     * RFC 6487 permits only non-critical AKI and CRL Number extensions.
     * RPKI uses a 160-bit SHA-1 key identifier and no issuer/serial AKI
     * alternatives; the CRL number is a non-negative integer.
     */
    if (X509_EXTENSION_get_critical(
            X509_CRL_get_ext(crl, aki_index)) != 0 ||
        X509_EXTENSION_get_critical(
            X509_CRL_get_ext(crl, number_index)) != 0)
        goto done;
    authority_key_id = X509_CRL_get_ext_d2i(crl,
        NID_authority_key_identifier, NULL, NULL);
    crl_number = X509_CRL_get_ext_d2i(crl, NID_crl_number, NULL, NULL);
    zero = ASN1_INTEGER_new();
    if (!authority_key_id || !authority_key_id->keyid ||
        ASN1_STRING_length(authority_key_id->keyid) != 20 ||
        authority_key_id->issuer != NULL ||
        authority_key_id->serial != NULL ||
        !crl_number || !zero || ASN1_INTEGER_set(zero, 0) != 1 ||
        ASN1_INTEGER_cmp(crl_number, zero) < 0)
        goto done;

    revoked = X509_CRL_get_REVOKED(crl);
    for (i = 0; revoked && i < sk_X509_REVOKED_num(revoked); i++) {
        X509_REVOKED *entry = sk_X509_REVOKED_value(revoked, i);
        if (!entry || X509_REVOKED_get_ext_count(entry) != 0)
            goto done;
    }
    valid = 1;

done:
    AUTHORITY_KEYID_free(authority_key_id);
    ASN1_INTEGER_free(crl_number);
    ASN1_INTEGER_free(zero);
    return valid;
}

static const char *
network_ipv6_send_cert_trust_validate(
    const struct network_ipv6_send_cert_session *session)
{
    X509_STORE *store = NULL;
    X509_STORE_CTX *store_context = NULL;
    STACK_OF(X509) *untrusted = NULL;
    X509_NAME *advertised_names[NET_IPV6_SEND_TRUST_ANCHOR_MAX] = { NULL };
    X509 *leaf = NULL, *certificate = NULL;
    const unsigned char *cursor;
    FILE *file = NULL;
    struct stat st;
    int fd = -1, certificate_count = 0, store_certificate_count = 0;
    int anchor_match = 0;
    int result = 0;
    size_t i, j;
    struct timespec monotonic_now;
    ASN1_TIME *current_time = NULL;
    time_t crl_expires_at = 0;
    const char *state = "certificate_path_invalid";

    if (!cfg.ipv6_send_trust_store[0])
        return "trust_store_not_configured";
    if (clock_gettime(CLOCK_MONOTONIC, &monotonic_now) != 0)
        return "clock_unavailable";
    current_time = X509_gmtime_adj(NULL, 0);
    if (!current_time)
        return "clock_unavailable";
    if (session->trust_anchor_overflow ||
        session->trust_anchor_count > NET_IPV6_SEND_TRUST_ANCHOR_MAX)
        return "trust_anchor_candidate_limit";
    for (j = 0; j < session->trust_anchor_count; j++) {
        if (session->trust_anchor_name_length[j] == 0) {
            state = "trust_anchor_name_invalid";
            goto done;
        }
        if (session->trust_anchor_name_type[j] == 1) {
            cursor = session->trust_anchor_name[j];
            advertised_names[j] = d2i_X509_NAME(NULL, &cursor,
                (long)session->trust_anchor_name_length[j]);
            if (!advertised_names[j] ||
                cursor != session->trust_anchor_name[j] +
                    session->trust_anchor_name_length[j]) {
                state = "trust_anchor_name_invalid";
                goto done;
            }
        } else if (session->trust_anchor_name_type[j] != 2) {
            state = "trust_anchor_name_invalid";
            goto done;
        }
    }

    fd = path_open_file(cfg.ipv6_send_trust_store, O_RDONLY, 0);
    if (fd < 0) {
        state = "trust_store_unavailable";
        goto done;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (st.st_uid != 0 && st.st_uid != geteuid()) ||
        (st.st_mode & 0022) != 0 || st.st_size <= 0 ||
        st.st_size > 1024 * 1024) {
        state = "trust_store_permissions_or_size_invalid";
        goto done;
    }
    file = fdopen(fd, "r");
    if (!file) {
        state = "trust_store_unavailable";
        goto done;
    }
    fd = -1;

    store = X509_STORE_new();
    untrusted = sk_X509_new_null();
    if (!store || !untrusted) {
        state = "trust_store_memory_error";
        goto done;
    }
    /*
     * SEND adopts the RFC 6487 revocation procedure. CRLs are provisioned
     * locally in the same PEM bundle as the CA certificates; never accept
     * a certificate path when the required CRL set is unavailable.
     */
    if (X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN |
            X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL) != 1) {
        state = "trust_store_configuration_error";
        goto done;
    }

    ERR_clear_error();
    while ((certificate = PEM_read_X509(file, NULL, NULL, NULL)) != NULL) {
        if (X509_check_ca(certificate) <= 0 ||
            !network_ipv6_send_rpki_certificate_algorithm_valid(certificate) ||
            !network_ipv6_send_cert_basic_constraints_valid(certificate, 1) ||
            !network_ipv6_send_cert_key_identifiers_valid(certificate, 1) ||
            !network_ipv6_send_cert_policy_valid(certificate) ||
            !network_ipv6_send_cert_sia_valid(certificate, 1) ||
            !network_ipv6_send_cert_ca_eku_absent(certificate)) {
            state = "trust_anchor_basic_constraints_or_eku_invalid";
            goto done;
        }
        if (!network_ipv6_send_cert_key_usage_valid(certificate, 1)) {
            state = "trust_anchor_key_usage_invalid";
            goto done;
        }
        if (!network_ipv6_send_cert_ipv6_resources_valid(certificate)) {
            state = "trust_anchor_ipv6_resources_missing_or_invalid";
            goto done;
        }
        {
            int matches_anchor = 0;
            for (j = 0; j < session->trust_anchor_count; j++) {
                if ((advertised_names[j] &&
                     X509_NAME_cmp(advertised_names[j],
                        X509_get_subject_name(certificate)) == 0) ||
                    (session->trust_anchor_name_type[j] == 2 &&
                     network_ipv6_send_cert_anchor_fqdn_matches(certificate,
                        session->trust_anchor_name[j],
                        session->trust_anchor_name_length[j]))) {
                    matches_anchor = 1;
                    break;
                }
            }

            if (matches_anchor)
                anchor_match = 1;

            /*
             * If CPA advertises Trust Anchor candidates, build the
             * verification store only from local CAs matching at least
             * one candidate. A different CA in the PEM file must not
             * become an unintended path terminus.
             */
            if (session->trust_anchor_count == 0 || matches_anchor) {
                if (X509_STORE_add_cert(store, certificate) != 1) {
                    state = "trust_store_certificate_invalid_or_duplicate";
                    goto done;
                }
                store_certificate_count++;
            }
        }
        certificate_count++;
        X509_free(certificate);
        certificate = NULL;
    }
    ERR_clear_error();
    if (ferror(file) || certificate_count == 0) {
        state = "trust_store_empty_or_unreadable";
        goto done;
    }

    /*
     * PEM_read_X509 searches past unrelated PEM objects. Rewind and load
     * the CRLs from the same protected bundle after loading its CA certs.
     */
    if (fseek(file, 0, SEEK_SET) != 0) {
        state = "trust_store_rewind_failed";
        goto done;
    }
    ERR_clear_error();
    {
        X509_CRL *crl = NULL;
        int crl_count = 0;
        while ((crl = PEM_read_X509_CRL(file, NULL, NULL, NULL)) != NULL) {
            int days = 0, seconds = 0;
            time_t this_crl_expiry;
            if (!network_ipv6_send_crl_profile_valid(crl)) {
                X509_CRL_free(crl);
                state = "trust_store_crl_profile_invalid";
                goto done;
            }
            if (ASN1_TIME_diff(&days, &seconds, current_time,
                    X509_CRL_get0_nextUpdate(crl)) != 1 ||
                days < 0 || (days == 0 && seconds <= 0)) {
                X509_CRL_free(crl);
                state = "trust_store_crl_expired_or_missing_next_update";
                goto done;
            }
            this_crl_expiry = monotonic_now.tv_sec +
                (time_t)days * 86400 + (time_t)seconds;
            if (crl_expires_at == 0 || this_crl_expiry < crl_expires_at)
                crl_expires_at = this_crl_expiry;
            if (X509_STORE_add_crl(store, crl) != 1) {
                X509_CRL_free(crl);
                state = "trust_store_crl_invalid_or_duplicate";
                goto done;
            }
            crl_count++;
            X509_CRL_free(crl);
        }
        ERR_clear_error();
        if (ferror(file) || crl_count == 0) {
            state = "trust_store_crl_missing_or_unreadable";
            goto done;
        }
    }
    if (session->trust_anchor_count != 0 && !anchor_match) {
        state = "advertised_anchor_not_in_store";
        goto done;
    }
    if (store_certificate_count == 0) {
        state = "trust_store_empty_or_unreadable";
        goto done;
    }

    for (i = 1; i < session->all_components; i++) {
        const unsigned char *der = session->components[i].der;
        size_t der_length = session->components[i].der_length;
        cursor = der;
        certificate = d2i_X509(NULL, &cursor, (long)der_length);
        if (!certificate || cursor != der + der_length) {
            state = "intermediate_certificate_invalid";
            goto done;
        }
        if (X509_check_ca(certificate) <= 0 ||
            !network_ipv6_send_rpki_certificate_algorithm_valid(certificate) ||
            !network_ipv6_send_cert_basic_constraints_valid(certificate, 1) ||
            !network_ipv6_send_cert_key_identifiers_valid(certificate, 0) ||
            !network_ipv6_send_cert_policy_valid(certificate) ||
            !network_ipv6_send_cert_sia_valid(certificate, 1) ||
            !network_ipv6_send_cert_ca_eku_absent(certificate) ||
            !network_ipv6_send_cert_key_usage_valid(certificate, 1)) {
            state = "intermediate_key_usage_or_ca_profile_invalid";
            goto done;
        }
        if (!network_ipv6_send_cert_crl_distribution_points_valid(
                certificate)) {
            state = "intermediate_crl_distribution_points_invalid";
            goto done;
        }
        if (!network_ipv6_send_cert_ipv6_resources_valid(certificate)) {
            state = "intermediate_ipv6_resources_missing_or_invalid";
            goto done;
        }
        if (!sk_X509_push(untrusted, certificate)) {
            state = "intermediate_certificate_invalid";
            goto done;
        }
        certificate = NULL; /* owned by untrusted */
    }

    cursor = session->components[0].der;
    leaf = d2i_X509(NULL, &cursor,
        (long)session->components[0].der_length);
    if (!leaf || cursor != session->components[0].der +
            session->components[0].der_length) {
        state = "leaf_certificate_invalid";
        goto done;
    }
    if (X509_check_ca(leaf) > 0 ||
        !network_ipv6_send_rpki_certificate_algorithm_valid(leaf) ||
        !network_ipv6_send_cert_basic_constraints_valid(leaf, 0) ||
        !network_ipv6_send_cert_key_identifiers_valid(leaf, 0) ||
        !network_ipv6_send_cert_policy_valid(leaf) ||
        !network_ipv6_send_cert_sia_valid(leaf, 0) ||
        !network_ipv6_send_cert_key_usage_valid(leaf, 0)) {
        state = "leaf_key_usage_or_ee_profile_invalid";
        goto done;
    }
    if (!network_ipv6_send_cert_crl_distribution_points_valid(leaf)) {
        state = "leaf_crl_distribution_points_invalid";
        goto done;
    }
    if (!network_ipv6_send_cert_ipv6_resources_valid(leaf)) {
        state = "leaf_ipv6_resources_missing_or_invalid";
        goto done;
    }
    if (network_ipv6_send_cert_eku_mask(leaf) == 0) {
        state = "send_eku_missing_or_invalid";
        goto done;
    }
    store_context = X509_STORE_CTX_new();
    if (!store_context ||
        X509_STORE_CTX_init(store_context, store, leaf, untrusted) != 1) {
        state = "certificate_path_context_error";
        goto done;
    }
    X509_STORE_CTX_set_purpose(store_context, X509_PURPOSE_ANY);
    result = X509_verify_cert(store_context);
    if (result == 1) {
        state = network_ipv6_send_cert_identity_cache_store(leaf,
            store_context, crl_expires_at) ? "trusted_certificate_path" :
            "trusted_certificate_identity_cache_unavailable";
    } else {
        state = "certificate_path_verification_failed";
    }

done:
    X509_free(certificate);
    X509_free(leaf);
    for (j = 0; j < NET_IPV6_SEND_TRUST_ANCHOR_MAX; j++)
        X509_NAME_free(advertised_names[j]);
    ASN1_TIME_free(current_time);
    X509_STORE_CTX_free(store_context);
    sk_X509_pop_free(untrusted, X509_free);
    X509_STORE_free(store);
    if (file)
        fclose(file);
    if (fd >= 0)
        close(fd);
    return state;
}

/*
 * CPA components are sent from the trust-anchor end toward the sender.
 * Component N-1 is therefore the first certificate; component N-2 is
 * verified by N-1, and so on. This cache verifies links between certificates
 * actually received. Once all components are present, the complete path is
 * checked against the configured local trust store.
 */
static const char *
network_ipv6_send_cert_chain_observe(const char *interface_name,
    const struct net_ipv6_nd_observation *nd)
{
    struct network_ipv6_send_cert_session *session = NULL, *free_slot = NULL;
    struct timespec now;
    uint16_t component, total;
    size_t i;
    int link_verified = 0;

    if (!interface_name || !nd || nd->icmpv6_type != 149 ||
        (nd->send_option_flags & NET_IPV6_ND_SEND_CERTIFICATE) == 0)
        return "no_certificate";
    if (nd->send_cert_der_oversize)
        return "certificate_exceeds_cache_limit";
    if (nd->send_cert_der_length == 0)
        return "certificate_unavailable";
    total = nd->send_cert_all_components;
    component = nd->send_cert_component;
    if (total == 0 || component >= total)
        return "invalid_component";
    if (total > NETWORK_IPV6_SEND_CERT_COMPONENT_MAX)
        return "component_limit";
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return "clock_unavailable";

    for (i = 0; i < NETWORK_IPV6_SEND_CERT_SESSION_MAX; i++) {
        struct network_ipv6_send_cert_session *candidate =
            &network_ipv6_send_cert_sessions[i];
        if (!candidate->used) {
            if (!free_slot)
                free_slot = candidate;
            continue;
        }
        if (now.tv_sec - candidate->created_at.tv_sec >
            NETWORK_IPV6_SEND_CERT_LIFETIME_SECONDS) {
            memset(candidate, 0, sizeof(*candidate));
            if (!free_slot)
                free_slot = candidate;
            continue;
        }
        if (strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, nd->source, 16) == 0 &&
            memcmp(candidate->destination, nd->destination, 16) == 0 &&
            candidate->identifier == nd->send_cert_identifier &&
            candidate->all_components == total) {
            session = candidate;
            break;
        }
    }

    if (!session) {
        if (!free_slot)
            return "session_cache_full";
        session = free_slot;
        memset(session, 0, sizeof(*session));        session->used = 1;
        snprintf(session->interface_name, sizeof(session->interface_name),
            "%s", interface_name);
        memcpy(session->source, nd->source, 16);
        memcpy(session->destination, nd->destination, 16);
        session->identifier = nd->send_cert_identifier;
        session->all_components = total;
        session->created_at = now;
    }

    if (session->conflicted)
        return "conflicting_component";
    if (nd->send_trust_anchor_overflow ||
        nd->send_trust_anchor_count > NET_IPV6_SEND_TRUST_ANCHOR_MAX)
        return "trust_anchor_candidate_limit";
    if (nd->send_trust_anchor_count != 0 &&
        !nd->send_trust_anchor_list_present)
        return "trust_anchor_list_invalid";
    if (nd->send_trust_anchor_list_present) {
        if (session->trust_anchor_list_seen) {
            if (session->trust_anchor_count !=
                nd->send_trust_anchor_count) {
                session->conflicted = 1;
                return "conflicting_trust_anchor_list";
            }
            for (i = 0; i < session->trust_anchor_count; i++) {
                if (session->trust_anchor_name_type[i] !=
                        nd->send_trust_anchor_name_type[i] ||
                    session->trust_anchor_name_length[i] !=
                        nd->send_trust_anchor_name_length[i] ||
                    memcmp(session->trust_anchor_name[i],
                        nd->send_trust_anchor_name[i],
                        nd->send_trust_anchor_name_length[i]) != 0) {
                    session->conflicted = 1;
                    return "conflicting_trust_anchor_list";
                }
            }
        } else {
            session->trust_anchor_list_seen = 1;
            session->trust_anchor_count = nd->send_trust_anchor_count;
            for (i = 0; i < session->trust_anchor_count; i++) {
                session->trust_anchor_name_type[i] =
                    nd->send_trust_anchor_name_type[i];
                session->trust_anchor_name_length[i] =
                    nd->send_trust_anchor_name_length[i];
                memcpy(session->trust_anchor_name[i],
                    nd->send_trust_anchor_name[i],
                    nd->send_trust_anchor_name_length[i]);
            }
            session->trust_checked = 0;
            session->trust_state[0] = '\0';
        }
    }
    {
        struct network_ipv6_send_cert_component *entry =
            &session->components[component];
        if (entry->used) {
            if (entry->der_length != nd->send_cert_der_length ||
                memcmp(entry->der, nd->send_cert_der,
                    nd->send_cert_der_length) != 0) {
                session->conflicted = 1;
                return "conflicting_component";
            }
        } else {
            entry->used = 1;
            entry->der_length = nd->send_cert_der_length;
            memcpy(entry->der, nd->send_cert_der,
                nd->send_cert_der_length);
        }
    }
    /* Verify this certificate against the next component, if already seen. */
    if (component + 1U < total &&
        session->components[component + 1U].used) {
        struct network_ipv6_send_cert_component *child =
            &session->components[component];
        struct network_ipv6_send_cert_component *issuer =
            &session->components[component + 1U];
        if (network_ipv6_send_cert_link_verify(child->der,
                child->der_length, issuer->der, issuer->der_length))
            session->verified_links |= UINT32_C(1) << component;
        else
            session->invalid_links |= UINT32_C(1) << component;
        link_verified = 1;
    }

    /* Also verify a previously received child when its issuer arrives late. */
    if (component > 0 && session->components[component - 1U].used) {
        struct network_ipv6_send_cert_component *child =
            &session->components[component - 1U];
        struct network_ipv6_send_cert_component *issuer =
            &session->components[component];
        if (network_ipv6_send_cert_link_verify(child->der,
                child->der_length, issuer->der, issuer->der_length))
            session->verified_links |= UINT32_C(1) << (component - 1U);
        else
            session->invalid_links |= UINT32_C(1) << (component - 1U);
        link_verified = 1;
    }

    if (session->invalid_links != 0)
        return "issuer_signature_invalid";
    {
        uint32_t expected_links = total > 1 ?
            (UINT32_C(1) << (total - 1U)) - 1U : 0;
        uint32_t present_components = 0;
        for (i = 0; i < total; i++) {
            if (session->components[i].used)
                present_components |= UINT32_C(1) << i;
        }
        if (present_components == ((UINT32_C(1) << total) - 1U) &&
            session->verified_links == expected_links) {
            if (!session->trust_checked) {
                const char *trust_state =
                    network_ipv6_send_cert_trust_validate(session);
                snprintf(session->trust_state,
                    sizeof(session->trust_state), "%s", trust_state);
                session->trust_checked = 1;
            }
            return session->trust_state;
        }
    }
    return link_verified ? "issuer_link_verified" : "component_stored_waiting_for_issuer";
}

static void
network_ipv6_dad_observe(const char *interface_name,
    const struct net_ipv6_nd_observation *nd, const struct timespec *now)
{
    struct network_ipv6_dad_state *entry = NULL, *free_slot = NULL, *oldest = NULL;
    const unsigned char *mac;
    char target_text[INET6_ADDRSTRLEN], first_mac[18], observed_mac[18];
    const char *rule = NULL;
    size_t i;
    unsigned j;

    if (!interface_name || !nd || !now ||
        (nd->icmpv6_type != 135 && nd->icmpv6_type != 136))
        return;
    if (nd->icmpv6_type == 135) {
        if (!network_ipv6_is_unspecified(nd->source))
            return;
        mac = nd->ethernet_source;
    } else {
        /* Only an NA for a currently probed target is DAD conflict evidence. */
        mac = nd->has_link_layer_address ? nd->link_layer_address :
              nd->ethernet_source;
    }
    if ((mac[0] & 1U) || !(mac[0] | mac[1] | mac[2] |
        mac[3] | mac[4] | mac[5]))
        return;

    for (i = 0; i < NETWORK_IPV6_DAD_STATE_MAX; i++) {
        struct network_ipv6_dad_state *candidate = &network_ipv6_dad_states[i];
        if (!candidate->used) {
            if (!free_slot) free_slot = candidate;
            continue;
        }
        /* The DAD window is an inactivity window, refreshed by every probe. */
        if (now->tv_sec - candidate->last_seen.tv_sec >
            NETWORK_IPV6_DAD_WINDOW_SECONDS) {
            memset(candidate, 0, sizeof(*candidate));
            if (!free_slot) free_slot = candidate;
            continue;
        }
        if (strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->target, nd->target, 16) == 0) {
            entry = candidate;
            break;
        }
        if (!oldest || candidate->last_seen.tv_sec < oldest->last_seen.tv_sec)
            oldest = candidate;
    }

    if (!entry && nd->icmpv6_type == 136)
        return;
    if (!entry) {
        entry = free_slot ? free_slot : oldest;
        if (!entry) return;
        if (entry->used) network_ipv6_dad_evictions++;
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name), "%s",
                 interface_name);
        memcpy(entry->target, nd->target, 16);
        memcpy(entry->probe_mac, mac, 6);
        memcpy(entry->probe_macs[0], mac, 6);
        entry->probe_mac_count = 1;
        entry->probe_count = 1;
        entry->first_seen = *now;
        entry->last_seen = *now;
        return;
    }

    entry->last_seen = *now;
    if (nd->icmpv6_type == 136) {
        rule = "dad_address_in_use";
        memcpy(entry->responder_mac, mac, 6);
    } else {
        for (j = 0; j < entry->probe_mac_count; j++) {
            if (memcmp(entry->probe_macs[j], mac, 6) == 0)
                break;
        }
        if (entry->probe_count < UINT_MAX)
            entry->probe_count++;
        if (j < entry->probe_mac_count)
            return;
        if (entry->probe_mac_count < NETWORK_IPV6_DAD_PROBE_MAC_MAX) {
            memcpy(entry->probe_macs[entry->probe_mac_count], mac, 6);
            entry->probe_mac_count++;
        }
        rule = "dad_probe_conflict";
    }

    if (entry->conflict_reported &&
        now->tv_sec - entry->last_alert.tv_sec < NETWORK_IPV6_ND_SUPPRESS_SECONDS)
        return;
    (void)inet_ntop(AF_INET6, nd->target, target_text, sizeof(target_text));
    (void)snprintf(first_mac, sizeof(first_mac), "%02x:%02x:%02x:%02x:%02x:%02x",
        entry->probe_mac[0], entry->probe_mac[1], entry->probe_mac[2],
        entry->probe_mac[3], entry->probe_mac[4], entry->probe_mac[5]);
    (void)snprintf(observed_mac, sizeof(observed_mac), "%02x:%02x:%02x:%02x:%02x:%02x",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    logger_log_rate_limited("WARN", 30,
        "IPV6_ND_ALERT rule=%s severity=high confidence=strong interface=%s target=%s first_probe_mac=%s observed_mac=%s distinct_probe_macs=%u probe_observations=%u nd_type=%u window_seconds=%u action=alert_only",
        rule, interface_name, target_text, first_mac, observed_mac,
        entry->probe_mac_count, entry->probe_count, nd->icmpv6_type,
        NETWORK_IPV6_DAD_WINDOW_SECONDS);
    network_ipv6_finding_record(interface_name, nd->target, mac,
                                rule, "high", "strong");
    entry->conflict_reported = 1;
    entry->last_alert = *now;
    network_ipv6_dad_conflicts++;
}

#define NETWORK_IPV6_ND_NEIGHBOR_MAX 256
struct network_ipv6_nd_neighbor {
    int used;
    char interface_name[16];
    unsigned char address[16];
    unsigned char baseline_mac[6];
    unsigned char last_conflict_mac[6];
    struct timespec first_seen;
    struct timespec last_seen;
    struct timespec last_alert;
};
static struct network_ipv6_nd_neighbor
    network_ipv6_nd_neighbors[NETWORK_IPV6_ND_NEIGHBOR_MAX];
static uint64_t network_ipv6_nd_conflicts;
static uint64_t network_ipv6_nd_evictions;
static uint64_t network_ipv6_ra_packets;
static uint64_t network_ipv6_ra_untrusted_findings;
static uint64_t network_ipv6_ra_mac_mismatch_findings;
static uint64_t network_ipv6_ra_link_layer_mismatch_findings;
#define NETWORK_IPV6_RA_ALERT_MAX 64
struct network_ipv6_ra_alert_state {
    int used;
    char interface_name[16];
    unsigned char source[16];
    unsigned char mac[6];
    struct timespec last_alert;
};
static struct network_ipv6_ra_alert_state
    network_ipv6_ra_alerts[NETWORK_IPV6_RA_ALERT_MAX];

static void
network_ipv6_ra_observe(const char *interface_name,
    const struct net_ipv6_nd_observation *nd)
{
    const unsigned char *mac;
    struct network_ipv6_ra_alert_state *slot = NULL, *free_slot = NULL, *oldest = NULL;
    struct timespec now;
    char source_text[INET6_ADDRSTRLEN], mac_text[18];
    const char *rule, *severity, *confidence;
    size_t i;
    int trusted_address_seen = 0, trusted_match = 0;
    int link_layer_mismatch;

    if (!interface_name || !nd || nd->icmpv6_type != 134 ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;
    /* RFC 4861: Router Advertisements must originate from link-local IPv6. */
    if (nd->source[0] != 0xfe || (nd->source[1] & 0xc0U) != 0x80U)
        return;
    mac = nd->ethernet_source;
    link_layer_mismatch = nd->has_link_layer_address &&
        memcmp(nd->link_layer_address, nd->ethernet_source, 6) != 0;
    if ((mac[0] & 1U) || !(mac[0] | mac[1] | mac[2] |
        mac[3] | mac[4] | mac[5]))
        return;

    for (i = 0; i < cfg.ipv6_trusted_router_count; i++) {
        if (memcmp(cfg.ipv6_trusted_router_address[i], nd->source, 16) != 0)
            continue;
        trusted_address_seen = 1;
        if (memcmp(cfg.ipv6_trusted_router_mac[i], mac, 6) == 0)
            trusted_match = 1;
        break;
    }
    if (trusted_match && !link_layer_mismatch)
        return;

    rule = link_layer_mismatch ? "router_advertisement_link_layer_mismatch" :
           trusted_address_seen ? "router_advertisement_mac_mismatch" :
                                  "router_advertisement_untrusted";
    severity = (trusted_address_seen || link_layer_mismatch) ? "high" : "medium";
    confidence = (trusted_address_seen || link_layer_mismatch) ? "strong" : "moderate";

    for (i = 0; i < NETWORK_IPV6_RA_ALERT_MAX; i++) {
        struct network_ipv6_ra_alert_state *candidate = &network_ipv6_ra_alerts[i];
        if (!candidate->used) {
            if (!free_slot) free_slot = candidate;
            continue;
        }
        if (strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, nd->source, 16) == 0 &&
            memcmp(candidate->mac, mac, 6) == 0) {
            slot = candidate;
            break;
        }
        if (!oldest || candidate->last_alert.tv_sec < oldest->last_alert.tv_sec)
            oldest = candidate;
    }
    if (slot && now.tv_sec - slot->last_alert.tv_sec <
                    NETWORK_IPV6_ND_SUPPRESS_SECONDS)
        return;
    if (!slot) {
        slot = free_slot ? free_slot : oldest;
        if (!slot) return;
        memset(slot, 0, sizeof(*slot));
        slot->used = 1;
        snprintf(slot->interface_name, sizeof(slot->interface_name), "%s",
                 interface_name);
        memcpy(slot->source, nd->source, 16);
        memcpy(slot->mac, mac, 6);
    }
    slot->last_alert = now;
    (void)inet_ntop(AF_INET6, nd->source, source_text, sizeof(source_text));
    (void)snprintf(mac_text, sizeof(mac_text), "%02x:%02x:%02x:%02x:%02x:%02x",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    logger_log_rate_limited("WARN", 30,
        "IPV6_ND_ALERT rule=%s severity=%s confidence=%s interface=%s router_ipv6=%s router_mac=%s router_lifetime=%u managed=%u other=%u preference=%u action=alert_only",
        rule, severity, confidence, interface_name, source_text, mac_text,
        nd->router_lifetime, (nd->router_flags >> 7) & 1U,
        (nd->router_flags >> 6) & 1U, (nd->router_flags >> 3) & 3U);
    network_ipv6_finding_record(interface_name, nd->source, mac,
                                rule, severity, confidence);
    if (link_layer_mismatch)
        network_ipv6_ra_link_layer_mismatch_findings++;
    else if (trusted_address_seen)
        network_ipv6_ra_mac_mismatch_findings++;
    else
        network_ipv6_ra_untrusted_findings++;
}



static int network_ipv6_is_unspecified(const unsigned char address[16]);

#define NETWORK_IPV6_ND_DISTRIBUTED_MAX 128
#define NETWORK_IPV6_ND_DISTRIBUTED_SOURCE_MAX 64
struct network_ipv6_nd_distributed {
    int used;
    int alerted;
    char interface_name[16];
    unsigned char target[16];
    unsigned char sources[NETWORK_IPV6_ND_DISTRIBUTED_SOURCE_MAX][16];
    unsigned source_count, packets;
    struct timespec first_seen, last_seen;
};
static struct network_ipv6_nd_distributed
    network_ipv6_nd_distributed[NETWORK_IPV6_ND_DISTRIBUTED_MAX];
static uint64_t network_ipv6_nd_distributed_findings;
static uint64_t network_ipv6_nd_distributed_evictions;

static void
network_ipv6_nd_distributed_observe(const char *interface_name,
    const struct net_ipv6_nd_observation *nd, const struct timespec *now)
{
    struct network_ipv6_nd_distributed *entry = NULL, *free_slot = NULL;
    struct network_ipv6_nd_distributed *oldest = NULL;
    char target_text[INET6_ADDRSTRLEN], first_source_text[INET6_ADDRSTRLEN];
    size_t i;
    int new_source = 1;

    /* DAD probes are deliberately excluded: they have no source IPv6 address. */
    if (!cfg.network_scan_detection_enabled || !interface_name || !nd || !now ||
        nd->icmpv6_type != 135 || network_ipv6_is_unspecified(nd->source))
        return;

    for (i = 0; i < NETWORK_IPV6_ND_DISTRIBUTED_MAX; i++) {
        struct network_ipv6_nd_distributed *candidate =
            &network_ipv6_nd_distributed[i];
        if (candidate->used &&
            now->tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->target, nd->target, 16) == 0)
            entry = candidate;
        if (!candidate->used) {
            if (!free_slot) free_slot = candidate;
        } else if (!oldest ||
            timespec_is_earlier(&candidate->last_seen, &oldest->last_seen)) {
            oldest = candidate;
        }
    }

    if (!entry) {
        entry = free_slot;
        if (!entry) {
            entry = oldest;
            if (!entry) return;
            network_ipv6_nd_distributed_evictions++;
        }
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name), "%s",
                 interface_name);
        memcpy(entry->target, nd->target, 16);
        entry->first_seen = *now;
    }

    entry->last_seen = *now;
    entry->packets++;
    for (i = 0; i < entry->source_count; i++) {
        if (memcmp(entry->sources[i], nd->source, 16) == 0) {
            new_source = 0;
            break;
        }
    }
    if (new_source && entry->source_count <
            NETWORK_IPV6_ND_DISTRIBUTED_SOURCE_MAX)
        memcpy(entry->sources[entry->source_count++], nd->source, 16);

    if (!entry->alerted && entry->source_count >=
            cfg.network_scan_unique_sources_threshold) {
        (void)inet_ntop(AF_INET6, entry->target, target_text,
                        sizeof(target_text));
        (void)inet_ntop(AF_INET6, entry->sources[0], first_source_text,
                        sizeof(first_source_text));
        logger_log_rate_limited("WARN", 30,
            "IPV6_ND_ALERT rule=distributed_neighbor_solicitation severity=medium confidence=moderate geometry=distributed interface=%s target=%s first_source=%s unique_sources=%u packets=%u window_seconds=%u action=alert_only",
            interface_name, target_text, first_source_text,
            entry->source_count, entry->packets,
            cfg.network_scan_window_seconds);
        network_ipv6_finding_record(interface_name, nd->source,
            nd->ethernet_source, "distributed_neighbor_solicitation",
            "medium", "moderate");
        entry->alerted = 1;
        network_ipv6_nd_distributed_findings++;
    }
}

#define NETWORK_IPV6_RS_STATE_MAX 32
#define NETWORK_IPV6_RS_SOURCE_MAX 64
struct network_ipv6_rs_state {
    int used;
    int alerted;
    char interface_name[16];
    unsigned char source_macs[NETWORK_IPV6_RS_SOURCE_MAX][6];
    unsigned source_count, packets;
    struct timespec first_seen, last_seen;
};
static struct network_ipv6_rs_state network_ipv6_rs_states[NETWORK_IPV6_RS_STATE_MAX];
static uint64_t network_ipv6_rs_findings;
static uint64_t network_ipv6_rs_evictions;

static void
network_ipv6_rs_observe(const char *interface_name,
    const struct net_ipv6_nd_observation *nd, const struct timespec *now)
{
    struct network_ipv6_rs_state *entry = NULL, *free_slot = NULL, *oldest = NULL;
    char source_mac[18], source_ipv6[INET6_ADDRSTRLEN];
    size_t i;
    int new_source = 1;

    if (!cfg.network_scan_detection_enabled || !interface_name || !nd || !now ||
        nd->icmpv6_type != 133 || (nd->ethernet_source[0] & 1U) != 0 ||
        (nd->ethernet_source[0] | nd->ethernet_source[1] |
         nd->ethernet_source[2] | nd->ethernet_source[3] |
         nd->ethernet_source[4] | nd->ethernet_source[5]) == 0)
        return;

    for (i = 0; i < NETWORK_IPV6_RS_STATE_MAX; i++) {
        struct network_ipv6_rs_state *candidate = &network_ipv6_rs_states[i];
        if (candidate->used &&
            now->tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0)
            entry = candidate;
        if (!candidate->used) {
            if (!free_slot) free_slot = candidate;
        } else if (!oldest ||
            timespec_is_earlier(&candidate->last_seen, &oldest->last_seen)) {
            oldest = candidate;
        }
    }

    if (!entry) {
        entry = free_slot;
        if (!entry) {
            entry = oldest;
            if (!entry) return;
            network_ipv6_rs_evictions++;
        }
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name), "%s",
                 interface_name);
        entry->first_seen = *now;
    }

    entry->last_seen = *now;
    entry->packets++;
    for (i = 0; i < entry->source_count; i++) {
        if (memcmp(entry->source_macs[i], nd->ethernet_source, 6) == 0) {
            new_source = 0;
            break;
        }
    }
    if (new_source && entry->source_count < NETWORK_IPV6_RS_SOURCE_MAX)
        memcpy(entry->source_macs[entry->source_count++], nd->ethernet_source, 6);

    if (!entry->alerted &&
        entry->source_count >= cfg.network_scan_unique_sources_threshold) {
        (void)inet_ntop(AF_INET6, nd->source, source_ipv6, sizeof(source_ipv6));
        (void)snprintf(source_mac, sizeof(source_mac),
            "%02x:%02x:%02x:%02x:%02x:%02x",
            entry->source_macs[0][0], entry->source_macs[0][1],
            entry->source_macs[0][2], entry->source_macs[0][3],
            entry->source_macs[0][4], entry->source_macs[0][5]);
        logger_log_rate_limited("WARN", 30,
            "IPV6_ND_ALERT rule=router_solicitation_campaign severity=low confidence=moderate geometry=multi_source interface=%s sample_source_ipv6=%s first_source_mac=%s unique_source_macs=%u packets=%u window_seconds=%u action=alert_only",
            interface_name, source_ipv6, source_mac, entry->source_count,
            entry->packets, cfg.network_scan_window_seconds);
        if (!network_ipv6_is_unspecified(nd->source))
            network_ipv6_finding_record(interface_name, nd->source,
                nd->ethernet_source, "router_solicitation_campaign",
                "low", "moderate");
        entry->alerted = 1;
        network_ipv6_rs_findings++;
    }
}


static uint64_t network_ipv6_nd_distributed_responses;

static void
network_ipv6_nd_distributed_response_observe(const char *interface_name,
    const struct net_ipv6_nd_observation *nd, const struct timespec *now)
{
    size_t i;
    char target_text[INET6_ADDRSTRLEN], responder_mac[18];

    if (!cfg.network_scan_detection_enabled || !interface_name || !nd || !now ||
        nd->icmpv6_type != 136 || (nd->ethernet_source[0] & 1U) != 0 ||
        (nd->ethernet_source[0] | nd->ethernet_source[1] |
         nd->ethernet_source[2] | nd->ethernet_source[3] |
         nd->ethernet_source[4] | nd->ethernet_source[5]) == 0)
        return;
    for (i = 0; i < NETWORK_IPV6_ND_DISTRIBUTED_MAX; i++) {
        struct network_ipv6_nd_distributed *entry =
            &network_ipv6_nd_distributed[i];
        if (!entry->used || !entry->alerted ||
            strcmp(entry->interface_name, interface_name) != 0 ||
            memcmp(entry->target, nd->target, 16) != 0 ||
            now->tv_sec - entry->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            continue;
        (void)inet_ntop(AF_INET6, nd->target, target_text,
                        sizeof(target_text));
        (void)snprintf(responder_mac, sizeof(responder_mac),
            "%02x:%02x:%02x:%02x:%02x:%02x",
            nd->ethernet_source[0], nd->ethernet_source[1],
            nd->ethernet_source[2], nd->ethernet_source[3],
            nd->ethernet_source[4], nd->ethernet_source[5]);
        logger_log("INFO",
            "IPV6_ND_RESPONSE rule=neighbor_advertisement_after_distributed_ns interface=%s target=%s responder_mac=%s requesting_sources=%u evidence=temporal_target_match action=observe_only",
            interface_name, target_text, responder_mac, entry->source_count);
        network_ipv6_finding_record(interface_name, nd->target,
            nd->ethernet_source, "na_after_distributed_ns",
            "low", "low");
        network_ipv6_nd_distributed_responses++;
        /* One response observation per campaign; later advertisements may
         * be unsolicited or periodic and are not treated as new evidence. */
        memset(entry, 0, sizeof(*entry));
    }
}

#define NETWORK_IPV6_ND_SWEEP_MAX 64
#define NETWORK_IPV6_ND_TARGET_MAX 64
struct network_ipv6_nd_sweep {
    int used;
    int alerted;
    char interface_name[16];
    unsigned char source[16];
    unsigned char targets[NETWORK_IPV6_ND_TARGET_MAX][16];
    unsigned char response_targets[NETWORK_IPV6_ND_TARGET_MAX][16];
    unsigned target_count;
    unsigned response_count;
    unsigned packets;
    struct timespec first_seen;
    struct timespec last_seen;
};
static struct network_ipv6_nd_sweep
    network_ipv6_nd_sweeps[NETWORK_IPV6_ND_SWEEP_MAX];
static uint64_t network_ipv6_nd_sweep_findings;
static uint64_t network_ipv6_nd_sweep_evictions;
static uint64_t network_ipv6_nd_sweep_responses;



static int
network_ipv6_is_unspecified(const unsigned char address[16])
{
    static const unsigned char zero[16] = {0};
    return memcmp(address, zero, sizeof(zero)) == 0;
}

static void
network_ipv6_nd_sweep_observe(const char *interface_name,
    const struct net_ipv6_nd_observation *nd, const struct timespec *now)
{
    struct network_ipv6_nd_sweep *entry = NULL, *free_slot = NULL, *oldest = NULL;
    char source_text[INET6_ADDRSTRLEN], target_text[INET6_ADDRSTRLEN];
    size_t i;
    int new_target = 1;

    if (!cfg.network_scan_detection_enabled || !interface_name || !nd || !now ||
        nd->icmpv6_type != 135 || network_ipv6_is_unspecified(nd->source))
        return;

    for (i = 0; i < NETWORK_IPV6_ND_SWEEP_MAX; i++) {
        struct network_ipv6_nd_sweep *candidate = &network_ipv6_nd_sweeps[i];
        if (candidate->used &&
            now->tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, nd->source, 16) == 0)
            entry = candidate;
        if (!candidate->used) {
            if (!free_slot)
                free_slot = candidate;
        } else if (!oldest ||
                   timespec_is_earlier(&candidate->last_seen, &oldest->last_seen)) {
            oldest = candidate;
        }
    }

    if (!entry) {
        entry = free_slot;
        if (!entry) {
            entry = oldest;
            if (!entry)
                return;
            network_ipv6_nd_sweep_evictions++;
        }
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name), "%s",
                 interface_name);
        memcpy(entry->source, nd->source, 16);
        entry->first_seen = *now;
    }

    entry->last_seen = *now;
    entry->packets++;
    for (i = 0; i < entry->target_count; i++) {
        if (memcmp(entry->targets[i], nd->target, 16) == 0) {
            new_target = 0;
            break;
        }
    }
    if (new_target && entry->target_count < NETWORK_IPV6_ND_TARGET_MAX)
        memcpy(entry->targets[entry->target_count++], nd->target, 16);

    if (!entry->alerted &&
        entry->target_count >= cfg.network_scan_unique_hosts_threshold) {
        (void)inet_ntop(AF_INET6, entry->source, source_text,
                        sizeof(source_text));
        (void)inet_ntop(AF_INET6, entry->targets[0], target_text,
                        sizeof(target_text));
        logger_log_rate_limited("WARN", 30,
            "IPV6_ND_ALERT rule=neighbor_solicitation_sweep severity=medium confidence=moderate geometry=horizontal interface=%s source=%s first_target=%s unique_targets=%u packets=%u window_seconds=%u action=alert_only",
            interface_name, source_text, target_text, entry->target_count,
            entry->packets, cfg.network_scan_window_seconds);
        network_ipv6_finding_record(interface_name, nd->source,
            nd->ethernet_source, "neighbor_solicitation_sweep",
            "medium", "moderate");
        entry->alerted = 1;
        network_ipv6_nd_sweep_findings++;
    }
}

static void
network_ipv6_nd_sweep_response_observe(const char *interface_name,
    const struct net_ipv6_nd_observation *nd, const struct timespec *now)
{
    size_t i, t;
    char source_text[INET6_ADDRSTRLEN], target_text[INET6_ADDRSTRLEN];
    char responder_mac[18];

    if (!cfg.network_scan_detection_enabled || !interface_name || !nd ||
        !now || nd->icmpv6_type != 136 ||
        (nd->ethernet_source[0] & 1U) != 0 ||
        (nd->ethernet_source[0] | nd->ethernet_source[1] |
         nd->ethernet_source[2] | nd->ethernet_source[3] |
         nd->ethernet_source[4] | nd->ethernet_source[5]) == 0)
        return;

    for (i = 0; i < NETWORK_IPV6_ND_SWEEP_MAX; i++) {
        struct network_ipv6_nd_sweep *entry = &network_ipv6_nd_sweeps[i];
        int target_matched = 0, already_reported = 0;

        if (!entry->used || !entry->alerted ||
            strcmp(entry->interface_name, interface_name) != 0 ||
            now->tv_sec - entry->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            continue;
        for (t = 0; t < entry->target_count; t++)
            if (memcmp(entry->targets[t], nd->target, 16) == 0) {
                target_matched = 1;
                break;
            }
        if (!target_matched)
            continue;
        for (t = 0; t < entry->response_count; t++)
            if (memcmp(entry->response_targets[t], nd->target, 16) == 0) {
                already_reported = 1;
                break;
            }
        if (already_reported)
            continue;
        if (entry->response_count < NETWORK_IPV6_ND_TARGET_MAX)
            memcpy(entry->response_targets[entry->response_count++],
                   nd->target, 16);

        if (!inet_ntop(AF_INET6, entry->source, source_text,
                       sizeof(source_text)) ||
            !inet_ntop(AF_INET6, nd->target, target_text,
                       sizeof(target_text)))
            continue;
        (void)snprintf(responder_mac, sizeof(responder_mac),
            "%02x:%02x:%02x:%02x:%02x:%02x",
            nd->ethernet_source[0], nd->ethernet_source[1],
            nd->ethernet_source[2], nd->ethernet_source[3],
            nd->ethernet_source[4], nd->ethernet_source[5]);
        logger_log("INFO",
            "IPV6_ND_RESPONSE rule=neighbor_advertisement_after_ns_sweep interface=%s requester=%s target=%s responder_mac=%s sweep_targets=%u evidence=temporal_interface_target_match action=observe_only",
            interface_name, source_text, target_text, responder_mac,
            entry->target_count);
        network_ipv6_finding_record(interface_name, nd->target,
            nd->ethernet_source, "na_after_ns_sweep", "low", "low");
        network_ipv6_nd_sweep_responses++;
    }
}

static void
network_ipv6_nd_observe(const char *interface_name,
    const struct net_ipv6_nd_observation *nd)
{
    struct network_ipv6_nd_neighbor *entry = NULL, *free_slot = NULL, *oldest = NULL;
    const unsigned char *address, *mac;
    struct timespec now;
    char address_text[INET6_ADDRSTRLEN], baseline[18], observed[18];
    size_t i;
    int dad_probe = 0;

    if (!interface_name || !nd || clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;
    network_ipv6_nd_sweep_observe(interface_name, nd, &now);
    network_ipv6_rs_observe(interface_name, nd, &now);
    network_ipv6_nd_distributed_observe(interface_name, nd, &now);
    network_ipv6_nd_distributed_response_observe(interface_name, nd, &now);
    network_ipv6_nd_sweep_response_observe(interface_name, nd, &now);
    network_ipv6_dad_observe(interface_name, nd, &now);
    if (nd->icmpv6_type == 134) {
        network_ipv6_ra_packets++;
        network_ipv6_ra_observe(interface_name, nd);
    }

    if (nd->icmpv6_type == 136) {
        address = nd->target;
        mac = nd->has_link_layer_address ? nd->link_layer_address :
              nd->ethernet_source;
    } else if (nd->icmpv6_type == 135) {
        if (network_ipv6_is_unspecified(nd->source)) {
            address = nd->target;
            mac = nd->ethernet_source;
            dad_probe = 1;
        } else {
            address = nd->source;
            mac = nd->has_link_layer_address ? nd->link_layer_address :
                  nd->ethernet_source;
        }
    } else if (nd->icmpv6_type == 134 || nd->icmpv6_type == 133) {
        if (network_ipv6_is_unspecified(nd->source))
            return;
        address = nd->source;
        mac = nd->has_link_layer_address ? nd->link_layer_address :
              nd->ethernet_source;
    } else {
        return;
    }
    if (network_ipv6_is_unspecified(address) || (mac[0] & 1U) != 0 ||
        (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0)
        return;

    for (i = 0; i < NETWORK_IPV6_ND_NEIGHBOR_MAX; i++) {
        struct network_ipv6_nd_neighbor *candidate =
            &network_ipv6_nd_neighbors[i];
        if (!candidate->used) {
            if (!free_slot) free_slot = candidate;
            continue;
        }
        if (strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->address, address, 16) == 0) {
            entry = candidate;
            break;
        }
        if (!oldest || candidate->last_seen.tv_sec < oldest->last_seen.tv_sec)
            oldest = candidate;
    }

    if (!entry) {
        if (dad_probe)
            return;
        entry = free_slot;
        if (!entry) {
            entry = oldest;
            if (!entry) return;
            network_ipv6_nd_evictions++;
        }
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name), "%s",
                 interface_name);
        memcpy(entry->address, address, 16);
        memcpy(entry->baseline_mac, mac, 6);
        entry->first_seen = now;
        entry->last_seen = now;
        return;
    }

    entry->last_seen = now;
    if (memcmp(entry->baseline_mac, mac, 6) == 0)
        return;
    if (memcmp(entry->last_conflict_mac, mac, 6) == 0 &&
        now.tv_sec - entry->last_alert.tv_sec <
            NETWORK_IPV6_ND_SUPPRESS_SECONDS)
        return;

    (void)inet_ntop(AF_INET6, address, address_text, sizeof(address_text));
    (void)snprintf(baseline, sizeof(baseline),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        entry->baseline_mac[0], entry->baseline_mac[1], entry->baseline_mac[2],
        entry->baseline_mac[3], entry->baseline_mac[4], entry->baseline_mac[5]);
    (void)snprintf(observed, sizeof(observed),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    logger_log_rate_limited("WARN", 30,
        "IPV6_ND_ALERT rule=neighbor_mac_conflict severity=high confidence=moderate interface=%s ipv6=%s baseline_mac=%s observed_mac=%s nd_type=%u dad_probe=%u action=alert_only",
        interface_name, address_text, baseline, observed,
        nd->icmpv6_type, dad_probe);
    network_ipv6_finding_record(interface_name, address, mac,
                                "neighbor_mac_conflict", "high", "moderate");
    memcpy(entry->last_conflict_mac, mac, 6);
    entry->last_alert = now;
    network_ipv6_nd_conflicts++;
}
static uint64_t arp_unsolicited_reply_findings;
static uint64_t arp_mac_flip_flop_findings;
static uint64_t arp_trusted_mapping_mismatch_findings;
static struct storage_arp_trusted_mapping arp_trusted_dynamic[STORAGE_ARP_TRUSTED_MAX];
static size_t arp_trusted_dynamic_count;

#define NETWORK_FINDING_MAX STORAGE_NETWORK_FINDING_MAX
#define NETWORK_FINDING_EPISODE_SECONDS 30
#define NETWORK_FINDING_SAVE_SECONDS 30
static struct storage_network_finding network_findings[NETWORK_FINDING_MAX];
static size_t network_finding_count;
static int network_findings_dirty;
static time_t network_findings_last_save;
static uint64_t network_finding_evictions;
#define IPV6_NETWORK_FINDING_MAX STORAGE_NETWORK_FINDING_MAX
static struct storage_ipv6_network_finding
    ipv6_network_findings[IPV6_NETWORK_FINDING_MAX];
static size_t ipv6_network_finding_count;
static int ipv6_network_findings_dirty;
static time_t ipv6_network_findings_last_save;
static uint64_t ipv6_network_finding_evictions;

static void network_arp_finding_record(const char *, const struct net_arp_observation *, const char *, const char *, const char *);

#define NETWORK_DEVICE_INVENTORY_MAX STORAGE_NETWORK_DEVICE_MAX
#define NETWORK_DEVICE_INVENTORY_SAVE_SECONDS 30
static struct storage_network_device network_device_inventory[NETWORK_DEVICE_INVENTORY_MAX];
#define DEVICE_LABEL_MAX STORAGE_DEVICE_LABEL_MAX
static struct storage_device_label device_labels[DEVICE_LABEL_MAX];
static size_t device_label_count;
static size_t network_device_inventory_count;
static int network_device_inventory_dirty;
static time_t network_device_inventory_last_save;
static uint64_t network_device_inventory_evictions;
static struct timespec arp_trusted_mapping_last_alert[32];
static unsigned char arp_trusted_mapping_last_mac[32][6];
#define IPV6_DEVICE_INVENTORY_MAX STORAGE_IPV6_DEVICE_MAX
static struct storage_ipv6_device ipv6_device_inventory[IPV6_DEVICE_INVENTORY_MAX];
static size_t ipv6_device_inventory_count;
static int ipv6_device_inventory_dirty;
static time_t ipv6_device_inventory_last_save;
static uint64_t ipv6_device_inventory_evictions;

#define NETWORK_SCAN_STATE_MAX 4096
#define NETWORK_SCAN_PORT_MAX 64
struct network_scan_state {
    int used;
    char interface_name[16];
    unsigned char source[4], destination[4];
    unsigned char protocol, signature;
    uint16_t ports[NETWORK_SCAN_PORT_MAX];
    uint16_t icmp_response_ports[NETWORK_SCAN_PORT_MAX];
    unsigned char tcp_response_flags[NETWORK_SCAN_PORT_MAX];
    unsigned port_count, packets, icmp_response_count;
    unsigned tcp_rst_responses, tcp_synack_responses;
    int alerted;
    struct timespec first_seen, last_seen;
};
static struct network_scan_state network_scans[NETWORK_SCAN_STATE_MAX];

#define NETWORK_SLOW_SCAN_STATE_MAX 1024
struct network_slow_scan_state {
    int used;
    char interface_name[16];
    unsigned char source[4], destination[4];
    unsigned char protocol, signature;
    uint16_t ports[NETWORK_SCAN_PORT_MAX];
    unsigned port_count, packets;
    int alerted;
    struct timespec first_seen, last_seen;
};
static struct network_slow_scan_state
    network_slow_scans[NETWORK_SLOW_SCAN_STATE_MAX];

#define NETWORK_SLOW_FRAGMENT_STATE_MAX 512
struct network_slow_fragment_state {
    int used;
    char interface_name[16];
    unsigned char source[4], destination[4], protocol;
    uint16_t ports[NETWORK_SCAN_PORT_MAX];
    unsigned port_count, packets;
    int alerted;
    struct timespec first_seen, last_seen;
};
static struct network_slow_fragment_state
    network_slow_fragments[NETWORK_SLOW_FRAGMENT_STATE_MAX];

#define NETWORK_SLOW_GEOMETRY_STATE_MAX 1024
#define NETWORK_SLOW_GEOMETRY_HOST_MAX 256
struct network_slow_horizontal_state {
    int used;
    char interface_name[16];
    unsigned char source[4], protocol, signature;
    unsigned char destinations[NETWORK_SLOW_GEOMETRY_HOST_MAX][4];
    unsigned host_count, packets;
    int alerted;
    struct timespec first_seen, last_seen;
};
static struct network_slow_horizontal_state
    network_slow_horizontal[NETWORK_SLOW_GEOMETRY_STATE_MAX];
struct network_slow_distributed_state {
    int used;
    char interface_name[16];
    unsigned char destination[4], protocol, signature;
    unsigned char sources[NETWORK_SLOW_GEOMETRY_HOST_MAX][4];
    unsigned source_count, packets;
    int alerted;
    struct timespec first_seen, last_seen;
};
static struct network_slow_distributed_state
    network_slow_distributed[NETWORK_SLOW_GEOMETRY_STATE_MAX];

#define NETWORK_SERVICE_CANDIDATE_MAX 512
struct network_service_candidate_state {
    int used;
    char interface_name[16];
    unsigned char server[4];
    uint16_t port;
    struct timespec last_seen;
};
static struct network_service_candidate_state
    network_service_candidates[NETWORK_SERVICE_CANDIDATE_MAX];

#define NETWORK_UDP_SERVICE_FLOW_MAX 512
struct network_udp_service_flow {    int used;
    int response_seen;
    char interface_name[16];
    unsigned char client[4], server[4];
    uint16_t client_port, server_port;
    struct timespec last_seen;
};
static struct network_udp_service_flow
    network_udp_service_flows[NETWORK_UDP_SERVICE_FLOW_MAX];
#define NETWORK_IPV6_UDP_SERVICE_FLOW_MAX 512

struct network_ipv6_udp_service_flow {
    int used;
    int response_seen;
    char interface_name[16];
    unsigned char client[16], server[16];
    uint16_t client_port, server_port;
    struct timespec last_seen;
};
static struct network_ipv6_udp_service_flow
    network_ipv6_udp_service_flows[NETWORK_IPV6_UDP_SERVICE_FLOW_MAX];


#define NETWORK_TCP_FLOW_MAX 4096
#define NETWORK_TCP_CONNECT_STATE_MAX 1024
struct network_tcp_flow {
    int used;
    char interface_name[16];
    unsigned char source[4], destination[4];
    uint16_t source_port, destination_port;
    uint32_t client_sequence, server_sequence;
    unsigned stage;
    struct timespec last_seen;
};
static struct network_tcp_flow network_tcp_flows[NETWORK_TCP_FLOW_MAX];

#define NETWORK_IPV6_TCP_FLOW_MAX 2048
#define NETWORK_IPV6_TCP_CANDIDATE_MAX 512
struct network_ipv6_tcp_flow {
    int used;
    char interface_name[16];
    unsigned char source[16], destination[16];
    uint16_t source_port, destination_port;
    uint32_t client_sequence, server_sequence;
    unsigned stage;
    struct timespec last_seen;
};
static struct network_ipv6_tcp_flow
    network_ipv6_tcp_flows[NETWORK_IPV6_TCP_FLOW_MAX];

struct network_ipv6_tcp_candidate {
    int used;
    char interface_name[16];
    unsigned char server[16];
    uint16_t port;
    struct timespec last_seen;
};
static struct network_ipv6_tcp_candidate
    network_ipv6_tcp_candidates[NETWORK_IPV6_TCP_CANDIDATE_MAX];

#define NETWORK_IPV6_TCP_SCAN_MAX 1024
struct network_ipv6_tcp_scan {
    int used;
    char interface_name[16];
    unsigned char source[16], destination[16], source_mac[6];
    uint16_t ports[NETWORK_SCAN_PORT_MAX];
    unsigned char tcp_response_flags[NETWORK_SCAN_PORT_MAX];
    unsigned port_count, packets;
    unsigned tcp_rst_responses, tcp_synack_responses;
    int alerted;
    struct timespec first_seen, last_seen;
};
static struct network_ipv6_tcp_scan
    network_ipv6_tcp_scans[NETWORK_IPV6_TCP_SCAN_MAX];
static uint64_t network_ipv6_tcp_scan_findings;
static uint64_t network_ipv6_tcp_scan_evictions;

struct network_tcp_connect_state {
    int used;
    char interface_name[16];
    unsigned char source[4], destination[4];
    uint16_t ports[NETWORK_SCAN_PORT_MAX];
    unsigned port_count, handshakes;
    int alerted;
    struct timespec first_seen, last_seen;
};
static struct network_tcp_connect_state
    network_tcp_connects[NETWORK_TCP_CONNECT_STATE_MAX];

#define NETWORK_SCAN_HOST_STATE_MAX 2048
#define NETWORK_SCAN_HOST_MAX 256
struct network_scan_host_state {
    int used;
    char interface_name[16];
    unsigned char source[4];
    unsigned char protocol, signature;
    unsigned char destinations[NETWORK_SCAN_HOST_MAX][4];
    unsigned host_count, packets;
    int alerted;
    struct timespec first_seen, last_seen;
};
static struct network_scan_host_state network_scan_hosts[NETWORK_SCAN_HOST_STATE_MAX];
#define NETWORK_DISCOVERY_STATE_MAX 1024
#define NETWORK_DISCOVERY_HOST_MAX 64
struct network_discovery_state {
    int used;
    char interface_name[16];
    unsigned char source[4];
    unsigned char protocol, signature;
    unsigned char destinations[NETWORK_DISCOVERY_HOST_MAX][4];
    unsigned host_count, packets;
    int alerted;
    struct timespec first_seen, last_seen;
};
static struct network_discovery_state network_discoveries[NETWORK_DISCOVERY_STATE_MAX];
static uint64_t network_discovery_findings, network_discovery_evictions;

#define NETWORK_ARP_SWEEP_STATE_MAX 512
struct network_arp_sweep_state {
    int used;
    char interface_name[16];
    unsigned char source_mac[6];
    unsigned char targets[NETWORK_DISCOVERY_HOST_MAX][4];
    unsigned target_count, packets;
    int alerted;
    struct timespec first_seen, last_seen;
};
static struct network_arp_sweep_state network_arp_sweeps[NETWORK_ARP_SWEEP_STATE_MAX];
static uint64_t network_arp_sweep_findings, network_arp_sweep_evictions;

#define NETWORK_SCAN_DISTRIBUTED_STATE_MAX 2048
#define NETWORK_SCAN_SOURCE_MAX 64
struct network_scan_distributed_state {
    int used;
    char interface_name[16];
    unsigned char destination[4];
    unsigned char protocol, signature;
    unsigned char sources[NETWORK_SCAN_SOURCE_MAX][4];
    unsigned source_count, packets;
    int alerted;
    struct timespec first_seen, last_seen;
};
static struct network_scan_distributed_state network_scan_distributed[NETWORK_SCAN_DISTRIBUTED_STATE_MAX];
static uint64_t network_scan_findings, network_scan_evictions;
static uint64_t network_scan_horizontal_findings, network_scan_host_evictions;
static uint64_t network_scan_distributed_findings, network_scan_distributed_evictions;

static struct sigaction previous_sigint;
static struct sigaction previous_sigterm;
static int sigint_handler_ready;
static int sigterm_handler_ready;

static int pf_temp_add_cb(const char *ip) { return pf_temp_add(ip); }
static int pf_temp_delete_cb(const char *ip) { return pf_temp_delete(ip); }
static int pf_perm_add_cb(const char *ip) { return pf_perm_add(ip); }
static int pf_perm_delete_cb(const char *ip) { return pf_perm_delete(ip); }

static const struct address_manager_ops pf_ops = {
    pf_temp_add_cb, pf_temp_delete_cb, pf_perm_add_cb, pf_perm_delete_cb
};

static int
timespec_is_earlier(const struct timespec *a, const struct timespec *b)
{
    return a->tv_sec < b->tv_sec ||
        (a->tv_sec == b->tv_sec && a->tv_nsec < b->tv_nsec);
}

#define NETWORK_ARP_PENDING_MAX 512
#define NETWORK_ARP_REPLY_WINDOW_SECONDS 10
struct network_arp_pending_request {
    int used;
    char interface_name[16];
    unsigned char requester_mac[6];
    unsigned char requester_ip[4];
    unsigned char target_ip[4];
    struct timespec seen;
};
static struct network_arp_pending_request
    network_arp_pending[NETWORK_ARP_PENDING_MAX];

#define NETWORK_ARP_ALERT_CACHE_MAX 128
#define NETWORK_ARP_ALERT_SUPPRESS_SECONDS 30
struct network_arp_alert_cache_entry {
    int used;
    char interface_name[16];
    unsigned char sender_ip[4], sender_mac[6];
    unsigned char target_ip[4], target_mac[6];
    struct timespec last_alert;
};
static struct network_arp_alert_cache_entry
    network_arp_alert_cache[NETWORK_ARP_ALERT_CACHE_MAX];

static int
network_arp_alert_suppressed(const char *interface_name,
    const struct net_arp_observation *arp, const struct timespec *now)
{
    struct network_arp_alert_cache_entry *slot = NULL, *oldest = NULL;
    size_t i;

    for (i = 0; i < NETWORK_ARP_ALERT_CACHE_MAX; i++) {
        struct network_arp_alert_cache_entry *entry = &network_arp_alert_cache[i];
        if (entry->used &&
            strcmp(entry->interface_name, interface_name) == 0 &&
            memcmp(entry->sender_ip, arp->sender_ipv4, 4) == 0 &&
            memcmp(entry->sender_mac, arp->sender_mac, 6) == 0 &&
            memcmp(entry->target_ip, arp->target_ipv4, 4) == 0 &&
            memcmp(entry->target_mac, arp->target_mac, 6) == 0) {
            if (now->tv_sec - entry->last_alert.tv_sec <
                NETWORK_ARP_ALERT_SUPPRESS_SECONDS)
                return 1;
            slot = entry;
            break;
        }
        if (!entry->used) {
            if (!slot)
                slot = entry;
        } else if (!oldest ||
            timespec_is_earlier(&entry->last_alert, &oldest->last_alert)) {
            oldest = entry;
        }
    }
    if (!slot)
        slot = oldest;
    if (!slot)
        return 1;
    memset(slot, 0, sizeof(*slot));
    slot->used = 1;
    snprintf(slot->interface_name, sizeof(slot->interface_name), "%s",
             interface_name);
    memcpy(slot->sender_ip, arp->sender_ipv4, 4);
    memcpy(slot->sender_mac, arp->sender_mac, 6);
    memcpy(slot->target_ip, arp->target_ipv4, 4);
    memcpy(slot->target_mac, arp->target_mac, 6);
    slot->last_alert = *now;
    return 0;
}

static void
network_arp_request_track(const char *interface_name,
    const struct net_arp_observation *arp)
{
    struct network_arp_pending_request *slot = NULL, *oldest = NULL;
    struct timespec now;
    size_t i;

    if (!interface_name || !arp || arp->operation != 1 || arp->probe ||
        (arp->sender_mac[0] & 1U) != 0 ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;

    for (i = 0; i < NETWORK_ARP_PENDING_MAX; i++) {
        struct network_arp_pending_request *candidate = &network_arp_pending[i];
        if (candidate->used &&
            now.tv_sec - candidate->seen.tv_sec >
                NETWORK_ARP_REPLY_WINDOW_SECONDS)
            candidate->used = 0;
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->requester_mac, arp->sender_mac, 6) == 0 &&
            memcmp(candidate->requester_ip, arp->sender_ipv4, 4) == 0 &&
            memcmp(candidate->target_ip, arp->target_ipv4, 4) == 0) {
            slot = candidate;
            break;
        }
        if (!candidate->used) {
            if (!slot)
                slot = candidate;
        } else if (!oldest ||
            timespec_is_earlier(&candidate->seen, &oldest->seen)) {
            oldest = candidate;
        }
    }
    if (!slot)
        slot = oldest;
    if (!slot)
        return;
    memset(slot, 0, sizeof(*slot));
    slot->used = 1;
    snprintf(slot->interface_name, sizeof(slot->interface_name), "%s",
             interface_name);
    memcpy(slot->requester_mac, arp->sender_mac, 6);
    memcpy(slot->requester_ip, arp->sender_ipv4, 4);
    memcpy(slot->target_ip, arp->target_ipv4, 4);
    slot->seen = now;
}

static void
network_arp_reply_observe(const char *interface_name,
    const struct net_arp_observation *arp)
{
    struct timespec now;
    size_t i;
    char sender_ip[INET_ADDRSTRLEN], target_ip[INET_ADDRSTRLEN];
    char sender_mac[18], target_mac[18];
    int correlated = 0, target_mac_unicast;

    if (!interface_name || !arp || arp->operation != 2 || arp->gratuitous ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;
    target_mac_unicast = (arp->target_mac[0] & 1U) == 0 &&
        (arp->target_mac[0] | arp->target_mac[1] | arp->target_mac[2] |
         arp->target_mac[3] | arp->target_mac[4] | arp->target_mac[5]) != 0;
    if (!target_mac_unicast)
        return;

    for (i = 0; i < NETWORK_ARP_PENDING_MAX; i++) {
        struct network_arp_pending_request *pending = &network_arp_pending[i];
        if (!pending->used)
            continue;
        if (now.tv_sec - pending->seen.tv_sec >
            NETWORK_ARP_REPLY_WINDOW_SECONDS) {
            pending->used = 0;
            continue;
        }
        if (strcmp(pending->interface_name, interface_name) == 0 &&
            memcmp(pending->target_ip, arp->sender_ipv4, 4) == 0 &&
            memcmp(pending->requester_ip, arp->target_ipv4, 4) == 0 &&
            memcmp(pending->requester_mac, arp->target_mac, 6) == 0) {
            pending->used = 0;
            correlated = 1;
            break;
        }
    }
    if (correlated || network_arp_alert_suppressed(interface_name, arp, &now))
        return;

    (void)inet_ntop(AF_INET, arp->sender_ipv4, sender_ip, sizeof(sender_ip));
    (void)inet_ntop(AF_INET, arp->target_ipv4, target_ip, sizeof(target_ip));
    (void)snprintf(sender_mac, sizeof(sender_mac),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        arp->sender_mac[0], arp->sender_mac[1], arp->sender_mac[2],
        arp->sender_mac[3], arp->sender_mac[4], arp->sender_mac[5]);
    (void)snprintf(target_mac, sizeof(target_mac),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        arp->target_mac[0], arp->target_mac[1], arp->target_mac[2],
        arp->target_mac[3], arp->target_mac[4], arp->target_mac[5]);
    arp_unsolicited_reply_findings++;
    logger_log_rate_limited("WARN", 30,
        "ARP_ALERT rule=unsolicited_arp_reply severity=low confidence=low interface=%s sender_ipv4=%s sender_mac=%s target_ipv4=%s target_mac=%s evidence=no_matching_request_within_seconds=%u action=alert_only",
        interface_name, sender_ip, sender_mac, target_ip, target_mac,
        NETWORK_ARP_REPLY_WINDOW_SECONDS);
    network_arp_finding_record(interface_name, arp, "unsolicited_arp_reply", "low", "low");
}


#define NETWORK_ARP_FLIP_WINDOW_SECONDS 60
#define NETWORK_ARP_FLIP_THRESHOLD 3

static void
network_arp_local_ip_claim(const char *interface_name,
    const struct net_arp_observation *arp)
{
    struct ifaddrs *interfaces = NULL, *ifa;
    unsigned char local_mac[6];
    int have_local_ip = 0, have_local_mac = 0;
    char ip[INET_ADDRSTRLEN], sender_mac[18], local_mac_text[18];
    struct timespec now;

    if (!interface_name || !arp ||
        (arp->sender_mac[0] & 1U) != 0 ||
        getifaddrs(&interfaces) != 0)
        return;

    for (ifa = interfaces; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || strcmp(ifa->ifa_name, interface_name) != 0 ||
            !ifa->ifa_addr)
            continue;
        if (ifa->ifa_addr->sa_family == AF_INET) {
            const struct sockaddr_in *sin =
                (const struct sockaddr_in *)ifa->ifa_addr;
            if (memcmp(&sin->sin_addr, arp->sender_ipv4, 4) == 0)
                have_local_ip = 1;
        } else if (ifa->ifa_addr->sa_family == AF_LINK) {
            const struct sockaddr_dl *sdl =
                (const struct sockaddr_dl *)ifa->ifa_addr;
            if (sdl->sdl_alen >= 6) {
                memcpy(local_mac, (const unsigned char *)sdl->sdl_data + sdl->sdl_nlen, 6);
                have_local_mac = 1;
            }
        }
    }
    freeifaddrs(interfaces);
    if (!have_local_ip || !have_local_mac ||
        memcmp(local_mac, arp->sender_mac, 6) == 0 ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        network_arp_alert_suppressed(interface_name, arp, &now))
        return;

    (void)inet_ntop(AF_INET, arp->sender_ipv4, ip, sizeof(ip));
    (void)snprintf(sender_mac, sizeof(sender_mac),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        arp->sender_mac[0], arp->sender_mac[1], arp->sender_mac[2],
        arp->sender_mac[3], arp->sender_mac[4], arp->sender_mac[5]);
    (void)snprintf(local_mac_text, sizeof(local_mac_text),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        local_mac[0], local_mac[1], local_mac[2], local_mac[3],
        local_mac[4], local_mac[5]);
    logger_log_rate_limited("WARN", 30,
        "ARP_ALERT rule=local_ip_mac_spoof severity=critical confidence=strong interface=%s local_ipv4=%s expected_local_mac=%s observed_sender_mac=%s operation=%s gratuitous=%u action=alert_only",
        interface_name, ip, local_mac_text, sender_mac,
        arp->operation == 2 ? "reply" : "request", arp->gratuitous);
    network_arp_finding_record(interface_name, arp, "local_ip_mac_spoof", "critical", "strong");
}

static void
network_arp_trusted_mapping_observe(const char *interface_name,
    const struct net_arp_observation *arp)
{
    size_t i;
    struct timespec now;
    char ip[INET_ADDRSTRLEN], expected[18], observed[18];
    if (!interface_name || !arp ||
        (arp->sender_ipv4[0] == 0 && arp->sender_ipv4[1] == 0 &&
         arp->sender_ipv4[2] == 0 && arp->sender_ipv4[3] == 0))
        return;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        inet_ntop(AF_INET, arp->sender_ipv4, ip, sizeof(ip)) == NULL)
        return;
    for (i = 0; i < cfg.arp_trusted_mapping_count; i++) {
        if (memcmp(cfg.arp_trusted_mapping_ipv4[i], arp->sender_ipv4, 4) != 0)
            continue;
        if (memcmp(cfg.arp_trusted_mapping_mac[i], arp->sender_mac, 6) == 0)
            return;
        if (arp_trusted_mapping_last_alert[i].tv_sec != 0 &&
            memcmp(arp_trusted_mapping_last_mac[i], arp->sender_mac, 6) == 0 &&
            now.tv_sec - arp_trusted_mapping_last_alert[i].tv_sec < 30)
            return;
        (void)snprintf(expected, sizeof(expected),
            "%02x:%02x:%02x:%02x:%02x:%02x",
            cfg.arp_trusted_mapping_mac[i][0], cfg.arp_trusted_mapping_mac[i][1],
            cfg.arp_trusted_mapping_mac[i][2], cfg.arp_trusted_mapping_mac[i][3],
            cfg.arp_trusted_mapping_mac[i][4], cfg.arp_trusted_mapping_mac[i][5]);
        (void)snprintf(observed, sizeof(observed),
            "%02x:%02x:%02x:%02x:%02x:%02x",
            arp->sender_mac[0], arp->sender_mac[1], arp->sender_mac[2],
            arp->sender_mac[3], arp->sender_mac[4], arp->sender_mac[5]);
        arp_trusted_mapping_last_alert[i] = now;
        memcpy(arp_trusted_mapping_last_mac[i], arp->sender_mac, 6);
        arp_trusted_mapping_mismatch_findings++;
        logger_log_rate_limited("WARN", 30,
            "ARP_ALERT rule=trusted_ip_mac_mismatch severity=high confidence=strong interface=%s ipv4=%s expected_mac=%s observed_mac=%s operation=%s gratuitous=%u action=alert_only",
            interface_name, ip, expected, observed,
            arp->operation == 2 ? "reply" : "request", arp->gratuitous);
        network_arp_finding_record(interface_name, arp, "trusted_ip_mac_mismatch", "high", "strong");
        return;
    }
}


static void
network_finding_record(const char *interface_name, const char *ipv4,
                       const char *mac, const char *rule,
                       const char *severity, const char *confidence)
{
    struct storage_network_finding *entry;
    size_t i;
    time_t now = time(NULL);
    if (!interface_name || !ipv4 || !mac || !rule || !severity ||
        !confidence || now <= 0)
        return;

    /*
     * Coalesce repeated observations into one finding episode for the same
     * interface/IP/MAC/rule while activity continues within the inactivity
     * window. Move the refreshed episode to the tail to preserve chronology.
     */
    for (i = network_finding_count; i > 0; i--) {
        struct storage_network_finding *candidate = &network_findings[i - 1];
        if (strcmp(candidate->interface_name, interface_name) == 0 &&
            strcmp(candidate->ipv4, ipv4) == 0 &&
            strcmp(candidate->mac, mac) == 0 &&
            strcmp(candidate->rule, rule) == 0 &&
            now >= candidate->timestamp &&
            now - candidate->timestamp <= NETWORK_FINDING_EPISODE_SECONDS) {
            if (i < network_finding_count) {
                memmove(candidate, candidate + 1,
                    (network_finding_count - i) * sizeof(*candidate));
            }
            entry = &network_findings[network_finding_count - 1];
            memset(entry, 0, sizeof(*entry));
            entry->timestamp = now;
            snprintf(entry->interface_name, sizeof(entry->interface_name), "%s", interface_name);
            snprintf(entry->ipv4, sizeof(entry->ipv4), "%s", ipv4);
            snprintf(entry->mac, sizeof(entry->mac), "%s", mac);
            snprintf(entry->rule, sizeof(entry->rule), "%s", rule);
            snprintf(entry->severity, sizeof(entry->severity), "%s", severity);
            snprintf(entry->confidence, sizeof(entry->confidence), "%s", confidence);
            network_findings_dirty = 1;
            return;
        }
    }

    if (network_finding_count < NETWORK_FINDING_MAX) {
        entry = &network_findings[network_finding_count++];
    } else {
        memmove(&network_findings[0], &network_findings[1],
                (NETWORK_FINDING_MAX - 1) * sizeof(network_findings[0]));
        entry = &network_findings[NETWORK_FINDING_MAX - 1];
        network_finding_evictions++;
    }
    memset(entry, 0, sizeof(*entry));
    entry->timestamp = now;
    snprintf(entry->interface_name, sizeof(entry->interface_name), "%s", interface_name);
    snprintf(entry->ipv4, sizeof(entry->ipv4), "%s", ipv4);
    snprintf(entry->mac, sizeof(entry->mac), "%s", mac);
    snprintf(entry->rule, sizeof(entry->rule), "%s", rule);
    snprintf(entry->severity, sizeof(entry->severity), "%s", severity);
    snprintf(entry->confidence, sizeof(entry->confidence), "%s", confidence);
    network_findings_dirty = 1;
}

static void
network_arp_finding_record(const char *interface_name,
    const struct net_arp_observation *arp, const char *rule,
    const char *severity, const char *confidence)
{
    char ipv4[INET_ADDRSTRLEN], mac[18];
    static const unsigned char zero_ip[4] = {0, 0, 0, 0};
    if (!arp || memcmp(arp->sender_ipv4, zero_ip, 4) == 0 ||
        !inet_ntop(AF_INET, arp->sender_ipv4, ipv4, sizeof(ipv4))) return;
    (void)snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
        arp->sender_mac[0], arp->sender_mac[1], arp->sender_mac[2],
        arp->sender_mac[3], arp->sender_mac[4], arp->sender_mac[5]);
    network_finding_record(interface_name, ipv4, mac, rule, severity, confidence);
}

static int
network_findings_restore(void)
{
    size_t count = 0;
    if (storage_load_network_findings(network_findings, NETWORK_FINDING_MAX,
                                      &count) != 0)
        return -1;
    network_finding_count = count;
    network_findings_dirty = 0;
    network_findings_last_save = time(NULL);
    return 0;
}

static void
network_findings_flush(int force)
{
    time_t now = time(NULL);
    int rc;
    if (!network_findings_dirty || now <= 0) return;
    if (!force && network_findings_last_save > 0 &&
        now - network_findings_last_save < NETWORK_FINDING_SAVE_SECONDS)
        return;
    rc = storage_save_network_findings(network_findings, network_finding_count);
    if (rc == 0 || rc == -2) {
        network_findings_dirty = 0;
        network_findings_last_save = now;
        if (rc == -2)
            logger_log("ERROR", "Network finding history is visible but directory durability is uncertain");
    } else {
        logger_log("ERROR", "Could not persist network finding history");
    }
}

static void
network_ipv6_finding_record(const char *interface_name,
    const unsigned char address[16], const unsigned char mac_bytes[6],
    const char *rule, const char *severity, const char *confidence)
{
    struct storage_ipv6_network_finding *entry;
    char address_text[INET6_ADDRSTRLEN], mac[18];
    size_t i;
    time_t now = time(NULL);
    if (!interface_name || !address || !mac_bytes || !rule || !severity ||
        !confidence || now <= 0 || network_ipv6_is_unspecified(address) ||
        (mac_bytes[0] & 1U) != 0 ||
        !(mac_bytes[0] | mac_bytes[1] | mac_bytes[2] |
          mac_bytes[3] | mac_bytes[4] | mac_bytes[5]) ||
        !inet_ntop(AF_INET6, address, address_text, sizeof(address_text)))
        return;
    (void)snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
        mac_bytes[0], mac_bytes[1], mac_bytes[2], mac_bytes[3],
        mac_bytes[4], mac_bytes[5]);
    /*
     * Keep one persistent episode per interface/IPv6/MAC/rule during the
     * same inactivity window used by the IPv4 finding history.
     */
    for (i = ipv6_network_finding_count; i > 0; i--) {
        struct storage_ipv6_network_finding *candidate =
            &ipv6_network_findings[i - 1];
        if (strcmp(candidate->interface_name, interface_name) == 0 &&
            strcmp(candidate->ipv6, address_text) == 0 &&
            strcmp(candidate->mac, mac) == 0 &&
            strcmp(candidate->rule, rule) == 0 &&
            now >= candidate->timestamp &&
            now - candidate->timestamp <= NETWORK_FINDING_EPISODE_SECONDS) {
            if (i < ipv6_network_finding_count) {
                memmove(candidate, candidate + 1,
                    (ipv6_network_finding_count - i) * sizeof(*candidate));
            }
            entry = &ipv6_network_findings[ipv6_network_finding_count - 1];
            memset(entry, 0, sizeof(*entry));
            entry->timestamp = now;
            snprintf(entry->interface_name, sizeof(entry->interface_name), "%s",
                     interface_name);
            snprintf(entry->ipv6, sizeof(entry->ipv6), "%s", address_text);
            snprintf(entry->mac, sizeof(entry->mac), "%s", mac);
            snprintf(entry->rule, sizeof(entry->rule), "%s", rule);
            snprintf(entry->severity, sizeof(entry->severity), "%s", severity);
            snprintf(entry->confidence, sizeof(entry->confidence), "%s", confidence);
            ipv6_network_findings_dirty = 1;
            return;
        }
    }
    if (ipv6_network_finding_count < IPV6_NETWORK_FINDING_MAX) {
        entry = &ipv6_network_findings[ipv6_network_finding_count++];
    } else {
        memmove(&ipv6_network_findings[0], &ipv6_network_findings[1],
            (IPV6_NETWORK_FINDING_MAX - 1) * sizeof(ipv6_network_findings[0]));
        entry = &ipv6_network_findings[IPV6_NETWORK_FINDING_MAX - 1];
        ipv6_network_finding_evictions++;
    }
    memset(entry, 0, sizeof(*entry));
    entry->timestamp = now;
    snprintf(entry->interface_name, sizeof(entry->interface_name), "%s",
             interface_name);
    snprintf(entry->ipv6, sizeof(entry->ipv6), "%s", address_text);
    snprintf(entry->mac, sizeof(entry->mac), "%s", mac);
    snprintf(entry->rule, sizeof(entry->rule), "%s", rule);
    snprintf(entry->severity, sizeof(entry->severity), "%s", severity);
    snprintf(entry->confidence, sizeof(entry->confidence), "%s", confidence);
    ipv6_network_findings_dirty = 1;
}

static int
network_ipv6_findings_restore(void)
{
    size_t count = 0;
    if (storage_load_ipv6_network_findings(ipv6_network_findings,
            IPV6_NETWORK_FINDING_MAX, &count) != 0)
        return -1;
    ipv6_network_finding_count = count;
    ipv6_network_findings_dirty = 0;
    ipv6_network_findings_last_save = time(NULL);
    return 0;
}

static void
network_ipv6_findings_flush(int force)
{
    time_t now = time(NULL);
    int rc;
    if (!ipv6_network_findings_dirty || now <= 0) return;
    if (!force && ipv6_network_findings_last_save > 0 &&
        now - ipv6_network_findings_last_save < NETWORK_FINDING_SAVE_SECONDS)
        return;
    rc = storage_save_ipv6_network_findings(ipv6_network_findings,
                                             ipv6_network_finding_count);
    if (rc == 0 || rc == -2) {
        ipv6_network_findings_dirty = 0;
        ipv6_network_findings_last_save = now;
        if (rc == -2)
            logger_log("ERROR", "IPv6 finding history is visible but directory durability is uncertain");
    } else {
        logger_log("ERROR", "Could not persist IPv6 network finding history");
    }
}

static unsigned
network_device_unified_risk(const char *interface_name, const char *mac,
                            const char *identity_address, int identity_is_ipv6,
                            size_t *event_count, size_t *ipv4_events,
                            size_t *ipv6_events, time_t *first_seen,
                            time_t *last_seen, time_t now,
                            unsigned decay_half_life, unsigned *raw_score_out)
{
    unsigned score = 0, raw_score = 0;
    size_t i, count = 0, v4_count = 0, v6_count = 0;
    time_t first = 0, last = 0;

    /*
     * A device may be observed through both IPv4/ARP and IPv6/ND.
     * Aggregate findings by interface + Ethernet MAC so its risk does not
     * depend on which address family the operator used to query it.
     */
    for (i = 0; i < network_finding_count; i++) {
        const struct storage_network_finding *e = &network_findings[i];
        unsigned weight;
        if (strcmp(e->interface_name, interface_name) != 0 ||
            strcmp(e->mac, mac) != 0 ||
            (strcmp(mac, "-") == 0 &&
             (identity_is_ipv6 || !identity_address ||
              strcmp(e->ipv4, identity_address) != 0)))
            continue;
        weight = strcmp(e->severity, "critical") == 0 ? 40 :
                 strcmp(e->severity, "high") == 0 ? 25 :
                 strcmp(e->severity, "medium") == 0 ? 15 : 5;
        if (strcmp(e->confidence, "low") == 0) weight /= 2;
        raw_score = raw_score > 100 - weight ? 100 : raw_score + weight;
        if (now > e->timestamp && decay_half_life > 0) {
            time_t age = now - e->timestamp;
            time_t periods = age / (time_t)decay_half_life;
            weight = periods >= 7 ? 0U : weight >> (unsigned)periods;
        }
        score = score > 100 - weight ? 100 : score + weight;
        count++;
        v4_count++;
        if (e->timestamp > 0) {
            if (first == 0 || e->timestamp < first) first = e->timestamp;
            if (e->timestamp > last) last = e->timestamp;
        }
    }

    for (i = 0; i < ipv6_network_finding_count; i++) {
        const struct storage_ipv6_network_finding *e =
            &ipv6_network_findings[i];
        unsigned weight;
        if (strcmp(e->interface_name, interface_name) != 0 ||
            strcmp(e->mac, mac) != 0 ||
            (strcmp(mac, "-") == 0 &&
             (!identity_is_ipv6 || !identity_address ||
              strcmp(e->ipv6, identity_address) != 0)))
            continue;
        weight = strcmp(e->severity, "critical") == 0 ? 40 :
                 strcmp(e->severity, "high") == 0 ? 25 :
                 strcmp(e->severity, "medium") == 0 ? 15 : 5;
        if (strcmp(e->confidence, "low") == 0) weight /= 2;
        raw_score = raw_score > 100 - weight ? 100 : raw_score + weight;
        if (now > e->timestamp && decay_half_life > 0) {
            time_t age = now - e->timestamp;
            time_t periods = age / (time_t)decay_half_life;
            weight = periods >= 7 ? 0U : weight >> (unsigned)periods;
        }
        score = score > 100 - weight ? 100 : score + weight;
        count++;
        v6_count++;
        if (e->timestamp > 0) {
            if (first == 0 || e->timestamp < first) first = e->timestamp;
            if (e->timestamp > last) last = e->timestamp;
        }
    }

    if (event_count) *event_count = count;
    if (ipv4_events) *ipv4_events = v4_count;
    if (ipv6_events) *ipv6_events = v6_count;
    if (first_seen) *first_seen = first;
    if (last_seen) *last_seen = last;
    if (raw_score_out) *raw_score_out = raw_score;
    return score;
}

static int
network_device_inventory_lookup(const char *interface_name, const char *ipv4,
                                char mac[18])
{
    const struct storage_network_device *best = NULL;
    size_t i;

    if (!interface_name || !ipv4 || !mac)
        return 0;
    for (i = 0; i < network_device_inventory_count; i++) {
        const struct storage_network_device *candidate =
            &network_device_inventory[i];
        if (strcmp(candidate->interface_name, interface_name) != 0 ||
            strcmp(candidate->ipv4, ipv4) != 0)
            continue;
        if (!best || candidate->last_seen > best->last_seen)
            best = candidate;
    }
    if (!best) {
        snprintf(mac, 18, "-");
        return 0;
    }
    snprintf(mac, 18, "%s", best->mac);
    return 1;
}

static void
network_device_set_network(struct storage_network_device *entry,
    const struct airbotz_network_context *context, const char *source)
{
    size_t i, length;

    if (!entry)
        return;
    snprintf(entry->network_ssid_hex, sizeof(entry->network_ssid_hex), "-");
    snprintf(entry->network_ipv4, sizeof(entry->network_ipv4), "-");
    entry->network_prefix = 0;
    snprintf(entry->network_source, sizeof(entry->network_source), "%s",
             context && context->ipv4_network[0] && source ?
                 source : "unknown");
    if (!context || !context->ipv4_network[0])
        return;
    snprintf(entry->network_ipv4, sizeof(entry->network_ipv4), "%s",
             context->ipv4_network);
    entry->network_prefix = context->ipv4_prefix;
    length = strnlen(context->ssid, sizeof(context->ssid));
    if (length > 0 && length <= AIRBOTZ_NETWORK_SSID_MAX - 1) {
        for (i = 0; i < length; i++)
            (void)snprintf(entry->network_ssid_hex + i * 2U,
                sizeof(entry->network_ssid_hex) - i * 2U, "%02x",
                (unsigned char)context->ssid[i]);
        entry->network_ssid_hex[length * 2U] = '\0';
    }
}

static int
network_device_legacy_context_read(struct airbotz_network_context *context)
{
    char interfaces[sizeof(cfg.network_interfaces)], *save = NULL, *name;
    struct airbotz_network_context first, candidate;
    int have_first = 0;

    if (!context)
        return -1;
    snprintf(interfaces, sizeof(interfaces), "%s", cfg.network_interfaces);
    for (name = strtok_r(interfaces, ",", &save); name;
         name = strtok_r(NULL, ",", &save)) {
        size_t length;
        while (*name == ' ' || *name == '\t')
            name++;
        length = strlen(name);
        while (length > 0 &&
               (name[length - 1] == ' ' || name[length - 1] == '\t'))
            name[--length] = '\0';
        if (!*name)
            continue;
        memset(&candidate, 0, sizeof(candidate));
        if (airbotz_network_context_read(name, &candidate) != 0)
            continue;
        if (candidate.wireless_context_available) {
            *context = candidate;
            return 0;
        }
        if (!have_first) {
            first = candidate;
            have_first = 1;
        }
    }
    if (have_first) {
        *context = first;
        return 0;
    }
    return -1;
}

static void
network_device_inventory_observe(const char *interface_name,
                                 const struct net_arp_observation *arp)
{
    struct storage_network_device *entry = NULL;
    struct storage_network_device network_identity;
    size_t i, oldest = 0, slot_index;
    time_t now = time(NULL);
    char ip[INET_ADDRSTRLEN], mac[18];

    if (!interface_name || !arp || now <= 0 ||
        inet_ntop(AF_INET, arp->sender_ipv4, ip, sizeof(ip)) == NULL)
        return;
    memset(&network_identity, 0, sizeof(network_identity));
    snprintf(network_identity.network_ssid_hex,
             sizeof(network_identity.network_ssid_hex), "-");
    snprintf(network_identity.network_ipv4,
             sizeof(network_identity.network_ipv4), "-");
    snprintf(network_identity.network_source,
             sizeof(network_identity.network_source), "unknown");
    for (slot_index = 0; slot_index < network_slot_count; slot_index++) {
        if (strcmp(network_slots[slot_index].name, interface_name) == 0) {
            network_device_set_network(&network_identity,
                &network_slots[slot_index].network_context, "observed");
            break;
        }
    }
    (void)snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
        arp->sender_mac[0], arp->sender_mac[1], arp->sender_mac[2],
        arp->sender_mac[3], arp->sender_mac[4], arp->sender_mac[5]);

    for (i = 0; i < network_device_inventory_count; i++) {
        struct storage_network_device *candidate = &network_device_inventory[i];
        if (strcmp(candidate->interface_name, interface_name) == 0 &&
            strcmp(candidate->ipv4, ip) == 0 &&
            strcmp(candidate->mac, mac) == 0 &&
            strcmp(candidate->network_ssid_hex, network_identity.network_ssid_hex) == 0 &&
            strcmp(candidate->network_ipv4, network_identity.network_ipv4) == 0 &&
            candidate->network_prefix == network_identity.network_prefix) {
            entry = candidate;
            break;
        }
        if (network_device_inventory[i].last_seen <
            network_device_inventory[oldest].last_seen)
            oldest = i;
    }
    if (!entry) {
        if (network_device_inventory_count < NETWORK_DEVICE_INVENTORY_MAX) {
            entry = &network_device_inventory[network_device_inventory_count++];
        } else {
            entry = &network_device_inventory[oldest];
            network_device_inventory_evictions++;
        }
        memset(entry, 0, sizeof(*entry));
        snprintf(entry->interface_name, sizeof(entry->interface_name), "%s",
                 interface_name);
        snprintf(entry->ipv4, sizeof(entry->ipv4), "%s", ip);
        snprintf(entry->mac, sizeof(entry->mac), "%s", mac);
        snprintf(entry->network_ssid_hex, sizeof(entry->network_ssid_hex), "%s",
                 network_identity.network_ssid_hex);
        snprintf(entry->network_ipv4, sizeof(entry->network_ipv4), "%s",
                 network_identity.network_ipv4);
        entry->network_prefix = network_identity.network_prefix;
        snprintf(entry->network_source, sizeof(entry->network_source), "%s",
                 network_identity.network_source);
        entry->first_seen = now;
        entry->observations = 1;
    } else {
        if (entry->last_seen > 0 && now > entry->last_seen &&
            now - entry->last_seen >= 300 &&
            entry->reappearances < UINT32_MAX)
            entry->reappearances++;
        if (entry->observations < UINT64_MAX)
            entry->observations++;
        /* A fresh passive observation corroborates a formerly assumed row. */
        if (strcmp(entry->network_source, "observed") != 0 &&
            strcmp(network_identity.network_source, "observed") == 0) {
            snprintf(entry->network_source, sizeof(entry->network_source),
                     "observed");
        }
    }
    entry->last_seen = now;
    network_device_inventory_dirty = 1;
}

static int
device_labels_restore(void)
{
    size_t count = 0;
    if (storage_load_device_labels(device_labels, DEVICE_LABEL_MAX, &count) != 0)
        return -1;
    device_label_count = count;
    return 0;
}

static int
arp_trusted_parse_identity(const char *ipv4, const char *mac,
                           char canonical_ip[16], char canonical_mac[18])
{
    unsigned char address[4];
    unsigned octets[6];
    char extra;
    size_t i;
    if (!ipv4 || !mac || inet_pton(AF_INET, ipv4, address) != 1 ||
        !inet_ntop(AF_INET, address, canonical_ip, 16) ||
        strcmp(ipv4, canonical_ip) != 0 ||
        address[0] == 0 || address[0] >= 224 ||
        (address[0] == 255 && address[1] == 255 &&
         address[2] == 255 && address[3] == 255) ||
        strlen(mac) != 17 || mac[2] != ':' || mac[5] != ':' ||
        mac[8] != ':' || mac[11] != ':' || mac[14] != ':' ||
        sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x%c",
               &octets[0], &octets[1], &octets[2], &octets[3],
               &octets[4], &octets[5], &extra) != 6)
        return -1;
    for (i = 0; i < 6; i++) if (octets[i] > 255) return -1;
    if ((octets[0] & 1U) || (octets[0] == 0 && octets[1] == 0 &&
        octets[2] == 0 && octets[3] == 0 && octets[4] == 0 &&
        octets[5] == 0))
        return -1;
    for (i = 0; i < 6; i++)
        (void)snprintf(canonical_mac + i * 3, 4,
                       i == 5 ? "%02x" : "%02x:", octets[i]);
    return 0;
}


static struct storage_ipv6_trusted_router
    ipv6_trusted_dynamic[STORAGE_IPV6_TRUSTED_ROUTER_MAX];
static size_t ipv6_trusted_dynamic_count;

static int
ipv6_trusted_parse(const char *address_text, const char *mac_text,
                   char canonical_address[INET6_ADDRSTRLEN],
                   char canonical_mac[18], unsigned char mac_bytes[6])
{
    struct in6_addr address;
    unsigned values[6];
    char extra;
    size_t i;
    if (!address_text || !mac_text ||
        inet_pton(AF_INET6, address_text, &address) != 1 ||
        !IN6_IS_ADDR_LINKLOCAL(&address) ||
        !inet_ntop(AF_INET6, &address, canonical_address, INET6_ADDRSTRLEN) ||
        strlen(mac_text) != 17 || mac_text[2] != ':' || mac_text[5] != ':' ||
        mac_text[8] != ':' || mac_text[11] != ':' || mac_text[14] != ':' ||
        sscanf(mac_text, "%2x:%2x:%2x:%2x:%2x:%2x%c",
               &values[0], &values[1], &values[2], &values[3],
               &values[4], &values[5], &extra) != 6)
        return -1;
    for (i = 0; i < 6; i++) if (values[i] > 255) return -1;
    if ((values[0] & 1U) || !(values[0] | values[1] | values[2] |
        values[3] | values[4] | values[5])) return -1;
    for (i = 0; i < 6; i++) {
        mac_bytes[i] = (unsigned char)values[i];
        (void)snprintf(canonical_mac + i * 3, 4,
                       i == 5 ? "%02x" : "%02x:", values[i]);
    }    return 0;
}

static int
ipv6_trusted_dynamic_restore(void)
{
    struct storage_ipv6_trusted_router loaded[STORAGE_IPV6_TRUSTED_ROUTER_MAX];
    size_t count = 0, i, j;
    if (storage_load_ipv6_trusted_routers(loaded,
            STORAGE_IPV6_TRUSTED_ROUTER_MAX, &count) != 0) return -1;
    for (i = 0; i < count; i++) {
        char address[INET6_ADDRSTRLEN], mac[18];
        unsigned char bytes[6];
        struct in6_addr parsed;
        int duplicate = 0;
        if (ipv6_trusted_parse(loaded[i].address, loaded[i].mac,
                               address, mac, bytes) != 0 ||
            inet_pton(AF_INET6, address, &parsed) != 1) return -1;
        for (j = 0; j < cfg.ipv6_trusted_router_count; j++) {
            if (memcmp(cfg.ipv6_trusted_router_address[j], &parsed, 16) != 0)
                continue;
            if (memcmp(cfg.ipv6_trusted_router_mac[j], bytes, 6) != 0)
                return -1;
            duplicate = 1;
            break;
        }
        if (duplicate) continue;
        if (cfg.ipv6_trusted_router_count >= 32 ||
            ipv6_trusted_dynamic_count >= STORAGE_IPV6_TRUSTED_ROUTER_MAX)
            return -1;
        for (j = 0; j < i; j++)
            if (strcmp(loaded[j].address, address) == 0) return -1;
        ipv6_trusted_dynamic[ipv6_trusted_dynamic_count++] = loaded[i];
        memcpy(cfg.ipv6_trusted_router_address[cfg.ipv6_trusted_router_count],
               &parsed, 16);
        memcpy(cfg.ipv6_trusted_router_mac[cfg.ipv6_trusted_router_count],
               bytes, 6);
        cfg.ipv6_trusted_router_count++;
    }
    return 0;
}

static int
ipv6_trusted_add(const char *address_text, const char *mac_text,
                 char *response, size_t response_size)
{
    struct storage_ipv6_trusted_router entry;
    struct in6_addr address;
    unsigned char mac_bytes[6];
    char canonical[INET6_ADDRSTRLEN], mac[18];
    size_t i;
    int rc;
    if (ipv6_trusted_parse(address_text, mac_text, canonical, mac,
                           mac_bytes) != 0) {
        snprintf(response, response_size,
                 "ERROR expected a link-local IPv6 address and unicast MAC\n");
        return -1;
    }
    (void)inet_pton(AF_INET6, canonical, &address);
    for (i = 0; i < cfg.ipv6_trusted_router_count; i++) {
        if (memcmp(cfg.ipv6_trusted_router_address[i], &address, 16) != 0)
            continue;
        if (memcmp(cfg.ipv6_trusted_router_mac[i], mac_bytes, 6) == 0) {
            snprintf(response, response_size, "OK router already trusted\n");
            return 0;
        }
        snprintf(response, response_size,
                 "ERROR IPv6 address already has a different trusted MAC\n");
        return -1;
    }
    if (cfg.ipv6_trusted_router_count >= 32 ||
        ipv6_trusted_dynamic_count >= STORAGE_IPV6_TRUSTED_ROUTER_MAX) {
        snprintf(response, response_size, "ERROR trusted router capacity reached\n");
        return -1;
    }
    memset(&entry, 0, sizeof(entry));
    snprintf(entry.address, sizeof(entry.address), "%s", canonical);
    snprintf(entry.mac, sizeof(entry.mac), "%s", mac);
    ipv6_trusted_dynamic[ipv6_trusted_dynamic_count] = entry;
    rc = storage_save_ipv6_trusted_routers(ipv6_trusted_dynamic,
                                            ipv6_trusted_dynamic_count + 1);
    if (rc == -1) {
        snprintf(response, response_size, "ERROR could not persist trusted router\n");
        return -1;
    }
    ipv6_trusted_dynamic_count++;
    memcpy(cfg.ipv6_trusted_router_address[cfg.ipv6_trusted_router_count],
           &address, 16);
    memcpy(cfg.ipv6_trusted_router_mac[cfg.ipv6_trusted_router_count],
           mac_bytes, 6);
    cfg.ipv6_trusted_router_count++;
    logger_log("INFO",
        "IPV6_TRUSTED_ROUTER_ADD address=%s mac=%s durability=%s",
        canonical, mac, rc == -2 ? "uncertain" : "confirmed");
    if (rc == -2) {
        snprintf(response, response_size,
                 "ERROR router saved but directory durability is uncertain\n");
        return -1;
    }
    snprintf(response, response_size, "OK trusted IPv6 router added\n");
    return 0;
}

static int
ipv6_trusted_remove(const char *address_text, char *response,
                    size_t response_size)
{
    struct in6_addr address;
    char canonical[INET6_ADDRSTRLEN];
    size_t i, index;
    int rc;
    if (!address_text || inet_pton(AF_INET6, address_text, &address) != 1 ||
        !IN6_IS_ADDR_LINKLOCAL(&address) ||
        !inet_ntop(AF_INET6, &address, canonical, sizeof(canonical)) ||
        strcmp(address_text, canonical) != 0) {
        snprintf(response, response_size, "ERROR invalid canonical link-local IPv6 address\n");
        return -1;
    }
    for (i = 0; i < cfg.ipv6_trusted_router_count; i++) {
        if (memcmp(cfg.ipv6_trusted_router_address[i], &address, 16) != 0)
            continue;
        for (index = 0; index < ipv6_trusted_dynamic_count; index++)
            if (strcmp(ipv6_trusted_dynamic[index].address, canonical) == 0)
                break;
        if (index == ipv6_trusted_dynamic_count) {
            snprintf(response, response_size,
                     "ERROR router is defined in configuration and cannot be removed dynamically\n");
            return -1;
        }
        memmove(&ipv6_trusted_dynamic[index], &ipv6_trusted_dynamic[index + 1],
            (ipv6_trusted_dynamic_count - index - 1) * sizeof(ipv6_trusted_dynamic[0]));
        ipv6_trusted_dynamic_count--;
        rc = storage_save_ipv6_trusted_routers(ipv6_trusted_dynamic,
                                                ipv6_trusted_dynamic_count);
        if (rc == -1) {
            memmove(&ipv6_trusted_dynamic[index + 1], &ipv6_trusted_dynamic[index],
                (ipv6_trusted_dynamic_count - index) * sizeof(ipv6_trusted_dynamic[0]));
            /* Restore the removed entry from the active config identity. */
            ipv6_trusted_dynamic[index] = (struct storage_ipv6_trusted_router){0};
            (void)snprintf(ipv6_trusted_dynamic[index].address,
                           sizeof(ipv6_trusted_dynamic[index].address), "%s", canonical);
            (void)snprintf(ipv6_trusted_dynamic[index].mac,
                           sizeof(ipv6_trusted_dynamic[index].mac),
                           "%02x:%02x:%02x:%02x:%02x:%02x",
                           cfg.ipv6_trusted_router_mac[i][0], cfg.ipv6_trusted_router_mac[i][1],
                           cfg.ipv6_trusted_router_mac[i][2], cfg.ipv6_trusted_router_mac[i][3],
                           cfg.ipv6_trusted_router_mac[i][4], cfg.ipv6_trusted_router_mac[i][5]);
            ipv6_trusted_dynamic_count++;
            snprintf(response, response_size, "ERROR could not persist trusted router removal\n");
            return -1;
        }
        memmove(&cfg.ipv6_trusted_router_address[i],
                &cfg.ipv6_trusted_router_address[i + 1],
                (cfg.ipv6_trusted_router_count - i - 1) * 16);
        memmove(&cfg.ipv6_trusted_router_mac[i],
                &cfg.ipv6_trusted_router_mac[i + 1],
                (cfg.ipv6_trusted_router_count - i - 1) * 6);
        cfg.ipv6_trusted_router_count--;
        logger_log("INFO", "IPV6_TRUSTED_ROUTER_REMOVE address=%s durability=%s",
                   canonical, rc == -2 ? "uncertain" : "confirmed");
        snprintf(response, response_size, rc == -2 ?
            "ERROR router removed but directory durability is uncertain\n" :
            "OK trusted IPv6 router removed\n");
        return rc == -2 ? -1 : 0;
    }
    snprintf(response, response_size, "ERROR trusted IPv6 router not found\n");
    return -1;
}

static int
arp_trusted_dynamic_restore(void)
{
    struct storage_arp_trusted_mapping loaded[STORAGE_ARP_TRUSTED_MAX];
    size_t count = 0, i, j;
    if (storage_load_arp_trusted(loaded, STORAGE_ARP_TRUSTED_MAX, &count) != 0)
        return -1;
    for (i = 0; i < count; i++) {
        unsigned char address[4];
        unsigned mac_bytes[6];
        char canonical_ip[16], canonical_mac[18], extra;
        int duplicate = 0;
        if (arp_trusted_parse_identity(loaded[i].ipv4, loaded[i].mac,
                                       canonical_ip, canonical_mac) != 0 ||
            inet_pton(AF_INET, canonical_ip, address) != 1 ||
            sscanf(canonical_mac, "%2x:%2x:%2x:%2x:%2x:%2x%c",
                   &mac_bytes[0], &mac_bytes[1], &mac_bytes[2],
                   &mac_bytes[3], &mac_bytes[4], &mac_bytes[5], &extra) != 6)
            return -1;
        for (j = 0; j < cfg.arp_trusted_mapping_count; j++) {
            if (memcmp(cfg.arp_trusted_mapping_ipv4[j], address, 4) != 0)
                continue;
            if (cfg.arp_trusted_mapping_mac[j][0] != mac_bytes[0] ||
                cfg.arp_trusted_mapping_mac[j][1] != mac_bytes[1] ||
                cfg.arp_trusted_mapping_mac[j][2] != mac_bytes[2] ||
                cfg.arp_trusted_mapping_mac[j][3] != mac_bytes[3] ||
                cfg.arp_trusted_mapping_mac[j][4] != mac_bytes[4] ||
                cfg.arp_trusted_mapping_mac[j][5] != mac_bytes[5])
                return -1;
            duplicate = 1;
            break;
        }
        if (duplicate) continue;
        if (cfg.arp_trusted_mapping_count >= STORAGE_ARP_TRUSTED_MAX ||
            arp_trusted_dynamic_count >= STORAGE_ARP_TRUSTED_MAX)
            return -1;
        for (j = 0; j < i; j++)
            if (strcmp(loaded[j].ipv4, loaded[i].ipv4) == 0)
                return -1;
        memcpy(&arp_trusted_dynamic[arp_trusted_dynamic_count++],
               &loaded[i], sizeof(loaded[i]));
        memcpy(cfg.arp_trusted_mapping_ipv4[cfg.arp_trusted_mapping_count],
               address, 4);
        if (inet_pton(AF_INET, loaded[i].ipv4,
                      cfg.arp_trusted_mapping_ipv4[cfg.arp_trusted_mapping_count]) != 1)
            return -1;
        {
            unsigned octets[6];
            char extra;
            if (sscanf(loaded[i].mac, "%2x:%2x:%2x:%2x:%2x:%2x%c",
                       &octets[0], &octets[1], &octets[2], &octets[3],
                       &octets[4], &octets[5], &extra) != 6)
                return -1;
            for (j = 0; j < 6; j++)
                cfg.arp_trusted_mapping_mac[cfg.arp_trusted_mapping_count][j] =
                    (unsigned char)octets[j];
        }
        cfg.arp_trusted_mapping_count++;
    }
    return 0;
}

static int
arp_trusted_mapping_add(const char *ipv4, const char *mac,
                        char *response, size_t response_size)
{
    struct storage_arp_trusted_mapping entry;
    unsigned char address[4];
    unsigned octets[6];
    char canonical_ip[16], canonical_mac[18], extra;
    size_t i, j;
    int rc;
    if (arp_trusted_parse_identity(ipv4, mac, canonical_ip, canonical_mac) != 0) {
        snprintf(response, response_size, "ERROR invalid IPv4 or unicast MAC\n");
        return -1;
    }
    if (inet_pton(AF_INET, canonical_ip, address) != 1 ||
        sscanf(canonical_mac, "%2x:%2x:%2x:%2x:%2x:%2x%c",
               &octets[0], &octets[1], &octets[2], &octets[3],
               &octets[4], &octets[5], &extra) != 6)
        return -1;
    for (i = 0; i < cfg.arp_trusted_mapping_count; i++) {
        if (memcmp(cfg.arp_trusted_mapping_ipv4[i], address, 4) != 0)
            continue;
        if (cfg.arp_trusted_mapping_mac[i][0] == octets[0] &&
            cfg.arp_trusted_mapping_mac[i][1] == octets[1] &&
            cfg.arp_trusted_mapping_mac[i][2] == octets[2] &&
            cfg.arp_trusted_mapping_mac[i][3] == octets[3] &&
            cfg.arp_trusted_mapping_mac[i][4] == octets[4] &&
            cfg.arp_trusted_mapping_mac[i][5] == octets[5]) {
            snprintf(response, response_size, "OK mapping already trusted\n");
            return 0;
        }
        snprintf(response, response_size,
                 "ERROR IPv4 already has a different trusted MAC; remove it first if intentional\n");
        return -1;
    }
    if (cfg.arp_trusted_mapping_count >= STORAGE_ARP_TRUSTED_MAX ||
        arp_trusted_dynamic_count >= STORAGE_ARP_TRUSTED_MAX) {
        snprintf(response, response_size, "ERROR trusted mapping capacity reached\n");
        return -1;
    }
    for (i = 0; i < arp_trusted_dynamic_count; i++)
        if (strcmp(arp_trusted_dynamic[i].ipv4, canonical_ip) == 0) {
            snprintf(response, response_size, "ERROR IPv4 already exists in dynamic trust store\n");
            return -1;
        }
    memset(&entry, 0, sizeof(entry));
    snprintf(entry.ipv4, sizeof(entry.ipv4), "%s", canonical_ip);
    snprintf(entry.mac, sizeof(entry.mac), "%s", canonical_mac);
    arp_trusted_dynamic[arp_trusted_dynamic_count] = entry;
    rc = storage_save_arp_trusted(arp_trusted_dynamic,
                                  arp_trusted_dynamic_count + 1);
    if (rc == -1) {
        snprintf(response, response_size, "ERROR could not persist trusted mapping\n");
        return -1;
    }
    arp_trusted_dynamic_count++;
    memcpy(cfg.arp_trusted_mapping_ipv4[cfg.arp_trusted_mapping_count],
           address, 4);
    for (j = 0; j < 6; j++)
        cfg.arp_trusted_mapping_mac[cfg.arp_trusted_mapping_count][j] =
            (unsigned char)octets[j];
    memset(&arp_trusted_mapping_last_alert[cfg.arp_trusted_mapping_count], 0,
           sizeof(arp_trusted_mapping_last_alert[0]));
    memset(arp_trusted_mapping_last_mac[cfg.arp_trusted_mapping_count], 0, 6);
    cfg.arp_trusted_mapping_count++;
    logger_log("INFO",
        "ARP_TRUSTED_MAPPING_ADD ipv4=%s mac=%s source=runtime durability=%s",
        canonical_ip, canonical_mac, rc == -2 ? "uncertain" : "confirmed");
    if (rc == -2) {
        snprintf(response, response_size,
                 "ERROR mapping saved but directory durability is uncertain\n");
        return -1;
    }
    snprintf(response, response_size, "OK trusted mapping added\n");
    return 0;
}

static int
arp_trusted_mapping_remove(const char *ipv4, char *response,
                           size_t response_size)
{
    unsigned char address[4];
    char canonical[16];
    size_t i, index;
    int rc;
    if (inet_pton(AF_INET, ipv4, address) != 1 ||
        !inet_ntop(AF_INET, address, canonical, sizeof(canonical)) ||
        strcmp(ipv4, canonical) != 0) {
        snprintf(response, response_size, "ERROR invalid canonical IPv4\n");
        return -1;
    }
    for (i = 0; i < cfg.arp_trusted_mapping_count; i++) {
        if (memcmp(cfg.arp_trusted_mapping_ipv4[i], address, 4) == 0) {
            size_t d;
            for (d = 0; d < arp_trusted_dynamic_count; d++)
                if (strcmp(arp_trusted_dynamic[d].ipv4, canonical) == 0)
                    break;
            if (d == arp_trusted_dynamic_count) {
                snprintf(response, response_size,
                         "ERROR mapping comes from airbotz.conf and cannot be removed by this command\n");
                return -1;
            }
            break;
        }
    }
    for (index = 0; index < arp_trusted_dynamic_count; index++)
        if (strcmp(arp_trusted_dynamic[index].ipv4, canonical) == 0)
            break;
    if (index == arp_trusted_dynamic_count) {
        snprintf(response, response_size, "ERROR trusted mapping not found\n");
        return -1;
    }
    {
        struct storage_arp_trusted_mapping previous[STORAGE_ARP_TRUSTED_MAX];
        size_t previous_count = arp_trusted_dynamic_count;
        memcpy(previous, arp_trusted_dynamic,
               previous_count * sizeof(previous[0]));
        memmove(&arp_trusted_dynamic[index], &arp_trusted_dynamic[index + 1],
                (previous_count - index - 1) * sizeof(arp_trusted_dynamic[0]));
        arp_trusted_dynamic_count--;
        rc = storage_save_arp_trusted(arp_trusted_dynamic,
                                      arp_trusted_dynamic_count);
        if (rc == -1) {
            memcpy(arp_trusted_dynamic, previous,
                   previous_count * sizeof(previous[0]));
            arp_trusted_dynamic_count = previous_count;
            snprintf(response, response_size, "ERROR could not persist mapping removal\n");
            return -1;
        }
        for (i = 0; i < cfg.arp_trusted_mapping_count; i++) {
            if (memcmp(cfg.arp_trusted_mapping_ipv4[i], address, 4) == 0) {
                memmove(&cfg.arp_trusted_mapping_ipv4[i],
                        &cfg.arp_trusted_mapping_ipv4[i + 1],
                        (cfg.arp_trusted_mapping_count - i - 1) * 4);
                memmove(&cfg.arp_trusted_mapping_mac[i],
                        &cfg.arp_trusted_mapping_mac[i + 1],
                        (cfg.arp_trusted_mapping_count - i - 1) * 6);
                memmove(&arp_trusted_mapping_last_alert[i],
                        &arp_trusted_mapping_last_alert[i + 1],
                        (cfg.arp_trusted_mapping_count - i - 1) *
                        sizeof(arp_trusted_mapping_last_alert[0]));
                memmove(&arp_trusted_mapping_last_mac[i],
                        &arp_trusted_mapping_last_mac[i + 1],
                        (cfg.arp_trusted_mapping_count - i - 1) *
                        sizeof(arp_trusted_mapping_last_mac[0]));
                cfg.arp_trusted_mapping_count--;
                memset(&arp_trusted_mapping_last_alert[cfg.arp_trusted_mapping_count],
                       0, sizeof(arp_trusted_mapping_last_alert[0]));
                memset(arp_trusted_mapping_last_mac[cfg.arp_trusted_mapping_count],
                       0, sizeof(arp_trusted_mapping_last_mac[0]));
                break;
            }
        }
        logger_log("INFO",
            "ARP_TRUSTED_MAPPING_REMOVE ipv4=%s source=runtime durability=%s",
            canonical, rc == -2 ? "uncertain" : "confirmed");
        if (rc == -2) {
            snprintf(response, response_size,
                     "ERROR mapping removed but directory durability is uncertain\n");
            return -1;
        }
    }
    snprintf(response, response_size, "OK trusted mapping removed\n");
    return 0;
}

static int
device_label_valid_token(const char *value, size_t max_length)
{
    size_t i, n;
    if (!value || !(n = strlen(value)) || n > max_length) return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)value[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.'))
            return 0;
    }
    return 1;
}

static const char *
device_label_lookup(const char *interface_name, const char *ipv4,
                    const char *mac)
{
    size_t i;
    for (i = 0; i < device_label_count; i++)
        if (strcmp(device_labels[i].interface_name, interface_name) == 0 &&
            strcmp(device_labels[i].ipv4, ipv4) == 0 &&
            strcmp(device_labels[i].mac, mac) == 0)
            return device_labels[i].label;
    return "-";
}

static int
device_label_save(void)
{
    int rc = storage_save_device_labels(device_labels, device_label_count);
    if (rc == -2)
        logger_log("ERROR", "Device labels replaced but directory durability is uncertain");
    return rc;
}


static void
ipv6_device_inventory_observe(const char *interface_name,
    const struct net_ipv6_nd_observation *nd)
{
    const unsigned char *address;
    struct storage_ipv6_device *entry = NULL;
    size_t i, oldest = 0;
    time_t now = time(NULL);
    char address_text[INET6_ADDRSTRLEN], mac[18];
    const unsigned char *m;
    if (!interface_name || !nd || now <= 0) return;
    if (nd->icmpv6_type == 136)
        address = nd->target;
    else if (!network_ipv6_is_unspecified(nd->source))
        address = nd->source;
    else if (nd->icmpv6_type == 135)
        address = nd->target;
    else
        return;
    m = nd->ethernet_source;
    if (!address || network_ipv6_is_unspecified(address) ||
        address[0] == 0xff ||
        (m[0] & 1U) != 0 ||
        !(m[0] | m[1] | m[2] | m[3] | m[4] | m[5]) ||
        !inet_ntop(AF_INET6, address, address_text, sizeof(address_text)))
        return;
    (void)snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
        m[0], m[1], m[2], m[3], m[4], m[5]);
    for (i = 0; i < ipv6_device_inventory_count; i++) {
        struct storage_ipv6_device *candidate = &ipv6_device_inventory[i];
        if (strcmp(candidate->interface_name, interface_name) == 0 &&
            strcmp(candidate->ipv6, address_text) == 0 &&
            strcmp(candidate->mac, mac) == 0) {
            entry = candidate;
            break;
        }
        if (ipv6_device_inventory[i].last_seen <
            ipv6_device_inventory[oldest].last_seen)
            oldest = i;
    }
    if (!entry) {
        if (ipv6_device_inventory_count < IPV6_DEVICE_INVENTORY_MAX)
            entry = &ipv6_device_inventory[ipv6_device_inventory_count++];
        else {
            entry = &ipv6_device_inventory[oldest];
            ipv6_device_inventory_evictions++;
        }
        memset(entry, 0, sizeof(*entry));
        snprintf(entry->interface_name, sizeof(entry->interface_name), "%s", interface_name);
        snprintf(entry->ipv6, sizeof(entry->ipv6), "%s", address_text);
        snprintf(entry->mac, sizeof(entry->mac), "%s", mac);
        entry->first_seen = now;
        entry->observations = 1;
    } else if (entry->observations < UINT64_MAX) {
        entry->observations++;
    }
    entry->last_seen = now;
    ipv6_device_inventory_dirty = 1;
}

static int
ipv6_device_inventory_restore(void)
{
    size_t count = 0;
    if (storage_load_ipv6_devices(ipv6_device_inventory,
            IPV6_DEVICE_INVENTORY_MAX, &count) != 0)
        return -1;
    ipv6_device_inventory_count = count;
    ipv6_device_inventory_dirty = 0;
    ipv6_device_inventory_last_save = time(NULL);
    return 0;
}

static void
ipv6_device_inventory_flush(int force)
{
    time_t now = time(NULL);
    int rc;
    if (!ipv6_device_inventory_dirty || now <= 0) return;
    if (!force && ipv6_device_inventory_last_save > 0 &&
        now - ipv6_device_inventory_last_save < NETWORK_DEVICE_INVENTORY_SAVE_SECONDS)
        return;
    rc = storage_save_ipv6_devices(ipv6_device_inventory,
                                   ipv6_device_inventory_count);
    if (rc == 0 || rc == -2) {
        ipv6_device_inventory_dirty = 0;
        ipv6_device_inventory_last_save = now;
        if (rc == -2)
            logger_log("ERROR", "IPv6 device inventory replacement is visible but directory durability is uncertain");
    } else {
        logger_log("ERROR", "Could not persist IPv6 device inventory");
    }
}

static int
network_device_inventory_restore(void)
{
    size_t count = 0, i, used = 0;
    int migrated = 0, have_legacy_context;
    struct airbotz_network_context legacy_context;
    if (storage_load_network_devices(network_device_inventory,
            NETWORK_DEVICE_INVENTORY_MAX, &count) != 0)
        return -1;
    memset(&legacy_context, 0, sizeof(legacy_context));
    have_legacy_context =
        network_device_legacy_context_read(&legacy_context) == 0;

    /*
     * Old records did not store network identity. The operator has confirmed
     * that the existing inventory belongs to one LAN, so assign the current
     * preferred configured network context (wireless when available) once
     * to every legacy row. This is a one-time assumption, not packet evidence.
     */
    for (i = 0; i < count; i++) {
        struct storage_network_device current = network_device_inventory[i];
        unsigned octets[6];
        char extra;
        size_t j;
        if ((strcmp(current.network_source, "unknown") == 0 ||
             !current.network_source[0]) &&
            have_legacy_context && legacy_context.ipv4_network[0]) {
            network_device_set_network(&current, &legacy_context,
                                       "legacy_assumed");
            migrated = 1;
        }
        if (sscanf(current.mac, "%2x:%2x:%2x:%2x:%2x:%2x%c",
                &octets[0], &octets[1], &octets[2],
                &octets[3], &octets[4], &octets[5], &extra) != 6)
            return -1;
        (void)snprintf(current.mac, sizeof(current.mac),
            "%02x:%02x:%02x:%02x:%02x:%02x",
            octets[0], octets[1], octets[2],
            octets[3], octets[4], octets[5]);

        for (j = 0; j < used; j++) {
            struct storage_network_device *known = &network_device_inventory[j];
            if (strcmp(known->interface_name, current.interface_name) == 0 &&
                strcmp(known->ipv4, current.ipv4) == 0 &&
                strcmp(known->mac, current.mac) == 0 &&
                strcmp(known->network_ssid_hex, current.network_ssid_hex) == 0 &&
                strcmp(known->network_ipv4, current.network_ipv4) == 0 &&
                known->network_prefix == current.network_prefix)
                break;
        }
        if (j < used) {
            struct storage_network_device *known = &network_device_inventory[j];
            if (current.first_seen < known->first_seen)
                known->first_seen = current.first_seen;
            if (current.last_seen > known->last_seen)
                known->last_seen = current.last_seen;
            if (UINT64_MAX - known->observations < current.observations)
                known->observations = UINT64_MAX;
            else
                known->observations += current.observations;
            if (UINT32_MAX - known->reappearances < current.reappearances)
                known->reappearances = UINT32_MAX;
            else
                known->reappearances += current.reappearances;
            if (strcmp(current.network_source, "observed") == 0)
                snprintf(known->network_source,
                         sizeof(known->network_source), "observed");
            continue;
        }
        network_device_inventory[used++] = current;
    }
    network_device_inventory_count = used;
    network_device_inventory_dirty = (used != count) || migrated;
    network_device_inventory_last_save = migrated ? 0 : time(NULL);
    return 0;
}

static void
network_device_inventory_flush(int force)
{
    time_t now = time(NULL);
    int rc;
    if (!network_device_inventory_dirty || now <= 0)
        return;
    if (!force && network_device_inventory_last_save > 0 &&
        now - network_device_inventory_last_save <
            NETWORK_DEVICE_INVENTORY_SAVE_SECONDS)
        return;
    rc = storage_save_network_devices(network_device_inventory,
                                      network_device_inventory_count);
    if (rc == 0 || rc == -2) {
        network_device_inventory_dirty = 0;
        network_device_inventory_last_save = now;
        if (rc == -2)
            logger_log("ERROR", "Network device inventory replacement is visible but directory durability is uncertain");
    } else {
        logger_log("ERROR", "Could not persist network device inventory");
    }
}

static void
network_arp_observed(const char *interface_name,
    const struct net_arp_observation *arp)
{
    struct network_arp_neighbor *entry = NULL, *oldest = NULL;
    struct timespec now;
    size_t i;
    char ip[INET_ADDRSTRLEN], target_ip[INET_ADDRSTRLEN];
    char baseline[18], observed[18], target_mac[18];
    int is_zero_ip;

    if (!interface_name || !arp ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;
    is_zero_ip = arp->sender_ipv4[0] == 0 && arp->sender_ipv4[1] == 0 &&
        arp->sender_ipv4[2] == 0 && arp->sender_ipv4[3] == 0;
    if (is_zero_ip || (arp->sender_mac[0] & 1U) != 0)
        return;
    network_device_inventory_observe(interface_name, arp);

    for (i = 0; i < NETWORK_ARP_NEIGHBOR_MAX; i++) {
        struct network_arp_neighbor *candidate = &arp_neighbors[i];
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->ipv4, arp->sender_ipv4, 4) == 0) {
            entry = candidate;
            break;
        }
        if (!candidate->used) {
            if (!oldest)
                oldest = candidate;
        } else if (!oldest || (oldest->used &&
                   timespec_is_earlier(&candidate->last_seen,
                                       &oldest->last_seen))) {
            oldest = candidate;
        }
    }

    (void)inet_ntop(AF_INET, arp->sender_ipv4, ip, sizeof(ip));
    (void)inet_ntop(AF_INET, arp->target_ipv4, target_ip, sizeof(target_ip));
    (void)snprintf(baseline, sizeof(baseline), "%02x:%02x:%02x:%02x:%02x:%02x",
        arp->sender_mac[0], arp->sender_mac[1], arp->sender_mac[2],
        arp->sender_mac[3], arp->sender_mac[4], arp->sender_mac[5]);
    if (!entry) {
        if (!oldest)
            return;
        if (oldest->used)
            arp_neighbor_evictions++;
        memset(oldest, 0, sizeof(*oldest));
        oldest->used = 1;
        snprintf(oldest->interface_name, sizeof(oldest->interface_name),
                 "%s", interface_name);
        memcpy(oldest->ipv4, arp->sender_ipv4, 4);
        memcpy(oldest->baseline_mac, arp->sender_mac, 6);
        oldest->observations = 1;
        oldest->first_seen = now;
        oldest->last_seen = now;
        return;
    }

    entry->last_seen = now;
    entry->observations++;
    if (memcmp(entry->baseline_mac, arp->sender_mac, 6) == 0) {
        memcpy(entry->previous_mac, arp->sender_mac, 6);
        entry->mac_flips = 0;
        entry->flip_window_start = now;
        return;
    }

    if (memcmp(entry->previous_mac, arp->sender_mac, 6) != 0) {
        if (entry->mac_flips == 0 ||
            now.tv_sec - entry->flip_window_start.tv_sec >
                NETWORK_ARP_FLIP_WINDOW_SECONDS) {
            entry->mac_flips = 1;
            entry->flip_window_start = now;
        } else {
            entry->mac_flips++;
        }
        memcpy(entry->previous_mac, arp->sender_mac, 6);
        if (entry->mac_flips >= NETWORK_ARP_FLIP_THRESHOLD) {
            char first_mac[18], current_mac[18];
            (void)snprintf(first_mac, sizeof(first_mac),
                "%02x:%02x:%02x:%02x:%02x:%02x",
                entry->baseline_mac[0], entry->baseline_mac[1],
                entry->baseline_mac[2], entry->baseline_mac[3],
                entry->baseline_mac[4], entry->baseline_mac[5]);
            (void)snprintf(current_mac, sizeof(current_mac),
                "%02x:%02x:%02x:%02x:%02x:%02x",
                arp->sender_mac[0], arp->sender_mac[1], arp->sender_mac[2],
                arp->sender_mac[3], arp->sender_mac[4], arp->sender_mac[5]);
            arp_mac_flip_flop_findings++;
            logger_log_rate_limited("WARN", 30,
                "ARP_ALERT rule=arp_mac_flip_flop severity=high confidence=moderate interface=%s ipv4=%s baseline_mac=%s latest_mac=%s transitions=%u window_seconds=%u action=alert_only",
                interface_name, ip, first_mac, current_mac, entry->mac_flips,
                NETWORK_ARP_FLIP_WINDOW_SECONDS);
            network_arp_finding_record(interface_name, arp, "arp_mac_flip_flop", "high", "moderate");
            entry->mac_flips = 0;
            entry->flip_window_start = now;
        }
    }

    if (memcmp(entry->last_conflict_mac, arp->sender_mac, 6) != 0) {
        memcpy(entry->last_conflict_mac, arp->sender_mac, 6);
        entry->conflicts = 0;
    }
    entry->conflicts++;
    arp_conflict_findings++;
    if (entry->conflicts == 1 || entry->conflicts % 10 == 0) {
        (void)snprintf(baseline, sizeof(baseline),
            "%02x:%02x:%02x:%02x:%02x:%02x",
            entry->baseline_mac[0], entry->baseline_mac[1],
            entry->baseline_mac[2], entry->baseline_mac[3],
            entry->baseline_mac[4], entry->baseline_mac[5]);
        (void)snprintf(observed, sizeof(observed),
            "%02x:%02x:%02x:%02x:%02x:%02x",
            arp->sender_mac[0], arp->sender_mac[1], arp->sender_mac[2],
            arp->sender_mac[3], arp->sender_mac[4], arp->sender_mac[5]);
        (void)snprintf(target_mac, sizeof(target_mac),
            "%02x:%02x:%02x:%02x:%02x:%02x",
            arp->target_mac[0], arp->target_mac[1], arp->target_mac[2],
            arp->target_mac[3], arp->target_mac[4], arp->target_mac[5]);
        logger_log_rate_limited("WARN", 30,
            "ARP_ALERT rule=%s severity=high confidence=moderate interface=%s ipv4=%s target_ipv4=%s baseline_mac=%s observed_mac=%s target_mac=%s operation=%s gratuitous=%u baseline=learned observations=%u conflict_count=%u",
            arp->gratuitous ? "arp_gratuitous_mapping_conflict" :
                              "arp_ip_mac_conflict",
            interface_name, ip, target_ip, baseline, observed, target_mac,
            arp->operation == 2 ? "reply" : "request",
            arp->gratuitous, entry->observations, entry->conflicts);
        network_arp_finding_record(interface_name, arp,
            arp->gratuitous ? "arp_gratuitous_mapping_conflict" : "arp_ip_mac_conflict",
            "high", "moderate");
    }
}

static int
network_ipv4_is_multicast_or_broadcast(const unsigned char address[4])
{
    return (address[0] >= 224 && address[0] <= 239) ||
        (address[0] == 255 && address[1] == 255 &&
         address[2] == 255 && address[3] == 255);
}

static const char *
network_scan_signature(const struct net_ipv4_observation *ip)
{
    if (ip->protocol == 17) {
        /*
         * These are common service response source ports, not reliable
         * evidence of a UDP scanner. Outbound Nmap probes use an ephemeral
         * source port, so retain the scan signature for those probes.
         */
        switch (ip->source_port) {
        case 53:    /* DNS */
        case 67:    /* DHCP server */
        case 123:   /* NTP */
        case 443:   /* QUIC */
        case 1900:  /* SSDP */
        case 5353:  /* mDNS */
            return NULL;
        default:
            return "udp_scan_compatible";
        }
    }
    if (ip->protocol != 6)
        return NULL;
    switch (ip->tcp_flags) {
    case 0x02: return "syn_scan_compatible";
    case 0x01: return "fin_scan_compatible";
    case 0x00: return "null_scan_compatible";
    case 0x29: return "xmas_scan_compatible";
    case 0x10: return "ack_scan_compatible";
    /*
     * Additional uncommon probe signatures. These identify flag patterns
     * only; they do not attribute a tool or prove hostile intent.
     */
    case 0x11: return "maimon_scan_compatible";       /* FIN + ACK */
    case 0x03: return "syn_fin_probe_compatible";      /* SYN + FIN */
    case 0x06: return "syn_rst_probe_compatible";      /* SYN + RST */
    /*
     * TCP ECN capability probe: SYN + ECE + CWR. This is a flag-pattern
     * classification only; middleboxes and legitimate ECN tests can emit it.
     */
    case 0xc2: return "ecn_syn_probe_compatible";
    default: return NULL;
    }
}

static void
network_scan_horizontal_observe(const char *interface_name,
    const struct net_ipv4_observation *ip, const char *signature,
    const struct timespec *now)
{
    struct network_scan_host_state *entry = NULL, *free_slot = NULL, *oldest = NULL;
    char source[INET_ADDRSTRLEN], first_target[INET_ADDRSTRLEN];
    size_t i;
    int new_host = 1;

    for (i = 0; i < NETWORK_SCAN_HOST_STATE_MAX; i++) {
        struct network_scan_host_state *candidate = &network_scan_hosts[i];
        if (candidate->used &&
            now->tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, ip->source, 4) == 0 &&
            candidate->protocol == ip->protocol &&
            candidate->signature == ip->tcp_flags)
            entry = candidate;
        if (!candidate->used) {
            if (!free_slot)
                free_slot = candidate;
        } else if (!oldest || timespec_is_earlier(&candidate->last_seen,
                                                   &oldest->last_seen)) {
            oldest = candidate;
        }
    }
    if (!entry) {
        entry = free_slot;
        if (!entry) {
            entry = oldest;
            if (!entry)
                return;
            network_scan_host_evictions++;
        }
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name),
                 "%s", interface_name);
        memcpy(entry->source, ip->source, 4);
        entry->protocol = ip->protocol;
        entry->signature = ip->tcp_flags;
        entry->first_seen = *now;
        entry->last_seen = *now;
    }
    entry->last_seen = *now;
    entry->packets++;
    for (i = 0; i < entry->host_count; i++)
        if (memcmp(entry->destinations[i], ip->destination, 4) == 0) {
            new_host = 0;
            break;
        }
    if (new_host && entry->host_count < NETWORK_SCAN_HOST_MAX)
        memcpy(entry->destinations[entry->host_count++], ip->destination, 4);

    if (!entry->alerted &&
        entry->host_count >= cfg.network_scan_unique_hosts_threshold) {
        (void)inet_ntop(AF_INET, ip->source, source, sizeof(source));
        (void)inet_ntop(AF_INET, entry->destinations[0], first_target,
                        sizeof(first_target));
        {
            char source_mac[18], target_mac[18];
            int source_known = network_device_inventory_lookup(
                interface_name, source, source_mac);
            int target_known = network_device_inventory_lookup(
                interface_name, first_target, target_mac);
            logger_log_rate_limited("WARN", 30,
                "SCAN_ALERT rule=%s severity=medium confidence=moderate geometry=horizontal interface=%s source=%s source_port=%u source_device_mac=%s source_device_known=%s first_destination=%s destination_port=%u destination_device_mac=%s destination_device_known=%s protocol=%s tcp_flags=0x%02x unique_hosts=%u packets=%u window_seconds=%u action=alert_only",
                signature, interface_name, source, (unsigned)ip->source_port, source_mac,
                source_known ? "yes" : "no", first_target,
                (unsigned)ip->destination_port, target_mac,
                target_known ? "yes" : "no",
                ip->protocol == 6 ? "tcp" : "udp", ip->tcp_flags,
                entry->host_count, entry->packets,
                cfg.network_scan_window_seconds);
            network_scan_notification_publish(signature, "medium", source,
                first_target, ip->destination_port,
                ip->protocol == 6 ? "tcp" : "udp", interface_name);
            network_finding_record(interface_name, source, source_mac,
                                   "network_horizontal_scan", "medium", "moderate");
        }
        entry->alerted = 1;
        network_scan_horizontal_findings++;
    }
}

static void
network_scan_distributed_observe(const char *interface_name,
    const struct net_ipv4_observation *ip, const char *signature,
    const struct timespec *now)
{
    struct network_scan_distributed_state *entry = NULL, *free_slot = NULL;
    struct network_scan_distributed_state *oldest = NULL;
    char destination[INET_ADDRSTRLEN], first_source[INET_ADDRSTRLEN];
    size_t i;
    int new_source = 1;

    for (i = 0; i < NETWORK_SCAN_DISTRIBUTED_STATE_MAX; i++) {
        struct network_scan_distributed_state *candidate =
            &network_scan_distributed[i];
        if (candidate->used &&
            now->tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->destination, ip->destination, 4) == 0 &&
            candidate->protocol == ip->protocol &&
            candidate->signature == ip->tcp_flags)
            entry = candidate;
        if (!candidate->used) {
            if (!free_slot)
                free_slot = candidate;
        } else if (!oldest ||
                   timespec_is_earlier(&candidate->last_seen,
                                       &oldest->last_seen)) {
            oldest = candidate;
        }
    }
    if (!entry) {
        entry = free_slot;
        if (!entry) {
            entry = oldest;
            if (!entry)
                return;
            network_scan_distributed_evictions++;
        }
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name),
                 "%s", interface_name);
        memcpy(entry->destination, ip->destination, 4);
        entry->protocol = ip->protocol;
        entry->signature = ip->tcp_flags;
        entry->first_seen = *now;
        entry->last_seen = *now;
    }
    entry->last_seen = *now;
    entry->packets++;
    for (i = 0; i < entry->source_count; i++)
        if (memcmp(entry->sources[i], ip->source, 4) == 0) {
            new_source = 0;
            break;
        }
    if (new_source && entry->source_count < NETWORK_SCAN_SOURCE_MAX)
        memcpy(entry->sources[entry->source_count++], ip->source, 4);

    if (!entry->alerted &&
        entry->source_count >= cfg.network_scan_unique_sources_threshold) {
        (void)inet_ntop(AF_INET, ip->destination, destination,
                        sizeof(destination));
        (void)inet_ntop(AF_INET, entry->sources[0], first_source,
                        sizeof(first_source));
        {
            char destination_mac[18], source_mac[18];
            int destination_known = network_device_inventory_lookup(
                interface_name, destination, destination_mac);
            int source_known = network_device_inventory_lookup(
                interface_name, first_source, source_mac);
            logger_log_rate_limited("WARN", 30,
                "SCAN_ALERT rule=%s severity=high confidence=moderate geometry=distributed interface=%s destination=%s destination_port=%u destination_device_mac=%s destination_device_known=%s first_source=%s source_port=%u source_device_mac=%s source_device_known=%s protocol=%s tcp_flags=0x%02x unique_sources=%u packets=%u window_seconds=%u action=alert_only",
                signature, interface_name, destination, (unsigned)ip->destination_port,
                destination_mac, destination_known ? "yes" : "no",
                first_source, (unsigned)ip->source_port, source_mac,
                source_known ? "yes" : "no",
                ip->protocol == 6 ? "tcp" : "udp", ip->tcp_flags,
                entry->source_count, entry->packets,
                cfg.network_scan_window_seconds);
            network_scan_notification_publish(signature, "high", first_source,
                destination, ip->destination_port,
                ip->protocol == 6 ? "tcp" : "udp", interface_name);
            network_finding_record(interface_name, first_source, source_mac,
                                   "network_distributed_scan", "high", "moderate");
        }
        entry->alerted = 1;
        network_scan_distributed_findings++;
    }
}

static int
network_tcp_flow_is_established(const char *interface_name,
    const struct net_ipv4_observation *ip, const struct timespec *now)
{    size_t i;
    for (i = 0; i < NETWORK_TCP_FLOW_MAX; i++) {
        struct network_tcp_flow *flow = &network_tcp_flows[i];
        if (!flow->used || flow->stage != 3 ||
            now->tv_sec - flow->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds ||
            strcmp(flow->interface_name, interface_name) != 0)
            continue;
        if ((memcmp(flow->source, ip->source, 4) == 0 &&
             memcmp(flow->destination, ip->destination, 4) == 0 &&
             flow->source_port == ip->source_port &&
             flow->destination_port == ip->destination_port) ||
            (memcmp(flow->source, ip->destination, 4) == 0 &&
             memcmp(flow->destination, ip->source, 4) == 0 &&
             flow->source_port == ip->destination_port &&
             flow->destination_port == ip->source_port)) {
            /* Keep the established tuple alive while traffic is observed. */
            flow->last_seen = *now;
            return 1;
        }
    }
    return 0;
}

/*
 * Correlate reverse-direction TCP replies with previously observed scan
 * probes. A response is evidence about the target port state, not proof of
 * scanner identity. Silence is deliberately not interpreted as a port state.
 */
static void
network_scan_response_observe(const char *interface_name,
    const struct net_ipv4_observation *ip)
{
    size_t i, p;
    struct timespec now;
    const char *response;
    int is_rst, is_synack;

    if (!interface_name || !ip || ip->protocol != 6 || !ip->has_ports ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;
    is_rst = (ip->tcp_flags & 0x04U) != 0;
    is_synack = ip->tcp_flags == 0x12;
    if (!is_rst && !is_synack)
        return;

    response = is_synack ? "syn_ack" : "reset";
    for (i = 0; i < NETWORK_SCAN_STATE_MAX; i++) {
        struct network_scan_state *scan = &network_scans[i];
        if (!scan->used || !scan->alerted || scan->protocol != 6 ||
            now.tv_sec - scan->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds ||
            (is_synack && scan->signature != 0x02) ||
            strcmp(scan->interface_name, interface_name) != 0 ||
            memcmp(scan->source, ip->destination, 4) != 0 ||
            memcmp(scan->destination, ip->source, 4) != 0)
            continue;
        for (p = 0; p < scan->port_count; p++) {
            unsigned char response_bit = is_synack ? 0x02U : 0x01U;
            const char *interpretation;
            if (scan->ports[p] != ip->source_port ||
                (scan->tcp_response_flags[p] & response_bit) != 0)
                continue;
            scan->tcp_response_flags[p] |= response_bit;
            if (is_synack)
                scan->tcp_synack_responses++;
            else
                scan->tcp_rst_responses++;
            interpretation = is_synack ? "target_port_open" :
                (scan->signature == 0x10 ? "target_unfiltered" :
                 "target_port_closed");
            {
                char source[INET_ADDRSTRLEN], destination[INET_ADDRSTRLEN];
                (void)inet_ntop(AF_INET, scan->source, source, sizeof(source));
                (void)inet_ntop(AF_INET, scan->destination, destination,
                                sizeof(destination));
                logger_log("INFO",
                    "SCAN_RESPONSE interface=%s source=%s destination=%s scan_signature=0x%02x response=%s response_tcp_flags=0x%02x destination_port=%u response_count=%u interpretation=%s evidence=reverse_tuple_and_destination_port",
                    interface_name, source, destination, scan->signature,
                    response, ip->tcp_flags, ip->source_port,
                    is_synack ? scan->tcp_synack_responses :
                                scan->tcp_rst_responses, interpretation);
            }
            break;
        }
    }
}

static void
network_scan_icmp_response_observe(const char *interface_name,
    const struct net_ipv4_observation *ip)
{
    size_t i, p;
    struct timespec now;
    const char *interpretation;

    if (!interface_name || !ip || ip->protocol != 1 || !ip->has_icmp ||
        ip->icmp_type != 3 || !ip->has_icmp_quoted_ports ||
        (ip->icmp_quoted_protocol != 17 &&
         ip->icmp_quoted_protocol != 6) ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;

    if (ip->icmp_code == 3)
        interpretation = ip->icmp_quoted_protocol == 17 ?
            "target_port_closed" : "port_unreachable";
    else if (ip->icmp_code == 9 || ip->icmp_code == 10 ||
             ip->icmp_code == 13)
        interpretation = "administratively_filtered";
    else
        interpretation = "destination_unreachable";

    for (i = 0; i < NETWORK_SCAN_STATE_MAX; i++) {
        struct network_scan_state *scan = &network_scans[i];
        char source[INET_ADDRSTRLEN], destination[INET_ADDRSTRLEN];
        int matched = 0;
        if (!scan->used || !scan->alerted ||
            scan->protocol != ip->icmp_quoted_protocol ||
            now.tv_sec - scan->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds ||
            strcmp(scan->interface_name, interface_name) != 0 ||
            memcmp(scan->source, ip->icmp_quoted_source, 4) != 0 ||
            memcmp(scan->destination, ip->icmp_quoted_destination, 4) != 0)
            continue;
        for (p = 0; p < scan->port_count; p++)
            if (scan->ports[p] == ip->icmp_quoted_destination_port) {
                matched = 1;
                break;
            }
        if (!matched)
            continue;

        /* One response record per probed destination port; retransmitted
         * ICMP errors must not inflate the campaign's evidence count. */
        for (p = 0; p < scan->icmp_response_count; p++)
            if (scan->icmp_response_ports[p] ==
                ip->icmp_quoted_destination_port)
                return;
        if (scan->icmp_response_count >= NETWORK_SCAN_PORT_MAX)
            return;
        scan->icmp_response_ports[scan->icmp_response_count++] =
            ip->icmp_quoted_destination_port;

        (void)inet_ntop(AF_INET, scan->source, source, sizeof(source));
        (void)inet_ntop(AF_INET, scan->destination, destination,
                        sizeof(destination));
        logger_log("INFO",
            "IPV4_SCAN_ICMP_RESPONSE interface=%s source=%s destination=%s probed_protocol=%s destination_port=%u icmp_type=%u icmp_code=%u interpretation=%s unique_response_ports=%u evidence=quoted_original_packet",
            interface_name, source, destination,
            ip->icmp_quoted_protocol == 17 ? "udp" : "tcp",
            ip->icmp_quoted_destination_port, ip->icmp_type, ip->icmp_code,
            interpretation, scan->icmp_response_count);
        break;
    }
}

static void
network_slow_scan_observe(const char *interface_name,
    const struct net_ipv4_observation *ip, const char *signature,
    const struct timespec *now)
{
    struct network_slow_scan_state *entry = NULL, *free_slot = NULL;
    struct network_slow_scan_state *oldest = NULL;
    char source[INET_ADDRSTRLEN], destination[INET_ADDRSTRLEN];
    size_t i;
    int new_port = 1;

    if (!cfg.network_scan_detection_enabled || !interface_name || !ip ||
        !signature || !now || !ip->has_ports ||
        cfg.network_slow_scan_window_seconds <= cfg.network_scan_window_seconds)
        return;

    for (i = 0; i < NETWORK_SLOW_SCAN_STATE_MAX; i++) {
        struct network_slow_scan_state *candidate = &network_slow_scans[i];
        if (candidate->used &&
            now->tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_slow_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, ip->source, 4) == 0 &&
            memcmp(candidate->destination, ip->destination, 4) == 0 &&
            candidate->protocol == ip->protocol &&
            candidate->signature == ip->tcp_flags)
            entry = candidate;
        if (!candidate->used) {
            if (!free_slot) free_slot = candidate;
        } else if (!oldest ||
            timespec_is_earlier(&candidate->last_seen, &oldest->last_seen)) {
            oldest = candidate;
        }
    }

    if (!entry) {
        entry = free_slot ? free_slot : oldest;
        if (!entry) return;
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name), "%s",
                 interface_name);
        memcpy(entry->source, ip->source, 4);
        memcpy(entry->destination, ip->destination, 4);
        entry->protocol = ip->protocol;
        entry->signature = ip->tcp_flags;
        entry->first_seen = *now;
    }

    entry->last_seen = *now;
    if (entry->packets < UINT_MAX) entry->packets++;
    for (i = 0; i < entry->port_count; i++) {
        if (entry->ports[i] == ip->destination_port) {
            new_port = 0;
            break;
        }
    }
    if (new_port && entry->port_count < NETWORK_SCAN_PORT_MAX)
        entry->ports[entry->port_count++] = ip->destination_port;

    if (entry->alerted ||
        entry->port_count < cfg.network_slow_scan_unique_ports_threshold ||
        now->tv_sec - entry->first_seen.tv_sec <
            (time_t)cfg.network_scan_window_seconds)
        return;

    (void)inet_ntop(AF_INET, entry->source, source, sizeof(source));
    (void)inet_ntop(AF_INET, entry->destination, destination,
                    sizeof(destination));
    {
        char source_mac[18], destination_mac[18];
        int source_known = network_device_inventory_lookup(
            interface_name, source, source_mac);
        int destination_known = network_device_inventory_lookup(
            interface_name, destination, destination_mac);
        logger_log_rate_limited("WARN", 30,
            "SCAN_ALERT rule=slow_vertical_scan severity=medium confidence=moderate interface=%s source=%s source_device_mac=%s source_device_known=%s destination=%s destination_device_mac=%s destination_device_known=%s protocol=%s tcp_flags=0x%02x unique_ports=%u packets=%u campaign_seconds=%lld inactivity_window_seconds=%u action=alert_only",
            interface_name, source, source_mac,
            source_known ? "yes" : "no", destination, destination_mac,
            destination_known ? "yes" : "no",
            ip->protocol == 6 ? "tcp" : "udp", ip->tcp_flags,
            entry->port_count, entry->packets,
            (long long)(now->tv_sec - entry->first_seen.tv_sec),
            cfg.network_slow_scan_window_seconds);
        network_scan_notification_publish("slow_vertical_scan", "medium",
            source, destination, ip->destination_port,
            ip->protocol == 6 ? "tcp" : "udp", interface_name);
        network_finding_record(interface_name, source, source_mac,
                               "network_slow_vertical_scan", "medium", "moderate");
    }
    entry->alerted = 1;
}

static void
network_slow_fragment_observe(const char *interface_name,
    const struct net_ipv4_observation *ip)
{
    struct network_slow_fragment_state *entry = NULL, *free_slot = NULL;
    struct network_slow_fragment_state *oldest = NULL;
    struct timespec now;
    char source[INET_ADDRSTRLEN], destination[INET_ADDRSTRLEN];
    size_t i;
    int new_port = 1;

    if (!cfg.network_scan_detection_enabled || !interface_name || !ip ||
        !ip->fragmented || !ip->more_fragments ||
        !ip->has_fragment_ports ||
        (ip->protocol != 6 && ip->protocol != 17) ||
        cfg.network_slow_scan_window_seconds <= cfg.network_scan_window_seconds ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;

    for (i = 0; i < NETWORK_SLOW_FRAGMENT_STATE_MAX; i++) {
        struct network_slow_fragment_state *candidate =
            &network_slow_fragments[i];
        if (candidate->used &&
            now.tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_slow_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, ip->source, 4) == 0 &&
            memcmp(candidate->destination, ip->destination, 4) == 0 &&
            candidate->protocol == ip->protocol)
            entry = candidate;
        if (!candidate->used) {
            if (!free_slot) free_slot = candidate;
        } else if (!oldest ||
            timespec_is_earlier(&candidate->last_seen, &oldest->last_seen)) {
            oldest = candidate;
        }
    }

    if (!entry) {
        entry = free_slot ? free_slot : oldest;
        if (!entry) return;
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name), "%s",
                 interface_name);
        memcpy(entry->source, ip->source, 4);
        memcpy(entry->destination, ip->destination, 4);
        entry->protocol = ip->protocol;
        entry->first_seen = now;
    }

    entry->last_seen = now;
    if (entry->packets < UINT_MAX) entry->packets++;
    for (i = 0; i < entry->port_count; i++) {
        if (entry->ports[i] == ip->fragment_destination_port) {
            new_port = 0;
            break;
        }
    }
    if (new_port && entry->port_count < NETWORK_SCAN_PORT_MAX)
        entry->ports[entry->port_count++] = ip->fragment_destination_port;

    if (entry->alerted ||
        entry->port_count < cfg.network_slow_scan_unique_ports_threshold ||
        now.tv_sec - entry->first_seen.tv_sec <
            (time_t)cfg.network_scan_window_seconds)
        return;

    (void)inet_ntop(AF_INET, entry->source, source, sizeof(source));
    (void)inet_ntop(AF_INET, entry->destination, destination,
                    sizeof(destination));
    {
        char source_mac[18], destination_mac[18];
        int source_known = network_device_inventory_lookup(
            interface_name, source, source_mac);
        int destination_known = network_device_inventory_lookup(
            interface_name, destination, destination_mac);
        logger_log_rate_limited("WARN", 30,
            "SCAN_ALERT rule=slow_fragmented_vertical_scan severity=medium confidence=moderate geometry=fragmented_vertical interface=%s source=%s source_device_mac=%s source_device_known=%s destination=%s destination_device_mac=%s destination_device_known=%s protocol=%s unique_ports=%u fragmented_packets=%u campaign_seconds=%lld inactivity_window_seconds=%u evidence=ipv4_initial_fragments action=alert_only",
            interface_name, source, source_mac, source_known ? "yes" : "no",
            destination, destination_mac, destination_known ? "yes" : "no",
            ip->protocol == 6 ? "tcp" : "udp", entry->port_count,
            entry->packets,
            (long long)(now.tv_sec - entry->first_seen.tv_sec),
            cfg.network_slow_scan_window_seconds);
        network_scan_notification_publish("slow_fragmented_vertical_scan",
            "medium", source, destination, ip->fragment_destination_port,
            ip->protocol == 6 ? "tcp" : "udp", interface_name);
        network_finding_record(interface_name, source, source_mac,
            "network_slow_fragmented_vertical_scan", "medium", "moderate");
    }
    entry->alerted = 1;
}

static void
network_slow_horizontal_observe(const char *interface_name,
    const struct net_ipv4_observation *ip, const struct timespec *now)
{
    struct network_slow_horizontal_state *entry = NULL, *free_slot = NULL;
    struct network_slow_horizontal_state *oldest = NULL;
    char source[INET_ADDRSTRLEN], first_target[INET_ADDRSTRLEN];
    size_t i;
    int new_host = 1;

    if (ip->protocol == 6 && ip->tcp_flags == 0x10)
        return;
    for (i = 0; i < NETWORK_SLOW_GEOMETRY_STATE_MAX; i++) {
        struct network_slow_horizontal_state *candidate =
            &network_slow_horizontal[i];
        if (candidate->used &&
            now->tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_slow_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, ip->source, 4) == 0 &&
            candidate->protocol == ip->protocol &&
            candidate->signature == ip->tcp_flags)
            entry = candidate;
        if (!candidate->used) {
            if (!free_slot) free_slot = candidate;
        } else if (!oldest ||
            timespec_is_earlier(&candidate->last_seen, &oldest->last_seen)) {
            oldest = candidate;
        }
    }
    if (!entry) {
        entry = free_slot ? free_slot : oldest;
        if (!entry) return;
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name),
                 "%s", interface_name);
        memcpy(entry->source, ip->source, 4);
        entry->protocol = ip->protocol;
        entry->signature = ip->tcp_flags;
        entry->first_seen = *now;
    }
    entry->last_seen = *now;
    entry->packets++;
    for (i = 0; i < entry->host_count; i++)
        if (memcmp(entry->destinations[i], ip->destination, 4) == 0) {
            new_host = 0;
            break;
        }
    if (new_host && entry->host_count < NETWORK_SLOW_GEOMETRY_HOST_MAX)
        memcpy(entry->destinations[entry->host_count++], ip->destination, 4);
    if (entry->alerted ||
        entry->host_count < cfg.network_scan_unique_hosts_threshold ||
        now->tv_sec - entry->first_seen.tv_sec <
            (time_t)cfg.network_scan_window_seconds)
        return;

    (void)inet_ntop(AF_INET, entry->source, source, sizeof(source));
    (void)inet_ntop(AF_INET, entry->destinations[0], first_target,
                    sizeof(first_target));
    {
        char source_mac[18], target_mac[18];
        int source_known = network_device_inventory_lookup(
            interface_name, source, source_mac);
        int target_known = network_device_inventory_lookup(
            interface_name, first_target, target_mac);
        logger_log_rate_limited("WARN", 30,
            "SCAN_ALERT rule=slow_horizontal_scan severity=medium confidence=moderate geometry=horizontal interface=%s source=%s source_port=%u source_device_mac=%s source_device_known=%s first_destination=%s destination_port=%u destination_device_mac=%s destination_device_known=%s protocol=%s tcp_flags=0x%02x unique_hosts=%u packets=%u campaign_seconds=%lld inactivity_window_seconds=%u action=alert_only",
            interface_name, source, (unsigned)ip->source_port, source_mac,
            source_known ? "yes" : "no", first_target,
            (unsigned)ip->destination_port, target_mac,
            target_known ? "yes" : "no",
            ip->protocol == 6 ? "tcp" : "udp", ip->tcp_flags,
            entry->host_count, entry->packets,
            (long long)(now->tv_sec - entry->first_seen.tv_sec),
            cfg.network_slow_scan_window_seconds);
        network_scan_notification_publish("slow_horizontal_scan", "medium",
            source, first_target, ip->destination_port,
            ip->protocol == 6 ? "tcp" : "udp", interface_name);
        network_finding_record(interface_name, source, source_mac,
            "network_slow_horizontal_scan", "medium", "moderate");
    }
    entry->alerted = 1;
}

static void
network_slow_distributed_observe(const char *interface_name,
    const struct net_ipv4_observation *ip, const struct timespec *now)
{
    struct network_slow_distributed_state *entry = NULL, *free_slot = NULL;
    struct network_slow_distributed_state *oldest = NULL;
    char destination[INET_ADDRSTRLEN], first_source[INET_ADDRSTRLEN];
    size_t i;
    int new_source = 1;

    if (ip->protocol == 6 && ip->tcp_flags == 0x10)
        return;
    for (i = 0; i < NETWORK_SLOW_GEOMETRY_STATE_MAX; i++) {
        struct network_slow_distributed_state *candidate =
            &network_slow_distributed[i];
        if (candidate->used &&
            now->tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_slow_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->destination, ip->destination, 4) == 0 &&
            candidate->protocol == ip->protocol &&
            candidate->signature == ip->tcp_flags)
            entry = candidate;
        if (!candidate->used) {
            if (!free_slot) free_slot = candidate;
        } else if (!oldest ||
            timespec_is_earlier(&candidate->last_seen, &oldest->last_seen)) {
            oldest = candidate;
        }
    }
    if (!entry) {
        entry = free_slot ? free_slot : oldest;
        if (!entry) return;
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name),
                 "%s", interface_name);
        memcpy(entry->destination, ip->destination, 4);
        entry->protocol = ip->protocol;
        entry->signature = ip->tcp_flags;
        entry->first_seen = *now;
    }
    entry->last_seen = *now;
    entry->packets++;
    for (i = 0; i < entry->source_count; i++)
        if (memcmp(entry->sources[i], ip->source, 4) == 0) {
            new_source = 0;
            break;
        }
    if (new_source && entry->source_count < NETWORK_SLOW_GEOMETRY_HOST_MAX)
        memcpy(entry->sources[entry->source_count++], ip->source, 4);
    if (entry->alerted ||
        entry->source_count < cfg.network_scan_unique_sources_threshold ||
        now->tv_sec - entry->first_seen.tv_sec <
            (time_t)cfg.network_scan_window_seconds)
        return;

    (void)inet_ntop(AF_INET, entry->destination, destination,
                    sizeof(destination));
    (void)inet_ntop(AF_INET, entry->sources[0], first_source,
                    sizeof(first_source));
    {
        char destination_mac[18], source_mac[18];
        int destination_known = network_device_inventory_lookup(
            interface_name, destination, destination_mac);
        int source_known = network_device_inventory_lookup(
            interface_name, first_source, source_mac);
        logger_log_rate_limited("WARN", 30,
            "SCAN_ALERT rule=slow_distributed_scan severity=medium confidence=moderate geometry=distributed interface=%s destination=%s destination_port=%u destination_device_mac=%s destination_device_known=%s first_source=%s source_port=%u source_device_mac=%s source_device_known=%s protocol=%s tcp_flags=0x%02x unique_sources=%u packets=%u campaign_seconds=%lld inactivity_window_seconds=%u action=alert_only",
            interface_name, destination, (unsigned)ip->destination_port,
            destination_mac, destination_known ? "yes" : "no",
            first_source, (unsigned)ip->source_port, source_mac,
            source_known ? "yes" : "no",
            ip->protocol == 6 ? "tcp" : "udp", ip->tcp_flags,
            entry->source_count, entry->packets,
            (long long)(now->tv_sec - entry->first_seen.tv_sec),
            cfg.network_slow_scan_window_seconds);
        network_scan_notification_publish("slow_distributed_scan", "medium",
            first_source, destination, ip->destination_port,
            ip->protocol == 6 ? "tcp" : "udp", interface_name);
        network_finding_record(interface_name, first_source, source_mac,
            "network_slow_distributed_scan", "medium", "moderate");
    }
    entry->alerted = 1;
}

static void
network_scan_observe(const char *interface_name,
    const struct net_ipv4_observation *ip)
{
    struct network_scan_state *entry = NULL, *free_slot = NULL, *oldest = NULL;
    struct timespec now;
    const char *signature;
    char source[INET_ADDRSTRLEN], destination[INET_ADDRSTRLEN];
    size_t i;
    int new_port = 1;

    if (!cfg.network_scan_detection_enabled || !ip || !ip->has_ports ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;
    network_scan_response_observe(interface_name, ip);
    if (network_ipv4_is_multicast_or_broadcast(ip->destination))
        return;
    /*
     * Once a three-way handshake has been observed, suppress all packets
     * belonging to that established tuple (including FIN+ACK). Refreshing
     * last_seen keeps long-lived connections out of scan geometry.
     */
    if (ip->protocol == 6 &&
        network_tcp_flow_is_established(interface_name, ip, &now))
        return;
    signature = network_scan_signature(ip);
    if (!signature)
        return;
    network_slow_scan_observe(interface_name, ip, signature, &now);
    /* UDP host geometry is too ambiguous without application-level context.
     * Keep vertical UDP port sweeps, but do not infer horizontal/distributed
     * scans from ordinary client datagrams to many remote services. */
    if (ip->protocol == 6) {
        network_slow_horizontal_observe(interface_name, ip, &now);
        network_slow_distributed_observe(interface_name, ip, &now);
    }
    /*
     * Pure ACK packets are common in established TCP sessions. They can
     * still indicate an ACK probe across many ports on one destination,
     * but host geometry alone is too weak to call them horizontal or
     * distributed scans.
     */
    if (ip->protocol == 6) {
        network_scan_horizontal_observe(interface_name, ip, signature, &now);
        network_scan_distributed_observe(interface_name, ip, signature, &now);
    }

    for (i = 0; i < NETWORK_SCAN_STATE_MAX; i++) {
        struct network_scan_state *candidate = &network_scans[i];
        if (candidate->used &&
            (now.tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)) {
            memset(candidate, 0, sizeof(*candidate));
        }
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, ip->source, 4) == 0 &&
            memcmp(candidate->destination, ip->destination, 4) == 0 &&
            candidate->protocol == ip->protocol &&
            candidate->signature == ip->tcp_flags) {
            entry = candidate;
        }
        if (!candidate->used) {
            if (!free_slot)
                free_slot = candidate;
        } else if (!oldest || timespec_is_earlier(&candidate->last_seen,
                                                  &oldest->last_seen)) {
            oldest = candidate;
        }
    }
    if (!entry) {
        entry = free_slot;
        if (!entry) {
            entry = oldest;
            if (!entry)
                return;
            network_scan_evictions++;
        }
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name),
                 "%s", interface_name);
        memcpy(entry->source, ip->source, 4);
        memcpy(entry->destination, ip->destination, 4);
        entry->protocol = ip->protocol;
        entry->signature = ip->tcp_flags;
        entry->first_seen = now;
        entry->last_seen = now;
    }
    entry->last_seen = now;
    entry->packets++;
    for (i = 0; i < entry->port_count; i++)
        if (entry->ports[i] == ip->destination_port) {
            new_port = 0;
            break;
        }
    if (new_port && entry->port_count < NETWORK_SCAN_PORT_MAX)
        entry->ports[entry->port_count++] = ip->destination_port;

    if (!entry->alerted &&
        entry->port_count >= cfg.network_scan_unique_ports_threshold) {
        (void)inet_ntop(AF_INET, ip->source, source, sizeof(source));
        (void)inet_ntop(AF_INET, ip->destination, destination,
                        sizeof(destination));
        {
            char source_mac[18], destination_mac[18];
            int source_known = network_device_inventory_lookup(
                interface_name, source, source_mac);
            int destination_known = network_device_inventory_lookup(
                interface_name, destination, destination_mac);
            logger_log_rate_limited("WARN", 30,
                "SCAN_ALERT rule=%s severity=medium confidence=moderate interface=%s source=%s source_port=%u source_device_mac=%s source_device_known=%s destination=%s destination_port=%u destination_device_mac=%s destination_device_known=%s protocol=%s tcp_flags=0x%02x unique_ports=%u packets=%u window_seconds=%u action=alert_only",
                signature, interface_name, source, (unsigned)ip->source_port, source_mac,
                source_known ? "yes" : "no", destination,
                (unsigned)ip->destination_port, destination_mac,
                destination_known ? "yes" : "no",
                ip->protocol == 6 ? "tcp" : "udp", ip->tcp_flags,
                entry->port_count, entry->packets,
                cfg.network_scan_window_seconds);
            network_scan_notification_publish(signature, "medium", source,
                destination, ip->destination_port,
                ip->protocol == 6 ? "tcp" : "udp", interface_name);
            network_finding_record(interface_name, source, source_mac,
                                   "network_vertical_scan", "medium", "moderate");
        }
        entry->alerted = 1;
        network_scan_findings++;
    }
}

static const char *
network_service_name(uint16_t port)
{
    switch (port) {
    case 20: return "ftp-data";
    case 21: return "ftp";
    case 22: return "ssh";
    case 23: return "telnet";
    case 25: return "smtp";
    case 53: return "domain";
    case 80: return "http";
    case 88: return "kerberos";
    case 110: return "pop3";
    case 135: return "msrpc";
    case 139: return "netbios-ssn";
    case 143: return "imap";
    case 389: return "ldap";
    case 443: return "https";
    case 445: return "microsoft-ds";
    case 636: return "ldaps";
    case 465: return "smtps";
    case 587: return "submission";
    case 993: return "imaps";
    case 995: return "pop3s";
    case 1433: return "mssql";
    case 1521: return "oracle";
    case 2049: return "nfs";
    case 3306: return "mysql";
    case 3389: return "rdp";
    case 5432: return "postgresql";
    case 1723: return "pptp";
    case 1883: return "mqtt";
    case 2375: return "docker-api";
    case 2376: return "docker-api-tls";
    case 5000: return "upnp-or-app";
    case 5900: return "vnc";
    case 6379: return "redis";
    case 6443: return "kubernetes-api";
    case 8080: return "http-alt";
    case 8443: return "https-alt";
    case 9000: return "application";
    case 9090: return "prometheus-or-app";
    case 9200: return "elasticsearch";
    case 11211: return "memcached";
    case 27017: return "mongodb";
    default: return "unknown";
    }
}

static void
network_service_candidate_observe(const char *interface_name,
    const unsigned char *server, uint16_t port, const struct timespec *now)
{
    struct network_service_candidate_state *entry = NULL;
    struct network_service_candidate_state *free_entry = NULL;
    struct network_service_candidate_state *oldest_entry = NULL;
    char server_text[INET_ADDRSTRLEN];
    size_t i;

    if (!interface_name || !server || !now || port == 0 ||
        network_ipv4_is_multicast_or_broadcast(server))
        return;

    for (i = 0; i < NETWORK_SERVICE_CANDIDATE_MAX; i++) {
        struct network_service_candidate_state *candidate =
            &network_service_candidates[i];
        if (candidate->used &&
            now->tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->server, server, 4) == 0 &&
            candidate->port == port) {
            entry = candidate;
            break;
        }
        if (!candidate->used) {
            if (!free_entry)
                free_entry = candidate;
        } else if (!oldest_entry ||
            timespec_is_earlier(&candidate->last_seen,
                                &oldest_entry->last_seen)) {
            oldest_entry = candidate;
        }
    }

    if (entry) {
        entry->last_seen = *now;
        return;
    }
    entry = free_entry ? free_entry : oldest_entry;
    if (!entry)
        return;
    memset(entry, 0, sizeof(*entry));
    entry->used = 1;
    (void)snprintf(entry->interface_name, sizeof(entry->interface_name),
                   "%s", interface_name);
    memcpy(entry->server, server, 4);
    entry->port = port;
    entry->last_seen = *now;

    if (!inet_ntop(AF_INET, server, server_text, sizeof(server_text)))
        (void)snprintf(server_text, sizeof(server_text), "0.0.0.0");
    logger_log("INFO",
        "SERVICE_CANDIDATE protocol=tcp interface=%s server=%s port=%u service_hint=%s evidence=completed_three_way_handshake confidence=moderate payload_inspection=none action=observe_only",
        interface_name, server_text, (unsigned)port,
        network_service_name(port));
}

static const char *
network_udp_service_name(uint16_t port)
{
    switch (port) {
    case 53: return "domain";
    case 67: return "dhcp-server";
    case 69: return "tftp";
    case 123: return "ntp";
    case 137: return "netbios-ns";
    case 161: return "snmp";
    case 162: return "snmp-trap";
    case 389: return "ldap";
    case 500: return "ike";
    case 514: return "syslog";
    case 1194: return "openvpn";
    case 1701: return "l2tp";
    case 1812: return "radius-auth";
    case 1813: return "radius-accounting";
    case 3478: return "stun";
    case 4500: return "ipsec-nat-t";
    case 5060: return "sip";
    case 5061: return "sips";
    case 51820: return "wireguard";
    case 5683: return "coap";
    default: return "unknown";
    }
}

static int
network_udp_service_port(uint16_t port)
{
    switch (port) {
    case 53:
    case 69:
    case 123:
    case 137:
    case 161:
    case 162:
    case 389:
    case 500:
    case 514:
    case 1194:
    case 1701:
    case 1812:
    case 1813:
    case 3478:
    case 4500:
    case 5060:
    case 5061:
    case 51820:
    case 5683:
        return 1;
    default:
        return 0;
    }
}

static void
network_udp_service_observe(const char *interface_name,
    const struct net_ipv4_observation *ip)
{
    struct network_udp_service_flow *flow = NULL;
    struct network_udp_service_flow *same_direction = NULL;
    struct network_udp_service_flow *free_flow = NULL;
    struct network_udp_service_flow *oldest_flow = NULL;
    struct timespec now;
    size_t i;
    char server_text[INET_ADDRSTRLEN];

    if (!cfg.network_scan_detection_enabled || !interface_name || !ip ||
        ip->protocol != 17 || !ip->has_ports ||
        network_ipv4_is_multicast_or_broadcast(ip->source) ||
        network_ipv4_is_multicast_or_broadcast(ip->destination) ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;

    for (i = 0; i < NETWORK_UDP_SERVICE_FLOW_MAX; i++) {
        struct network_udp_service_flow *candidate =
            &network_udp_service_flows[i];
        if (candidate->used &&
            now.tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->client, ip->destination, 4) == 0 &&
            memcmp(candidate->server, ip->source, 4) == 0 &&
            candidate->client_port == ip->destination_port &&
            candidate->server_port == ip->source_port) {
            flow = candidate;
            break;
        }
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->client, ip->source, 4) == 0 &&
            memcmp(candidate->server, ip->destination, 4) == 0 &&
            candidate->client_port == ip->source_port &&
            candidate->server_port == ip->destination_port)
            same_direction = candidate;
        if (!candidate->used) {
            if (!free_flow)
                free_flow = candidate;
        } else if (!oldest_flow ||
            timespec_is_earlier(&candidate->last_seen,
                                &oldest_flow->last_seen)) {
            oldest_flow = candidate;
        }
    }

    /* A reverse tuple is a response candidate; no payload is inspected. */
    if (flow) {
        flow->last_seen = now;
        if (!flow->response_seen) {
            flow->response_seen = 1;
            if (!inet_ntop(AF_INET, flow->server, server_text,
                           sizeof(server_text)))
                (void)snprintf(server_text, sizeof(server_text), "0.0.0.0");
            logger_log("INFO",
                "SERVICE_CANDIDATE protocol=udp interface=%s server=%s port=%u service_hint=%s evidence=reverse_request_response_tuple confidence=low payload_inspection=none action=observe_only",
                interface_name, server_text, (unsigned)flow->server_port,
                network_udp_service_name(flow->server_port));
        }
        return;
    }

    /*
     * A retransmitted request has the same direction as its retained flow.
     * Refresh it instead of allocating duplicate entries until the table fills.
     */
    if (same_direction) {
        same_direction->last_seen = now;
        return;
    }

    /* Only retain requests aimed at a small, explicit service-port catalog. */
    if (!network_udp_service_port(ip->destination_port))
        return;
    flow = free_flow ? free_flow : oldest_flow;
    if (!flow)
        return;
    memset(flow, 0, sizeof(*flow));
    flow->used = 1;
    (void)snprintf(flow->interface_name, sizeof(flow->interface_name),
                   "%s", interface_name);
    memcpy(flow->client, ip->source, 4);
    memcpy(flow->server, ip->destination, 4);
    flow->client_port = ip->source_port;
    flow->server_port = ip->destination_port;
    flow->last_seen = now;
}

static int
network_ipv6_address_is_unspecified(const unsigned char address[16])
{
    static const unsigned char zero[16] = {0};
    return memcmp(address, zero, sizeof(zero)) == 0;
}

static void
network_ipv6_udp_service_icmp_error_observe(const char *interface_name,
    const struct net_ipv6_icmp_error_observation *icmp)
{
    struct network_ipv6_udp_service_flow *flow = NULL;
    struct timespec now;
    size_t i;
    char client_text[INET6_ADDRSTRLEN], server_text[INET6_ADDRSTRLEN];
    char reporter_text[INET6_ADDRSTRLEN];
    const char *interpretation;

    if (!cfg.network_scan_detection_enabled || !interface_name || !icmp ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;

    if (icmp->type == 1) {
        if (icmp->code == 1)
            interpretation = "administratively_prohibited";
        else if (icmp->code == 4)
            interpretation = "target_port_closed";
        else if (icmp->code == 0)
            interpretation = "no_route";
        else if (icmp->code == 2)
            interpretation = "beyond_scope";
        else if (icmp->code == 3)
            interpretation = "address_unreachable";
        else
            interpretation = "destination_unreachable";
    } else if (icmp->type == 2) {
        interpretation = "packet_too_big";
    } else if (icmp->type == 3) {
        interpretation = "hop_limit_exceeded";
    } else {
        interpretation = "parameter_problem";
    }

    for (i = 0; i < NETWORK_IPV6_UDP_SERVICE_FLOW_MAX; i++) {
        struct network_ipv6_udp_service_flow *candidate =
            &network_ipv6_udp_service_flows[i];
        if (!candidate->used ||
            now.tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            continue;
        if (strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->client, icmp->quoted_source, 16) == 0 &&
            memcmp(candidate->server, icmp->quoted_destination, 16) == 0 &&
            candidate->client_port == icmp->quoted_source_port &&
            candidate->server_port == icmp->quoted_destination_port) {
            flow = candidate;
            break;
        }
    }
    if (!flow || flow->response_seen)
        return;
    flow->response_seen = 1;
    flow->last_seen = now;
    if (!inet_ntop(AF_INET6, flow->client, client_text, sizeof(client_text)))
        (void)snprintf(client_text, sizeof(client_text), "::");
    if (!inet_ntop(AF_INET6, flow->server, server_text, sizeof(server_text)))
        (void)snprintf(server_text, sizeof(server_text), "::");
    if (!inet_ntop(AF_INET6, icmp->reporter, reporter_text,
                   sizeof(reporter_text)))
        (void)snprintf(reporter_text, sizeof(reporter_text), "::");
    logger_log("INFO",
        "SERVICE_PROBE_RESPONSE protocol=udp6 interface=%s client=%s server=%s reporter=%s port=%u service_hint=%s icmpv6_type=%u icmpv6_code=%u interpretation=%s evidence=quoted_original_udp_tuple payload_inspection=none action=observe_only",
        interface_name, client_text, server_text, reporter_text,
        (unsigned)flow->server_port,
        network_udp_service_name(flow->server_port),
        (unsigned)icmp->type, (unsigned)icmp->code, interpretation);
}

static void
network_ipv6_udp_scan_alert_observe(struct network_capture_slot *capture_slot,
    const struct net_ipv6_udp_observation *udp)
{
    struct network_ipv6_udp_scan_result result;
    const char *interface_name;
    struct timespec now;
    char source_text[INET6_ADDRSTRLEN], destination_text[INET6_ADDRSTRLEN];
    char source_mac[18];
    if (!capture_slot || !udp)
        return;
    interface_name = capture_slot->name;
#define UDP6_SCAN_COUNT(field) do { \
    if (capture_slot && capture_slot->field < UINT64_MAX) \
        capture_slot->field++; \
} while (0)
    if (!cfg.network_scan_detection_enabled) {
        UDP6_SCAN_COUNT(ipv6_udp_scan_disabled);
        return;
    }
    if (udp->source[0] == 0xff) {
        UDP6_SCAN_COUNT(ipv6_udp_scan_address_excluded);
        UDP6_SCAN_COUNT(ipv6_udp_scan_source_multicast);
        UDP6_SCAN_COUNT(ipv6_udp_scan_other_multicast);
        return;
    }
    if (udp->destination[0] == 0xff) {
        UDP6_SCAN_COUNT(ipv6_udp_scan_address_excluded);
        UDP6_SCAN_COUNT(ipv6_udp_scan_destination_multicast);
        if (network_ipv6_udp_scan_is_mdns_multicast(udp->destination,
                udp->destination_port))
            UDP6_SCAN_COUNT(ipv6_udp_scan_mdns_multicast);
        else
            UDP6_SCAN_COUNT(ipv6_udp_scan_other_multicast);
        return;
    }
    if (network_ipv6_is_unspecified(udp->source)) {
        UDP6_SCAN_COUNT(ipv6_udp_scan_address_excluded);
        UDP6_SCAN_COUNT(ipv6_udp_scan_source_unspecified);
        return;
    }
    if (network_ipv6_is_unspecified(udp->destination)) {
        UDP6_SCAN_COUNT(ipv6_udp_scan_address_excluded);
        UDP6_SCAN_COUNT(ipv6_udp_scan_destination_unspecified);
        return;
    }
    if (udp->source_port == 0 || udp->destination_port == 0) {
        UDP6_SCAN_COUNT(ipv6_udp_scan_invalid_ports);
        return;
    }
    if ((udp->ethernet_source[0] & 1U) != 0 ||
        !(udp->ethernet_source[0] | udp->ethernet_source[1] |
          udp->ethernet_source[2] | udp->ethernet_source[3] |
          udp->ethernet_source[4] | udp->ethernet_source[5])) {
        UDP6_SCAN_COUNT(ipv6_udp_scan_invalid_mac);
        return;
    }
    if (cfg.network_scan_window_seconds == 0 ||
        cfg.network_scan_unique_ports_threshold == 0 ||
        cfg.network_scan_unique_ports_threshold > 64) {
        UDP6_SCAN_COUNT(ipv6_udp_scan_invalid_config);
        return;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        UDP6_SCAN_COUNT(ipv6_udp_scan_clock_errors);
        return;
    }
#undef UDP6_SCAN_COUNT

    if (network_ipv6_udp_scan_observe(interface_name, udp, &now,
            cfg.network_scan_window_seconds,
            cfg.network_scan_unique_ports_threshold, &result) != 1)
        return;

    (void)inet_ntop(AF_INET6, result.source, source_text, sizeof(source_text));
    (void)inet_ntop(AF_INET6, result.destination, destination_text,
                    sizeof(destination_text));
    (void)snprintf(source_mac, sizeof(source_mac),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        result.source_mac[0], result.source_mac[1], result.source_mac[2],
        result.source_mac[3], result.source_mac[4], result.source_mac[5]);
    logger_log_rate_limited("WARN", 30,
        "SCAN_ALERT rule=udp6_vertical_scan severity=medium confidence=moderate geometry=vertical interface=%s source=%s source_mac=%s destination=%s unique_ports=%u packets=%u window_seconds=%u evidence=distinct_udp_destination_ports action=alert_only",
        interface_name, source_text, source_mac, destination_text,
        result.unique_ports, result.packets, cfg.network_scan_window_seconds);
    network_scan_notification_publish("udp6_vertical_scan", "medium",
        source_text, destination_text, 0, "udp", interface_name);
    network_ipv6_finding_record(interface_name, result.source,
        result.source_mac, "udp6_vertical_scan", "medium", "moderate");
}

static void
network_ipv6_udp_service_observe(struct network_capture_slot *capture_slot,
    const struct net_ipv6_udp_observation *ip)
{
    const char *interface_name;
    struct network_ipv6_udp_service_flow *flow = NULL;
    struct network_ipv6_udp_service_flow *same_direction = NULL;
    struct network_ipv6_udp_service_flow *free_flow = NULL;
    struct network_ipv6_udp_service_flow *oldest_flow = NULL;
    struct timespec now;
    size_t i;
    char server_text[INET6_ADDRSTRLEN];

    if (!capture_slot || !ip)
        return;
    interface_name = capture_slot->name;

    network_ipv6_udp_scan_alert_observe(capture_slot, ip);
    if (!cfg.network_scan_detection_enabled ||
        ip->source[0] == 0xff || ip->destination[0] == 0xff ||
        network_ipv6_address_is_unspecified(ip->source) ||
        network_ipv6_address_is_unspecified(ip->destination) ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;

    for (i = 0; i < NETWORK_IPV6_UDP_SERVICE_FLOW_MAX; i++) {
        struct network_ipv6_udp_service_flow *candidate =
            &network_ipv6_udp_service_flows[i];
        if (candidate->used &&
            now.tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->client, ip->destination, 16) == 0 &&
            memcmp(candidate->server, ip->source, 16) == 0 &&
            candidate->client_port == ip->destination_port &&
            candidate->server_port == ip->source_port) {
            flow = candidate;
            break;
        }
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->client, ip->source, 16) == 0 &&
            memcmp(candidate->server, ip->destination, 16) == 0 &&
            candidate->client_port == ip->source_port &&
            candidate->server_port == ip->destination_port)
            same_direction = candidate;
        if (!candidate->used) {
            if (!free_flow)
                free_flow = candidate;
        } else if (!oldest_flow ||
            timespec_is_earlier(&candidate->last_seen, &oldest_flow->last_seen)) {
            oldest_flow = candidate;
        }
    }

    if (flow) {
        flow->last_seen = now;
        if (!flow->response_seen) {
            flow->response_seen = 1;
            if (!inet_ntop(AF_INET6, flow->server, server_text,
                           sizeof(server_text)))
                (void)snprintf(server_text, sizeof(server_text), "::");
            logger_log("INFO",
                "SERVICE_CANDIDATE protocol=udp6 interface=%s server=%s port=%u service_hint=%s evidence=reverse_request_response_tuple confidence=low payload_inspection=none action=observe_only",
                interface_name, server_text, (unsigned)flow->server_port,
                network_udp_service_name(flow->server_port));
        }
        return;
    }

    /* Retransmissions refresh the retained tuple instead of allocating again. */
    if (same_direction) {
        same_direction->last_seen = now;
        return;
    }
    if (!network_udp_service_port(ip->destination_port))
        return;

    flow = free_flow ? free_flow : oldest_flow;
    if (!flow)
        return;
    memset(flow, 0, sizeof(*flow));
    flow->used = 1;
    (void)snprintf(flow->interface_name, sizeof(flow->interface_name),
                   "%s", interface_name);
    memcpy(flow->client, ip->source, 16);
    memcpy(flow->server, ip->destination, 16);
    flow->client_port = ip->source_port;
    flow->server_port = ip->destination_port;
    flow->last_seen = now;
}

static void
network_udp_service_icmp_observe(const char *interface_name,
    const struct net_ipv4_observation *ip)
{
    struct timespec now;
    size_t i;
    const char *interpretation;
    char client_text[INET_ADDRSTRLEN], server_text[INET_ADDRSTRLEN];
    char reporter_text[INET_ADDRSTRLEN];

    if (!cfg.network_scan_detection_enabled || !interface_name || !ip ||
        ip->protocol != 1 || !ip->has_icmp || ip->icmp_type != 3 ||
        !ip->has_icmp_quoted_ports || ip->icmp_quoted_protocol != 17 ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;

    if (ip->icmp_code == 3)
        interpretation = "target_port_closed";
    else if (ip->icmp_code == 9 || ip->icmp_code == 10 ||
             ip->icmp_code == 13)
        interpretation = "administratively_filtered";
    else
        interpretation = "destination_unreachable";

    for (i = 0; i < NETWORK_UDP_SERVICE_FLOW_MAX; i++) {
        struct network_udp_service_flow *flow = &network_udp_service_flows[i];

        if (!flow->used || flow->response_seen ||
            strcmp(flow->interface_name, interface_name) != 0 ||
            now.tv_sec - flow->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds ||
            memcmp(flow->client, ip->icmp_quoted_source, 4) != 0 ||
            memcmp(flow->server, ip->icmp_quoted_destination, 4) != 0 ||
            flow->client_port != ip->icmp_quoted_source_port ||
            flow->server_port != ip->icmp_quoted_destination_port)
            continue;

        flow->response_seen = 1;
        flow->last_seen = now;
        if (!inet_ntop(AF_INET, flow->client, client_text,
                       sizeof(client_text)))
            (void)snprintf(client_text, sizeof(client_text), "0.0.0.0");
        if (!inet_ntop(AF_INET, flow->server, server_text,
                       sizeof(server_text)))
            (void)snprintf(server_text, sizeof(server_text), "0.0.0.0");
        if (!inet_ntop(AF_INET, ip->source, reporter_text,
                       sizeof(reporter_text)))
            (void)snprintf(reporter_text, sizeof(reporter_text), "0.0.0.0");

        logger_log("INFO",
            "SERVICE_PROBE_RESPONSE protocol=udp interface=%s client=%s server=%s reporter=%s port=%u service_hint=%s icmp_type=%u icmp_code=%u interpretation=%s evidence=quoted_original_udp_tuple payload_inspection=none action=observe_only",
            interface_name, client_text, server_text, reporter_text,
            (unsigned)flow->server_port,
            network_udp_service_name(flow->server_port),
            ip->icmp_type, ip->icmp_code, interpretation);
        return;
    }
}

static void
network_tcp_connect_observe(const char *interface_name,
    const struct net_ipv4_observation *ip)
{
    struct network_tcp_flow *flow = NULL, *free_flow = NULL, *oldest_flow = NULL;
    struct network_tcp_connect_state *campaign = NULL;
    struct network_tcp_connect_state *free_campaign = NULL, *oldest_campaign = NULL;
    struct timespec now;
    size_t i;
    int is_syn, is_synack, is_final_ack, is_rst;

    if (!cfg.network_scan_detection_enabled || !interface_name || !ip ||
        ip->protocol != 6 || !ip->has_ports || !ip->has_tcp_sequence ||
        network_ipv4_is_multicast_or_broadcast(ip->destination) ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;

    is_syn = ip->tcp_flags == 0x02;
    is_synack = ip->tcp_flags == 0x12;
    is_rst = (ip->tcp_flags & 0x04U) != 0;
    is_final_ack = (ip->tcp_flags & 0x10U) != 0 &&
        (ip->tcp_flags & (0x02U | 0x04U | 0x01U)) == 0;
    if (!is_syn && !is_synack && !is_final_ack && !is_rst)
        return;

    for (i = 0; i < NETWORK_TCP_FLOW_MAX; i++) {
        struct network_tcp_flow *candidate = &network_tcp_flows[i];
        if (candidate->used &&
            now.tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, ip->source, 4) == 0 &&
            memcmp(candidate->destination, ip->destination, 4) == 0 &&
            candidate->source_port == ip->source_port &&
            candidate->destination_port == ip->destination_port)
            flow = candidate;
        if (!candidate->used) {
            if (!free_flow) free_flow = candidate;
        } else if (!oldest_flow ||
            timespec_is_earlier(&candidate->last_seen, &oldest_flow->last_seen)) {
            oldest_flow = candidate;
        }
    }

    if (is_syn) {
        if (!flow) {
            flow = free_flow ? free_flow : oldest_flow;
            if (!flow) return;
        }
        memset(flow, 0, sizeof(*flow));
        flow->used = 1;
        snprintf(flow->interface_name, sizeof(flow->interface_name), "%s",
                 interface_name);
        memcpy(flow->source, ip->source, 4);
        memcpy(flow->destination, ip->destination, 4);
        flow->source_port = ip->source_port;
        flow->destination_port = ip->destination_port;
        flow->client_sequence = ip->tcp_sequence;
        flow->stage = 1;
        flow->last_seen = now;
        return;
    }

    if (is_synack) {
        for (i = 0; i < NETWORK_TCP_FLOW_MAX; i++) {
            struct network_tcp_flow *candidate = &network_tcp_flows[i];
            if (candidate->used && candidate->stage == 1 &&
                strcmp(candidate->interface_name, interface_name) == 0 &&
                memcmp(candidate->source, ip->destination, 4) == 0 &&
                memcmp(candidate->destination, ip->source, 4) == 0 &&
                candidate->source_port == ip->destination_port &&
                candidate->destination_port == ip->source_port &&
                ip->tcp_acknowledgment == candidate->client_sequence + 1U) {
                char client_text[INET_ADDRSTRLEN], server_text[INET_ADDRSTRLEN];
                candidate->server_sequence = ip->tcp_sequence;
                candidate->stage = 2;
                candidate->last_seen = now;
                if (inet_ntop(AF_INET, candidate->source, client_text,
                              sizeof(client_text)) &&
                    inet_ntop(AF_INET, candidate->destination, server_text,
                              sizeof(server_text)))
                    logger_log("INFO",
                        "SERVICE_PROBE_RESPONSE protocol=tcp interface=%s client=%s server=%s port=%u service_hint=%s response=syn_ack interpretation=target_port_open evidence=reverse_tuple_and_acknowledged_syn confidence=moderate payload_inspection=none action=observe_only",
                        interface_name, client_text, server_text,
                        (unsigned)candidate->destination_port,
                        network_service_name(candidate->destination_port));
                return;
            }
        }
        return;
    }

    if (is_rst) {
        for (i = 0; i < NETWORK_TCP_FLOW_MAX; i++) {
            struct network_tcp_flow *candidate = &network_tcp_flows[i];
            char client_text[INET_ADDRSTRLEN], server_text[INET_ADDRSTRLEN];
            if (!candidate->used || candidate->stage != 1 ||
                strcmp(candidate->interface_name, interface_name) != 0 ||
                memcmp(candidate->source, ip->destination, 4) != 0 ||
                memcmp(candidate->destination, ip->source, 4) != 0 ||
                candidate->source_port != ip->destination_port ||
                candidate->destination_port != ip->source_port ||
                ((ip->tcp_flags & 0x10U) != 0 &&
                 ip->tcp_acknowledgment != candidate->client_sequence + 1U))
                continue;
            candidate->stage = 4;
            candidate->last_seen = now;
            if (inet_ntop(AF_INET, candidate->source, client_text,
                          sizeof(client_text)) &&
                inet_ntop(AF_INET, candidate->destination, server_text,
                          sizeof(server_text)))
                logger_log("INFO",
                    "SERVICE_PROBE_RESPONSE protocol=tcp interface=%s client=%s server=%s port=%u service_hint=%s response=rst interpretation=target_port_closed evidence=reverse_tuple_and_reset confidence=moderate payload_inspection=none action=observe_only",
                    interface_name, client_text, server_text,
                    (unsigned)candidate->destination_port,
                    network_service_name(candidate->destination_port));
            return;
        }
        return;
    }

    if (!flow || flow->stage != 2 ||
        ip->tcp_sequence != flow->client_sequence + 1U ||
        ip->tcp_acknowledgment != flow->server_sequence + 1U)
        return;

    /*
     * A completed three-way handshake is evidence that the remote endpoint
     * accepted a TCP connection. The port label is only a service hint;
     * no application protocol or product is fingerprinted.
     */
    network_service_candidate_observe(interface_name, flow->destination,
                                      flow->destination_port, &now);

    /* Keep completed flows briefly so ordinary ACK traffic is not called a scan. */
    flow->stage = 3;
    flow->last_seen = now;
    for (i = 0; i < NETWORK_TCP_CONNECT_STATE_MAX; i++) {
        struct network_tcp_connect_state *candidate = &network_tcp_connects[i];
        if (candidate->used &&
            now.tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, ip->source, 4) == 0 &&
            memcmp(candidate->destination, ip->destination, 4) == 0)
            campaign = candidate;
        if (!candidate->used) {
            if (!free_campaign) free_campaign = candidate;
        } else if (!oldest_campaign ||
            timespec_is_earlier(&candidate->last_seen, &oldest_campaign->last_seen)) {
            oldest_campaign = candidate;
        }
    }
    if (!campaign) {
        campaign = free_campaign ? free_campaign : oldest_campaign;
        if (!campaign) return;
        memset(campaign, 0, sizeof(*campaign));
        campaign->used = 1;
        snprintf(campaign->interface_name, sizeof(campaign->interface_name), "%s",
                 interface_name);
        memcpy(campaign->source, ip->source, 4);
        memcpy(campaign->destination, ip->destination, 4);
        campaign->first_seen = now;
    }
    campaign->last_seen = now;
    campaign->handshakes++;
    for (i = 0; i < campaign->port_count; i++)
        if (campaign->ports[i] == ip->destination_port)
            break;
    if (i == campaign->port_count &&
        campaign->port_count < NETWORK_SCAN_PORT_MAX)
        campaign->ports[campaign->port_count++] = ip->destination_port;

    /*
     * A connect scan can probe many closed ports but complete handshakes
     * only on the few open ports. Correlate any completed handshake with
     * the same source/target SYN campaign instead of requiring the handshake
     * threshold itself to be reached. Closed-port SYN/RST exchanges remain
     * indistinguishable from raw SYN probes at the target's packet boundary.
     */
    {
        struct network_scan_state *syn_scan = NULL;
        for (i = 0; i < NETWORK_SCAN_STATE_MAX; i++) {
            struct network_scan_state *candidate = &network_scans[i];
            if (candidate->used &&
                now.tv_sec - candidate->last_seen.tv_sec >
                    (time_t)cfg.network_scan_window_seconds)
                memset(candidate, 0, sizeof(*candidate));
            if (candidate->used &&
                strcmp(candidate->interface_name, interface_name) == 0 &&
                memcmp(candidate->source, campaign->source, 4) == 0 &&
                memcmp(candidate->destination, campaign->destination, 4) == 0 &&
                candidate->protocol == 6 && candidate->signature == 0x02 &&
                candidate->port_count >= cfg.network_scan_unique_ports_threshold) {
                syn_scan = candidate;
                break;
            }
        }
        if (!campaign->alerted && campaign->port_count > 0 && syn_scan) {
            char source[INET_ADDRSTRLEN], destination[INET_ADDRSTRLEN];
            (void)inet_ntop(AF_INET, campaign->source, source, sizeof(source));
            (void)inet_ntop(AF_INET, campaign->destination, destination,
                            sizeof(destination));
            {
                char source_mac[18], destination_mac[18];
                int source_known = network_device_inventory_lookup(
                    interface_name, source, source_mac);
                int destination_known = network_device_inventory_lookup(
                    interface_name, destination, destination_mac);
                logger_log_rate_limited("WARN", 30,
                    "SCAN_ALERT rule=tcp_connect_scan_compatible severity=medium confidence=strong geometry=vertical interface=%s source=%s source_device_mac=%s source_device_known=%s destination=%s destination_device_mac=%s destination_device_known=%s protocol=tcp method=tcp_connect evidence=completed_three_way_handshake unique_syn_ports=%u completed_handshake_ports=%u handshakes=%u window_seconds=%u action=alert_only",
                    interface_name, source, source_mac,
                    source_known ? "yes" : "no", destination, destination_mac,
                    destination_known ? "yes" : "no", syn_scan->port_count,
                    campaign->port_count, campaign->handshakes,
                    cfg.network_scan_window_seconds);
                network_scan_notification_publish("tcp_connect_scan_compatible",
                    "medium", source, destination, campaign->ports[0],
                    "tcp", interface_name);
                network_finding_record(interface_name, source, source_mac,
                                       "tcp_connect_scan", "medium", "strong");
            }
            campaign->alerted = 1;
        }
    }
}



static void
network_ipv6_tcp_scan_observe(const char *interface_name,
    const struct net_ipv6_tcp_observation *tcp)
{
    struct network_ipv6_tcp_scan *entry = NULL, *free_entry = NULL;
    struct network_ipv6_tcp_scan *oldest_entry = NULL;
    struct timespec now;
    char source_text[INET6_ADDRSTRLEN], destination_text[INET6_ADDRSTRLEN];
    char source_mac[18];
    size_t i;
    unsigned j;

    if (!cfg.network_scan_detection_enabled || !interface_name || !tcp ||
        tcp->flags != 0x02 || tcp->source_port == 0 ||
        tcp->destination_port == 0 || tcp->source[0] == 0xff ||
        tcp->destination[0] == 0xff ||
        network_ipv6_is_unspecified(tcp->source) ||
        network_ipv6_is_unspecified(tcp->destination) ||
        (tcp->ethernet_source[0] & 1U) != 0 ||
        !(tcp->ethernet_source[0] | tcp->ethernet_source[1] |
          tcp->ethernet_source[2] | tcp->ethernet_source[3] |
          tcp->ethernet_source[4] | tcp->ethernet_source[5]) ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;

    for (i = 0; i < NETWORK_IPV6_TCP_SCAN_MAX; i++) {
        struct network_ipv6_tcp_scan *candidate = &network_ipv6_tcp_scans[i];
        if (candidate->used &&
            now.tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, tcp->source, 16) == 0 &&
            memcmp(candidate->destination, tcp->destination, 16) == 0)
            entry = candidate;
        if (!candidate->used) {
            if (!free_entry)
                free_entry = candidate;
        } else if (!oldest_entry ||
            timespec_is_earlier(&candidate->last_seen,
                                &oldest_entry->last_seen)) {
            oldest_entry = candidate;
        }
    }

    if (!entry) {
        entry = free_entry ? free_entry : oldest_entry;
        if (!entry)
            return;
        if (entry->used)
            network_ipv6_tcp_scan_evictions++;
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        (void)snprintf(entry->interface_name, sizeof(entry->interface_name),
                       "%s", interface_name);
        memcpy(entry->source, tcp->source, 16);
        memcpy(entry->destination, tcp->destination, 16);
        memcpy(entry->source_mac, tcp->ethernet_source, 6);
        entry->first_seen = now;
    }

    entry->last_seen = now;
    if (entry->packets < UINT_MAX)
        entry->packets++;
    for (j = 0; j < entry->port_count; j++)
        if (entry->ports[j] == tcp->destination_port)
            break;
    if (j == entry->port_count &&
        entry->port_count < NETWORK_SCAN_PORT_MAX)
        entry->ports[entry->port_count++] = tcp->destination_port;

    if (entry->alerted ||
        entry->port_count < cfg.network_scan_unique_ports_threshold)
        return;

    (void)inet_ntop(AF_INET6, entry->source, source_text, sizeof(source_text));
    (void)inet_ntop(AF_INET6, entry->destination, destination_text,
                    sizeof(destination_text));
    (void)snprintf(source_mac, sizeof(source_mac),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        entry->source_mac[0], entry->source_mac[1], entry->source_mac[2],
        entry->source_mac[3], entry->source_mac[4], entry->source_mac[5]);
    logger_log_rate_limited("WARN", 30,
        "SCAN_ALERT rule=tcp6_syn_vertical_scan_compatible severity=medium confidence=moderate geometry=vertical interface=%s source=%s source_mac=%s destination=%s tcp_flags=0x02 unique_ports=%u packets=%u window_seconds=%u evidence=distinct_tcp_syn_destination_ports action=alert_only",
        interface_name, source_text, source_mac, destination_text,
        entry->port_count, entry->packets, cfg.network_scan_window_seconds);
    network_scan_notification_publish("tcp6_syn_vertical_scan_compatible",
        "medium", source_text, destination_text, entry->ports[0],
        "tcp", interface_name);
    network_ipv6_finding_record(interface_name, entry->source,
        entry->source_mac, "tcp6_syn_vertical_scan", "medium", "moderate");
    entry->alerted = 1;
    network_ipv6_tcp_scan_findings++;
}

static void
network_ipv6_tcp_service_candidate_observe(const char *interface_name,
    const unsigned char *server, uint16_t port, const struct timespec *now)
{
    struct network_ipv6_tcp_candidate *entry = NULL, *free_entry = NULL;
    struct network_ipv6_tcp_candidate *oldest_entry = NULL;
    char server_text[INET6_ADDRSTRLEN];
    size_t i;

    if (!interface_name || !server || !now || port == 0 || server[0] == 0xff)
        return;

    for (i = 0; i < NETWORK_IPV6_TCP_CANDIDATE_MAX; i++) {
        struct network_ipv6_tcp_candidate *candidate =
            &network_ipv6_tcp_candidates[i];
        if (candidate->used &&
            now->tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->server, server, 16) == 0 &&
            candidate->port == port) {
            entry = candidate;
            break;
        }
        if (!candidate->used) {
            if (!free_entry)
                free_entry = candidate;
        } else if (!oldest_entry ||
            timespec_is_earlier(&candidate->last_seen,
                                &oldest_entry->last_seen)) {
            oldest_entry = candidate;
        }
    }
    if (entry) {
        entry->last_seen = *now;
        return;
    }
    entry = free_entry ? free_entry : oldest_entry;
    if (!entry)
        return;
    memset(entry, 0, sizeof(*entry));
    entry->used = 1;
    (void)snprintf(entry->interface_name, sizeof(entry->interface_name),
                   "%s", interface_name);
    memcpy(entry->server, server, 16);
    entry->port = port;
    entry->last_seen = *now;

    if (!inet_ntop(AF_INET6, server, server_text, sizeof(server_text)))
        (void)snprintf(server_text, sizeof(server_text), "::");
    logger_log("INFO",
        "SERVICE_CANDIDATE protocol=tcp6 interface=%s server=%s port=%u service_hint=%s evidence=completed_three_way_handshake confidence=moderate payload_inspection=none action=observe_only",
        interface_name, server_text, (unsigned)port, network_service_name(port));
}


#define NETWORK_IPV6_TCP_HORIZONTAL_MAX 1024
#define NETWORK_IPV6_TCP_HORIZONTAL_HOST_MAX 256
struct network_ipv6_tcp_horizontal {
    int used;
    int alerted;
    char interface_name[16];
    unsigned char source[16], source_mac[6];
    uint16_t destination_port;
    unsigned char destinations[NETWORK_IPV6_TCP_HORIZONTAL_HOST_MAX][16];
    unsigned char response_flags[NETWORK_IPV6_TCP_HORIZONTAL_HOST_MAX];
    unsigned destination_count, packets;
    struct timespec first_seen, last_seen;
};
static struct network_ipv6_tcp_horizontal
    network_ipv6_tcp_horizontals[NETWORK_IPV6_TCP_HORIZONTAL_MAX];
static uint64_t network_ipv6_tcp_horizontal_findings;
static uint64_t network_ipv6_tcp_horizontal_evictions;

static void
network_ipv6_tcp_horizontal_observe(const char *interface_name,
    const struct net_ipv6_tcp_observation *tcp, const struct timespec *now)
{
    struct network_ipv6_tcp_horizontal *entry = NULL, *free_entry = NULL;
    struct network_ipv6_tcp_horizontal *oldest_entry = NULL;
    char source_text[INET6_ADDRSTRLEN], first_destination[INET6_ADDRSTRLEN];
    char source_mac[18];
    size_t i;
    unsigned j;

    if (!cfg.network_scan_detection_enabled || !interface_name || !tcp || !now ||
        tcp->flags != 0x02 || tcp->source_port == 0 ||
        tcp->destination_port == 0 || tcp->source[0] == 0xff ||
        tcp->destination[0] == 0xff ||
        network_ipv6_is_unspecified(tcp->source) ||
        network_ipv6_is_unspecified(tcp->destination) ||
        (tcp->ethernet_source[0] & 1U) != 0 ||
        !(tcp->ethernet_source[0] | tcp->ethernet_source[1] |
          tcp->ethernet_source[2] | tcp->ethernet_source[3] |
          tcp->ethernet_source[4] | tcp->ethernet_source[5]))
        return;

    for (i = 0; i < NETWORK_IPV6_TCP_HORIZONTAL_MAX; i++) {
        struct network_ipv6_tcp_horizontal *candidate =
            &network_ipv6_tcp_horizontals[i];
        if (candidate->used &&
            now->tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, tcp->source, 16) == 0 &&
            candidate->destination_port == tcp->destination_port)
            entry = candidate;
        if (!candidate->used) {
            if (!free_entry) free_entry = candidate;
        } else if (!oldest_entry ||
            timespec_is_earlier(&candidate->last_seen, &oldest_entry->last_seen)) {
            oldest_entry = candidate;
        }
    }

    if (!entry) {
        entry = free_entry ? free_entry : oldest_entry;
        if (!entry) return;
        if (entry->used) network_ipv6_tcp_horizontal_evictions++;
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        (void)snprintf(entry->interface_name, sizeof(entry->interface_name),
                       "%s", interface_name);
        memcpy(entry->source, tcp->source, 16);
        memcpy(entry->source_mac, tcp->ethernet_source, 6);
        entry->destination_port = tcp->destination_port;
        entry->first_seen = *now;
    }

    entry->last_seen = *now;
    if (entry->packets < UINT_MAX) entry->packets++;
    for (j = 0; j < entry->destination_count; j++)
        if (memcmp(entry->destinations[j], tcp->destination, 16) == 0)
            break;
    if (j == entry->destination_count &&
        entry->destination_count < NETWORK_IPV6_TCP_HORIZONTAL_HOST_MAX)
        memcpy(entry->destinations[entry->destination_count++],
               tcp->destination, 16);

    if (entry->alerted ||
        entry->destination_count < cfg.network_scan_unique_hosts_threshold)
        return;

    (void)inet_ntop(AF_INET6, entry->source, source_text, sizeof(source_text));
    (void)inet_ntop(AF_INET6, entry->destinations[0], first_destination,
                    sizeof(first_destination));
    (void)snprintf(source_mac, sizeof(source_mac),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        entry->source_mac[0], entry->source_mac[1], entry->source_mac[2],
        entry->source_mac[3], entry->source_mac[4], entry->source_mac[5]);
    logger_log_rate_limited("WARN", 30,
        "SCAN_ALERT rule=tcp6_syn_horizontal_scan_compatible severity=medium confidence=moderate geometry=horizontal interface=%s source=%s source_mac=%s destination_port=%u first_destination=%s unique_destinations=%u packets=%u window_seconds=%u evidence=distinct_tcp_syn_destination_ipv6 action=alert_only",
        interface_name, source_text, source_mac, (unsigned)entry->destination_port,
        first_destination, entry->destination_count, entry->packets,
        cfg.network_scan_window_seconds);
    network_scan_notification_publish("tcp6_syn_horizontal_scan_compatible",
        "medium", source_text, first_destination, entry->destination_port,
        "tcp", interface_name);
    network_ipv6_finding_record(interface_name, entry->source,
        entry->source_mac, "tcp6_syn_horizontal_scan", "medium", "moderate");
    entry->alerted = 1;
    network_ipv6_tcp_horizontal_findings++;
}



#define NETWORK_IPV6_TCP_DISTRIBUTED_MAX 512
#define NETWORK_IPV6_TCP_DISTRIBUTED_SOURCE_MAX 256
struct network_ipv6_tcp_distributed {
    int used;
    int alerted;
    char interface_name[16];
    unsigned char destination[16];
    uint16_t destination_port;
    unsigned char sources[NETWORK_IPV6_TCP_DISTRIBUTED_SOURCE_MAX][16];
    unsigned char response_flags[NETWORK_IPV6_TCP_DISTRIBUTED_SOURCE_MAX];
    unsigned char first_source_mac[6];
    unsigned source_count, packets;
    struct timespec first_seen, last_seen;
};
static struct network_ipv6_tcp_distributed
    network_ipv6_tcp_distributed[NETWORK_IPV6_TCP_DISTRIBUTED_MAX];
static uint64_t network_ipv6_tcp_distributed_findings;
static uint64_t network_ipv6_tcp_distributed_evictions;

/*
 * Correlate ICMPv6 errors quoting original TCP SYN tuples with active,
 * already-alerted IPv6 scan campaigns. This identifies network feedback,
 * not whether the target port is open or closed.
 */
static void
network_ipv6_tcp_scan_icmp_error_observe(const char *interface_name,
    const struct net_ipv6_icmp_error_observation *icmp)
{
    struct timespec now;
    size_t i, j;
    const char *interpretation;

    if (!cfg.network_scan_detection_enabled || !interface_name || !icmp ||
        icmp->quoted_protocol != 6 ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;

    if (icmp->type == 1 && icmp->code == 1)
        interpretation = "administratively_prohibited";
    else if (icmp->type == 1 && icmp->code == 4)
        interpretation = "port_unreachable";
    else if (icmp->type == 1 && icmp->code == 0)
        interpretation = "no_route";
    else if (icmp->type == 1)
        interpretation = "destination_unreachable";
    else if (icmp->type == 2)
        interpretation = "packet_too_big";
    else if (icmp->type == 3)
        interpretation = "hop_limit_exceeded";
    else
        interpretation = "parameter_problem";

    for (i = 0; i < NETWORK_IPV6_TCP_SCAN_MAX; i++) {
        struct network_ipv6_tcp_scan *entry = &network_ipv6_tcp_scans[i];
        if (!entry->used || !entry->alerted ||
            now.tv_sec - entry->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds ||
            strcmp(entry->interface_name, interface_name) != 0 ||
            memcmp(entry->source, icmp->quoted_source, 16) != 0 ||
            memcmp(entry->destination, icmp->quoted_destination, 16) != 0)
            continue;
        for (j = 0; j < entry->port_count; j++) {
            char source[INET6_ADDRSTRLEN], destination[INET6_ADDRSTRLEN];
            if (entry->ports[j] != icmp->quoted_destination_port ||
                (entry->tcp_response_flags[j] & 0x04U) != 0)
                continue;
            entry->tcp_response_flags[j] |= 0x04U;
            (void)inet_ntop(AF_INET6, entry->source, source, sizeof(source));
            (void)inet_ntop(AF_INET6, entry->destination, destination,
                            sizeof(destination));
            logger_log("INFO",
                "SCAN_RESPONSE protocol=tcp6 geometry=vertical interface=%s source=%s destination=%s response=icmpv6_error icmpv6_type=%u icmpv6_code=%u destination_port=%u interpretation=%s evidence=quoted_original_tcp_tuple action=observe_only",
                interface_name, source, destination, (unsigned)icmp->type,
                (unsigned)icmp->code, (unsigned)entry->ports[j],
                interpretation);
            break;
        }
    }

    for (i = 0; i < NETWORK_IPV6_TCP_HORIZONTAL_MAX; i++) {
        struct network_ipv6_tcp_horizontal *entry =
            &network_ipv6_tcp_horizontals[i];
        if (!entry->used || !entry->alerted ||
            now.tv_sec - entry->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds ||
            strcmp(entry->interface_name, interface_name) != 0 ||
            memcmp(entry->source, icmp->quoted_source, 16) != 0 ||
            entry->destination_port != icmp->quoted_destination_port)
            continue;
        for (j = 0; j < entry->destination_count; j++) {
            char source[INET6_ADDRSTRLEN], destination[INET6_ADDRSTRLEN];
            if (memcmp(entry->destinations[j], icmp->quoted_destination, 16) != 0 ||
                (entry->response_flags[j] & 0x04U) != 0)
                continue;
            entry->response_flags[j] |= 0x04U;
            (void)inet_ntop(AF_INET6, entry->source, source, sizeof(source));
            (void)inet_ntop(AF_INET6, entry->destinations[j], destination,
                            sizeof(destination));
            logger_log("INFO",
                "SCAN_RESPONSE protocol=tcp6 geometry=horizontal interface=%s source=%s destination=%s response=icmpv6_error icmpv6_type=%u icmpv6_code=%u destination_port=%u interpretation=%s evidence=quoted_original_tcp_tuple action=observe_only",
                interface_name, source, destination, (unsigned)icmp->type,
                (unsigned)icmp->code, (unsigned)entry->destination_port,
                interpretation);
            break;
        }
    }

    for (i = 0; i < NETWORK_IPV6_TCP_DISTRIBUTED_MAX; i++) {
        struct network_ipv6_tcp_distributed *entry =
            &network_ipv6_tcp_distributed[i];
        if (!entry->used || !entry->alerted ||
            now.tv_sec - entry->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds ||
            strcmp(entry->interface_name, interface_name) != 0 ||
            memcmp(entry->destination, icmp->quoted_destination, 16) != 0 ||
            entry->destination_port != icmp->quoted_destination_port)
            continue;
        for (j = 0; j < entry->source_count; j++) {
            char source[INET6_ADDRSTRLEN], destination[INET6_ADDRSTRLEN];
            if (memcmp(entry->sources[j], icmp->quoted_source, 16) != 0 ||
                (entry->response_flags[j] & 0x04U) != 0)
                continue;
            entry->response_flags[j] |= 0x04U;
            (void)inet_ntop(AF_INET6, entry->sources[j], source, sizeof(source));
            (void)inet_ntop(AF_INET6, entry->destination, destination,
                            sizeof(destination));
            logger_log("INFO",
                "SCAN_RESPONSE protocol=tcp6 geometry=distributed interface=%s source=%s destination=%s response=icmpv6_error icmpv6_type=%u icmpv6_code=%u destination_port=%u interpretation=%s evidence=quoted_original_tcp_tuple action=observe_only",
                interface_name, source, destination, (unsigned)icmp->type,
                (unsigned)icmp->code, (unsigned)entry->destination_port,
                interpretation);
            break;
        }
    }
}


static void
network_ipv6_tcp_distributed_observe(const char *interface_name,
    const struct net_ipv6_tcp_observation *tcp, const struct timespec *now)
{
    struct network_ipv6_tcp_distributed *entry = NULL, *free_entry = NULL;
    struct network_ipv6_tcp_distributed *oldest_entry = NULL;
    char destination_text[INET6_ADDRSTRLEN], first_source_text[INET6_ADDRSTRLEN];
    char source_mac[18];
    size_t i;
    unsigned j;

    if (!cfg.network_scan_detection_enabled || !interface_name || !tcp || !now ||
        tcp->flags != 0x02 || tcp->source_port == 0 ||
        tcp->destination_port == 0 || tcp->source[0] == 0xff ||
        tcp->destination[0] == 0xff ||
        network_ipv6_is_unspecified(tcp->source) ||
        network_ipv6_is_unspecified(tcp->destination) ||
        (tcp->ethernet_source[0] & 1U) != 0 ||
        !(tcp->ethernet_source[0] | tcp->ethernet_source[1] |
          tcp->ethernet_source[2] | tcp->ethernet_source[3] |
          tcp->ethernet_source[4] | tcp->ethernet_source[5]))
        return;

    for (i = 0; i < NETWORK_IPV6_TCP_DISTRIBUTED_MAX; i++) {
        struct network_ipv6_tcp_distributed *candidate =
            &network_ipv6_tcp_distributed[i];
        if (candidate->used &&
            now->tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->destination, tcp->destination, 16) == 0 &&
            candidate->destination_port == tcp->destination_port)
            entry = candidate;
        if (!candidate->used) {
            if (!free_entry) free_entry = candidate;
        } else if (!oldest_entry ||
            timespec_is_earlier(&candidate->last_seen, &oldest_entry->last_seen)) {
            oldest_entry = candidate;
        }
    }

    if (!entry) {
        entry = free_entry ? free_entry : oldest_entry;
        if (!entry) return;
        if (entry->used) network_ipv6_tcp_distributed_evictions++;
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        (void)snprintf(entry->interface_name, sizeof(entry->interface_name),
                       "%s", interface_name);
        memcpy(entry->destination, tcp->destination, 16);
        entry->destination_port = tcp->destination_port;
        entry->first_seen = *now;
        memcpy(entry->first_source_mac, tcp->ethernet_source, 6);
    }

    entry->last_seen = *now;
    if (entry->packets < UINT_MAX) entry->packets++;
    for (j = 0; j < entry->source_count; j++)
        if (memcmp(entry->sources[j], tcp->source, 16) == 0)
            break;
    if (j == entry->source_count &&
        entry->source_count < NETWORK_IPV6_TCP_DISTRIBUTED_SOURCE_MAX)
        memcpy(entry->sources[entry->source_count++], tcp->source, 16);

    if (entry->alerted ||
        entry->source_count < cfg.network_scan_unique_sources_threshold)
        return;

    (void)inet_ntop(AF_INET6, entry->destination, destination_text,
                    sizeof(destination_text));
    (void)inet_ntop(AF_INET6, entry->sources[0], first_source_text,
                    sizeof(first_source_text));
    (void)snprintf(source_mac, sizeof(source_mac),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        entry->first_source_mac[0], entry->first_source_mac[1],
        entry->first_source_mac[2], entry->first_source_mac[3],
        entry->first_source_mac[4], entry->first_source_mac[5]);
    logger_log_rate_limited("WARN", 30,
        "SCAN_ALERT rule=tcp6_syn_distributed_scan_compatible severity=medium confidence=moderate geometry=distributed interface=%s destination=%s destination_port=%u first_source=%s first_source_mac=%s unique_sources=%u packets=%u window_seconds=%u evidence=distinct_tcp_syn_source_ipv6 action=alert_only",
        interface_name, destination_text, (unsigned)entry->destination_port,
        first_source_text, source_mac, entry->source_count, entry->packets,
        cfg.network_scan_window_seconds);
    network_scan_notification_publish("tcp6_syn_distributed_scan_compatible",
        "medium", first_source_text, destination_text, entry->destination_port,
        "tcp", interface_name);
    network_ipv6_finding_record(interface_name, entry->sources[0],
        entry->first_source_mac, "tcp6_syn_distributed_scan", "medium", "moderate");
    entry->alerted = 1;
    network_ipv6_tcp_distributed_findings++;
}


/*
 * Correlate TCP replies with alerted horizontal and distributed IPv6 SYN
 * campaigns. Responses are evidence for the observed endpoint only.
 */
static void
network_ipv6_tcp_geometry_response_observe(const char *interface_name,
    const struct net_ipv6_tcp_observation *tcp, const struct timespec *now)
{
    size_t i;
    unsigned j;
    int is_rst, is_synack;
    unsigned char bit;
    const char *response, *interpretation;

    if (!interface_name || !tcp || !now || tcp->source_port == 0 ||
        tcp->destination_port == 0)
        return;
    is_rst = (tcp->flags & 0x04U) != 0;
    is_synack = tcp->flags == 0x12;
    if (!is_rst && !is_synack)
        return;
    bit = is_synack ? 0x02U : 0x01U;
    response = is_synack ? "syn_ack" : "reset";
    interpretation = is_synack ? "target_port_open" : "target_port_closed";

    for (i = 0; i < NETWORK_IPV6_TCP_HORIZONTAL_MAX; i++) {
        struct network_ipv6_tcp_horizontal *entry =
            &network_ipv6_tcp_horizontals[i];
        if (!entry->used || !entry->alerted ||
            now->tv_sec - entry->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds ||
            strcmp(entry->interface_name, interface_name) != 0 ||
            memcmp(entry->source, tcp->destination, 16) != 0 ||
            entry->destination_port != tcp->source_port)            continue;
        for (j = 0; j < entry->destination_count; j++) {
            char source[INET6_ADDRSTRLEN], destination[INET6_ADDRSTRLEN];
            if (memcmp(entry->destinations[j], tcp->source, 16) != 0 ||
                (entry->response_flags[j] & bit) != 0)
                continue;
            entry->response_flags[j] |= bit;
            (void)inet_ntop(AF_INET6, entry->source, source, sizeof(source));
            (void)inet_ntop(AF_INET6, tcp->source, destination,
                            sizeof(destination));
            logger_log("INFO",
                "SCAN_RESPONSE protocol=tcp6 geometry=horizontal interface=%s source=%s destination=%s response=%s response_tcp_flags=0x%02x destination_port=%u interpretation=%s evidence=reverse_ipv6_tuple_and_campaign_target",
                interface_name, source, destination, response, tcp->flags,
                (unsigned)tcp->source_port, interpretation);
            break;
        }
    }

    for (i = 0; i < NETWORK_IPV6_TCP_DISTRIBUTED_MAX; i++) {
        struct network_ipv6_tcp_distributed *entry =
            &network_ipv6_tcp_distributed[i];
        if (!entry->used || !entry->alerted ||
            now->tv_sec - entry->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds ||
            strcmp(entry->interface_name, interface_name) != 0 ||
            memcmp(entry->destination, tcp->source, 16) != 0 ||
            entry->destination_port != tcp->source_port)
            continue;
        for (j = 0; j < entry->source_count; j++) {
            char source[INET6_ADDRSTRLEN], destination[INET6_ADDRSTRLEN];
            if (memcmp(entry->sources[j], tcp->destination, 16) != 0 ||
                (entry->response_flags[j] & bit) != 0)
                continue;
            entry->response_flags[j] |= bit;
            (void)inet_ntop(AF_INET6, tcp->destination, source, sizeof(source));
            (void)inet_ntop(AF_INET6, entry->destination, destination,
                            sizeof(destination));
            logger_log("INFO",
                "SCAN_RESPONSE protocol=tcp6 geometry=distributed interface=%s source=%s destination=%s response=%s response_tcp_flags=0x%02x destination_port=%u interpretation=%s evidence=reverse_ipv6_tuple_and_campaign_source",
                interface_name, source, destination, response, tcp->flags,
                (unsigned)tcp->source_port, interpretation);
            break;
        }
    }
}

/*
 * Correlate reverse TCP replies with an already-alerted IPv6 SYN campaign.
 * The response describes the observed port response, not scanner identity.
 */
static void
network_ipv6_tcp_scan_response_observe(const char *interface_name,
    const struct net_ipv6_tcp_observation *tcp, const struct timespec *now)
{
    size_t i, p;
    int is_rst, is_synack;
    const char *response;

    if (!interface_name || !tcp || !now || tcp->source_port == 0 ||
        tcp->destination_port == 0)
        return;
    is_rst = (tcp->flags & 0x04U) != 0;
    is_synack = tcp->flags == 0x12;
    if (!is_rst && !is_synack)
        return;
    response = is_synack ? "syn_ack" : "reset";

    for (i = 0; i < NETWORK_IPV6_TCP_SCAN_MAX; i++) {
        struct network_ipv6_tcp_scan *scan = &network_ipv6_tcp_scans[i];
        if (!scan->used || !scan->alerted ||
            now->tv_sec - scan->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds ||
            strcmp(scan->interface_name, interface_name) != 0 ||
            memcmp(scan->source, tcp->destination, 16) != 0 ||
            memcmp(scan->destination, tcp->source, 16) != 0)
            continue;
        for (p = 0; p < scan->port_count; p++) {
            unsigned char response_bit = is_synack ? 0x02U : 0x01U;
            const char *interpretation;
            char source[INET6_ADDRSTRLEN], destination[INET6_ADDRSTRLEN];

            if (scan->ports[p] != tcp->source_port ||
                (scan->tcp_response_flags[p] & response_bit) != 0)
                continue;
            scan->tcp_response_flags[p] |= response_bit;
            if (is_synack)
                scan->tcp_synack_responses++;
            else
                scan->tcp_rst_responses++;
            interpretation = is_synack ? "target_port_open" :
                "target_port_closed";
            (void)inet_ntop(AF_INET6, scan->source, source, sizeof(source));
            (void)inet_ntop(AF_INET6, scan->destination, destination,
                            sizeof(destination));
            logger_log("INFO",
                "SCAN_RESPONSE protocol=tcp6 interface=%s source=%s destination=%s scan_signature=0x02 response=%s response_tcp_flags=0x%02x destination_port=%u response_count=%u interpretation=%s evidence=reverse_ipv6_tuple_and_destination_port",
                interface_name, source, destination, response, tcp->flags,
                (unsigned)tcp->source_port,
                is_synack ? scan->tcp_synack_responses :
                            scan->tcp_rst_responses,
                interpretation);
            break;
        }
    }
}

static void
network_ipv6_tcp_service_observe(const char *interface_name,
    const struct net_ipv6_tcp_observation *tcp)
{
    struct network_ipv6_tcp_flow *flow = NULL, *free_flow = NULL;
    struct network_ipv6_tcp_flow *oldest_flow = NULL;
    struct timespec now;
    size_t i;
    int is_syn, is_synack, is_final_ack, is_rst;

    if (!cfg.network_scan_detection_enabled || !interface_name || !tcp ||
        tcp->source_port == 0 || tcp->destination_port == 0 ||
        tcp->destination[0] == 0xff ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;

    network_ipv6_tcp_scan_response_observe(interface_name, tcp, &now);
    network_ipv6_tcp_geometry_response_observe(interface_name, tcp, &now);
    is_syn = tcp->flags == 0x02;
    if (is_syn) {
        network_ipv6_tcp_horizontal_observe(interface_name, tcp, &now);
        network_ipv6_tcp_distributed_observe(interface_name, tcp, &now);
    }
    network_ipv6_tcp_scan_observe(interface_name, tcp);
    is_synack = tcp->flags == 0x12;
    is_rst = (tcp->flags & 0x04U) != 0;
    is_final_ack = (tcp->flags & 0x10U) != 0 &&
        (tcp->flags & (0x02U | 0x04U | 0x01U)) == 0;
    if (!is_syn && !is_synack && !is_final_ack && !is_rst)
        return;

    for (i = 0; i < NETWORK_IPV6_TCP_FLOW_MAX; i++) {
        struct network_ipv6_tcp_flow *candidate = &network_ipv6_tcp_flows[i];
        if (candidate->used &&
            now.tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, tcp->source, 16) == 0 &&
            memcmp(candidate->destination, tcp->destination, 16) == 0 &&
            candidate->source_port == tcp->source_port &&
            candidate->destination_port == tcp->destination_port)
            flow = candidate;
        if (!candidate->used) {
            if (!free_flow)
                free_flow = candidate;
        } else if (!oldest_flow ||
            timespec_is_earlier(&candidate->last_seen, &oldest_flow->last_seen)) {
            oldest_flow = candidate;
        }
    }

    if (is_syn) {
        if (!flow)
            flow = free_flow ? free_flow : oldest_flow;
        if (!flow)
            return;
        memset(flow, 0, sizeof(*flow));
        flow->used = 1;
        (void)snprintf(flow->interface_name, sizeof(flow->interface_name),
                       "%s", interface_name);
        memcpy(flow->source, tcp->source, 16);
        memcpy(flow->destination, tcp->destination, 16);
        flow->source_port = tcp->source_port;
        flow->destination_port = tcp->destination_port;
        flow->client_sequence = tcp->sequence;
        flow->stage = 1;
        flow->last_seen = now;
        return;
    }

    if (is_synack) {
        for (i = 0; i < NETWORK_IPV6_TCP_FLOW_MAX; i++) {
            struct network_ipv6_tcp_flow *candidate =
                &network_ipv6_tcp_flows[i];
            if (candidate->used && candidate->stage == 1 &&
                strcmp(candidate->interface_name, interface_name) == 0 &&
                memcmp(candidate->source, tcp->destination, 16) == 0 &&
                memcmp(candidate->destination, tcp->source, 16) == 0 &&
                candidate->source_port == tcp->destination_port &&
                candidate->destination_port == tcp->source_port &&
                tcp->acknowledgment == candidate->client_sequence + 1U) {
                char client_text[INET6_ADDRSTRLEN], server_text[INET6_ADDRSTRLEN];
                candidate->server_sequence = tcp->sequence;
                candidate->stage = 2;
                candidate->last_seen = now;
                if (inet_ntop(AF_INET6, candidate->source, client_text,
                              sizeof(client_text)) &&
                    inet_ntop(AF_INET6, candidate->destination, server_text,
                              sizeof(server_text)))
                    logger_log("INFO",
                        "SERVICE_PROBE_RESPONSE protocol=tcp6 interface=%s client=%s server=%s port=%u service_hint=%s response=syn_ack interpretation=target_port_open evidence=reverse_tuple_and_acknowledged_syn confidence=moderate payload_inspection=none action=observe_only",
                        interface_name, client_text, server_text,
                        (unsigned)candidate->destination_port,
                        network_service_name(candidate->destination_port));
                return;
            }
        }
        return;
    }

    if (is_rst) {
        for (i = 0; i < NETWORK_IPV6_TCP_FLOW_MAX; i++) {
            struct network_ipv6_tcp_flow *candidate =
                &network_ipv6_tcp_flows[i];
            char client_text[INET6_ADDRSTRLEN], server_text[INET6_ADDRSTRLEN];
            if (!candidate->used || candidate->stage != 1 ||
                strcmp(candidate->interface_name, interface_name) != 0 ||
                memcmp(candidate->source, tcp->destination, 16) != 0 ||
                memcmp(candidate->destination, tcp->source, 16) != 0 ||
                candidate->source_port != tcp->destination_port ||
                candidate->destination_port != tcp->source_port ||
                ((tcp->flags & 0x10U) != 0 &&
                 tcp->acknowledgment != candidate->client_sequence + 1U))
                continue;
            candidate->stage = 4;
            candidate->last_seen = now;
            if (inet_ntop(AF_INET6, candidate->source, client_text,
                          sizeof(client_text)) &&
                inet_ntop(AF_INET6, candidate->destination, server_text,
                          sizeof(server_text)))
                logger_log("INFO",
                    "SERVICE_PROBE_RESPONSE protocol=tcp6 interface=%s client=%s server=%s port=%u service_hint=%s response=rst interpretation=target_port_closed evidence=reverse_tuple_and_reset confidence=moderate payload_inspection=none action=observe_only",
                    interface_name, client_text, server_text,
                    (unsigned)candidate->destination_port,
                    network_service_name(candidate->destination_port));
            return;
        }
        return;
    }

    if (!flow || flow->stage != 2 ||
        tcp->sequence != flow->client_sequence + 1U ||
        tcp->acknowledgment != flow->server_sequence + 1U)
        return;

    network_ipv6_tcp_service_candidate_observe(interface_name,
        flow->destination, flow->destination_port, &now);
    flow->stage = 3;
    flow->last_seen = now;
}

static void
network_discovery_observe(const char *interface_name,
    const struct net_ipv4_observation *ip)
{
    struct network_discovery_state *entry = NULL, *free_slot = NULL;
    struct network_discovery_state *oldest = NULL;
    struct timespec now;
    unsigned char signature;
    char source[INET_ADDRSTRLEN], first_target[INET_ADDRSTRLEN];
    const char *method;
    size_t i;
    int new_host = 1;

    if (!cfg.network_scan_detection_enabled || !interface_name || !ip ||
        network_ipv4_is_multicast_or_broadcast(ip->destination) ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;
    if (ip->protocol == 1 && ip->has_icmp &&
        ip->icmp_type == 8 && ip->icmp_code == 0) {
        signature = 8; method = "icmp_echo";
    } else if (ip->protocol == 6 && ip->has_ports &&
               ip->tcp_flags == 0x02) {
        signature = 2; method = "tcp_syn";
    } else if (ip->protocol == 17 && ip->has_ports) {
        signature = 17; method = "udp_probe";
    } else {
        return;
    }

    for (i = 0; i < NETWORK_DISCOVERY_STATE_MAX; i++) {
        struct network_discovery_state *candidate = &network_discoveries[i];
        if (candidate->used &&
            now.tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, ip->source, 4) == 0 &&
            candidate->protocol == ip->protocol &&
            candidate->signature == signature)
            entry = candidate;
        if (!candidate->used) {
            if (!free_slot) free_slot = candidate;
        } else if (!oldest ||
                   timespec_is_earlier(&candidate->last_seen, &oldest->last_seen)) {
            oldest = candidate;
        }
    }
    if (!entry) {
        entry = free_slot;
        if (!entry) {
            entry = oldest;
            if (!entry) return;
            network_discovery_evictions++;
        }
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name), "%s",
                 interface_name);
        memcpy(entry->source, ip->source, 4);
        entry->protocol = ip->protocol;
        entry->signature = signature;
        entry->first_seen = now;
    }
    entry->last_seen = now;
    entry->packets++;
    for (i = 0; i < entry->host_count; i++)
        if (memcmp(entry->destinations[i], ip->destination, 4) == 0) {
            new_host = 0; break;
        }
    if (new_host && entry->host_count < NETWORK_DISCOVERY_HOST_MAX)
        memcpy(entry->destinations[entry->host_count++], ip->destination, 4);

    if (!entry->alerted &&
        entry->host_count >= cfg.network_scan_unique_hosts_threshold) {
        (void)inet_ntop(AF_INET, ip->source, source, sizeof(source));
        (void)inet_ntop(AF_INET, entry->destinations[0], first_target,
                        sizeof(first_target));
        {
            char source_mac[18], target_mac[18];
            int source_known = network_device_inventory_lookup(
                interface_name, source, source_mac);
            int target_known = network_device_inventory_lookup(
                interface_name, first_target, target_mac);
            logger_log_rate_limited("WARN", 30,
                "DISCOVERY_ALERT rule=network_host_discovery severity=medium confidence=moderate interface=%s source=%s source_device_mac=%s source_device_known=%s first_destination=%s destination_device_mac=%s destination_device_known=%s method=%s unique_hosts=%u packets=%u window_seconds=%u action=alert_only",
                interface_name, source, source_mac,
                source_known ? "yes" : "no", first_target, target_mac,
                target_known ? "yes" : "no", method, entry->host_count,
                entry->packets, cfg.network_scan_window_seconds);
            network_finding_record(interface_name, source, source_mac,
                                   "network_host_discovery", "medium", "moderate");
        }
        entry->alerted = 1;
        network_discovery_findings++;
    }
}

static void
network_arp_sweep_observe(const char *interface_name,
    const struct net_arp_observation *arp)
{
    struct network_arp_sweep_state *entry = NULL, *free_slot = NULL;
    struct network_arp_sweep_state *oldest = NULL;
    struct timespec now;
    char source_mac[18], first_target[INET_ADDRSTRLEN];
    size_t i;
    int new_target = 1;

    if (!cfg.network_scan_detection_enabled || !interface_name || !arp ||
        arp->operation != 1 || clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;
    if ((arp->sender_mac[0] & 1U) != 0)
        return;

    for (i = 0; i < NETWORK_ARP_SWEEP_STATE_MAX; i++) {
        struct network_arp_sweep_state *candidate = &network_arp_sweeps[i];
        if (candidate->used &&
            now.tv_sec - candidate->last_seen.tv_sec >
                (time_t)cfg.network_scan_window_seconds)
            memset(candidate, 0, sizeof(*candidate));
        if (candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source_mac, arp->sender_mac, 6) == 0)
            entry = candidate;
        if (!candidate->used) {
            if (!free_slot) free_slot = candidate;
        } else if (!oldest ||
                   timespec_is_earlier(&candidate->last_seen, &oldest->last_seen)) {
            oldest = candidate;
        }
    }
    if (!entry) {
        entry = free_slot;
        if (!entry) {
            entry = oldest;
            if (!entry) return;
            network_arp_sweep_evictions++;
        }
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        snprintf(entry->interface_name, sizeof(entry->interface_name), "%s",
                 interface_name);
        memcpy(entry->source_mac, arp->sender_mac, 6);
        entry->first_seen = now;
    }
    entry->last_seen = now;
    entry->packets++;
    for (i = 0; i < entry->target_count; i++)
        if (memcmp(entry->targets[i], arp->target_ipv4, 4) == 0) {
            new_target = 0; break;
        }
    if (new_target && entry->target_count < NETWORK_DISCOVERY_HOST_MAX)
        memcpy(entry->targets[entry->target_count++], arp->target_ipv4, 4);

    if (!entry->alerted &&
        entry->target_count >= cfg.network_scan_unique_hosts_threshold) {
        (void)snprintf(source_mac, sizeof(source_mac),
            "%02x:%02x:%02x:%02x:%02x:%02x",
            arp->sender_mac[0], arp->sender_mac[1], arp->sender_mac[2],
            arp->sender_mac[3], arp->sender_mac[4], arp->sender_mac[5]);
        (void)inet_ntop(AF_INET, entry->targets[0], first_target,
                        sizeof(first_target));
        logger_log_rate_limited("WARN", 30,
            "DISCOVERY_ALERT rule=arp_host_discovery severity=medium confidence=moderate interface=%s source_mac=%s first_target=%s method=arp_who_has unique_hosts=%u packets=%u window_seconds=%u action=alert_only",
            interface_name, source_mac, first_target, entry->target_count,
            entry->packets, cfg.network_scan_window_seconds);
        network_arp_finding_record(interface_name, arp, "arp_host_discovery", "medium", "moderate");
        entry->alerted = 1;
        network_arp_sweep_findings++;
    }
}

static void
network_packet_received(const char *interface_name,
    const struct net_capture_packet *packet, void *context)
{
    size_t offset = 14;
    uint16_t ether_type;
    struct network_capture_slot *slot = context;

    if (!interface_name || !packet || !packet->data ||
        packet->captured_length < 14)
        return;
    /*
     * The capture loop already owns the matching slot. Use that direct
     * context on the packet hot path; retain name lookup for internal tests
     * and any caller that intentionally supplies no context.
     */
    if (!slot) {
        size_t i;
        for (i = 0; i < network_slot_count; i++)
            if (strcmp(network_slots[i].name, interface_name) == 0) {
                slot = &network_slots[i];
                break;
            }
    }
    if (!slot)
        return;
    if (clock_gettime(CLOCK_MONOTONIC, &slot->last_packet_at) == 0)
        slot->has_last_packet = 1;

    ether_type = (uint16_t)(((uint16_t)packet->data[12] << 8) |
                            packet->data[13]);
    while ((ether_type == 0x8100 || ether_type == 0x88a8 ||
            ether_type == 0x9100) &&
           packet->captured_length >= offset + 4) {
        ether_type = (uint16_t)(((uint16_t)packet->data[offset + 2] << 8) |
                                packet->data[offset + 3]);
        offset += 4;
    }
    if (ether_type == 0x0806) {
        struct net_arp_observation arp;
        int arp_result = net_packet_parse_arp(packet, &arp);
        if (arp_result == 1) {
            slot->arp_packets++;
            network_arp_local_ip_claim(interface_name, &arp);
            network_arp_trusted_mapping_observe(interface_name, &arp);
            if (arp.operation == 1)
                network_arp_request_track(interface_name, &arp);
            else if (arp.operation == 2)
                network_arp_reply_observe(interface_name, &arp);
            {
                int gateway_alert = arp_gateway_observe_claim(interface_name,
                    arp.sender_ipv4, arp.sender_mac);
                if (gateway_alert > 0)
                    network_arp_finding_record(interface_name, &arp,
                        "gateway_ip_mac_mismatch", "high",
                        gateway_alert == 2 ? "strong" : "moderate");
            }
            network_arp_observed(interface_name, &arp);
            network_arp_sweep_observe(interface_name, &arp);
        } else
            slot->arp_malformed_packets++;
    }
    else if (ether_type == 0x0800) {
        struct net_ipv4_observation ipv4;
        slot->ipv4_packets++;
        if (net_packet_parse_ipv4(packet, &ipv4) == 1) {
            network_slow_fragment_observe(interface_name, &ipv4);
            network_discovery_observe(interface_name, &ipv4);
            if (ipv4.protocol == 1 && ipv4.has_icmp) {
                network_udp_service_icmp_observe(interface_name, &ipv4);
                network_scan_icmp_response_observe(interface_name, &ipv4);
            }
            if (ipv4.has_ports && ipv4.protocol == 6)
                slot->tcp_packets++;
            else if (ipv4.has_ports && ipv4.protocol == 17)
                slot->udp_packets++;
            if (ipv4.has_ports && ipv4.protocol == 6)
                network_tcp_connect_observe(interface_name, &ipv4);
            else if (ipv4.has_ports && ipv4.protocol == 17)
                network_udp_service_observe(interface_name, &ipv4);
            if (ipv4.has_ports)
                network_scan_observe(interface_name, &ipv4);
        }
    }
    else if (ether_type == 0x86dd) {
        struct net_capture_packet reassembled_packet;
        const struct net_capture_packet *analysis_packet = packet;
        int reassembly_result = 0;
        /*
         * Most IPv6 traffic has a direct transport Next Header. Such packets
         * cannot contain a Fragment header later in the chain, so avoid
         * running the reassembly parser over them. Keep the full path for
         * extension chains and malformed/truncated base headers.
         */
        if (packet->captured_length < offset + 40U ||
            (packet->data[offset] >> 4) != 6U ||
            (size_t)((packet->data[offset + 4U] << 8) |
                     packet->data[offset + 5U]) >
                packet->captured_length - offset - 40U ||
            packet->data[offset + 6U] == 0U ||
            packet->data[offset + 6U] == 43U ||
            packet->data[offset + 6U] == 44U ||
            packet->data[offset + 6U] == 51U ||
            packet->data[offset + 6U] == 60U) {
            reassembly_result = net_packet_reassemble_ipv6(interface_name,
                packet, network_ipv6_reassembly_buffer,
                sizeof(network_ipv6_reassembly_buffer),
                &reassembled_packet);
        }
        if (reassembly_result == 2 || reassembly_result < 0)
            return;
        if (reassembly_result == 1)
            analysis_packet = &reassembled_packet;
        struct net_ipv6_nd_observation nd;
        struct net_ipv6_udp_observation udp6;
        struct net_ipv6_tcp_observation tcp6;
        struct net_ipv6_icmp_error_observation icmp6_error;
        int udp6_result, tcp6_result = 0, icmp6_result = 0;
        int nd_result = 0, parse_tcp6 = 1, parse_icmp6 = 1, parse_nd6 = 1;
        slot->ipv6_packets++;

        /*
         * Keep UDP parsing as the common IPv6 structural-validation path
         * (including its existing valid/other/malformed counters). For a
         * packet whose base Next Header directly identifies a transport
         * protocol, avoid invoking parsers for unrelated protocols. Extension
         * headers and fragments retain the full multi-parser path.
         */
        if (analysis_packet->captured_length >= offset + 40U &&
            (analysis_packet->data[offset] >> 4) == 6U &&
            (size_t)((analysis_packet->data[offset + 4U] << 8) |
                     analysis_packet->data[offset + 5U]) <=
                analysis_packet->captured_length - offset - 40U) {
            uint8_t base_next_header = analysis_packet->data[offset + 6U];
            if (base_next_header == 17U) {
                parse_tcp6 = parse_icmp6 = parse_nd6 = 0;
            } else if (base_next_header == 6U) {
                parse_icmp6 = parse_nd6 = 0;
            } else if (base_next_header == 58U) {
                parse_tcp6 = 0;
            } else if (base_next_header == 0U || base_next_header == 43U ||
                       base_next_header == 44U || base_next_header == 51U ||
                       base_next_header == 60U) {
                /* Extension-header chain: preserve complete parser coverage. */
            } else {
                parse_tcp6 = parse_icmp6 = parse_nd6 = 0;
            }
        }

        udp6_result = net_packet_parse_ipv6_udp(analysis_packet, &udp6);
        if (udp6_result == 1) {
            slot->ipv6_udp_parse_valid++;
            slot->udp_packets++;
            network_ipv6_udp_service_observe(slot, &udp6);
        } else if (udp6_result == 0) {
            slot->ipv6_udp_parse_other++;
        } else {
            slot->ipv6_udp_parse_malformed++;
        }
        if (parse_tcp6)
            tcp6_result = net_packet_parse_ipv6_tcp(analysis_packet, &tcp6);
        if (tcp6_result == 1) {
            slot->tcp_packets++;
            network_ipv6_tcp_service_observe(interface_name, &tcp6);
        }
        if (parse_icmp6)
            icmp6_result = net_packet_parse_ipv6_icmp_error(analysis_packet,
                                                             &icmp6_error);
        if (icmp6_result == 1) {
            network_ipv6_tcp_scan_icmp_error_observe(interface_name,
                                                     &icmp6_error);
            if (icmp6_error.quoted_protocol == 17)
                network_ipv6_udp_service_icmp_error_observe(interface_name,
                                                            &icmp6_error);
        }
        if (parse_nd6)
            nd_result = net_packet_parse_ipv6_nd(analysis_packet, &nd);
        if (nd_result == 1) {
            if (nd.icmpv6_type == 148 || nd.icmpv6_type == 149) {
                const char *certificate_chain_state =
                    network_ipv6_send_cert_chain_observe(interface_name, &nd);
                logger_log_rate_limited("INFO", 60,
                    "IPV6_SEND_CERT_DISCOVERY message_type=%u options=0x%02x certificate_chain=%s component=%u/%u action=observe_only",
                    nd.icmpv6_type, nd.send_option_flags,
                    certificate_chain_state, nd.send_cert_component,
                    nd.send_cert_all_components);
            } else {
                slot->ipv6_nd_packets++;
                if (nd.send_option_flags != 0) {
                    const char *nonce_state =
                        network_ipv6_send_nonce_observe(interface_name, &nd, 0);
                    const char *timestamp_state =
                        network_ipv6_send_timestamp_observe(interface_name, &nd,
                                                            nonce_state);
                    /*
                     * Do not consume a solicited-response Nonce until its
                     * Timestamp has passed replay validation. Otherwise an
                     * old, correctly signed response could burn a live
                     * solicitation before being rejected as stale.
                     */
                    if (strcmp(nonce_state, "matched") == 0 &&
                        (strcmp(timestamp_state, "new_peer") == 0 ||
                         strcmp(timestamp_state, "advanced") == 0 ||
                         strcmp(timestamp_state, "not_advanced") == 0))
                        (void)network_ipv6_send_nonce_observe(
                            interface_name, &nd, 1);
                    logger_log_rate_limited("INFO", 60,
                        "IPV6_ND_SEND options=0x%02x cga_validation=when_present signature_verification=%s signature_key_source=%s proxy_signature=%s identity_trust=%s certificate_identity=%s timestamp_replay=%s nonce_correlation=%s authentication=unknown action=observe_only",
                        nd.send_option_flags,
                        (nd.send_option_flags &
                         NET_IPV6_ND_SEND_SIGNATURE_INVALID) != 0 ?
                            "invalid" :
                        (nd.send_option_flags &
                         NET_IPV6_ND_SEND_SIGNATURE_VERIFIED) != 0 ?
                            "verified" :
                        (nd.send_option_flags &
                         NET_IPV6_ND_SEND_RSA_SIGNATURE) != 0 ?
                            "not_performed_key_unavailable" :
                            "not_present",
                        nd.send_signature_key_source == 1U ? "inline_cga" :
                        nd.send_signature_key_source == 2U ? "cached_key" :
                        (nd.send_option_flags &
                         NET_IPV6_ND_SEND_RSA_SIGNATURE) != 0 ?
                            "unavailable" : "not_applicable",
                        (nd.send_proxy_flags &
                         NET_IPV6_ND_SEND_PROXY_VERIFIED) != 0 ?
                            "verified" :
                        (nd.send_proxy_flags &
                         NET_IPV6_ND_SEND_PROXY_SIGNATURE) != 0 ?
                            "unverified_key_unavailable" : "not_present",
                        network_ipv6_send_identity_trust(interface_name, &nd),
                        network_ipv6_send_cert_identity_observe(&nd),
                        timestamp_state, nonce_state);
                }
                network_ipv6_nd_observe(interface_name, &nd);
                ipv6_device_inventory_observe(interface_name, &nd);
            }
        } else if (nd_result < 0) {
            slot->ipv6_nd_malformed++;
        }
    }
}


#ifdef AIRBOTZ_NOTIFICATION_TESTING
/*
 * Exercise the production packet callback and scan detector with synthetic
 * Ethernet/IPv4/TCP SYN packets. This hook is compiled into tests only.
 */
static void
notification_test_put16(unsigned char *p, unsigned value)
{
    p[0] = (unsigned char)(value >> 8);
    p[1] = (unsigned char)value;
}

int
core_test_notify_scan_event(const char *fifo_path, uid_t target_uid)
{
    unsigned char frame[14 + 20 + 20];
    struct net_capture_packet packet;
    char log_path[] = "/tmp/airbotz-core-notify-log.XXXXXX";
    int log_fd, i, fifo_path_length;

    if (!fifo_path || !*fifo_path)
        return -1;
    memset(&cfg, 0, sizeof(cfg));
    cfg.network_capture_enabled = 1;
    cfg.network_scan_detection_enabled = 1;
    cfg.desktop_notifications_enabled = 1;
    cfg.notification_uid = (unsigned)target_uid;
    fifo_path_length = snprintf(cfg.notification_fifo_path,
        sizeof(cfg.notification_fifo_path), "%s", fifo_path);
    if (fifo_path_length < 0 ||
        (size_t)fifo_path_length >= sizeof(cfg.notification_fifo_path))
        return -1;
    cfg.network_scan_window_seconds = 60;
    cfg.network_slow_scan_window_seconds = 7200;
    cfg.network_slow_scan_unique_ports_threshold = 8;
    cfg.network_scan_unique_ports_threshold = 2;
    cfg.network_scan_unique_hosts_threshold = 8;
    cfg.network_scan_unique_sources_threshold = 5;

    log_fd = mkstemp(log_path);
    if (log_fd < 0)
        return -1;
    if (close(log_fd) != 0 || logger_init(log_path) != 0) {
        (void)unlink(log_path);
        return -1;
    }

    memset(network_slots, 0, sizeof(network_slots));
    network_slot_count = 1;
    network_slots[0].descriptor = -1;
    (void)snprintf(network_slots[0].name,
                   sizeof(network_slots[0].name), "%s", "test0");
    notification_test_last_publish_result = -99;

    memset(&packet, 0, sizeof(packet));
    packet.data = frame;
    packet.captured_length = sizeof(frame);
    packet.wire_length = sizeof(frame);
    packet.link_type = 1U;

    for (i = 0; i < 2; i++) {
        memset(frame, 0, sizeof(frame));
        /* Unicast Ethernet header. */
        frame[0] = 0x02; frame[5] = 0x02;
        frame[6] = 0x02; frame[11] = 0x01;
        notification_test_put16(frame + 12, 0x0800);
        /* IPv4 header: 198.51.100.10 -> 192.0.2.20. */
        frame[14] = 0x45;
        notification_test_put16(frame + 16, 40);
        frame[22] = 64;
        frame[23] = 6;
        frame[26] = 198; frame[27] = 51; frame[28] = 100; frame[29] = 10;
        frame[30] = 192; frame[31] = 0; frame[32] = 2; frame[33] = 20;
        /* TCP SYN to two distinct destination ports. */
        notification_test_put16(frame + 34, 40000);
        notification_test_put16(frame + 36, (unsigned)(2222 + i));
        frame[46] = 0x50;
        frame[47] = 0x02;
        network_packet_received("test0", &packet, NULL);
    }

    logger_close();
    (void)unlink(log_path);
    network_slot_count = 0;
    if (notification_test_last_publish_result != 1)
        return -1;
    return 0;
}
#endif

#define NETWORK_CAPTURE_RETRY_SECONDS 10

static void
network_capture_slot_invalidate_stats(struct network_capture_slot *slot)
{
    slot->stats.kernel_received = 0;
    slot->stats.kernel_dropped = 0;
    slot->stats.kernel_stats_valid = 0;
}

static int
network_capture_slot_open(struct network_capture_slot *slot, int recovered)
{
    int descriptor;
    size_t read_buffer_size = 0;

    descriptor = net_capture_open(slot->name, cfg.network_capture_buffer_bytes,
                                  &read_buffer_size);
    if (descriptor < 0) {
        int open_error = errno;
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
            slot->retry_after = now;
            slot->retry_after.tv_sec += NETWORK_CAPTURE_RETRY_SECONDS;
        }
        logger_log("WARN", "Network capture unavailable interface=%s retry_seconds=%u errno=%d",
            slot->name, NETWORK_CAPTURE_RETRY_SECONDS, open_error);
        return -1;
    }

    slot->descriptor = descriptor;
    slot->read_buffer_size = read_buffer_size;
    /* BPF counters belong to a descriptor lifetime and restart on reopen. */
    network_capture_slot_invalidate_stats(slot);
    if (recovered) {
        slot->reopen_count++;
        logger_log("INFO",
            "Network capture recovered interface=%s reopen_count=%llu backend=bpf link_type=ethernet",
            slot->name, (unsigned long long)slot->reopen_count);
    } else {
        logger_log("INFO",
            "Network capture active interface=%s backend=bpf link_type=ethernet",
            slot->name);
    }
    return 0;
}

static void
network_capture_init(void)
{
    char list[sizeof(cfg.network_interfaces)], *save = NULL, *name;

    network_slot_count = 0;
    network_configured_count = 0;
    if (!cfg.network_capture_enabled)
        return;
    snprintf(list, sizeof(list), "%s", cfg.network_interfaces);
    for (name = strtok_r(list, ",", &save); name;
         name = strtok_r(NULL, ",", &save)) {
        struct network_capture_slot *slot;
        network_configured_count++;
        while (*name == ' ' || *name == '\t')
            name++;
        {
            size_t name_length = strlen(name);
            while (name_length > 0 &&
                   (name[name_length - 1] == ' ' || name[name_length - 1] == '\t'))
                name[--name_length] = '\0';
        }
        if (!*name || network_slot_count >= NET_CAPTURE_INTERFACE_MAX)
            continue;
        slot = &network_slots[network_slot_count++];
        memset(slot, 0, sizeof(*slot));
        slot->descriptor = -1;
        snprintf(slot->name, sizeof(slot->name), "%s", name);
        memset(&slot->network_context, 0, sizeof(slot->network_context));
        if (airbotz_network_context_read(slot->name,
                &slot->network_context) != 0)
            (void)snprintf(slot->network_context.interface_name,
                sizeof(slot->network_context.interface_name), "%s", slot->name);
        (void)clock_gettime(CLOCK_MONOTONIC,
                            &slot->network_context_refresh_after);
        slot->network_context_refresh_after.tv_sec += 30;
        (void)network_capture_slot_open(slot, 0);
    }
    if (network_slot_count == 0)
        logger_log("WARN", "Network capture enabled but no valid configured interface was supplied");
}

/*
 * Poll administrative interface state independently of BPF reads. A BPF
 * descriptor can remain open while an interface is taken down or removed,
 * so read errors alone are not sufficient to detect every down/up cycle.
 * Return 1 when present and IFF_UP, 0 when absent/down, and -1 on query error.
 */
static int
network_capture_interface_up(const char *name)
{
    struct ifreq ifr;
    unsigned index;
    int fd, result;

    errno = 0;
    index = if_nametoindex(name);
    if (index == 0) {
        int query_error = errno;

        if (query_error == ENXIO)
            return 0;
        errno = query_error != 0 ? query_error : EIO;
        return -1;
    }
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) != 0) {
        int query_error = errno;

        close(fd);
        errno = query_error;
        return -1;
    }
    close(fd);
    result = (ifr.ifr_flags & IFF_UP) != 0;
    return result;
}

static void
network_capture_process(void)
{
    size_t i;
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;
    for (i = 0; i < network_slot_count; i++) {
        struct network_capture_slot *slot = &network_slots[i];

        if (now.tv_sec >= slot->network_context_refresh_after.tv_sec) {
            struct airbotz_network_context refreshed;
            memset(&refreshed, 0, sizeof(refreshed));
            if (airbotz_network_context_read(slot->name, &refreshed) == 0)
                slot->network_context = refreshed;
            else {
                memset(&slot->network_context, 0,
                       sizeof(slot->network_context));
                (void)snprintf(slot->network_context.interface_name,
                    sizeof(slot->network_context.interface_name), "%s",
                    slot->name);
            }
            slot->network_context_refresh_after = now;
            slot->network_context_refresh_after.tv_sec += 30;
        }

        if (now.tv_sec >= slot->state_check_after.tv_sec) {
            int up = network_capture_interface_up(slot->name);
            slot->state_check_after = now;
            slot->state_check_after.tv_sec += NETWORK_CAPTURE_RETRY_SECONDS;
            if (up >= 0) {
                if (!slot->interface_state_known ||
                    slot->interface_up != up) {
                    logger_log(up ? "INFO" : "WARN",
                        "Network interface state interface=%s state=%s capture_backend=bpf",
                        slot->name, up ? "up" : "down_or_missing");
                    slot->interface_state_known = 1;
                    slot->interface_up = up;
                }
                if (!up) {
                    if (slot->descriptor >= 0) {
                        net_capture_close(slot->descriptor);
                        slot->descriptor = -1;
                        network_capture_slot_invalidate_stats(slot);
                        logger_log("WARN", "Network capture suspended interface=%s reason=interface_down_or_removed",
                            slot->name);
                    }
                    slot->retry_after = slot->state_check_after;
                    continue;
                }
            } else {
                logger_log("WARN", "Could not query interface state interface=%s errno=%d; retaining current capture state",
                    slot->name, errno);
            }
        }

        if (slot->descriptor < 0) {
            if (now.tv_sec >= slot->retry_after.tv_sec)
                (void)network_capture_slot_open(slot, 1);
            continue;
        }
        if (net_capture_process(slot->descriptor, slot->name,
                slot->read_buffer_size, network_packet_received, slot,
                &slot->stats) != 0) {
            logger_log("WARN", "Network capture read failed interface=%s errno=%d retry_seconds=%u",
                slot->name, errno, NETWORK_CAPTURE_RETRY_SECONDS);
            net_capture_close(slot->descriptor);
            slot->descriptor = -1;
            network_capture_slot_invalidate_stats(slot);
            slot->retry_after = now;
            slot->retry_after.tv_sec += NETWORK_CAPTURE_RETRY_SECONDS;
        }
    }
}

static void
network_capture_shutdown(void)
{
    size_t i;
    for (i = 0; i < network_slot_count; i++)
        if (network_slots[i].descriptor >= 0)
            net_capture_close(network_slots[i].descriptor);
    network_slot_count = 0;
    network_configured_count = 0;
    memset(arp_neighbors, 0, sizeof(arp_neighbors));
    memset(network_scans, 0, sizeof(network_scans));
    memset(network_scan_hosts, 0, sizeof(network_scan_hosts));
    memset(network_scan_distributed, 0, sizeof(network_scan_distributed));
    network_scan_findings = network_scan_evictions = 0;
    network_scan_horizontal_findings = network_scan_host_evictions = 0;
    network_scan_distributed_findings = network_scan_distributed_evictions = 0;
    arp_conflict_findings = 0;
    arp_neighbor_evictions = 0;
}

static void
on_signal(int sig)
{
    (void)sig;
    stopping = 1;
}

static void
restore_signal_handlers(void)
{
    if (sigterm_handler_ready) {
        (void)sigaction(SIGTERM, &previous_sigterm, NULL);
        sigterm_handler_ready = 0;
    }
    if (sigint_handler_ready) {
        (void)sigaction(SIGINT, &previous_sigint, NULL);
        sigint_handler_ready = 0;
    }
}
static int
append_text(char *out, size_t size, size_t *used, const char *fmt,
            const char *ip, const char *when)
{
    int n;
    if (*used >= size) return -1;
    n = snprintf(out + *used, size - *used, fmt, ip, when);
    if (n < 0 || (size_t)n >= size - *used) return -1;
    *used += (size_t)n;
    return 0;
}

static int
append_network_device_row(char *response, size_t response_size, size_t *used,
                          const struct storage_network_device *device)
{
    struct tm first_tm, last_tm;
    char first[32], last[32];
    time_t now = time(NULL);
    unsigned long long age = 0;
    char age_text[32];
    const char *state;
    int age_valid = now > 0 && device->last_seen > 0 &&
                    now >= device->last_seen;
    int n;

    if (age_valid) {
        age = (unsigned long long)(now - device->last_seen);
        state = age <= cfg.network_device_active_seconds ?
            "active" : "historical";
        (void)snprintf(age_text, sizeof(age_text), "%llu", age);
    } else {
        state = "unknown";
        (void)snprintf(age_text, sizeof(age_text), "unknown");
    }

    if (gmtime_r(&device->first_seen, &first_tm) &&
        strftime(first, sizeof(first), "%Y-%m-%dT%H:%M:%SZ", &first_tm) != 0) {
        /* timestamp formatted */
    } else {
        snprintf(first, sizeof(first), "unknown");
    }
    if (gmtime_r(&device->last_seen, &last_tm) &&
        strftime(last, sizeof(last), "%Y-%m-%dT%H:%M:%SZ", &last_tm) != 0) {
        /* timestamp formatted */
    } else {
        snprintf(last, sizeof(last), "unknown");
    }
    if (*used >= response_size)
        return -1;
    n = snprintf(response + *used, response_size - *used,
                 "interface=%s ipv4=%s mac=%s network_ssid_hex=%s network_ipv4=%s network_prefix=%u network_source=%s first_seen=%s last_seen=%s observations=%llu reappearances=%u state=%s age_seconds=%s\n",
                 device->interface_name, device->ipv4, device->mac,
                 device->network_ssid_hex, device->network_ipv4,
                 device->network_prefix, device->network_source,
                 first, last, (unsigned long long)device->observations,
                 (unsigned)device->reappearances, state, age_text);
    if (n < 0 || (size_t)n >= response_size - *used)
        return -1;
    *used += (size_t)n;
    return 0;
}


static int
append_ipv6_device_row(char *response, size_t response_size, size_t *used,
                       const struct storage_ipv6_device *device)
{
    struct tm first_tm, last_tm;
    char first[32], last[32];
    time_t now = time(NULL);
    unsigned long long age = 0;
    char age_text[32];
    const char *state;
    int age_valid = now > 0 && device->last_seen > 0 &&
                    now >= device->last_seen;
    int n;

    if (age_valid) {
        age = (unsigned long long)(now - device->last_seen);
        state = age <= cfg.network_device_active_seconds ?
            "active" : "historical";
        (void)snprintf(age_text, sizeof(age_text), "%llu", age);
    } else {
        state = "unknown";
        (void)snprintf(age_text, sizeof(age_text), "unknown");
    }
    if (gmtime_r(&device->first_seen, &first_tm) &&
        strftime(first, sizeof(first), "%Y-%m-%dT%H:%M:%SZ", &first_tm) != 0) {
    } else snprintf(first, sizeof(first), "unknown");
    if (gmtime_r(&device->last_seen, &last_tm) &&
        strftime(last, sizeof(last), "%Y-%m-%dT%H:%M:%SZ", &last_tm) != 0) {
    } else snprintf(last, sizeof(last), "unknown");
    if (*used >= response_size) return -1;
    n = snprintf(response + *used, response_size - *used,
        "interface=%s ipv6=%s mac=%s first_seen=%s last_seen=%s observations=%llu state=%s age_seconds=%s\n",
        device->interface_name, device->ipv6, device->mac, first, last,
        (unsigned long long)device->observations, state, age_text);
    if (n < 0 || (size_t)n >= response_size - *used) return -1;
    *used += (size_t)n;
    return 0;
}

static int
audit_append_result(char *response, size_t response_size, size_t *used,
                    const char *check, const char *status,
                    const char *severity, const char *evidence,
                    const char *recommendation)
{
    int n;

    if (!response || !used || *used >= response_size)
        return -1;
    n = snprintf(response + *used, response_size - *used,
        "check=%s status=%s severity=%s evidence=%s recommendation=%s\n",
        check, status, severity, evidence, recommendation);
    if (n < 0 || (size_t)n >= response_size - *used)
        return -1;
    *used += (size_t)n;
    return 0;
}

static int
handle_audit_request(char *response, size_t response_size,
                     const char *category_filter, const char *check_filter)
{
    (void)audit_engine_set_ipc_socket_path(cfg.socket_path);
    (void)audit_engine_set_log_file_path(cfg.log_file);
    (void)audit_engine_set_storage_dir_path(cfg.storage_dir);
    (void)audit_engine_set_integrity_signature(cfg.integrity_signature_required,
        cfg.integrity_signature_required ? cfg.integrity_public_key : NULL);
    struct stat st;
    size_t used = 0, active = 0, i;
    int pf_enabled = 0;
    int pf_rc = -1;

    if (!response || response_size < 32)
        return -1;
    if (category_filter || check_filter) {
        size_t check_index, matched = 0;
        for (check_index = 0; check_index < audit_engine_check_count();
             check_index++)
            if (audit_engine_selection_matches(check_index,
                    category_filter, check_filter))
                matched++;
        if (matched == 0) {
            (void)snprintf(response, response_size,
                           "ERROR no audit checks match selection\n");
            return -1;
        }
        if (snprintf(response, response_size,
                     "OK audit selection completed\n") < 0)
            return -1;
        used = strlen(response);
        for (check_index = 0; check_index < audit_engine_check_count();
             check_index++) {
            struct audit_check_result *result;
            int n;
            if (!audit_engine_selection_matches(check_index,
                    category_filter, check_filter))
                continue;
            result = calloc(1, sizeof(*result));
            if (!result)
                return -1;
            (void)audit_engine_run_check(check_index, result);
            n = snprintf(response + used, response_size - used,
                "schema=%u check=%s category=%s status=%s severity=%s "
                "summary=%s evidence=%s recommendation=%s source=%s required_privilege=%s execution_context=%s duration_ms=%ld timestamp=%s\n",
                result->schema_version, result->check_id, result->category,
                audit_status_name(result->status),
                audit_severity_name(result->severity),
                result->summary[0] ? result->summary : "not_provided",
                result->evidence[0] ? result->evidence : "not_provided",
                result->recommendation[0] ? result->recommendation : "none",
                result->source,
                audit_privilege_name(result->privilege),
                geteuid() == 0 ? "root" : "user",
                result->duration_ms,
                result->timestamp[0] ? result->timestamp : "unavailable");
            free(result);
            if (n < 0 || (size_t)n >= response_size - used)
                return -1;
            used += (size_t)n;
        }
        response[used] = '\0';
        return 0;
    }
    if (snprintf(response, response_size, "OK audit completed\n") < 0)
        return -1;
    used = strlen(response);

    if (audit_append_result(response, response_size, &used,
            "daemon_ipc", "ok", "info",
            "request_served_by_existing_root_only_daemon",
            "none") != 0)
        return -1;

    {
        size_t check_index;
        for (check_index = 0;
             check_index < audit_engine_check_count(); check_index++) {
            struct audit_check_result *result;
            int n;
            const struct audit_check_descriptor *descriptor =
                audit_engine_check_at(check_index);
            /*
             * The default host audit intentionally excludes vulnerability
             * intelligence. It is an independent category with its own
             * explicit run, so package/CVE processing cannot slow system audit.
             */
            if (descriptor &&
                strcmp(descriptor->category, "vulnerability") == 0)
                continue;
            result = calloc(1, sizeof(*result));
            if (!result)
                return -1;
            if (audit_engine_run_check(check_index, result) != 0 &&
                result->status != AUDIT_STATUS_ERROR)
                result->status = AUDIT_STATUS_ERROR;
            n = snprintf(response + used, response_size - used,
                "schema=%u check=%s category=%s status=%s severity=%s "
                "summary=%s evidence=%s recommendation=%s source=%s required_privilege=%s execution_context=%s duration_ms=%ld timestamp=%s\n",
                result->schema_version, result->check_id, result->category,
                audit_status_name(result->status),
                audit_severity_name(result->severity),
                result->summary[0] ? result->summary : "not_provided",
                result->evidence[0] ? result->evidence : "not_provided",
                result->recommendation[0] ? result->recommendation : "none",
                result->source,
                audit_privilege_name(result->privilege),
                geteuid() == 0 ? "root" : "user",
                result->duration_ms, result->timestamp[0] ? result->timestamp : "unavailable");
            free(result);
            if (n < 0 || (size_t)n >= response_size - used)
                return -1;
            used += (size_t)n;
        }
    }

    if (audit_append_result(response, response_size, &used,
            "effective_configuration", "info", "info",
            cfg.network_capture_enabled ?
                "capture_enabled" : "capture_disabled",
            "none") != 0)
        return -1;

    if (!cfg.enable_pf) {
        if (audit_append_result(response, response_size, &used,
                "pf", "not_configured", "info",
                "pf_integration_disabled", "none") != 0)
            return -1;
    } else {
        pf_rc = pf_get_status(&pf_enabled);
        if (audit_append_result(response, response_size, &used,
                "pf", pf_rc != 0 ? "unavailable" :
                    (pf_enabled ? "enabled" : "disabled"),
                pf_rc != 0 || !pf_enabled ? "warning" : "info",
                pf_rc != 0 ? "kernel_status_query_failed" :
                    (pf_enabled ? "kernel_reports_enabled" :
                                  "kernel_reports_disabled"),
                pf_rc != 0 ? "inspect_pf_status_and_kernel_permissions" :
                    (!pf_enabled ? "enable_pf_if_required_by_policy" : "none")) != 0)
            return -1;
    }

    for (i = 0; i < network_slot_count; i++)
        if (network_slots[i].descriptor >= 0)
            active++;
    if (!cfg.network_capture_enabled) {
        if (audit_append_result(response, response_size, &used,
                "network_capture", "disabled", "info",
                "disabled_in_effective_configuration", "none") != 0)
            return -1;
    } else if (active == network_configured_count &&
               network_configured_count > 0) {
        if (audit_append_result(response, response_size, &used,
                "network_capture", "ok", "info",
                "all_configured_interfaces_active", "none") != 0)
            return -1;
    } else {
        if (audit_append_result(response, response_size, &used,
                "network_capture", "degraded", "warning",
                active == 0 ? "no_configured_capture_interface_active" :
                              "some_configured_capture_interfaces_inactive",
                "inspect_interface_state_and_bpf_availability") != 0)
            return -1;
    }

    if (stat(cfg.ssh_log, &st) == 0 && S_ISREG(st.st_mode) &&
        (st.st_mode & 0022) == 0) {
        if (audit_append_result(response, response_size, &used,
                "ssh_log", "ok", "info",
                "configured_log_is_regular_and_not_group_or_world_writable",
                "none") != 0)
            return -1;
    } else {
        if (audit_append_result(response, response_size, &used,
                "ssh_log", "warning", "warning",
                "configured_log_missing_or_has_unsafe_type_or_permissions",
                "review_ssh_log_path_and_permissions") != 0)
            return -1;
    }

    if (stat(cfg.storage_dir, &st) == 0 && S_ISDIR(st.st_mode) &&
        st.st_uid == 0 && (st.st_mode & 0022) == 0) {
        if (audit_append_result(response, response_size, &used,
                "storage_directory", "ok", "info",
                "root_owned_directory_not_group_or_world_writable",
                "none") != 0)
            return -1;
    } else {
        if (audit_append_result(response, response_size, &used,
                "storage_directory", "error", "error",
                "directory_missing_or_has_untrusted_owner_or_permissions",
                "review_storage_directory_owner_and_permissions") != 0)
            return -1;
    }

    if (used == 0 || used >= response_size)
        return -1;
    response[used] = '\0';
    return 0;
}

/*
 * Audit runs in a forked worker. The child receives a copy-on-write snapshot
 * of daemon state, so it cannot race with the live SSH/PF/capture event loop.
 * Only one worker is permitted; its bounded report is streamed through a pipe.
 */
static pid_t audit_worker_pid = -1;
static int audit_worker_fd = -1;
static int audit_worker_done;
static int audit_worker_pending;
static int audit_worker_timed_out;
static struct timespec audit_worker_started;
static char audit_worker_category[64];
static char audit_worker_check[128];
static unsigned int audit_worker_timeout_seconds = 15;
static size_t audit_worker_used;
static char audit_worker_report[IPC_RESPONSE_SIZE];

static int
audit_worker_start(const char *category_filter, const char *check_filter)
{
    if (audit_worker_pid > 0 || audit_worker_pending)
        return 1;
    audit_worker_category[0] = '\0';
    audit_worker_check[0] = '\0';
    if (category_filter) {
        int n = snprintf(audit_worker_category,
                         sizeof(audit_worker_category), "%s", category_filter);
        if (n < 0 || (size_t)n >= sizeof(audit_worker_category))
            return -1;
    }
    if (check_filter) {
        int n = snprintf(audit_worker_check,
                         sizeof(audit_worker_check), "%s", check_filter);
        if (n < 0 || (size_t)n >= sizeof(audit_worker_check))
            return -1;
    }
    /*
     * Package checksum verification may take tens of seconds on hosts with
     * large package sets. Keep its worker deadline above the pkg-check
     * subprocess deadline (60 seconds) so the audit can return its findings.
     */
    audit_worker_timeout_seconds =
        (category_filter && strcmp(category_filter, "vulnerability") == 0) ||
        (check_filter && (strcmp(check_filter, "SYS-PKG-001") == 0 ||
                          strcmp(check_filter, "SYS-PKG-002") == 0 ||
                          strcmp(check_filter, "SYS-PKG-003") == 0)) ? 90U :
        ((check_filter && strcmp(check_filter, "SYS-INTEGRITY-001") == 0) ||
         (category_filter && strcmp(category_filter, "system") == 0) ||
         (!category_filter && !check_filter)) ? 300U : 15U;
    audit_worker_pending = 1;
    return 0;
}

static void
audit_worker_launch_pending(void)
{
    int pipefd[2], flags;
    pid_t pid;

    if (!audit_worker_pending)
        return;
    if (pipe(pipefd) != 0)
        goto failed;
    flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags < 0 || fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK) != 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        goto failed;
    }
    pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        goto failed;
    }
    if (pid == 0) {
        char *report;
        size_t offset = 0, used;
        ssize_t written;
        int rc;

        close(pipefd[0]);
        report = calloc(1, IPC_RESPONSE_SIZE);
        if (!report) {
            close(pipefd[1]);
            _exit(1);
        }
#ifdef AIRBOTZ_AUDIT_WORKER_TESTING
        {
            struct timespec test_delay = { 0, 400000000L };
            while (nanosleep(&test_delay, &test_delay) != 0 &&
                   errno == EINTR)
                ;
        }
#endif
        rc = handle_audit_request(report, IPC_RESPONSE_SIZE,
            audit_worker_category[0] ? audit_worker_category : NULL,
            audit_worker_check[0] ? audit_worker_check : NULL);
        if (rc != 0 && strncmp(report, "ERROR", 5) != 0)
            (void)snprintf(report, IPC_RESPONSE_SIZE,
                           "ERROR audit report incomplete or failed\n");
        else if (report[0] == '\0')
            (void)snprintf(report, IPC_RESPONSE_SIZE,
                           "ERROR audit worker could not produce a report\n");
        used = strnlen(report, IPC_RESPONSE_SIZE);
        while (offset < used) {
            written = write(pipefd[1], report + offset, used - offset);
            if (written < 0 && errno == EINTR)
                continue;
            if (written <= 0)
                break;
            offset += (size_t)written;
        }
        {
            int exit_status = (rc == 0 || strncmp(report, "ERROR", 5) == 0) ? 0 : 1;
            close(pipefd[1]);
            free(report);
            _exit(exit_status);
        }
    }

    close(pipefd[1]);
    audit_worker_pid = pid;
    audit_worker_fd = pipefd[0];
    audit_worker_done = 0;
    audit_worker_timed_out = 0;
    (void)clock_gettime(CLOCK_MONOTONIC, &audit_worker_started);
    audit_worker_used = 0;
    audit_worker_report[0] = '\0';
    audit_worker_pending = 0;
    return;

failed:
    audit_worker_pending = 0;
    audit_worker_done = 1;
    (void)snprintf(audit_worker_report, sizeof(audit_worker_report),
                   "ERROR could not launch audit worker process\n");
    audit_worker_used = strlen(audit_worker_report);
}

static void
audit_worker_poll(void)
{
    char chunk[4096];
    ssize_t n;
    int status;
    pid_t waited;

    if (audit_worker_pid > 0 && !audit_worker_timed_out) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) == 0 &&
            (now.tv_sec - audit_worker_started.tv_sec > audit_worker_timeout_seconds ||
             (now.tv_sec - audit_worker_started.tv_sec == audit_worker_timeout_seconds &&
              now.tv_nsec >= audit_worker_started.tv_nsec))) {
            audit_worker_timed_out = 1;
            (void)kill(audit_worker_pid, SIGKILL);
        }
    }
    if (audit_worker_fd >= 0) {
        for (;;) {
            n = read(audit_worker_fd, chunk, sizeof(chunk));
            if (n > 0) {
                size_t copy = (size_t)n;
                if (copy > sizeof(audit_worker_report) - 1 - audit_worker_used)
                    copy = sizeof(audit_worker_report) - 1 - audit_worker_used;
                if (copy > 0) {
                    memcpy(audit_worker_report + audit_worker_used, chunk, copy);
                    audit_worker_used += copy;
                    audit_worker_report[audit_worker_used] = '\0';
                }
                continue;
            }
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                break;
            if (n == 0 || n < 0) {
                close(audit_worker_fd);
                audit_worker_fd = -1;
                break;
            }
        }
    }
    if (audit_worker_pid > 0) {
        waited = waitpid(audit_worker_pid, &status, WNOHANG);
        if (waited == audit_worker_pid) {
            audit_worker_pid = -1;
            audit_worker_done = 1;
            if (audit_worker_timed_out) {
                (void)snprintf(audit_worker_report,
                    sizeof(audit_worker_report),
                    "ERROR audit worker exceeded the %u-second deadline\n",
                    audit_worker_timeout_seconds);
                audit_worker_used = strlen(audit_worker_report);
            } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                (void)snprintf(audit_worker_report,
                    sizeof(audit_worker_report),
                    "ERROR audit worker exited abnormally\n");
                audit_worker_used = strlen(audit_worker_report);
            } else if (audit_worker_used == 0) {
                (void)snprintf(audit_worker_report,
                    sizeof(audit_worker_report),
                    "ERROR audit worker exited without a report\n");
                audit_worker_used = strlen(audit_worker_report);
            }
        } else if (waited < 0 && errno != EINTR) {
            audit_worker_pid = -1;
            audit_worker_done = 1;
            (void)snprintf(audit_worker_report, sizeof(audit_worker_report),
                           "ERROR could not collect audit worker status\n");
            audit_worker_used = strlen(audit_worker_report);
        }
    }
}

static int
audit_worker_cancel(char *response, size_t response_size)
{
    audit_worker_poll();
    if (audit_worker_pid <= 0 && !audit_worker_pending) {
        (void)snprintf(response, response_size, "ERROR no active audit worker\n");
        return -1;
    }
    audit_worker_pending = 0;
    if (audit_worker_pid > 0) {
        (void)kill(audit_worker_pid, SIGKILL);
        while (waitpid(audit_worker_pid, NULL, 0) < 0 && errno == EINTR)
            ;
        audit_worker_pid = -1;
    }
    if (audit_worker_fd >= 0) {
        close(audit_worker_fd);
        audit_worker_fd = -1;
    }
    audit_worker_timed_out = 0;
    audit_worker_done = 1;
    (void)snprintf(audit_worker_report, sizeof(audit_worker_report),
                   "ERROR audit cancelled by operator\n");
    audit_worker_used = strlen(audit_worker_report);
    (void)snprintf(response, response_size, "OK audit cancelled\n");
    return 0;
}

static int
audit_worker_status(char *response, size_t response_size)
{
    audit_worker_poll();
    if (audit_worker_pid > 0 || audit_worker_pending) {
        (void)snprintf(response, response_size, "RUNNING audit worker active\n");
        return 0;
    }
    if (!audit_worker_done) {
        (void)snprintf(response, response_size, "ERROR no audit job available\n");
        return -1;
    }
    if (audit_worker_used >= response_size) {
        (void)snprintf(response, response_size,
                       "ERROR audit report exceeds IPC response limit\n");
        return -1;
    }
    memcpy(response, audit_worker_report, audit_worker_used + 1);
    return strncmp(response, "OK", 2) == 0 ? 0 : -1;
}

static void
audit_worker_shutdown(void)
{
    audit_worker_pending = 0;
    if (audit_worker_pid > 0) {
        (void)kill(audit_worker_pid, SIGKILL);
        while (waitpid(audit_worker_pid, NULL, 0) < 0 && errno == EINTR)
            ;
        audit_worker_pid = -1;
    }
    audit_worker_timed_out = 0;
    if (audit_worker_fd >= 0) {
        close(audit_worker_fd);
        audit_worker_fd = -1;
    }
    audit_worker_done = 0;
    audit_worker_used = 0;
    audit_worker_report[0] = '\0';
}

#ifdef AIRBOTZ_AUDIT_WORKER_TESTING
int
core_test_audit_worker_start(void)
{
    /* Keep the lifecycle test deterministic under root and unprivileged runs. */
    return audit_worker_start(NULL, "SYS-PLATFORM-001");
}

void
core_test_audit_worker_launch(void)
{
    audit_worker_launch_pending();
}

int
core_test_audit_worker_status(char *response, size_t response_size)
{
    return audit_worker_status(response, response_size);
}

int
core_test_audit_worker_cancel(char *response, size_t response_size)
{
    return audit_worker_cancel(response, response_size);
}
#endif

static int
handle_ipc_request(const char *request, char *response, size_t response_size,
                   void *context)
{
    char copy[256], *tokens[6], *save = NULL, *token;
    size_t count = 0, used = 0, i;
    struct address_manager *manager = context;

    if (!request || strlen(request) >= sizeof(copy)) {
        snprintf(response, response_size, "ERROR invalid request\n");
        return -1;
    }
    snprintf(copy, sizeof(copy), "%s", request);
    for (token = strtok_r(copy, " ", &save); token;
         token = strtok_r(NULL, " ", &save)) {
        if (count == 6) {
            snprintf(response, response_size, "ERROR too many arguments\n");
            return -1;
        }
        tokens[count++] = token;
    }
    if (count == 1 && strcmp(tokens[0], "AUDIT") == 0) {
        int rc = audit_worker_start(NULL, NULL);
        if (rc == 1) {
            (void)snprintf(response, response_size, "ERROR audit already running\n");
            return -1;
        }
        if (rc != 0) {
            (void)snprintf(response, response_size, "ERROR could not start audit worker\n");
            return -1;
        }
        (void)snprintf(response, response_size, "RUNNING audit worker started\n");
        return 0;
    }
    if (count == 3 && strcmp(tokens[0], "AUDIT") == 0 &&
        strcmp(tokens[1], "CATEGORY") == 0) {
        int rc = audit_worker_start(tokens[2], NULL);
        if (rc == 1) {
            (void)snprintf(response, response_size, "ERROR audit already running\n");
            return -1;
        }
        if (rc != 0) {
            (void)snprintf(response, response_size, "ERROR could not start audit worker\n");
            return -1;
        }
        (void)snprintf(response, response_size, "RUNNING audit worker started\n");
        return 0;
    }
    if (count == 3 && strcmp(tokens[0], "AUDIT") == 0 &&
        strcmp(tokens[1], "CHECK") == 0) {
        int rc = audit_worker_start(NULL, tokens[2]);
        if (rc == 1) {
            (void)snprintf(response, response_size, "ERROR audit already running\n");
            return -1;
        }
        if (rc != 0) {
            (void)snprintf(response, response_size, "ERROR could not start audit worker\n");
            return -1;
        }
        (void)snprintf(response, response_size, "RUNNING audit worker started\n");
        return 0;
    }
    if (count == 2 && strcmp(tokens[0], "AUDIT") == 0 &&
        strcmp(tokens[1], "STATUS") == 0)
        return audit_worker_status(response, response_size);
    if (count == 2 && strcmp(tokens[0], "AUDIT") == 0 &&
        strcmp(tokens[1], "CANCEL") == 0)
        return audit_worker_cancel(response, response_size);
    if (count == 1 && strcmp(tokens[0], "STATUS") == 0) {
        const char *pf_state = "not-configured";
        char temp_state[24] = "unavailable";
        char perm_state[24] = "unavailable";
        char temp_drift_state[64] = "unavailable";
        char perm_drift_state[64] = "unavailable";
        size_t overlap_count = 0, address_i, address_j;

        for (address_i = 0; address_i < manager->permanent_count; address_i++)
            for (address_j = 0; address_j < manager->temporary_count; address_j++)
                if (strcmp(manager->permanent[address_i],
                           manager->temporary[address_j].ip) == 0) {
                    overlap_count++;
                    break;
                }

        if (manager->pf_enabled) {
            char temp_entries[PF_SNAPSHOT_MAX_ENTRIES][PF_IP_LEN];
            char perm_entries[PF_SNAPSHOT_MAX_ENTRIES][PF_IP_LEN];
            size_t temp_count = 0, perm_count = 0;
            size_t temp_missing = 0, temp_unmanaged = 0;
            size_t perm_missing = 0, perm_unmanaged = 0;
            size_t i, j;
            int temp_snapshot_ok, perm_snapshot_ok, enabled = 0;

            if (pf_get_status(&enabled) == 0)
                pf_state = enabled ? "enabled" : "disabled";
            else
                pf_state = "unavailable";

            temp_snapshot_ok =
                pf_temp_snapshot(temp_entries, PF_SNAPSHOT_MAX_ENTRIES,
                                 &temp_count) == 0;
            perm_snapshot_ok =
                pf_perm_snapshot(perm_entries, PF_SNAPSHOT_MAX_ENTRIES,
                                 &perm_count) == 0;
            if (temp_snapshot_ok) {
                snprintf(temp_state, sizeof(temp_state), "%zu", temp_count);
                for (i = 0; i < manager->temporary_count; i++) {
                    for (j = 0; j < temp_count; j++)
                        if (strcmp(manager->temporary[i].ip,
                                   temp_entries[j]) == 0)
                            break;
                    if (j == temp_count) temp_missing++;
                }
                for (i = 0; i < temp_count; i++) {
                    for (j = 0; j < manager->temporary_count; j++)
                        if (strcmp(temp_entries[i],
                                   manager->temporary[j].ip) == 0)
                            break;
                    if (j == manager->temporary_count) temp_unmanaged++;
                }
            }
            if (perm_snapshot_ok) {
                snprintf(perm_state, sizeof(perm_state), "%zu", perm_count);
                for (i = 0; i < manager->permanent_count; i++) {
                    for (j = 0; j < perm_count; j++)
                        if (strcmp(manager->permanent[i],
                                   perm_entries[j]) == 0)
                            break;
                    if (j == perm_count) perm_missing++;
                }
                for (i = 0; i < perm_count; i++) {
                    for (j = 0; j < manager->permanent_count; j++)
                        if (strcmp(perm_entries[i],
                                   manager->permanent[j]) == 0)
                            break;
                    if (j == manager->permanent_count) perm_unmanaged++;
                }
            }
            snprintf(temp_drift_state, sizeof(temp_drift_state),
                     temp_snapshot_ok ? "missing:%zu,unmanaged:%zu" : "unavailable",
                     temp_missing, temp_unmanaged);
            snprintf(perm_drift_state, sizeof(perm_drift_state),
                     perm_snapshot_ok ? "missing:%zu,unmanaged:%zu" : "unavailable",
                     perm_missing, perm_unmanaged);
        }
        {
            struct ssh_reader_stats ss;
            struct ssh_detection_stats ds;
            struct net_ipv6_reassembly_stats ipv6_reassembly;
            struct network_ipv6_udp_scan_stats udp6_scan_stats;
            struct timespec udp6_scan_now;
            uint64_t net_packets = 0, net_bytes = 0, net_arp = 0;
            uint64_t net_ipv4 = 0, net_ipv6 = 0, net_ipv6_nd = 0, net_ipv6_nd_malformed = 0, net_tcp = 0, net_udp = 0;
            uint64_t net_errors = 0, net_malformed = 0;
            uint64_t net_arp_malformed = 0;
            uint64_t net_kernel_received = 0, net_kernel_dropped = 0, net_truncated = 0;
            uint64_t net_kernel_stats_errors = 0;
            double net_kernel_drop_percent = 0.0;
            size_t net_kernel_stats_interfaces = 0;
            const char *net_state = "disabled";
            char net_interface_detail[8192] = "";
            size_t net_interface_used = 0;
            size_t ni, net_active = 0, arp_neighbor_count = 0;
            size_t scan_active = 0, scan_i, scan_host_active = 0, scan_distributed_active = 0, discovery_active = 0, arp_sweep_active = 0;
            size_t ipv6_nd_sweep_active = 0, ipv6_nd_distributed_active = 0, ipv6_rs_active = 0;
            if (cfg.network_capture_enabled) {
                for (ni = 0; ni < network_slot_count; ni++)
                    if (network_slots[ni].descriptor >= 0)
                        net_active++;
                net_state = net_active == 0 ? "unavailable" :
                    (net_active < network_configured_count ? "degraded" : "active");
            }
            for (ni = 0; ni < network_slot_count; ni++) {
                struct network_capture_slot *slot = &network_slots[ni];
                struct timespec packet_now;
                char packet_age[24] = "never";
                int written;
                char bpf_drop_percent[24];
                if (slot->stats.kernel_stats_valid) {
                    double denominator =
                        (double)slot->stats.kernel_received +
                        (double)slot->stats.kernel_dropped;
                    (void)snprintf(bpf_drop_percent, sizeof(bpf_drop_percent),
                        "%.2f", denominator > 0.0 ?
                        (double)slot->stats.kernel_dropped * 100.0 /
                        denominator : 0.0);
                } else {
                    (void)snprintf(bpf_drop_percent, sizeof(bpf_drop_percent),
                                   "unknown");
                }
                if (slot->has_last_packet &&
                    clock_gettime(CLOCK_MONOTONIC, &packet_now) == 0) {
                    time_t age = packet_now.tv_sec - slot->last_packet_at.tv_sec;
                    if (packet_now.tv_nsec < slot->last_packet_at.tv_nsec)
                        age--;
                    if (age < 0) age = 0;
                    (void)snprintf(packet_age, sizeof(packet_age), "%lld",
                                   (long long)age);
                }
                written = snprintf(net_interface_detail + net_interface_used,
                    sizeof(net_interface_detail) - net_interface_used,
                    "%s%s:%s:%s:%llu:%llu:%llu:%s:bpf_buf=%zu:bpf_recv=%llu:drop_pct=%s:bpf_stats=%s:bpf_stats_errors=%llu:bytes=%llu:arp=%llu:arp_bad=%llu:ipv4=%llu:ipv6=%llu:udp6_ok=%llu:udp6_other=%llu:udp6_bad=%llu:udp6_scan_disabled=%llu:udp6_scan_addr_excluded=%llu:udp6_scan_src_multicast=%llu:udp6_scan_dst_multicast=%llu:udp6_scan_mdns_multicast=%llu:udp6_scan_other_multicast=%llu:udp6_scan_src_unspecified=%llu:udp6_scan_dst_unspecified=%llu:udp6_scan_bad_ports=%llu:udp6_scan_bad_mac=%llu:udp6_scan_bad_config=%llu:udp6_scan_clock_errors=%llu:nd=%llu:nd_bad=%llu:tcp=%llu:udp=%llu",
                    ni == 0 ? "" : ";", slot->name,
                    slot->interface_state_known ?
                        (slot->interface_up ? "up" : "down") : "unknown",
                    slot->descriptor >= 0 ? "active" : "unavailable",
                    (unsigned long long)slot->stats.packets,
                    (unsigned long long)slot->stats.kernel_dropped,
                    (unsigned long long)slot->reopen_count, packet_age,
                    slot->read_buffer_size,
                    (unsigned long long)slot->stats.kernel_received,
                    bpf_drop_percent,
                    slot->stats.kernel_stats_valid ? "valid" : "unavailable",
                    (unsigned long long)slot->stats.kernel_stats_errors,
                    (unsigned long long)slot->stats.bytes,
                    (unsigned long long)slot->arp_packets,
                    (unsigned long long)slot->arp_malformed_packets,
                    (unsigned long long)slot->ipv4_packets,
                    (unsigned long long)slot->ipv6_packets,
                    (unsigned long long)slot->ipv6_udp_parse_valid,
                    (unsigned long long)slot->ipv6_udp_parse_other,
                    (unsigned long long)slot->ipv6_udp_parse_malformed,
                    (unsigned long long)slot->ipv6_udp_scan_disabled,
                    (unsigned long long)slot->ipv6_udp_scan_address_excluded,
                    (unsigned long long)slot->ipv6_udp_scan_source_multicast,
                    (unsigned long long)slot->ipv6_udp_scan_destination_multicast,
                    (unsigned long long)slot->ipv6_udp_scan_mdns_multicast,
                    (unsigned long long)slot->ipv6_udp_scan_other_multicast,
                    (unsigned long long)slot->ipv6_udp_scan_source_unspecified,
                    (unsigned long long)slot->ipv6_udp_scan_destination_unspecified,
                    (unsigned long long)slot->ipv6_udp_scan_invalid_ports,
                    (unsigned long long)slot->ipv6_udp_scan_invalid_mac,
                    (unsigned long long)slot->ipv6_udp_scan_invalid_config,
                    (unsigned long long)slot->ipv6_udp_scan_clock_errors,
                    (unsigned long long)slot->ipv6_nd_packets,
                    (unsigned long long)slot->ipv6_nd_malformed,
                    (unsigned long long)slot->tcp_packets,
                    (unsigned long long)slot->udp_packets);
                if (written > 0 && (size_t)written <
                    sizeof(net_interface_detail) - net_interface_used)
                    net_interface_used += (size_t)written;
                net_packets += network_slots[ni].stats.packets;
                net_bytes += network_slots[ni].stats.bytes;
                net_errors += network_slots[ni].stats.read_errors;
                net_malformed += network_slots[ni].stats.malformed_records;
                net_kernel_stats_errors +=
                    network_slots[ni].stats.kernel_stats_errors;
                if (network_slots[ni].stats.kernel_stats_valid) {
                    net_kernel_stats_interfaces++;
                    net_kernel_received +=
                        network_slots[ni].stats.kernel_received;
                    net_kernel_dropped +=
                        network_slots[ni].stats.kernel_dropped;
                }
                net_truncated += network_slots[ni].stats.truncated_packets;
                net_kernel_drop_percent =
                    ((double)net_kernel_received + (double)net_kernel_dropped) > 0.0 ?
                    (double)net_kernel_dropped * 100.0 /
                    ((double)net_kernel_received + (double)net_kernel_dropped) : 0.0;
                net_arp += network_slots[ni].arp_packets;
                net_arp_malformed += network_slots[ni].arp_malformed_packets;
                net_ipv4 += network_slots[ni].ipv4_packets;
                net_ipv6 += network_slots[ni].ipv6_packets;
                net_ipv6_nd += network_slots[ni].ipv6_nd_packets;
                net_ipv6_nd_malformed += network_slots[ni].ipv6_nd_malformed;
                net_tcp += network_slots[ni].tcp_packets;
                net_udp += network_slots[ni].udp_packets;
            }
            for (ni = 0; ni < NETWORK_ARP_NEIGHBOR_MAX; ni++)
                if (arp_neighbors[ni].used)
                    arp_neighbor_count++;
            for (scan_i = 0; scan_i < NETWORK_SCAN_STATE_MAX; scan_i++)
                if (network_scans[scan_i].used)
                    scan_active++;
            for (scan_i = 0; scan_i < NETWORK_SCAN_HOST_STATE_MAX; scan_i++)
                if (network_scan_hosts[scan_i].used)
                    scan_host_active++;
            for (scan_i = 0; scan_i < NETWORK_SCAN_DISTRIBUTED_STATE_MAX; scan_i++)
                if (network_scan_distributed[scan_i].used)
                    scan_distributed_active++;
            for (scan_i = 0; scan_i < NETWORK_DISCOVERY_STATE_MAX; scan_i++)
                if (network_discoveries[scan_i].used)
                    discovery_active++;
            for (scan_i = 0; scan_i < NETWORK_ARP_SWEEP_STATE_MAX; scan_i++)
                if (network_arp_sweeps[scan_i].used)
                    arp_sweep_active++;
            for (scan_i = 0; scan_i < NETWORK_IPV6_ND_SWEEP_MAX; scan_i++)
                if (network_ipv6_nd_sweeps[scan_i].used)
                    ipv6_nd_sweep_active++;
            for (scan_i = 0; scan_i < NETWORK_IPV6_ND_DISTRIBUTED_MAX; scan_i++)
                if (network_ipv6_nd_distributed[scan_i].used)
                    ipv6_nd_distributed_active++;
            for (scan_i = 0; scan_i < NETWORK_IPV6_RS_STATE_MAX; scan_i++)
                if (network_ipv6_rs_states[scan_i].used)
                    ipv6_rs_active++;
            ssh_get_stats(&ss);
            ssh_detection_get_stats(&ds);
            net_packet_ipv6_reassembly_get_stats(&ipv6_reassembly);
            memset(&udp6_scan_stats, 0, sizeof(udp6_scan_stats));
            if (clock_gettime(CLOCK_MONOTONIC, &udp6_scan_now) == 0)
                network_ipv6_udp_scan_get_stats(&udp6_scan_stats,
                    &udp6_scan_now, cfg.network_scan_window_seconds);
            snprintf(response, response_size,
                "OK running permanent=%zu temporary=%zu overlap=%zu pf=%s ssh_auto_blocking=%s pf_temp_entries=%s pf_perm_entries=%s pf_temp_drift=%s pf_perm_drift=%s ssh_source=%s ssh_seen=%llu ssh_parsed=%llu ssh_classified=%llu ssh_unknown=%llu ssh_ignored=%llu ssh_malformed=%llu ssh_oversized=%llu ssh_read_errors=%llu ssh_rotations=%llu ssh_missing=%llu ssh_recovered=%llu ssh_last_read=%lld ssh_last_record=%lld ssh_auth_failures=%llu ssh_auth_failures_represented=%llu ssh_bruteforce_findings=%llu ssh_password_spray_findings=%llu ssh_distributed_bruteforce_findings=%llu ssh_distributed_password_spray_findings=%llu ssh_invalid_account_enumeration_findings=%llu ssh_success_after_failure_findings=%llu ssh_detection_active=%u ssh_detection_evictions=%llu ssh_detection_partial=%u network_capture=%s network_interfaces=%zu network_configured_interfaces=%zu network_capture_interfaces=%s network_ipv6_udp_scan_observations=%llu network_ipv6_udp_scan_campaigns_started=%llu network_ipv6_udp_scan_campaigns_expired=%llu network_ipv6_udp_scan_evictions=%llu network_ipv6_udp_scan_mac_resets=%llu network_ipv6_udp_scan_threshold_alerts=%llu network_ipv6_udp_scan_active=%zu network_capture_link_type=ethernet network_ipv6_fragments_received=%llu network_ipv6_fragments_queued=%llu network_ipv6_fragments_rejected=%llu network_ipv6_datagrams_completed=%llu network_ipv6_datagrams_expired=%llu network_ipv6_datagrams_evicted=%llu network_ipv6_datagrams_active=%zu network_packets=%llu network_bytes=%llu network_arp_packets=%llu network_arp_malformed_packets=%llu network_ipv4_packets=%llu network_ipv6_packets=%llu network_ipv6_nd_packets=%llu network_ipv6_nd_malformed=%llu network_ipv6_nd_conflicts=%llu network_ipv6_nd_evictions=%llu network_ipv6_nd_sweep_findings=%llu network_ipv6_nd_sweep_evictions=%llu network_ipv6_nd_sweep_active=%zu network_ipv6_nd_sweep_responses=%llu network_ipv6_nd_distributed_findings=%llu network_ipv6_nd_distributed_evictions=%llu network_ipv6_nd_distributed_active=%zu network_ipv6_nd_distributed_responses=%llu network_ipv6_rs_findings=%llu network_ipv6_rs_evictions=%llu network_ipv6_rs_active=%zu network_ipv6_dad_conflicts=%llu network_ipv6_dad_evictions=%llu network_ipv6_router_advertisements=%llu network_ipv6_ra_untrusted_findings=%llu network_ipv6_ra_mac_mismatch_findings=%llu network_ipv6_ra_link_layer_mismatch_findings=%llu network_tcp_packets=%llu network_udp_packets=%llu network_read_errors=%llu network_malformed_records=%llu network_kernel_received=%llu network_kernel_dropped=%llu network_kernel_drop_percent=%.2f network_kernel_stats_interfaces=%zu network_kernel_stats_errors=%llu network_truncated_packets=%llu network_arp_conflict_observations=%llu network_arp_neighbor_count=%zu network_arp_evictions=%llu network_device_inventory_count=%zu network_device_inventory_evictions=%llu network_findings_retained=%zu network_findings_evictions=%llu ipv6_network_findings_retained=%zu ipv6_network_findings_evictions=%llu network_scan_findings=%llu network_scan_evictions=%llu network_scan_active=%zu network_scan_horizontal_findings=%llu network_scan_host_evictions=%llu network_scan_host_active=%zu network_scan_distributed_findings=%llu network_scan_distributed_evictions=%llu network_scan_distributed_active=%zu network_discovery_findings=%llu network_discovery_evictions=%llu network_discovery_active=%zu network_arp_sweep_findings=%llu network_arp_sweep_evictions=%llu network_arp_sweep_active=%zu arp_unsolicited_reply_findings=%llu arp_mac_flip_flop_findings=%llu arp_trusted_mapping_count=%u arp_trusted_mapping_mismatch_findings=%llu arp_gateway_mismatch_findings=%llu network_scan_enabled=%s arp_gateway_monitor=%s arp_gateway_state=%s arp_gateway_ip=%s arp_gateway_mac=%s arp_gateway_changes=%llu",
                manager->permanent_count, manager->temporary_count,
                overlap_count, pf_state,
                cfg.automatic_blocking ? "enabled" : "disabled",
                temp_state, perm_state, temp_drift_state, perm_drift_state,
                ss.source_available ? "available" : "unavailable", ss.records_seen,
                ss.records_parsed, ss.events_classified, ss.events_unknown,
                ss.records_ignored, ss.records_malformed, ss.records_oversized, ss.read_errors,
                ss.rotations, ss.missing_transitions, ss.recovery_transitions,
                (long long)ss.last_read_time, (long long)ss.last_record_time,
                ds.auth_failures_observed, ds.auth_failures_represented,
                ds.brute_force_findings,
                ds.password_spray_findings, ds.distributed_brute_force_findings,
                ds.distributed_password_spray_findings, ds.invalid_account_enumeration_findings,
                ds.success_after_failure_findings, ds.active_observations, ds.capacity_evictions, ds.partial_visibility,
                net_state, net_active, network_configured_count,
                net_interface_detail[0] ? net_interface_detail : "none",
                (unsigned long long)udp6_scan_stats.observations,
                (unsigned long long)udp6_scan_stats.campaigns_started,
                (unsigned long long)udp6_scan_stats.campaigns_expired,
                (unsigned long long)udp6_scan_stats.capacity_evictions,
                (unsigned long long)udp6_scan_stats.mac_resets,
                (unsigned long long)udp6_scan_stats.threshold_alerts,
                udp6_scan_stats.active_campaigns,
                (unsigned long long)ipv6_reassembly.fragments_received,
                (unsigned long long)ipv6_reassembly.fragments_queued,
                (unsigned long long)ipv6_reassembly.fragments_rejected,
                (unsigned long long)ipv6_reassembly.datagrams_completed,
                (unsigned long long)ipv6_reassembly.datagrams_expired,
                (unsigned long long)ipv6_reassembly.datagrams_evicted,
                ipv6_reassembly.active_datagrams,
                (unsigned long long)net_packets,
                (unsigned long long)net_bytes, (unsigned long long)net_arp,
                (unsigned long long)net_arp_malformed,
                (unsigned long long)net_ipv4, (unsigned long long)net_ipv6,
                (unsigned long long)net_ipv6_nd, (unsigned long long)net_ipv6_nd_malformed,
                (unsigned long long)network_ipv6_nd_conflicts,
                (unsigned long long)network_ipv6_nd_evictions,
                (unsigned long long)network_ipv6_nd_sweep_findings,
                (unsigned long long)network_ipv6_nd_sweep_evictions,
                ipv6_nd_sweep_active,
                (unsigned long long)network_ipv6_nd_sweep_responses,
                (unsigned long long)network_ipv6_nd_distributed_findings,
                (unsigned long long)network_ipv6_nd_distributed_evictions,
                ipv6_nd_distributed_active,
                (unsigned long long)network_ipv6_nd_distributed_responses,
                (unsigned long long)network_ipv6_rs_findings,
                (unsigned long long)network_ipv6_rs_evictions,
                ipv6_rs_active,
                (unsigned long long)network_ipv6_dad_conflicts,
                (unsigned long long)network_ipv6_dad_evictions,
                (unsigned long long)network_ipv6_ra_packets,
                (unsigned long long)network_ipv6_ra_untrusted_findings,
                (unsigned long long)network_ipv6_ra_mac_mismatch_findings,
                (unsigned long long)network_ipv6_ra_link_layer_mismatch_findings,
                (unsigned long long)net_tcp, (unsigned long long)net_udp,
                (unsigned long long)net_errors, (unsigned long long)net_malformed,
                (unsigned long long)net_kernel_received,
                (unsigned long long)net_kernel_dropped,
                net_kernel_drop_percent,
                net_kernel_stats_interfaces,                (unsigned long long)net_kernel_stats_errors,
                (unsigned long long)net_truncated,
                (unsigned long long)arp_conflict_findings, arp_neighbor_count,
                (unsigned long long)arp_neighbor_evictions,
                network_device_inventory_count,
                (unsigned long long)network_device_inventory_evictions,
                network_finding_count,
                (unsigned long long)network_finding_evictions,
                ipv6_network_finding_count,
                (unsigned long long)ipv6_network_finding_evictions,
                (unsigned long long)network_scan_findings,
                (unsigned long long)network_scan_evictions, scan_active,
                (unsigned long long)network_scan_horizontal_findings,
                (unsigned long long)network_scan_host_evictions, scan_host_active,
                (unsigned long long)network_scan_distributed_findings,
                (unsigned long long)network_scan_distributed_evictions,
                scan_distributed_active,
                (unsigned long long)network_discovery_findings,
                (unsigned long long)network_discovery_evictions, discovery_active,
                (unsigned long long)network_arp_sweep_findings,
                (unsigned long long)network_arp_sweep_evictions, arp_sweep_active,
                (unsigned long long)arp_unsolicited_reply_findings,
                (unsigned long long)arp_mac_flip_flop_findings,
                cfg.arp_trusted_mapping_count,
                (unsigned long long)arp_trusted_mapping_mismatch_findings,
                (unsigned long long)arp_gateway_mismatch_findings(),
                cfg.network_scan_detection_enabled ? "enabled" : "disabled",
                cfg.arp_gateway_monitor_enabled ? "enabled" : "disabled",
                cfg.arp_gateway_monitor_enabled ? arp_gateway_state() : "disabled",
                cfg.arp_gateway_monitor_enabled ? arp_gateway_ip() : "-",
                cfg.arp_gateway_monitor_enabled ? arp_gateway_mac() : "-",
                (unsigned long long)arp_gateway_changes());
            {
                size_t status_used = strnlen(response, response_size);
                char ssid_hex[(AIRBOTZ_NETWORK_SSID_MAX * 2U) + 1U];
                const struct airbotz_network_context *network_context =
                    network_slot_count > 0 ? &network_slots[0].network_context : NULL;
                size_t si, ssid_length = network_context ?
                    strnlen(network_context->ssid,
                            sizeof(network_context->ssid)) : 0;
                ssid_hex[0] = '\0';
                if (network_context) {
                    for (si = 0; si < ssid_length; si++)
                        (void)snprintf(ssid_hex + si * 2U,
                            sizeof(ssid_hex) - si * 2U, "%02x",
                            (unsigned char)network_context->ssid[si]);
                    ssid_hex[ssid_length * 2U] = '\0';
                }
                if (status_used < response_size) {
                    int extra = snprintf(response + status_used,
                        response_size - status_used,
                        " network_context_interface=%s network_context_ipv4=%s network_context_network=%s network_context_prefix=%u network_context_ssid_hex=%s network_context_bssid=%s network_context_wireless=%s audit_worker_active=%s\n",
                        network_context && network_context->interface_name[0] ?
                            network_context->interface_name : "unavailable",
                        network_context && network_context->ipv4_address[0] ?
                            network_context->ipv4_address : "unavailable",
                        network_context && network_context->ipv4_network[0] ?
                            network_context->ipv4_network : "unavailable",
                        network_context ? network_context->ipv4_prefix : 0U,
                        ssid_hex[0] ? ssid_hex : "-",
                        network_context && network_context->bssid[0] ?
                            network_context->bssid : "unavailable",
                        network_context && network_context->wireless_context_available ?
                            "available" : "unavailable",
                        (audit_worker_pid > 0 || audit_worker_pending) ?
                            "yes" : "no");
                    if (extra < 0 || (size_t)extra >= response_size - status_used)
                        return -1;
                }
            }
        }
        return 0;
    }
    if (count == 5 && strcmp(tokens[0], "ARP_DEVICES_FILTER") == 0) {
        char *end = NULL;
        unsigned long offset;
        size_t indices[NETWORK_DEVICE_INVENTORY_MAX];
        size_t matches = 0, emitted = 0, j, limit = 25;
        int recent_first;

        errno = 0;
        offset = strtoul(tokens[1], &end, 10);
        if (errno != 0 || !end || *end != '\0' || tokens[1][0] == '-' ||
            offset > NETWORK_DEVICE_INVENTORY_MAX ||
            (strcmp(tokens[4], "recent") != 0 &&
             strcmp(tokens[4], "oldest") != 0)) {
            snprintf(response, response_size, "ERROR invalid inventory filter\n");
            return -1;
        }
        recent_first = strcmp(tokens[4], "recent") == 0;
        for (i = 0; i < network_device_inventory_count; i++) {
            const struct storage_network_device *d = &network_device_inventory[i];
            if (strcmp(tokens[2], "-") != 0 &&
                strcmp(d->interface_name, tokens[2]) != 0)
                continue;
            if (strcmp(tokens[3], "-") != 0 &&
                strcasecmp(d->mac, tokens[3]) != 0)
                continue;
            indices[matches++] = i;
        }
        /* Sort the matching index list only; persistent inventory order is untouched. */
        for (i = 1; i < matches; i++) {
            size_t value = indices[i];
            j = i;
            while (j > 0) {
                time_t left = network_device_inventory[indices[j - 1]].last_seen;
                time_t right = network_device_inventory[value].last_seen;
                if ((recent_first && left >= right) ||
                    (!recent_first && left <= right))
                    break;
                indices[j] = indices[j - 1];
                j--;
            }
            indices[j] = value;
        }
        if (offset > matches) {
            snprintf(response, response_size,
                     "ERROR invalid filtered offset (maximum %zu)\n", matches);
            return -1;
        }
        {
            int n = snprintf(response, response_size,
                "OK inventory_count=%zu matched=%zu offset=%lu interface=%s mac=%s order=%s\n",
                network_device_inventory_count, matches, offset,
                tokens[2], tokens[3], tokens[4]);
            if (n < 0 || (size_t)n >= response_size) return -1;
            used = (size_t)n;
        }
        for (j = (size_t)offset; j < matches && emitted < limit; j++, emitted++) {
            if (append_network_device_row(response, response_size, &used,
                    &network_device_inventory[indices[j]]) != 0) {
                snprintf(response, response_size,
                         "ERROR filtered inventory page exceeds response capacity\n");
                return -1;
            }
        }
        if ((size_t)offset + emitted < matches) {
            int n = snprintf(response + used, response_size - used,
                "next_offset=%zu\n", (size_t)offset + emitted);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
        } else if (matches == 0) {
            snprintf(response + used, response_size - used,
                     "No matching ARP devices\n");
        }
        return 0;
    }
    if (count == 2 && strcmp(tokens[0], "ARP_DEVICES_GROUPED") == 0) {
        struct arp_mac_group {
            char mac[18];
            char latest_ipv4[16];
            char latest_network_ssid_hex[65];
            char latest_network_ipv4[16];
            unsigned latest_network_prefix;
            char latest_network_source[16];
            time_t first_seen, last_seen;
            uint64_t observations;
            uint32_t reappearances;
            size_t ip_records, ip_count, network_count;
        } groups[NETWORK_DEVICE_INVENTORY_MAX];
        char *end = NULL;
        unsigned long offset;
        size_t group_count = 0, emitted = 0, j, k;
        time_t now = time(NULL);

        errno = 0;
        offset = strtoul(tokens[1], &end, 10);
        if (errno != 0 || !end || end == tokens[1] || *end != '\0' ||
            tokens[1][0] == '-' || offset > NETWORK_DEVICE_INVENTORY_MAX ||
            now <= 0) {
            snprintf(response, response_size,
                     "ERROR invalid grouped inventory offset or clock unavailable\n");
            return -1;
        }
        for (j = 0; j < network_device_inventory_count; j++) {
            const struct storage_network_device *device = &network_device_inventory[j];
            size_t found = group_count;
            for (k = 0; k < group_count; k++)
                if (strcmp(groups[k].mac, device->mac) == 0) { found = k; break; }
            if (found == group_count) {
                if (group_count >= NETWORK_DEVICE_INVENTORY_MAX) return -1;
                memset(&groups[group_count], 0, sizeof(groups[group_count]));
                snprintf(groups[group_count].mac, sizeof(groups[group_count].mac), "%s", device->mac);
                snprintf(groups[group_count].latest_ipv4, sizeof(groups[group_count].latest_ipv4), "%s", device->ipv4);
                snprintf(groups[group_count].latest_network_ssid_hex, sizeof(groups[group_count].latest_network_ssid_hex), "%s", device->network_ssid_hex);
                snprintf(groups[group_count].latest_network_ipv4, sizeof(groups[group_count].latest_network_ipv4), "%s", device->network_ipv4);
                groups[group_count].latest_network_prefix = device->network_prefix;
                snprintf(groups[group_count].latest_network_source, sizeof(groups[group_count].latest_network_source), "%s", device->network_source);
                groups[group_count].first_seen = device->first_seen;
                groups[group_count].last_seen = device->last_seen;
                groups[group_count].observations = device->observations;
                groups[group_count].reappearances = device->reappearances;
                groups[group_count].ip_records = 1;
                group_count++;
            } else {
                struct arp_mac_group *g = &groups[found];
                if (device->first_seen < g->first_seen) g->first_seen = device->first_seen;
                if (device->last_seen > g->last_seen) {
                    g->last_seen = device->last_seen;
                    snprintf(g->latest_ipv4, sizeof(g->latest_ipv4), "%s", device->ipv4);
                    snprintf(g->latest_network_ssid_hex, sizeof(g->latest_network_ssid_hex), "%s", device->network_ssid_hex);
                    snprintf(g->latest_network_ipv4, sizeof(g->latest_network_ipv4), "%s", device->network_ipv4);
                    g->latest_network_prefix = device->network_prefix;
                    snprintf(g->latest_network_source, sizeof(g->latest_network_source), "%s", device->network_source);
                }
                if (UINT64_MAX - g->observations < device->observations) g->observations = UINT64_MAX;
                else g->observations += device->observations;
                if (UINT32_MAX - g->reappearances < device->reappearances) g->reappearances = UINT32_MAX;
                else g->reappearances += device->reappearances;
                if (g->ip_records < SIZE_MAX) g->ip_records++;
            }
        }
        /* Count distinct IPs and network identities per MAC without merging
         * the underlying per-network records. */
        for (j = 0; j < network_device_inventory_count; j++) {
            const struct storage_network_device *d = &network_device_inventory[j];
            size_t group_index = group_count, prior_index, k;
            int seen_ip = 0, seen_network = 0;
            for (k = 0; k < group_count; k++) {
                if (strcmp(groups[k].mac, d->mac) == 0) {
                    group_index = k;
                    break;
                }
            }
            if (group_index == group_count)
                continue;
            for (prior_index = 0; prior_index < j; prior_index++) {
                const struct storage_network_device *prior = &network_device_inventory[prior_index];
                if (strcmp(prior->mac, d->mac) != 0)
                    continue;
                if (strcmp(prior->ipv4, d->ipv4) == 0)
                    seen_ip = 1;
                if (strcmp(prior->network_ssid_hex, d->network_ssid_hex) == 0 &&
                    strcmp(prior->network_ipv4, d->network_ipv4) == 0 &&
                    prior->network_prefix == d->network_prefix)
                    seen_network = 1;
            }
            if (!seen_ip && groups[group_index].ip_count < SIZE_MAX)
                groups[group_index].ip_count++;
            if (!seen_network && groups[group_index].network_count < SIZE_MAX)
                groups[group_index].network_count++;
        }
        for (j = 1; j < group_count; j++) {
            struct arp_mac_group value = groups[j];
            k = j;
            while (k > 0 && strcmp(groups[k - 1].mac, value.mac) > 0) {
                groups[k] = groups[k - 1]; k--;
            }
            groups[k] = value;
        }
        if ((size_t)offset > group_count) {
            snprintf(response, response_size, "ERROR grouped inventory offset exceeds device count %zu\n", group_count);
            return -1;
        }
        {
            int n = snprintf(response, response_size,
                "OK devices=%zu ip_records=%zu offset=%lu next=",
                group_count, network_device_inventory_count, offset);
            if (n < 0 || (size_t)n >= response_size) return -1;
            used = (size_t)n;
        }
        if ((size_t)offset + 25U < group_count) {
            int n = snprintf(response + used, response_size - used, "%zu\n", (size_t)offset + 25U);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
        } else {
            int n = snprintf(response + used, response_size - used, "end\n");
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
        }
        for (j = (size_t)offset; j < group_count && emitted < 25U; j++, emitted++) {
            const struct arp_mac_group *g = &groups[j];
            const char *state = g->last_seen <= now && now - g->last_seen < 300 ? "ONLINE" : "OFFLINE";
            const char *classification =
                g->reappearances > 0 ? "REAPPEARED" :
                (g->observations >= 10 || g->ip_count > 1 ? "RECURRENT" :
                 (g->first_seen <= now && now - g->first_seen <= 86400 ? "NEW" : "KNOWN"));
            int n = snprintf(response + used, response_size - used,
                "device mac=%s latest_ipv4=%s ip_records=%zu ip_count=%zu ip_changed=%s network_count=%zu network_changed=%s network_ssid_hex=%s network_ipv4=%s network_prefix=%u network_source=%s first_seen=%lld last_seen=%lld observations=%llu reappearances=%u classification=%s state=%s\n",
                g->mac, g->latest_ipv4, g->ip_records, g->ip_count,
                g->ip_count > 1 ? "yes" : "no", g->network_count,
                g->network_count > 1 ? "yes" : "no",
                g->latest_network_ssid_hex, g->latest_network_ipv4,
                g->latest_network_prefix, g->latest_network_source,
                (long long)g->first_seen, (long long)g->last_seen,
                (unsigned long long)g->observations, g->reappearances,
                classification, state);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
        }
        return 0;
    }
    if ((count == 2 || count == 3) && strcmp(tokens[0], "ARP_DEVICES_SHOW_MAC") == 0) {
        char *end = NULL;
        unsigned long offset = 0;
        size_t j, matches = 0, skipped = 0, emitted = 0, used_local = 0;
        if (strlen(tokens[1]) != 17) {
            snprintf(response, response_size, "ERROR invalid MAC address\n");
            return -1;
        }
        for (j = 0; j < 17; j++) {
            if ((j % 3 == 2 && tokens[1][j] != ':') ||
                (j % 3 != 2 && !((tokens[1][j] >= '0' && tokens[1][j] <= '9') ||
                 (tokens[1][j] >= 'a' && tokens[1][j] <= 'f') ||
                 (tokens[1][j] >= 'A' && tokens[1][j] <= 'F')))) {
                snprintf(response, response_size, "ERROR invalid MAC address\n");
                return -1;
            }
        }
        if (count == 3) {
            errno = 0;
            offset = strtoul(tokens[2], &end, 10);
            if (errno != 0 || !end || end == tokens[2] || *end != '\0' ||
                tokens[2][0] == '-' || offset > NETWORK_DEVICE_INVENTORY_MAX) {
                snprintf(response, response_size, "ERROR invalid MAC history offset\n");
                return -1;
            }
        }
        for (j = 0; j < network_device_inventory_count; j++)
            if (strcasecmp(network_device_inventory[j].mac, tokens[1]) == 0)
                matches++;
        if ((size_t)offset > matches) {
            snprintf(response, response_size, "ERROR MAC history offset exceeds record count %zu\n", matches);
            return -1;
        }
        {
            int n = snprintf(response, response_size,
                "OK mac=%s ip_records=%zu offset=%lu next=", tokens[1], matches, offset);
            if (n < 0 || (size_t)n >= response_size) return -1;
            used_local = (size_t)n;
        }
        if ((size_t)offset + 25U < matches) {
            int n = snprintf(response + used_local, response_size - used_local,
                "%zu\n", (size_t)offset + 25U);
            if (n < 0 || (size_t)n >= response_size - used_local) return -1;
            used_local += (size_t)n;
        } else {
            int n = snprintf(response + used_local, response_size - used_local, "end\n");
            if (n < 0 || (size_t)n >= response_size - used_local) return -1;
            used_local += (size_t)n;
        }
        for (j = 0; j < network_device_inventory_count && emitted < 25U; j++) {
            const struct storage_network_device *d = &network_device_inventory[j];
            int n;
            if (strcasecmp(d->mac, tokens[1]) != 0) continue;
            if (skipped++ < (size_t)offset) continue;
            n = snprintf(response + used_local, response_size - used_local,
                "ip interface=%s ipv4=%s network_ssid_hex=%s network_ipv4=%s network_prefix=%u network_source=%s first_seen=%lld last_seen=%lld observations=%llu\n",
                d->interface_name, d->ipv4, d->network_ssid_hex,
                d->network_ipv4, d->network_prefix, d->network_source,
                (long long)d->first_seen, (long long)d->last_seen,
                (unsigned long long)d->observations);
            if (n < 0 || (size_t)n >= response_size - used_local) return -1;
            used_local += (size_t)n;
            emitted++;
        }
        if (matches == 0)
            snprintf(response + used_local, response_size - used_local, "No inventory entries for MAC\n");
        return 0;
    }
    if (count == 2 && strcmp(tokens[0], "ARP_DEVICES_LIST") == 0) {
        char *end = NULL;
        unsigned long offset;
        size_t limit, end_index;

        errno = 0;
        offset = strtoul(tokens[1], &end, 10);
        if (errno != 0 || !end || *end != '\0' || tokens[1][0] == '-' ||
            offset > network_device_inventory_count) {
            snprintf(response, response_size,
                     "ERROR invalid inventory offset (maximum %zu)\n",
                     network_device_inventory_count);
            return -1;
        }
        limit = 25;
        end_index = (size_t)offset + limit;
        if (end_index > network_device_inventory_count)
            end_index = network_device_inventory_count;
        {
            int n = snprintf(response, response_size,
                             "OK inventory_count=%zu offset=%lu\n",
                             network_device_inventory_count, offset);
            if (n < 0 || (size_t)n >= response_size)
                return -1;
            used = (size_t)n;
        }
        for (i = (size_t)offset; i < end_index; i++) {
            if (append_network_device_row(response, response_size, &used,
                                          &network_device_inventory[i]) != 0) {
                snprintf(response, response_size,
                         "ERROR inventory page exceeds response capacity\n");
                return -1;
            }
        }
        if (end_index < network_device_inventory_count) {
            int n = snprintf(response + used, response_size - used,
                             "next_offset=%zu\n", end_index);
            if (n < 0 || (size_t)n >= response_size - used)
                return -1;
        } else if (network_device_inventory_count == 0) {
            snprintf(response + used, response_size - used,
                     "No ARP devices recorded yet\n");
        }
        return 0;
    }
    if (count == 2 && strcmp(tokens[0], "ARP_DEVICES_SHOW") == 0) {
        unsigned char address[4];
        char canonical[INET_ADDRSTRLEN];
        size_t matches = 0, emitted = 0;
        int n;

        if (inet_pton(AF_INET, tokens[1], address) != 1 ||
            !inet_ntop(AF_INET, address, canonical, sizeof(canonical)) ||
            strcmp(canonical, tokens[1]) != 0) {
            snprintf(response, response_size,
                     "ERROR invalid IPv4 address\n");
            return -1;
        }
        n = snprintf(response, response_size, "OK device_ipv4=%s\n", canonical);
        if (n < 0 || (size_t)n >= response_size)
            return -1;
        used = (size_t)n;
        for (i = 0; i < network_device_inventory_count; i++) {
            if (strcmp(network_device_inventory[i].ipv4, canonical) != 0)
                continue;
            matches++;
            if (emitted >= 200)
                continue;
            if (append_network_device_row(response, response_size, &used,
                                          &network_device_inventory[i]) != 0) {
                snprintf(response, response_size,
                         "ERROR device history exceeds response capacity\n");
                return -1;
            }
            emitted++;
        }
        if (matches == 0) {
            snprintf(response + used, response_size - used,
                     "No inventory entry for %s\n", canonical);
            return 0;
        }
        if (matches > emitted) {
            n = snprintf(response + used, response_size - used,
                         "matching_entries=%zu emitted=%zu truncated=yes\n",
                         matches, emitted);
            if (n < 0 || (size_t)n >= response_size - used)
                return -1;
        } else {
            n = snprintf(response + used, response_size - used,
                         "matching_entries=%zu\n", matches);
            if (n < 0 || (size_t)n >= response_size - used)
                return -1;
        }
        return 0;
    }
    if (count == 2 && strcmp(tokens[0], "ARP_DEVICES_RISK") == 0) {
        unsigned char address[4];
        char canonical[INET_ADDRSTRLEN];
        size_t i, matches = 0, events = 0, emitted = 0;
        unsigned max_score = 0;
        time_t risk_query_now = time(NULL);
        int n;
        if (inet_pton(AF_INET, tokens[1], address) != 1 ||
            !inet_ntop(AF_INET, address, canonical, sizeof(canonical)) ||
            strcmp(canonical, tokens[1]) != 0) {
            snprintf(response, response_size, "ERROR invalid IPv4 address\n");
            return -1;
        }
        n = snprintf(response, response_size, "OK risk_query_ipv4=%s\n", canonical);
        if (n < 0 || (size_t)n >= response_size) return -1;
        used = (size_t)n;
        for (i = 0; i < network_finding_count; i++) {
            const struct storage_network_finding *d = &network_findings[i];
            unsigned score, raw_score = 0;
            size_t j, device_events = 0, ipv4_events = 0, ipv6_events = 0;
            size_t trusted_index;
            time_t risk_first_seen = 0, risk_last_seen = 0;
            int trusted = 0, first_identity = 1;
            char expected_mac[18];
            const char *classification;
            if (strcmp(d->ipv4, canonical) != 0) continue;
            for (j = 0; j < i; j++) {
                if (strcmp(network_findings[j].ipv4, canonical) == 0 &&
                    strcmp(network_findings[j].interface_name,
                           d->interface_name) == 0 &&
                    strcmp(network_findings[j].mac, d->mac) == 0) {
                    first_identity = 0;
                    break;
                }
            }
            if (!first_identity) continue;
            score = network_device_unified_risk(d->interface_name, d->mac,
                canonical, 0, &device_events, &ipv4_events, &ipv6_events,
                &risk_first_seen, &risk_last_seen, risk_query_now,
                cfg.network_risk_decay_half_life_seconds, &raw_score);
            for (trusted_index = 0;
                 trusted_index < cfg.arp_trusted_mapping_count;
                 trusted_index++) {
                (void)snprintf(expected_mac, sizeof(expected_mac),
                    "%02x:%02x:%02x:%02x:%02x:%02x",
                    cfg.arp_trusted_mapping_mac[trusted_index][0],
                    cfg.arp_trusted_mapping_mac[trusted_index][1],
                    cfg.arp_trusted_mapping_mac[trusted_index][2],
                    cfg.arp_trusted_mapping_mac[trusted_index][3],
                    cfg.arp_trusted_mapping_mac[trusted_index][4],
                    cfg.arp_trusted_mapping_mac[trusted_index][5]);
                if (memcmp(cfg.arp_trusted_mapping_ipv4[trusted_index],
                           address, sizeof(address)) == 0 &&
                    strcmp(d->mac, expected_mac) == 0) {
                    trusted = 1;
                    break;
                }
            }
            classification = score >= 60 ? "dangerous" :
                score >= 25 ? "suspicious" :
                trusted ? "known_trusted" : "unknown";
            if (score > max_score) max_score = score;
            matches++;
            n = snprintf(response + used, response_size - used,
                         "device interface=%s ipv4=%s mac=%s label=%s classification=%s risk_score=%u risk_score_raw=%u risk_decay_half_life_seconds=%u risk_level=%s findings=%zu ipv4_findings=%zu ipv6_findings=%zu risk_first_seen=%lld risk_last_seen=%lld risk_age_seconds=%lld risk_recency=%s risk_scope=interface_mac trusted_mapping=%s\n",
                         d->interface_name, d->ipv4, d->mac,
                         device_label_lookup(d->interface_name, d->ipv4, d->mac),
                         classification, score, raw_score,
                         cfg.network_risk_decay_half_life_seconds,
                         score >= 60 ? "high" : score >= 25 ? "elevated" :
                         score > 0 ? "observed" : "no_recorded_findings",
                         device_events, ipv4_events, ipv6_events,
                         (long long)risk_first_seen, (long long)risk_last_seen,
                         risk_last_seen > 0 && risk_query_now >= risk_last_seen ?
                         (long long)(risk_query_now - risk_last_seen) : -1LL,
                         risk_last_seen <= 0 || risk_query_now < risk_last_seen ?
                         "unknown" : risk_query_now - risk_last_seen <= 3600 ?
                         "fresh" : risk_query_now - risk_last_seen <= 86400 ?
                         "recent" : "stale",
                         trusted ? "yes" : "no");
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
        }
        /* Keep inventory-only devices visible even when they have no findings. */
        for (i = 0; i < network_device_inventory_count; i++) {
            const struct storage_network_device *d = &network_device_inventory[i];
            size_t j, trusted_index;
            int has_findings = 0, trusted = 0;
            char expected_mac[18];
            if (strcmp(d->ipv4, canonical) != 0) continue;
            for (j = 0; j < network_finding_count; j++) {
                if (strcmp(network_findings[j].ipv4, canonical) == 0 &&
                    strcmp(network_findings[j].interface_name, d->interface_name) == 0 &&
                    strcmp(network_findings[j].mac, d->mac) == 0) {
                    has_findings = 1;
                    break;
                }
            }
            if (has_findings) continue;
            for (trusted_index = 0;
                 trusted_index < cfg.arp_trusted_mapping_count;
                 trusted_index++) {
                (void)snprintf(expected_mac, sizeof(expected_mac),
                    "%02x:%02x:%02x:%02x:%02x:%02x",
                    cfg.arp_trusted_mapping_mac[trusted_index][0],
                    cfg.arp_trusted_mapping_mac[trusted_index][1],
                    cfg.arp_trusted_mapping_mac[trusted_index][2],
                    cfg.arp_trusted_mapping_mac[trusted_index][3],
                    cfg.arp_trusted_mapping_mac[trusted_index][4],
                    cfg.arp_trusted_mapping_mac[trusted_index][5]);
                if (memcmp(cfg.arp_trusted_mapping_ipv4[trusted_index],
                           address, sizeof(address)) == 0 &&
                    strcmp(d->mac, expected_mac) == 0) {
                    trusted = 1;
                    break;
                }
            }
            n = snprintf(response + used, response_size - used,
                "device interface=%s ipv4=%s mac=%s label=%s classification=%s risk_score=0 risk_score_raw=0 risk_decay_half_life_seconds=%u risk_level=no_recorded_findings findings=0 ipv4_findings=0 ipv6_findings=0 risk_first_seen=0 risk_last_seen=0 risk_age_seconds=-1 risk_recency=unknown risk_scope=interface_mac trusted_mapping=%s\n",
                d->interface_name, d->ipv4, d->mac,
                device_label_lookup(d->interface_name, d->ipv4, d->mac),
                trusted ? "known_trusted" : "unknown",
                cfg.network_risk_decay_half_life_seconds,
                trusted ? "yes" : "no");
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
            matches++;
        }
        for (i = network_finding_count; i > 0 && emitted < 20; i--) {
            const struct storage_network_finding *e = &network_findings[i - 1];
            struct tm tmv;
            char stamp[32] = "unknown";
            if (strcmp(e->ipv4, canonical) != 0) continue;
            if (gmtime_r(&e->timestamp, &tmv))
                (void)strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &tmv);
            n = snprintf(response + used, response_size - used,
                         "finding time=%s interface=%s ipv4=%s mac=%s rule=%s severity=%s confidence=%s\n",
                         stamp, e->interface_name, e->ipv4, e->mac, e->rule,
                         e->severity, e->confidence);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
            emitted++;
        }
        for (i = 0; i < network_finding_count; i++)
            if (strcmp(network_findings[i].ipv4, canonical) == 0) events++;
        if (matches == 0 && events == 0) {
            (void)snprintf(response + used, response_size - used,
                           "No inventory identity or retained findings for %s\n", canonical);
        } else {
            n = snprintf(response + used, response_size - used,
                         "identities=%zu retained_findings=%zu shown=%zu max_identity_risk=%u history_capacity=%u history_evictions=%llu\n",
                         matches, events, emitted, max_score, NETWORK_FINDING_MAX,
                         (unsigned long long)network_finding_evictions);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
        }
        return 0;
    }

    if (count == 5 && strcmp(tokens[0], "IPV6_DEVICES_FILTER") == 0) {
        char *end = NULL;
        unsigned long offset;
        size_t indices[IPV6_DEVICE_INVENTORY_MAX];
        size_t matches = 0, emitted = 0, j, limit = 25;
        int recent_first;

        errno = 0;
        offset = strtoul(tokens[1], &end, 10);
        if (errno != 0 || !end || *end != '\0' || tokens[1][0] == '-' ||
            offset > IPV6_DEVICE_INVENTORY_MAX ||
            (strcmp(tokens[4], "recent") != 0 &&
             strcmp(tokens[4], "oldest") != 0)) {
            snprintf(response, response_size, "ERROR invalid IPv6 inventory filter\n");
            return -1;
        }
        recent_first = strcmp(tokens[4], "recent") == 0;
        for (i = 0; i < ipv6_device_inventory_count; i++) {
            const struct storage_ipv6_device *d = &ipv6_device_inventory[i];
            if (strcmp(tokens[2], "-") != 0 &&
                strcmp(d->interface_name, tokens[2]) != 0)
                continue;
            if (strcmp(tokens[3], "-") != 0 &&
                strcasecmp(d->mac, tokens[3]) != 0)
                continue;
            indices[matches++] = i;
        }
        for (i = 1; i < matches; i++) {
            size_t value = indices[i];
            j = i;
            while (j > 0) {
                time_t left = ipv6_device_inventory[indices[j - 1]].last_seen;
                time_t right = ipv6_device_inventory[value].last_seen;
                if ((recent_first && left >= right) ||
                    (!recent_first && left <= right))
                    break;
                indices[j] = indices[j - 1];
                j--;
            }
            indices[j] = value;
        }
        if (offset > matches) {
            snprintf(response, response_size,
                     "ERROR invalid filtered IPv6 offset (maximum %zu)\n", matches);
            return -1;
        }
        {
            int n = snprintf(response, response_size,
                "OK ipv6_inventory_count=%zu matched=%zu offset=%lu interface=%s mac=%s order=%s\n",
                ipv6_device_inventory_count, matches, offset,
                tokens[2], tokens[3], tokens[4]);
            if (n < 0 || (size_t)n >= response_size) return -1;
            used = (size_t)n;
        }
        for (j = (size_t)offset; j < matches && emitted < limit; j++, emitted++) {
            if (append_ipv6_device_row(response, response_size, &used,
                    &ipv6_device_inventory[indices[j]]) != 0) {
                snprintf(response, response_size,
                         "ERROR filtered IPv6 inventory page exceeds response capacity\n");
                return -1;
            }
        }
        if ((size_t)offset + emitted < matches) {
            int n = snprintf(response + used, response_size - used,
                "next_offset=%zu\n", (size_t)offset + emitted);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
        } else if (matches == 0) {
            snprintf(response + used, response_size - used,
                     "No matching IPv6 devices\n");
        }
        return 0;
    }
    if (count == 2 && strcmp(tokens[0], "IPV6_DEVICES_LIST") == 0) {
        char *end = NULL;
        unsigned long offset;
        size_t end_index;
        errno = 0;
        offset = strtoul(tokens[1], &end, 10);
        if (errno != 0 || !end || *end != '\0' || tokens[1][0] == '-' ||
            offset > ipv6_device_inventory_count) {
            snprintf(response, response_size,
                "ERROR invalid IPv6 inventory offset (maximum %zu)\n",
                ipv6_device_inventory_count);
            return -1;
        }
        end_index = (size_t)offset + 25;
        if (end_index > ipv6_device_inventory_count)
            end_index = ipv6_device_inventory_count;
        {
            int n = snprintf(response, response_size,
                "OK ipv6_inventory_count=%zu offset=%lu\n",
                ipv6_device_inventory_count, offset);
            if (n < 0 || (size_t)n >= response_size) return -1;
            used = (size_t)n;
        }
        for (i = (size_t)offset; i < end_index; i++)
            if (append_ipv6_device_row(response, response_size, &used,
                    &ipv6_device_inventory[i]) != 0) {
                snprintf(response, response_size,
                    "ERROR IPv6 inventory page exceeds response capacity\n");
                return -1;
            }
        if (end_index < ipv6_device_inventory_count) {
            int n = snprintf(response + used, response_size - used,
                "next_offset=%zu\n", end_index);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
        } else if (ipv6_device_inventory_count == 0)
            snprintf(response + used, response_size - used,
                "No IPv6 devices recorded yet\n");
        return 0;
    }
    if (count == 2 && strcmp(tokens[0], "IPV6_DEVICES_SHOW") == 0) {
        struct in6_addr address;
        char canonical[INET6_ADDRSTRLEN];
        size_t matches = 0;
        int n;
        if (inet_pton(AF_INET6, tokens[1], &address) != 1 ||
            !inet_ntop(AF_INET6, &address, canonical, sizeof(canonical)) ||
            strcmp(canonical, tokens[1]) != 0) {
            snprintf(response, response_size,
                "ERROR invalid canonical IPv6 address\n");
            return -1;
        }
        n = snprintf(response, response_size, "OK device_ipv6=%s\n", canonical);
        if (n < 0 || (size_t)n >= response_size) return -1;
        used = (size_t)n;
        for (i = 0; i < ipv6_device_inventory_count; i++) {
            if (strcmp(ipv6_device_inventory[i].ipv6, canonical) != 0)
                continue;
            if (append_ipv6_device_row(response, response_size, &used,
                    &ipv6_device_inventory[i]) != 0) {
                snprintf(response, response_size,
                    "ERROR IPv6 device history exceeds response capacity\n");
                return -1;
            }
            matches++;
        }
        if (matches == 0)
            snprintf(response + used, response_size - used,
                "No IPv6 inventory entry for %s\n", canonical);
        else {
            n = snprintf(response + used, response_size - used,
                "matching_entries=%zu\n", matches);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
        }
        return 0;
    }
    if (count == 2 && strcmp(tokens[0], "IPV6_DEVICES_RISK") == 0) {
        struct in6_addr address;
        char canonical[INET6_ADDRSTRLEN];
        size_t i, matches = 0, events = 0, emitted = 0;
        unsigned max_score = 0;
        time_t risk_query_now = time(NULL);
        int n;
        if (inet_pton(AF_INET6, tokens[1], &address) != 1 ||
            !inet_ntop(AF_INET6, &address, canonical, sizeof(canonical)) ||
            strcmp(canonical, tokens[1]) != 0) {
            snprintf(response, response_size, "ERROR invalid canonical IPv6 address\n");
            return -1;
        }
        n = snprintf(response, response_size, "OK risk_query_ipv6=%s\n", canonical);
        if (n < 0 || (size_t)n >= response_size) return -1;
        used = (size_t)n;
        for (i = 0; i < ipv6_network_finding_count; i++) {
            const struct storage_ipv6_network_finding *e = &ipv6_network_findings[i];
            size_t j, device_events = 0, ipv4_events = 0, ipv6_events = 0;
            time_t risk_first_seen = 0, risk_last_seen = 0;
            unsigned score, raw_score = 0;
            int first_identity = 1;
            if (strcmp(e->ipv6, canonical) != 0) continue;
            for (j = 0; j < i; j++)
                if (strcmp(ipv6_network_findings[j].ipv6, canonical) == 0 &&
                    strcmp(ipv6_network_findings[j].interface_name, e->interface_name) == 0 &&
                    strcmp(ipv6_network_findings[j].mac, e->mac) == 0) {
                    first_identity = 0;
                    break;
                }
            if (!first_identity) continue;
            score = network_device_unified_risk(e->interface_name, e->mac,
                canonical, 1, &device_events, &ipv4_events, &ipv6_events,
                &risk_first_seen, &risk_last_seen, risk_query_now,
                cfg.network_risk_decay_half_life_seconds, &raw_score);
            if (score > max_score) max_score = score;
            matches++;
            n = snprintf(response + used, response_size - used,
                "device interface=%s ipv6=%s mac=%s classification=%s risk_score=%u risk_score_raw=%u risk_decay_half_life_seconds=%u risk_level=%s findings=%zu ipv4_findings=%zu ipv6_findings=%zu risk_first_seen=%lld risk_last_seen=%lld risk_age_seconds=%lld risk_recency=%s risk_scope=interface_mac\n",
                e->interface_name, canonical, e->mac,
                score >= 60 ? "dangerous" : score >= 25 ? "suspicious" : "unknown",
                score, raw_score, cfg.network_risk_decay_half_life_seconds,
                score >= 60 ? "high" : score >= 25 ? "elevated" :
                score > 0 ? "observed" : "no_recorded_findings",
                device_events, ipv4_events, ipv6_events,
                (long long)risk_first_seen, (long long)risk_last_seen,
                risk_last_seen > 0 && risk_query_now >= risk_last_seen ?
                (long long)(risk_query_now - risk_last_seen) : -1LL,
                risk_last_seen <= 0 || risk_query_now < risk_last_seen ?
                "unknown" : risk_query_now - risk_last_seen <= 3600 ?
                "fresh" : risk_query_now - risk_last_seen <= 86400 ?
                "recent" : "stale");
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
        }
        for (i = ipv6_network_finding_count; i > 0 && emitted < 20; i--) {
            const struct storage_ipv6_network_finding *e = &ipv6_network_findings[i - 1];
            struct tm tmv;
            char stamp[32] = "unknown";
            if (strcmp(e->ipv6, canonical) != 0) continue;
            if (gmtime_r(&e->timestamp, &tmv))
                (void)strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &tmv);
            n = snprintf(response + used, response_size - used,
                "finding time=%s interface=%s ipv6=%s mac=%s rule=%s severity=%s confidence=%s\n",
                stamp, e->interface_name, e->ipv6, e->mac, e->rule,
                e->severity, e->confidence);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
            emitted++;
        }
        for (i = 0; i < ipv6_network_finding_count; i++)
            if (strcmp(ipv6_network_findings[i].ipv6, canonical) == 0) events++;
        if (matches == 0)
            (void)snprintf(response + used, response_size - used,
                "No retained IPv6 identity or findings for %s\n", canonical);
        else {
            n = snprintf(response + used, response_size - used,
                "identities=%zu retained_findings=%zu shown=%zu max_identity_risk=%u history_capacity=%u history_evictions=%llu\n",
                matches, events, emitted, max_score, IPV6_NETWORK_FINDING_MAX,
                (unsigned long long)ipv6_network_finding_evictions);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
        }
        return 0;
    }
    if (count == 1 && strcmp(tokens[0], "ARP_DEVICE_LABEL_LIST") == 0) {
        int header_n = snprintf(response, response_size,
                                "OK device_labels=%zu\n", device_label_count);
        if (header_n < 0 || (size_t)header_n >= response_size) return -1;
        used = (size_t)header_n;
        for (i = 0; i < device_label_count; i++) {
            int n = snprintf(response + used, response_size - used,
                "label interface=%s ipv4=%s mac=%s name=%s\n",
                device_labels[i].interface_name, device_labels[i].ipv4,
                device_labels[i].mac, device_labels[i].label);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
        }
        if (device_label_count == 0)
            snprintf(response, response_size, "OK no_device_labels\n");
        else
            snprintf(response + used, response_size - used,
                     "labels=%zu\n", device_label_count);
        return 0;
    }
    if (count == 5 && strcmp(tokens[0], "ARP_DEVICE_LABEL_SET") == 0) {
        unsigned char ip_bytes[4];
        size_t j, previous_count;
        int found = -1, rc;
        struct storage_device_label previous[DEVICE_LABEL_MAX], entry;
        if (!device_label_valid_token(tokens[1], 15) ||
            inet_pton(AF_INET, tokens[2], ip_bytes) != 1 ||
            !device_label_valid_token(tokens[4], 32) ||
            strlen(tokens[3]) != 17) {
            snprintf(response, response_size, "ERROR invalid interface, IPv4, MAC, or label\n");
            return -1;
        }
        previous_count = device_label_count;
        memcpy(previous, device_labels, device_label_count * sizeof(device_labels[0]));
        memset(&entry, 0, sizeof(entry));
        snprintf(entry.interface_name, sizeof(entry.interface_name), "%s", tokens[1]);
        if (!inet_ntop(AF_INET, ip_bytes, entry.ipv4, sizeof(entry.ipv4)) ||
            strcmp(entry.ipv4, tokens[2]) != 0) {
            snprintf(response, response_size, "ERROR IPv4 must be canonical\n");
            return -1;
        }
        for (j = 0; j < 17; j++)
            entry.mac[j] = (char)tolower((unsigned char)tokens[3][j]);
        entry.mac[17] = '\0';
        snprintf(entry.label, sizeof(entry.label), "%s", tokens[4]);
        for (j = 0; j < device_label_count; j++)
            if (strcmp(device_labels[j].interface_name, entry.interface_name) == 0 &&
                strcmp(device_labels[j].ipv4, entry.ipv4) == 0 &&
                strcmp(device_labels[j].mac, entry.mac) == 0) { found = (int)j; break; }
        if (found >= 0) device_labels[found] = entry;
        else {
            if (device_label_count >= DEVICE_LABEL_MAX) {
                snprintf(response, response_size, "ERROR device label capacity reached\n");
                return -1;
            }
            device_labels[device_label_count++] = entry;
        }
        rc = device_label_save();
        if (rc == -1) {
            memcpy(device_labels, previous, previous_count * sizeof(device_labels[0]));
            device_label_count = previous_count;
            snprintf(response, response_size, "ERROR could not persist device label\n");
            return -1;
        }
        snprintf(response, response_size, rc == -2 ?
            "ERROR label saved but directory durability is uncertain\n" :
            "OK device label saved\n");
        return rc == -2 ? -1 : 0;
    }
    if (count == 4 && strcmp(tokens[0], "ARP_DEVICE_LABEL_REMOVE") == 0) {
        unsigned char ip_bytes[4];
        char canonical[16], mac[18];
        size_t j, previous_count;
        int found = -1, rc;
        struct storage_device_label previous[DEVICE_LABEL_MAX];
        if (!device_label_valid_token(tokens[1], 15) ||
            inet_pton(AF_INET, tokens[2], ip_bytes) != 1 ||
            !inet_ntop(AF_INET, ip_bytes, canonical, sizeof(canonical)) ||
            strcmp(canonical, tokens[2]) != 0 || strlen(tokens[3]) != 17) {
            snprintf(response, response_size, "ERROR invalid interface, IPv4, or MAC\n");
            return -1;
        }
        for (j = 0; j < 17; j++) mac[j] = (char)tolower((unsigned char)tokens[3][j]);
        mac[17] = '\0';
        for (j = 0; j < device_label_count; j++)
            if (strcmp(device_labels[j].interface_name, tokens[1]) == 0 &&
                strcmp(device_labels[j].ipv4, canonical) == 0 &&
                strcmp(device_labels[j].mac, mac) == 0) { found = (int)j; break; }
        if (found < 0) {
            snprintf(response, response_size, "ERROR device label not found\n");
            return -1;
        }
        previous_count = device_label_count;
        memcpy(previous, device_labels, device_label_count * sizeof(device_labels[0]));
        memmove(&device_labels[found], &device_labels[found + 1],
            (device_label_count - (size_t)found - 1) * sizeof(device_labels[0]));
        device_label_count--;
        rc = device_label_save();
        if (rc != 0) {
            if (rc == -1) {
                memcpy(device_labels, previous, previous_count * sizeof(device_labels[0]));
                device_label_count = previous_count;
            }
            snprintf(response, response_size, rc == -2 ?
                "ERROR label removed but directory durability is uncertain\n" :
                "ERROR could not persist label removal\n");
            return -1;
        }
        snprintf(response, response_size, "OK device label removed\n");
        return 0;
    }
    if (count == 1 && strcmp(tokens[0], "IPV6_TRUSTED_LIST") == 0) {
        size_t k;
        int n = snprintf(response, response_size,
            "OK trusted_routers=%u runtime_routers=%zu\n",
            cfg.ipv6_trusted_router_count, ipv6_trusted_dynamic_count);
        if (n < 0 || (size_t)n >= response_size) return -1;
        used = (size_t)n;
        for (k = 0; k < cfg.ipv6_trusted_router_count; k++) {
            char address[INET6_ADDRSTRLEN], mac[18];
            const char *source = "config";
            size_t d;
            if (!inet_ntop(AF_INET6, cfg.ipv6_trusted_router_address[k],
                           address, sizeof(address))) continue;
            (void)snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                cfg.ipv6_trusted_router_mac[k][0], cfg.ipv6_trusted_router_mac[k][1],
                cfg.ipv6_trusted_router_mac[k][2], cfg.ipv6_trusted_router_mac[k][3],
                cfg.ipv6_trusted_router_mac[k][4], cfg.ipv6_trusted_router_mac[k][5]);
            for (d = 0; d < ipv6_trusted_dynamic_count; d++)
                if (strcmp(ipv6_trusted_dynamic[d].address, address) == 0 &&
                    strcmp(ipv6_trusted_dynamic[d].mac, mac) == 0) {
                    source = "runtime"; break;
                }
            n = snprintf(response + used, response_size - used,
                         "router ipv6=%s mac=%s source=%s\n", address, mac, source);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
        }
        return 0;
    }
    if (count == 3 && strcmp(tokens[0], "IPV6_TRUSTED_ADD") == 0)
        return ipv6_trusted_add(tokens[1], tokens[2], response, response_size);
    if (count == 2 && strcmp(tokens[0], "IPV6_TRUSTED_REMOVE") == 0)
        return ipv6_trusted_remove(tokens[1], response, response_size);
    if (count == 1 && strcmp(tokens[0], "ARP_TRUSTED_LIST") == 0) {
        size_t mapping_index;
        int n = snprintf(response, response_size,
                         "OK trusted_mappings=%u runtime_mappings=%zu\n",
                         cfg.arp_trusted_mapping_count, arp_trusted_dynamic_count);
        if (n < 0 || (size_t)n >= response_size) return -1;
        used = (size_t)n;
        for (mapping_index = 0;
             mapping_index < cfg.arp_trusted_mapping_count;
             mapping_index++) {
            char ip[16], mac[18];
            const char *source = "config";
            size_t dynamic_index;            if (!inet_ntop(AF_INET,
                    cfg.arp_trusted_mapping_ipv4[mapping_index], ip, sizeof(ip)))
                continue;
            (void)snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                cfg.arp_trusted_mapping_mac[mapping_index][0],
                cfg.arp_trusted_mapping_mac[mapping_index][1],
                cfg.arp_trusted_mapping_mac[mapping_index][2],
                cfg.arp_trusted_mapping_mac[mapping_index][3],
                cfg.arp_trusted_mapping_mac[mapping_index][4],
                cfg.arp_trusted_mapping_mac[mapping_index][5]);
            for (dynamic_index = 0;
                 dynamic_index < arp_trusted_dynamic_count;
                 dynamic_index++)
                if (strcmp(arp_trusted_dynamic[dynamic_index].ipv4, ip) == 0 &&
                    strcmp(arp_trusted_dynamic[dynamic_index].mac, mac) == 0) {
                    source = "runtime";
                    break;
                }
            n = snprintf(response + used, response_size - used,
                         "mapping ipv4=%s mac=%s source=%s\n", ip, mac, source);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
        }
        return 0;
    }
    if (count == 3 && strcmp(tokens[0], "ARP_TRUSTED_ADD") == 0)
        return arp_trusted_mapping_add(tokens[1], tokens[2],
                                       response, response_size);
    if (count == 2 && strcmp(tokens[0], "ARP_TRUSTED_REMOVE") == 0)
        return arp_trusted_mapping_remove(tokens[1], response, response_size);
    if (count == 3 && strcmp(tokens[0], "ARP_GATEWAY_CONFIRM") == 0) {
        int rc;
        if (!cfg.arp_gateway_monitor_enabled) {
            snprintf(response, response_size,
                     "ERROR ARP gateway monitoring is disabled\n");
            return -1;
        }
        rc = arp_gateway_confirm_baseline(tokens[1], tokens[2]);
        snprintf(response, response_size, rc == 0 ?
            "OK gateway baseline confirmed\n" :
            rc == -2 ?
            "ERROR baseline confirmed in memory but storage durability is uncertain\n" :
            "ERROR supplied gateway IPv4/MAC does not match the current route, neighbor cache, and stored baseline\n");
        return rc;
    }
    if (count == 3 && strcmp(tokens[0], "ARP_GATEWAY_RESET") == 0) {
        int rc;
        if (!cfg.arp_gateway_monitor_enabled) {
            snprintf(response, response_size,
                     "ERROR ARP gateway monitoring is disabled\n");
            return -1;
        }
        rc = arp_gateway_reset_baseline(tokens[1], tokens[2]);
        snprintf(response, response_size, rc == 0 ?
            "OK gateway baseline reset to current identity as unconfirmed\n" :
            rc == -2 ?
            "ERROR baseline reset in memory but storage durability is uncertain\n" :
            "ERROR supplied gateway IPv4/MAC does not match the current route and neighbor cache; baseline unchanged\n");
        return rc;
    }
    if (count == 1 && strcmp(tokens[0], "LIST") == 0) {
        if (append_text(response, response_size, &used, "OK\n", "", "") != 0)
            return -1;
        for (i = 0; i < manager->permanent_count; i++) {
            size_t j;
            const char *overlap_expiry = NULL;
            char expiry[32];
            for (j = 0; j < manager->temporary_count; j++)
                if (strcmp(manager->permanent[i],
                           manager->temporary[j].ip) == 0) {
                    struct tm tmv;
                    if (!gmtime_r(&manager->temporary[j].expires_at, &tmv) ||
                        strftime(expiry, sizeof(expiry), "%Y-%m-%dT%H:%M:%SZ", &tmv) == 0)
                        snprintf(expiry, sizeof(expiry), "unknown");
                    overlap_expiry = expiry;
                    break;
                }
            if (append_text(response, response_size, &used,
                            overlap_expiry ?
                            "permanent %s overlap=temporary expires=%s\n" :
                            "permanent %s\n",
                            manager->permanent[i],
                            overlap_expiry ? overlap_expiry : "") != 0) {
                snprintf(response, response_size,
                         "ERROR IP list exceeds response capacity\n");
                return -1;
            }
        }
        for (i = 0; i < manager->temporary_count; i++) {
            struct tm tmv;
            char expiry[32];
            size_t j;
            for (j = 0; j < manager->permanent_count; j++)
                if (strcmp(manager->permanent[j],
                           manager->temporary[i].ip) == 0)
                    break;
            if (j != manager->permanent_count)
                continue;
            if (!gmtime_r(&manager->temporary[i].expires_at, &tmv) ||
                strftime(expiry, sizeof(expiry), "%Y-%m-%dT%H:%M:%SZ", &tmv) == 0)
                snprintf(expiry, sizeof(expiry), "unknown");
            if (append_text(response, response_size, &used,
                            "temporary %s expires=%s\n",
                            manager->temporary[i].ip, expiry) != 0) {
                snprintf(response, response_size,
                         "ERROR IP list exceeds response capacity\n");
                return -1;
            }
        }
        return 0;
    }
    /*
     * Monitor-only mode must not expose address-management mutations through
     * the control socket. This also keeps persistent policy state read-only
     * while PF integration is disabled.
     */
    if (!manager->pf_enabled && count > 0 &&
        (strcmp(tokens[0], "ADD_PERM") == 0 ||
         strcmp(tokens[0], "DEL_PERM") == 0 ||
         strcmp(tokens[0], "ADD_TEMP") == 0 ||
         strcmp(tokens[0], "DEL_TEMP") == 0)) {
        snprintf(response, response_size,
                 "ERROR address management is disabled while PF is disabled\n");
        return -1;
    }

    if (count == 3 && strcmp(tokens[0], "ADD_PERM") == 0 &&
        pf_valid_address(tokens[1]) && strcmp(tokens[2], "permanent") == 0) {
        int rc = address_manager_add_permanent(manager, tokens[1]);
        snprintf(response, response_size, rc == 0 ? "OK permanent address added\n" :
                 rc == -3 ? "ERROR state changed; storage durability uncertain\n" :
                 rc == -2 ? "ERROR PF rollback failed; inspect PF and storage\n" :
                            "ERROR could not add permanent address\n");
        return rc;
    }
    if (count == 3 && strcmp(tokens[0], "DEL_PERM") == 0 &&
        pf_valid_address(tokens[1]) && strcmp(tokens[2], "permanent") == 0) {
        int rc = address_manager_delete_permanent(manager, tokens[1]);
        snprintf(response, response_size, rc == 0 ? "OK permanent address removed\n" :
                 rc == -3 ? "ERROR state changed; storage durability uncertain\n" :
                 rc == -2 ? "ERROR PF rollback failed; inspect PF and storage\n" :
                            "ERROR could not remove permanent address\n");
        return rc;
    }
    if (count == 4 && strcmp(tokens[0], "ADD_TEMP") == 0 &&
        pf_valid_address(tokens[1]) && strcmp(tokens[2], "temporary") == 0) {
        char *end;
        unsigned long seconds;
        time_t now = time(NULL), expiry;
        errno = 0;
        seconds = strtoul(tokens[3], &end, 10);
        if (errno || !*tokens[3] || *end || seconds < 1 ||
            seconds > 31536000UL) {
            snprintf(response, response_size, "ERROR duration must be 1..31536000 seconds\n");
            return -1;
        }
        expiry = now + (time_t)seconds;
        if (expiry < now) {
            snprintf(response, response_size, "ERROR invalid expiration time\n");
            return -1;
        }
        {
            int rc = address_manager_add_temporary(manager, tokens[1], expiry);
            snprintf(response, response_size, rc == 0 ? "OK temporary address added\n" :
                     rc == -3 ? "ERROR state changed; storage durability uncertain\n" :
                 rc == -2 ? "ERROR PF rollback failed; inspect PF and storage\n" :
                                "ERROR could not add temporary address\n");
            return rc;
        }
    }
    if (count == 3 && strcmp(tokens[0], "DEL_TEMP") == 0 &&
        pf_valid_address(tokens[1]) && strcmp(tokens[2], "temporary") == 0) {
        int rc = address_manager_delete_temporary(manager, tokens[1]);
        snprintf(response, response_size, rc == 0 ? "OK temporary address removed\n" :
                 rc == -3 ? "ERROR state changed; storage durability uncertain\n" :
                 rc == -2 ? "ERROR PF rollback failed; inspect PF and storage\n" :
                            "ERROR could not remove temporary address\n");
        return rc;
    }
    snprintf(response, response_size, "ERROR invalid command or arguments\n");
    return -1;
}

static int
read_dashboard_vulnerability_file(const char *path, size_t limit,
    char **data_out, size_t *length_out)
{
    struct stat st;
    char *data = NULL;
    size_t used = 0;
    int fd = -1, rc = -1;

    if (!path || !data_out || !length_out)
        return -1;
    *data_out = NULL;
    *length_out = 0;
    fd = path_open_file(path, O_RDONLY, 0);
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != 0 || st.st_nlink != 1 ||
        (st.st_mode & 0077) != 0 || st.st_size <= 0 || (uintmax_t)st.st_size > limit)
        goto out;
    data = malloc((size_t)st.st_size + 1U);
    if (!data)
        goto out;
    while (used < (size_t)st.st_size) {
        ssize_t n = read(fd, data + used, (size_t)st.st_size - used);
        if (n > 0)
            used += (size_t)n;
        else if (n < 0 && errno == EINTR)
            continue;
        else
            goto out;
    }
    data[used] = '\0';
    *data_out = data;
    *length_out = used;
    data = NULL;
    rc = 0;
out:
    free(data);
    if (fd >= 0)
        close(fd);
    return rc;
}

static int
handle_readonly_vulnerability_page(const char *request, char *response,
    size_t response_size)
{
    char type[16], offset_text[24], limit_text[16], extra;
    char report_path[PATH_MAX], inventory_path[PATH_MAX];
    char *report = NULL, *inventory = NULL, *end = NULL;
    size_t report_len = 0, inventory_len = 0, response_used = 0;
    unsigned long offset, page_limit = 10UL;
    int parsed, rc = -1;

    parsed = sscanf(request, "VULN_PAGE %15s %23s %15s%c",
        type, offset_text, limit_text, &extra);
    errno = 0;
    offset = (parsed == 2 || parsed == 3) ?
        strtoul(offset_text, &end, 10) : 0;
    if (errno != 0)
        parsed = -1;
    if (parsed == 3) {
        char *limit_end = NULL;
        errno = 0;
        page_limit = strtoul(limit_text, &limit_end, 10);
        if (errno != 0 || !limit_end || limit_end == limit_text ||
            *limit_end != '\0' || page_limit == 0 || page_limit > 50UL)
            parsed = -1;
    }
    if ((parsed != 2 && parsed != 3) || !end || end == offset_text || *end != '\0' ||
        offset_text[0] == '-' || errno != 0 || offset > 32768UL ||
        (strcmp(type, "summary") == 0 && offset != 0) ||
        (strcmp(type, "summary") != 0 &&
         strcmp(type, "inventory") != 0 &&
         strcmp(type, "packages") != 0 &&
         strcmp(type, "findings") != 0)) {
        (void)snprintf(response, response_size,
            "ERROR invalid vulnerability page request\n");
        return -1;
    }
    if (snprintf(report_path, sizeof(report_path),
            "%s/vulnerability-report.db", cfg.storage_dir) >=
            (int)sizeof(report_path) ||
        snprintf(inventory_path, sizeof(inventory_path),
            "%s/package-inventory.db", cfg.storage_dir) >=
            (int)sizeof(inventory_path))
        return -1;

    if (strcmp(type, "inventory") == 0) {
        char *newline, *save = NULL, *field;
        unsigned long long declared = 0;
        size_t count = 0, index = 0;
        char *line;

        if (read_dashboard_vulnerability_file(inventory_path,
                8U * 1024U * 1024U, &inventory, &inventory_len) != 0) {
            (void)snprintf(response, response_size,
                "OK schema=1 vuln_state=missing vuln_type=inventory vuln_total=0 vuln_offset=%lu vuln_count=0\n",
                offset);
            return 0;
        }
        newline = memchr(inventory, '\n', inventory_len);
        if (!newline) goto inventory_invalid;
        *newline = '\0';
        field = strtok_r(inventory, "|", &save);
        if (!field || strcmp(field, "AIRBOTZ_PACKAGE_INVENTORY") != 0 ||
            !(field = strtok_r(NULL, "|", &save)) || strcmp(field, "1") != 0 ||
            !(field = strtok_r(NULL, "|", &save)) || !*field ||
            !(field = strtok_r(NULL, "|", &save)))
            goto inventory_invalid;
        errno = 0;
        declared = strtoull(field, &end, 10);
        if (errno != 0 || !end || end == field || *end != '\0' ||
            declared == 0 || declared > 32768ULL ||
            !(field = strtok_r(NULL, "|", &save)) ||
            strcmp(field, "complete") != 0 ||
            strtok_r(NULL, "|", &save) != NULL)
            goto inventory_invalid;
        line = newline + 1;
        while (*line) {
            char *next = strchr(line, '\n');
            size_t length = next ? (size_t)(next - line) : strlen(line);
            if (length == 0 || length >= 512U)
                goto inventory_invalid;
            count++;
            if (!next) break;
            line = next + 1;
        }
        if (count != (size_t)declared || offset > count)
            goto inventory_invalid;
        line = newline + 1;
        while (*line && index < (size_t)offset) {
            char *next = strchr(line, '\n');
            if (!next) break;
            line = next + 1;
            index++;
        }
        {
            size_t batch_count = count - (size_t)offset;
            size_t emitted;
            int n;
            if (batch_count > page_limit) batch_count = page_limit;
            n = snprintf(response, response_size,
                "OK schema=1 vuln_state=available vuln_type=inventory vuln_total=%zu vuln_offset=%lu vuln_count=%zu\n",
                count, offset, batch_count);
            if (n < 0 || (size_t)n >= response_size) goto out;
            response_used = (size_t)n;
            for (emitted = 0; emitted < batch_count; emitted++) {
                char *next = strchr(line, '\n');
                size_t length = next ? (size_t)(next - line) : strlen(line);
                n = snprintf(response + response_used,
                    response_size - response_used, "%.*s\n",
                    (int)length, line);
                if (n < 0 || (size_t)n >= response_size - response_used)
                    goto out;
                response_used += (size_t)n;
                if (next) line = next + 1;
            }
        }
        rc = 0;
        goto out;
inventory_invalid:
        (void)snprintf(response, response_size,
            "ERROR local package inventory is invalid or incomplete\n");
        goto out;
    }

    if (read_dashboard_vulnerability_file(report_path,
            4U * 1024U * 1024U, &report, &report_len) != 0) {
        (void)snprintf(response, response_size,
            "OK schema=1 vuln_state=missing vuln_type=%s vuln_total=0 vuln_offset=%lu vuln_count=0\n",
            type, offset);
        rc = 0;
        goto out;
    }
    if (strncmp(report, "vulnerability_correlation=local ", 32) != 0)
        goto out;
    if (strcmp(type, "summary") == 0) {
        char *newline = memchr(report, '\n', report_len);
        size_t length = newline ? (size_t)(newline - report) : report_len;
        int n = snprintf(response, response_size,
            "OK schema=1 vuln_state=available %.*s\n", (int)length, report);
        if (n < 0 || (size_t)n >= response_size)
            goto out;
        rc = 0;
        goto out;
    } else {
        const char *prefix = strcmp(type, "packages") == 0 ?
            "PACKAGE_SUMMARY " : "AFFECTED ";
        size_t prefix_len = strlen(prefix), count = 0, index = 0;
        char *line = report;
        while (line && *line) {
            char *next = strchr(line, '\n');
            size_t length = next ? (size_t)(next - line) : strlen(line);
            if (length >= prefix_len &&
                strncmp(line, prefix, prefix_len) == 0)
                count++;
            if (!next) break;
            line = next + 1;
        }
        if (offset > count)
            goto out;
        {
            size_t batch_count = count - (size_t)offset, emitted = 0;
            int n;
            if (batch_count > page_limit) batch_count = page_limit;
            n = snprintf(response, response_size,
                "OK schema=1 vuln_state=available vuln_type=%s vuln_total=%zu vuln_offset=%lu vuln_count=%zu\n",
                type, count, offset, batch_count);
            if (n < 0 || (size_t)n >= response_size)
                goto out;
            response_used = (size_t)n;
            line = report;
            while (line && *line && emitted < batch_count) {
                char *next = strchr(line, '\n');
                size_t length = next ? (size_t)(next - line) : strlen(line);
                if (length >= prefix_len &&
                    strncmp(line, prefix, prefix_len) == 0) {
                    if (index++ >= (size_t)offset) {
                        n = snprintf(response + response_used,
                            response_size - response_used, "%.*s\n",
                            (int)length, line);
                        if (n < 0 || (size_t)n >= response_size - response_used)
                            goto out;
                        response_used += (size_t)n;
                        emitted++;
                    }
                }
                if (!next) break;
                line = next + 1;
            }
            if (emitted != batch_count)
                goto out;
        }
        rc = 0;
    }
out:
    free(report);
    free(inventory);
    return rc;
}

/*
 * Audit report text fields may contain spaces. Keep the read-only IPC record
 * unambiguous by extracting fields using the report's fixed key order and
 * base64-encoding free-form text before placing it in the space-delimited
 * dashboard protocol.
 */
static int
audit_page_field_span(const char *record, const char *key,
                      const char *next_key, const char **value,
                      size_t *value_length)
{
    const char *start, *end;

    if (!record || !key || !value || !value_length)
        return -1;
    start = strstr(record, key);
    if (!start)
        return -1;
    start += strlen(key);
    end = next_key ? strstr(start, next_key) : NULL;
    if (!end)
        end = strpbrk(start, next_key ? " \r\n" : "\r\n");
    if (!end)
        end = start + strlen(start);
    while (end > start && end[-1] == ' ')
        end--;
    *value = start;
    *value_length = (size_t)(end - start);
    return 0;
}

static int
audit_page_append_span(char *response, size_t response_size, size_t *used,
                       const char *key, const char *value, size_t value_length)
{
    int n;

    if (!response || !used || !key || !value ||
        value_length > (size_t)INT_MAX)
        return -1;
    n = snprintf(response + *used, response_size - *used, " %s=%.*s",
                 key, (int)value_length, value);
    if (n < 0 || (size_t)n >= response_size - *used)
        return -1;
    *used += (size_t)n;
    return 0;
}

static int
audit_page_append_b64(char *response, size_t response_size, size_t *used,
                      const char *key, const char *value, size_t value_length)
{
    size_t encoded_length;
    int n, encoded;

    if (!response || !used || !key || (!value && value_length != 0) ||
        value_length > (size_t)INT_MAX)
        return -1;
    if (value_length > (SIZE_MAX - 2U) / 4U * 3U)
        return -1;
    encoded_length = 4U * ((value_length + 2U) / 3U);
    n = snprintf(response + *used, response_size - *used, " %s=", key);
    if (n < 0 || (size_t)n >= response_size - *used)
        return -1;
    *used += (size_t)n;
    if (encoded_length >= response_size - *used)
        return -1;
    encoded = EVP_EncodeBlock((unsigned char *)(response + *used),
        (const unsigned char *)(value ? value : ""),
        (int)value_length);
    if (encoded < 0 || (size_t)encoded != encoded_length)
        return -1;
    *used += encoded_length;
    response[*used] = '\0';
    return 0;
}

/*
 * Load the most recently completed CLI audit. The report file is written by
 * the root CLI with restrictive permissions and an atomic rename; the GUI
 * reaches it only through this bounded read-only IPC path.
 */
static int
audit_load_persisted_report(void)
{
    struct stat directory_st, file_st;
    char *data = NULL, *separator;
    size_t used = 0;
    int storage_fd = -1, reports_fd = -1, fd = -1, rc = -1;

    storage_fd = path_open_file(cfg.storage_dir,
        O_RDONLY | O_DIRECTORY, 0);
    if (storage_fd < 0 || fstat(storage_fd, &directory_st) != 0 ||
        !S_ISDIR(directory_st.st_mode) || directory_st.st_uid != 0 ||
        (directory_st.st_mode & 0077) != 0)
        goto out;
    reports_fd = openat(storage_fd, "audit-reports",
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (reports_fd < 0 || fstat(reports_fd, &directory_st) != 0 ||
        !S_ISDIR(directory_st.st_mode) || directory_st.st_uid != 0 ||
        (directory_st.st_mode & 0077) != 0)
        goto out;
    fd = openat(reports_fd, "audit-latest.log",
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 || fstat(fd, &file_st) != 0 ||
        !S_ISREG(file_st.st_mode) || file_st.st_uid != 0 ||
        (file_st.st_mode & 0077) != 0 || file_st.st_size <= 0 ||
        (uintmax_t)file_st.st_size > (uintmax_t)IPC_RESPONSE_SIZE + 512U)
        goto out;
    data = malloc((size_t)file_st.st_size + 1U);
    if (!data)
        goto out;
    while (used < (size_t)file_st.st_size) {
        ssize_t n = read(fd, data + used,
            (size_t)file_st.st_size - used);
        if (n > 0)
            used += (size_t)n;
        else if (n < 0 && errno == EINTR)
            continue;
        else
            goto out;
    }
    data[used] = '\0';
    if (strncmp(data, "airbotz_audit_report=1\n", 23) != 0)
        goto out;
    separator = strstr(data, "\n\n");
    if (!separator)
        goto out;
    separator += 2;
    used -= (size_t)(separator - data);
    if (used == 0 || used >= sizeof(audit_worker_report) ||
        strncmp(separator, "OK", 2) != 0)
        goto out;
    memcpy(audit_worker_report, separator, used);
    audit_worker_report[used] = '\0';
    audit_worker_used = used;
    audit_worker_done = 1;
    rc = 0;
out:
    free(data);
    if (fd >= 0)
        close(fd);
    if (reports_fd >= 0)
        close(reports_fd);
    if (storage_fd >= 0)
        close(storage_fd);
    return rc;
}

/*
 * The dashboard has a deliberately separate command surface. It can request
 * bounded status, LAN, audit and vulnerability pages, but never administrative
 * mutations or commands that trigger scans, package operations or downloads.
 */
/*
 * Read-only inventory of FreeBSD rc.d services. Only scripts without custom
 * status hooks are queried; no service is started, stopped or modified.
 */
static int
readonly_services_page(char *response, size_t response_size)
{
    static const char script_prefix[] =
        "LC_ALL=C; export LC_ALL\n"
        "all=$(/usr/sbin/service -l 2>/dev/null) || exit 10\n"
        "enabled_paths=$(/usr/sbin/service -e 2>/dev/null) || exit 11\n"
        "rc_config=$(/usr/sbin/sysrc -a 2>/dev/null) || exit 12\n"
        "enabled_config_names=$(printf '%s\\n' \"$rc_config\" | /usr/bin/awk -F': ' '$1 ~ /_enable$/ && toupper($2) == \"YES\" { sub(/_enable$/, \"\", $1); print $1 }')\n"
        "enabled_names=$(printf '%s\\n%s\\n' \"$enabled_paths\" \"$enabled_config_names\" | /usr/bin/sed 's#.*/##' | /usr/bin/sort -u | /usr/bin/tr '\\n' ' ')\n"
        "disabled_names=$(printf '%s\\n' \"$rc_config\" | /usr/bin/awk -F': ' '$1 ~ /_enable$/ && toupper($2) == \"NO\" { sub(/_enable$/, \"\", $1); print $1 }')\n"
        "total=0; running=0; stopped=0; unknown=0; enabled=0; disabled=0; manual=0\n"
        "ps_snapshot=$(/bin/ps -axo pid,rss 2>/dev/null)\n"
        "top_snapshot=$(/usr/bin/top -b -d 2 all 2>/dev/null)\n"
        "for s in $all; do\n"
        "  case \"$s\" in ''|*[!A-Za-z0-9_.-]*) continue ;; esac\n"
        "  total=$((total + 1))\n"
        "  if [ \"$total\" -gt 512 ]; then total=512; break; fi\n"
        "  case \" $enabled_names \" in *\" $s \"*) startup=enabled ;; *)\n"
        "    case \" $disabled_names \" in *\" $s \"*) startup=disabled ;; *) startup=manual ;; esac\n"
        "  esac\n"
        "  case \"$startup\" in enabled) enabled=$((enabled + 1)) ;; disabled) disabled=$((disabled + 1)) ;; *) manual=$((manual + 1)) ;; esac\n"
        "  if [ -f \"/etc/rc.d/$s\" ]; then origin=system; rc_script=\"/etc/rc.d/$s\"\n"
        "  elif [ -f \"/usr/local/etc/rc.d/$s\" ]; then origin=third_party; rc_script=\"/usr/local/etc/rc.d/$s\"\n"
        "  else origin=unknown; rc_script=; fi\n"
        "  status_output=; status_note=Script rc.d no localizado\n"
        "  if [ -n \"$rc_script\" ] && [ -r \"$rc_script\" ]; then\n"
        "    if /usr/bin/grep -Eq '(^|[^[:alnum:]_])(status_cmd|status_precmd|status_postcmd)([^[:alnum:]_]|$)' \"$rc_script\"; then\n"
        "      state=unknown; status_note=No consultado: accion status personalizada\n"
        "    else\n"
        "      status_output=$(/usr/sbin/service \"$s\" status 2>&1); status_rc=$?\n"
        "      if [ \"$status_rc\" -eq 0 ]; then state=running; status_note=Estado comprobado\n"
        "      elif printf '%s\\n' \"$status_output\" | /usr/bin/grep -Eiq 'not running|is not running|does not appear to be running'; then state=stopped; status_note=Estado comprobado\n"
        "      elif printf '%s\\n' \"$status_output\" | /usr/bin/grep -Eiq 'unknown directive .status.'; then state=unknown; status_note=Accion status no soportada\n"
        "      else state=unknown; status_note=Estado no verificable\n"
        "      fi\n"
        "    fi\n"
        "  else state=unknown; fi\n"
        "  case \"$state\" in running) running=$((running + 1)) ;; stopped) stopped=$((stopped + 1)) ;; *) unknown=$((unknown + 1)) ;; esac\n"
        "  pid=$(printf '%s\\n' \"$status_output\" | /usr/bin/sed -nE 's/.*[Pp][Ii][Dd][[:space:]]+([0-9]+).*/\\1/p' | /usr/bin/head -n 1)\n"
        "  [ -n \"$pid\" ] || pid=-\n"
        "  cpu=0.00; rss_kb=0\n"
        "  if [ \"$state\" = running ] && [ \"$pid\" != - ]; then\n"
        "    cpu_row=$(printf '%s\\n' \"$top_snapshot\" | /usr/bin/awk -v target=\"$pid\" '$1 == target { value=$(NF-1); gsub(/%/, \"\", value); last=value } END { if (last != \"\") print last }')\n"
        "    rss_row=$(printf '%s\\n' \"$ps_snapshot\" | /usr/bin/awk -v target=\"$pid\" '$1 == target { print $2; exit }')\n"
        "    [ -n \"$cpu_row\" ] && cpu=$cpu_row\n"
        "    [ -n \"$rss_row\" ] && rss_kb=$rss_row\n"
        "  fi\n"
        ;
    static const char script_suffix[] =
        "  description=; rc_script=\n"
        "  if [ \"$origin\" = system ]; then rc_script=\"/etc/rc.d/$s\"\n"
        "  elif [ \"$origin\" = third_party ]; then rc_script=\"/usr/local/etc/rc.d/$s\"; fi\n"
        "  if [ \"$origin\" = third_party ]; then\n"
        "    package=$(/usr/sbin/pkg which -q \"$rc_script\" 2>/dev/null)\n"
        "    if [ -n \"$package\" ]; then description=$(/usr/sbin/pkg info -f \"$package\" 2>/dev/null | /usr/bin/sed -n 's/^[[:space:]]*Comment[[:space:]]*:[[:space:]]*//p' | /usr/bin/head -n 1); fi\n"
        "  fi\n"
        "  if [ -z \"$description\" ] && [ -n \"$rc_script\" ] && [ -r \"$rc_script\" ]; then\n"
        "    description=$(/usr/bin/awk -F'\\\"' '/^desc=\\\"/ { print $2; exit }' \"$rc_script\")\n"
        "  fi\n";
    static const char script_suffix_tail[] =
        "  if [ -z \"$description\" ]; then\n"
        "    case \"$s\" in\n"
        "      pf) description=Firewall de filtrado de paquetes de FreeBSD ;;\n"
        "      ipfw) description=Firewall IPFW de FreeBSD ;;\n"
        "      zfs) description=Gestiona servicios y tareas del sistema de archivos ZFS ;;\n"
        "      local_unbound) description=Resolvedor DNS local ;;\n"
        "      named) description=Servidor DNS autoritativo y recursivo BIND ;;\n"
        "      sendmail) description=Agente de transporte de correo electronico ;;\n"
        "      accounting) description=Habilita la contabilidad de procesos del sistema ;;\n"
        "      adjkerntz) description=Ajusta el reloj de tiempo real y la zona horaria del kernel ;;\n"
        "      automount) description=Actualiza los montajes del sistema de archivos autofs ;;\n"
        "      gptboot) description=Soporte de arranque GPT para sistemas de archivos UFS ;;\n"
        "      iovctl) description=Configura dispositivos PCI de virtualizacion de E/S SR-IOV ;;\n"
        "      serial) description=Configura dispositivos y terminales serie durante el arranque ;;\n"
        "      static_ndp) description=Configura entradas estaticas de vecinos IPv6 ;;\n"
        "      ubthidhci) description=Gestiona dispositivos Bluetooth HID sobre controladores HCI USB ;;\n"
        "      var_run) description=Prepara el directorio de datos de ejecucion del sistema ;;\n"
        "      ypldap) description=Proporciona mapas NIS mediante un backend LDAP ;;\n"
        "      ypupdated) description=Actualiza mapas y datos del servicio NIS ;;\n"
        "      zfsbe) description=Gestiona sistemas de archivos de entornos de arranque ZFS ;;\n"
        "      zfsd) description=Daemon de deteccion y gestion de fallos de ZFS ;;\n"
        "      DAEMON) description=Etapa de arranque para iniciar demonios de proposito general ;;\n"
        "      FILESYSTEMS) description=Etapa de arranque que prepara y monta los sistemas de archivos ;;\n"
        "      LOGIN) description=Etapa de arranque para servicios relacionados con sesiones e inicio de usuario ;;\n"
        "      NETWORKING) description=Etapa de arranque que coordina la configuracion de red ;;\n"
        "      SERVERS) description=Etapa de arranque para servicios de servidor y dependencias basicas ;;\n"
        "      airbotz) description=Daemon principal de seguridad y administracion de AirBotz ;;\n"
        "      mcp_core) description=Servicio central de integracion MCP de AirBotz ;;\n"
        "      omen_collector) description=Recolector de telemetria de hardware HP OMEN ;;\n"
        "      omen_control_daemon) description=Daemon de control y administracion de hardware HP OMEN ;;\n"
        "      omen_power_auto) description=Gestion automatica del perfil de energia de HP OMEN ;;\n"
        "      omen_thermal_auto.retired-v0.4.11) description=Componente termico retirado de OMEN version 0.4.11 ;;\n"
        "      *) description=Descripcion no disponible ;;\n"
        "    esac\n"
        "  fi\n"
        "  description=$(printf '%s' \"$description\" | /usr/bin/tr '|' ' ')\n"
        "  printf 'ROW|%s|%s|%s|%s|%s|%s|%s|%s|%s\\n' \"$s\" \"$state\" \"$startup\" \"$origin\" \"$pid\" \"$description\" \"$status_note\" \"$cpu\" \"$rss_kb\"\n"
        "done\n"
        "printf 'META|%s|%s|%s|%s|%s|%s|%s\\n' \"$total\" \"$running\" \"$stopped\" \"$unknown\" \"$enabled\" \"$disabled\" \"$manual\"\n"
        "jail_snapshot=$(/usr/sbin/jls -n jid name path 2>/dev/null) || exit 13\n"
        "if [ -n \"$jail_snapshot\" ]; then\n"
        "  jail_records=$(printf '%s\\n' \"$jail_snapshot\" | /usr/bin/awk '{ jid=\"\"; name=\"\"; path=\"\"; for (i=1; i<=NF; i++) { split($i, field, \"=\"); if (field[1]==\"jid\") jid=field[2]; if (field[1]==\"name\") name=field[2]; if (field[1]==\"path\") path=field[2] } if (jid ~ /^[0-9]+$/ && name ~ /^[A-Za-z0-9_.-]+$/ && substr(path,1,1)==\"/\" && path !~ /[[:space:]|]/) { count++; if (count<=256) printf \"JAIL|%s|%s|%s\\n\", jid, name, path; else bad=1 } else bad=1 } END { if (bad) exit 2 }') || exit 14\n"
        "  [ -z \"$jail_records\" ] || printf '%s\\n' \"$jail_records\"\n"
        "fi\n";
    char script[12288];


    int pipefd[2], status = 0, n, meta_seen = 0, read_eof = 0;
    int script_len;
    pid_t pid;
    char output[65536], payload[49152], jail_payload[8192];
    size_t output_used = 0, payload_used = 0, rows = 0;
    size_t jail_payload_used = 0, jail_rows = 0;
    size_t total = 0, running = 0, stopped = 0, unknown = 0;
    size_t enabled = 0, disabled = 0, manual = 0;
    struct pollfd pfd;
    time_t deadline;

    script_len = snprintf(script, sizeof(script), "%s%s%s", script_prefix, script_suffix, script_suffix_tail);
    if (script_len < 0 || (size_t)script_len >= sizeof(script))
        return -1;
    if (!response || response_size < 256)
        return -1;
    if (geteuid() != 0) {
        (void)snprintf(response, response_size,
            "ERROR root privileges required for complete FreeBSD service inventory\n");
        return -1;
    }
    if (pipe(pipefd) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        int nullfd;
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0)
            _exit(127);
        close(pipefd[1]);
        nullfd = open("/dev/null", O_WRONLY);
        if (nullfd >= 0) {
            (void)dup2(nullfd, STDERR_FILENO);
            close(nullfd);
        }
        execl("/bin/sh", "sh", "-c", script, (char *)NULL);
        _exit(127);
    }
    close(pipefd[1]);
    (void)fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
    pfd.fd = pipefd[0];
    pfd.events = POLLIN | POLLHUP;
    pfd.revents = 0;
    deadline = time(NULL) + 8;
    for (;;) {
        ssize_t got;
        int remaining = (int)((deadline - time(NULL)) * 1000);
        if (remaining <= 0)
            break;
        n = poll(&pfd, 1, remaining);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        for (;;) {
            got = read(pipefd[0], output + output_used,
                sizeof(output) - output_used);
            if (got > 0) {
                output_used += (size_t)got;
                if (output_used == sizeof(output))
                    break;
            } else if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else if (got < 0 && errno == EINTR) {
                continue;
            } else {
                read_eof = 1;
                goto services_read_done;
            }
        }
        if (output_used == sizeof(output))
            break;
    }
services_read_done:
    close(pipefd[0]);
    if (read_eof) {
        if (waitpid(pid, &status, 0) != pid) {
            (void)snprintf(response, response_size,
                "ERROR could not collect service inventory helper status\n");
            return -1;
        }
    } else {
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, &status, 0);
        (void)snprintf(response, response_size,
            "ERROR services status query timed out or exceeded its output limit\n");
        return -1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        output_used == 0 || output_used == sizeof(output)) {
        (void)snprintf(response, response_size,
            "ERROR FreeBSD rc.d inventory unavailable or incomplete\n");
        return -1;
    }
    output[output_used] = '\0';
    {
        char *cursor = output;
        while (cursor && *cursor) {
            char *next = strchr(cursor, '\n');
            if (next)
                *next = '\0';
            if (strncmp(cursor, "ROW|", 4) == 0) {
                size_t length = strlen(cursor + 4);
                if (length + (rows ? 1U : 0U) > sizeof(payload) - payload_used) {
                    (void)snprintf(response, response_size,
                        "ERROR service inventory payload exceeded its limit\n");
                    return -1;
                }
                if (rows)
                    payload[payload_used++] = '\n';
                memcpy(payload + payload_used, cursor + 4, length);
                payload_used += length;
                rows++;
            } else if (strncmp(cursor, "JAIL|", 5) == 0) {
                size_t length = strlen(cursor + 5);
                if (jail_rows >= 256U ||
                    length + (jail_rows ? 1U : 0U) > sizeof(jail_payload) - jail_payload_used) {
                    (void)snprintf(response, response_size,
                        "ERROR jail inventory payload exceeded its limit\n");
                    return -1;
                }
                if (jail_rows)
                    jail_payload[jail_payload_used++] = '\n';
                memcpy(jail_payload + jail_payload_used, cursor + 5, length);
                jail_payload_used += length;
                jail_rows++;
            } else if (strncmp(cursor, "META|", 5) == 0) {
                unsigned long long a, b, d, e, f, g, h;
                if (sscanf(cursor + 5, "%llu|%llu|%llu|%llu|%llu|%llu|%llu",
                        &a, &b, &d, &e, &f, &g, &h) != 7) {
                    (void)snprintf(response, response_size,
                        "ERROR malformed service inventory summary\n");
                    return -1;
                }
                total = (size_t)a;
                running = (size_t)b;
                stopped = (size_t)d;
                unknown = (size_t)e;
                enabled = (size_t)f;
                disabled = (size_t)g;
                manual = (size_t)h;
                meta_seen = 1;
            }
            cursor = next ? next + 1 : NULL;
        }
    }
    if (!meta_seen || total != rows) {
        (void)snprintf(response, response_size,
            "ERROR incomplete service inventory response\n");
        return -1;
    }
    jail_payload[jail_payload_used] = '\0';
    n = snprintf(response, response_size,
        "OK schema=1 services_total=%zu services_count=%zu services_running=%zu services_stopped=%zu services_unknown=%zu services_enabled=%zu services_disabled=%zu services_manual=%zu jails_count=%zu",
        total, rows, running, stopped, unknown, enabled, disabled, manual, jail_rows);
    if (n < 0 || (size_t)n >= response_size)
        return -1;
    {
        size_t used = (size_t)n;
        if (audit_page_append_b64(response, response_size, &used,
                "services_b64", payload, payload_used) != 0 ||
            audit_page_append_b64(response, response_size, &used,
                "jails_b64", jail_payload, jail_payload_used) != 0 ||
            used + 2U > response_size)
            return -1;
        response[used++] = '\n';
        response[used] = '\0';
    }
    return 0;
}

/* Privileged, bounded socket inventory for the read-only dashboard. */
static int
readonly_connections_page(char *response, size_t response_size)
{
    int pipefd[2], n, status = 0;
    pid_t pid;
    char output[65536], payload[49152], local_payload[16384];
    size_t output_used = 0, payload_used = 0, local_payload_used = 0;
    size_t rows = 0, remote_rows = 0, local_rows = 0, total = 0;
    struct pollfd pfd;

    if (!response || response_size < 128 || pipe(pipefd) != 0) return -1;
    pid = fork();
    if (pid < 0) { close(pipefd[0]); close(pipefd[1]); return -1; }
    if (pid == 0) {
        int nullfd;
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(127);
        close(pipefd[1]);
        nullfd = open("/dev/null", O_WRONLY);
        if (nullfd >= 0) { (void)dup2(nullfd, STDERR_FILENO); close(nullfd); }
        execl("/usr/bin/sockstat", "sockstat", "-46", (char *)NULL);
        _exit(127);
    }
    close(pipefd[1]);
    pfd.fd = pipefd[0]; pfd.events = POLLIN | POLLHUP; pfd.revents = 0;
    n = poll(&pfd, 1, 2000);
    if (n <= 0) {
        close(pipefd[0]); (void)kill(pid, SIGKILL); (void)waitpid(pid, &status, 0);
        (void)snprintf(response, response_size, "ERROR sockstat timeout or unavailable\n");
        return -1;
    }
    while (output_used < sizeof(output)) {
        ssize_t got = read(pipefd[0], output + output_used, sizeof(output) - output_used);
        if (got > 0) output_used += (size_t)got;
        else if (got < 0 && errno == EINTR) continue;
        else break;
    }
    close(pipefd[0]);
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0 || output_used == 0 || output_used == sizeof(output)) {
        (void)snprintf(response, response_size, "ERROR sockstat failed or output exceeded limit\n");
        return -1;
    }
    output[output_used] = '\0';
    {
        char *cursor = output;
        while (cursor && *cursor) {
            char *next = strchr(cursor, '\n');
            char *tokens[7], *save = NULL, *tok;
            size_t count = 0;
            if (next) *next = '\0';
            tok = strtok_r(cursor, " \t", &save);
            while (tok && count < 7) { tokens[count++] = tok; tok = strtok_r(NULL, " \t", &save); }
            if (count == 7 && strcmp(tokens[0], "USER") != 0) {
                char *end = NULL;
                (void)strtol(tokens[2], &end, 10);
                if (end && *end == '\0') {
                    total++;
                    if (strcmp(tokens[6], "*:*") != 0) {
                        if (remote_rows < 128U) {
                            int written = snprintf(payload + payload_used, sizeof(payload) - payload_used,
                                "%s%s@%s@%s@%s@%s@%s", remote_rows ? "\n" : "",
                                tokens[0], tokens[1], tokens[2], tokens[4], tokens[5], tokens[6]);
                            if (written < 0 || (size_t)written >= sizeof(payload) - payload_used) return -1;
                            payload_used += (size_t)written; remote_rows++;
                        }
                    } else if (local_rows < 25U) {
                        int written = snprintf(local_payload + local_payload_used,
                            sizeof(local_payload) - local_payload_used,
                            "%s%s@%s@%s@%s@%s@%s", local_rows ? "\n" : "",
                            tokens[0], tokens[1], tokens[2], tokens[4], tokens[5], tokens[6]);
                        if (written < 0 || (size_t)written >= sizeof(local_payload) - local_payload_used) return -1;
                        local_payload_used += (size_t)written; local_rows++;
                    }
                }
            }
            cursor = next ? next + 1 : NULL;
        }
    }
    rows = remote_rows;
    if (rows < 128U && local_payload_used > 0) {
        if (payload_used > 0) {
            if (payload_used + 1U >= sizeof(payload)) return -1;
            payload[payload_used++] = '\n';
        }
        if (local_payload_used > sizeof(payload) - payload_used) return -1;
        memcpy(payload + payload_used, local_payload, local_payload_used);
        payload_used += local_payload_used;
        rows += local_rows;
    }
    n = snprintf(response, response_size, "OK schema=1 connections_total=%zu connections_count=%zu",
        total, rows);
    if (n < 0 || (size_t)n >= response_size) return -1;
    {
        size_t used = (size_t)n;
        if (audit_page_append_b64(response, response_size, &used,
                "connections_b64", payload, payload_used) != 0 || used + 2U > response_size) return -1;
        response[used++] = '\n'; response[used] = '\0';
    }
    return 0;
}

/* Bounded, read-only interface inventory for the dashboard. */
static int
readonly_interfaces_page(char *response, size_t response_size)
{
    struct interface_record {
        char name[IFNAMSIZ];
        char type[24];
        char state[32];
        char mac[32];
        char ipv4[INET_ADDRSTRLEN];
        char ipv6[INET6_ADDRSTRLEN + IFNAMSIZ + 2];
        char mtu[16];
        unsigned int flags;
        unsigned char link_type;
    } records[128];
    struct ifaddrs *interfaces = NULL, *ifa;
    char payload[32768];
    size_t count = 0, payload_used = 0, i;
    int control = -1, n;

    if (!response || response_size < 128) return -1;
    if (getifaddrs(&interfaces) != 0) {
        (void)snprintf(response, response_size,
            "ERROR interface inventory unavailable: %s\n", strerror(errno));
        return -1;
    }
    control = socket(AF_INET, SOCK_DGRAM, 0);
    memset(records, 0, sizeof(records));
    for (ifa = interfaces; ifa; ifa = ifa->ifa_next) {
        struct interface_record *record = NULL;
        if (!ifa->ifa_name || !ifa->ifa_name[0]) continue;
        for (i = 0; i < count; i++) {
            if (strcmp(records[i].name, ifa->ifa_name) == 0) {
                record = &records[i];
                break;
            }
        }
        if (!record) {
            if (count >= sizeof(records) / sizeof(records[0])) {
                freeifaddrs(interfaces);
                if (control >= 0) close(control);
                (void)snprintf(response, response_size,
                    "ERROR interface inventory exceeds supported limit\n");
                return -1;
            }
            record = &records[count++];
            (void)snprintf(record->name, sizeof(record->name), "%s", ifa->ifa_name);
            record->flags = ifa->ifa_flags;
            (void)snprintf(record->state, sizeof(record->state), "%s%s",
                (ifa->ifa_flags & IFF_UP) ? "UP" : "DOWN",
                (ifa->ifa_flags & IFF_RUNNING) ? " / RUNNING" : "");
            if (control >= 0) {
                struct ifreq request;
                memset(&request, 0, sizeof(request));
                (void)snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", ifa->ifa_name);
                if (ioctl(control, SIOCGIFMTU, &request) == 0)
                    (void)snprintf(record->mtu, sizeof(record->mtu), "%d", request.ifr_mtu);
            }
            if (strncmp(ifa->ifa_name, "lo", 2) == 0)
                (void)snprintf(record->type, sizeof(record->type), "Loopback");
            else if (strncmp(ifa->ifa_name, "bridge", 6) == 0)
                (void)snprintf(record->type, sizeof(record->type), "Bridge");
            else if (strncmp(ifa->ifa_name, "vlan", 4) == 0)
                (void)snprintf(record->type, sizeof(record->type), "VLAN");
            else if (strncmp(ifa->ifa_name, "wlan", 4) == 0)
                (void)snprintf(record->type, sizeof(record->type), "Wi-Fi");
            else if (strncmp(ifa->ifa_name, "tun", 3) == 0 ||
                     strncmp(ifa->ifa_name, "tap", 3) == 0)
                (void)snprintf(record->type, sizeof(record->type), "Tunnel / TAP");
            else if (strncmp(ifa->ifa_name, "epair", 5) == 0 ||
                     strncmp(ifa->ifa_name, "vtnet", 5) == 0)
                (void)snprintf(record->type, sizeof(record->type), "Virtual Ethernet");
            else
                (void)snprintf(record->type, sizeof(record->type), "Other");
        }
        if (!ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family == AF_LINK) {
            const struct sockaddr_dl *link =
                (const struct sockaddr_dl *)ifa->ifa_addr;
            record->link_type = link->sdl_type;
            if (link->sdl_alen == 6 && !record->mac[0]) {
                const unsigned char *address =
                    (const unsigned char *)LLADDR(link);
                (void)snprintf(record->mac, sizeof(record->mac),
                    "%02x:%02x:%02x:%02x:%02x:%02x",
                    address[0], address[1], address[2],
                    address[3], address[4], address[5]);
            }
            if (strcmp(record->type, "Other") == 0 && link->sdl_type == IFT_ETHER)
                (void)snprintf(record->type, sizeof(record->type), "Ethernet");
        } else if (ifa->ifa_addr->sa_family == AF_INET && !record->ipv4[0]) {
            const struct sockaddr_in *address =
                (const struct sockaddr_in *)ifa->ifa_addr;
            if (!inet_ntop(AF_INET, &address->sin_addr,
                    record->ipv4, sizeof(record->ipv4)))
                record->ipv4[0] = '\0';
        } else if (ifa->ifa_addr->sa_family == AF_INET6 && !record->ipv6[0]) {
            const struct sockaddr_in6 *address =
                (const struct sockaddr_in6 *)ifa->ifa_addr;
            char text[INET6_ADDRSTRLEN];
            if (inet_ntop(AF_INET6, &address->sin6_addr, text, sizeof(text))) {
                if (IN6_IS_ADDR_LINKLOCAL(&address->sin6_addr))
                    (void)snprintf(record->ipv6, sizeof(record->ipv6),
                        "%s%%%s", text, record->name);
                else
                    (void)snprintf(record->ipv6, sizeof(record->ipv6), "%s", text);
            }
        }
    }
    freeifaddrs(interfaces);
    if (control >= 0) close(control);

    for (i = 0; i < count; i++) {
        struct interface_record *record = &records[i];
        n = snprintf(payload + payload_used, sizeof(payload) - payload_used,
            "%s%s@%s@%s@%s@%s@%s@%s",
            i ? "\n" : "", record->name,
            record->type[0] ? record->type : "Other",
            record->state[0] ? record->state : "UNKNOWN",
            record->mac[0] ? record->mac : "-",
            record->ipv4[0] ? record->ipv4 : "-",
            record->ipv6[0] ? record->ipv6 : "-",
            record->mtu[0] ? record->mtu : "-");
        if (n < 0 || (size_t)n >= sizeof(payload) - payload_used)
            return -1;
        payload_used += (size_t)n;
    }
    n = snprintf(response, response_size,
        "OK schema=1 interfaces_total=%zu interfaces_count=%zu",
        count, count);
    if (n < 0 || (size_t)n >= response_size) return -1;
    {
        size_t used = (size_t)n;
        if (audit_page_append_b64(response, response_size, &used,
                "interfaces_b64", payload, payload_used) != 0 ||
            used + 2U > response_size)
            return -1;
        response[used++] = '\n';
        response[used] = '\0';
    }
    return 0;
}

static const char *
abuseipdb_job_state_name(enum abuseipdb_job_state state)
{
    switch (state) {
    case ABUSEIPDB_JOB_PENDING: return "PENDING";
    case ABUSEIPDB_JOB_COMPLETE: return "COMPLETE";
    case ABUSEIPDB_JOB_HTTP_ERROR: return "HTTP_ERROR";
    case ABUSEIPDB_JOB_TRANSPORT_ERROR: return "TRANSPORT_ERROR";
    case ABUSEIPDB_JOB_INVALID: return "INVALID";
    case ABUSEIPDB_JOB_TOO_LARGE: return "TOO_LARGE";
    case ABUSEIPDB_JOB_NO_CREDENTIALS: return "NO_CREDENTIALS";
    case ABUSEIPDB_JOB_NOT_FOUND: return "NOT_FOUND";
    default: return "ERROR";
    }
}

static int
readonly_abuseipdb_request(const char *request, char *response,
                           size_t response_size)
{
    const char *address;
    struct abuseipdb_job_result result;
    size_t used;
    int n;

    if (strncmp(request, "IP_REPUTATION_CHECK ", 20) == 0) {
        address = request + 20;
        if (!*address || strchr(address, ' ') ||
            abuseipdb_worker_request(address) < 0) {
            (void)snprintf(response, response_size,
                "ERROR invalid or unavailable IP reputation request\n");
            return -1;
        }
        (void)snprintf(response, response_size,
            "OK provider=abuseipdb state=PENDING\n");
        return 0;
    }
    if (strncmp(request, "IP_REPUTATION_STATUS ", 21) == 0) {
        address = request + 21;
        if (!*address || strchr(address, ' ')) {
            (void)snprintf(response, response_size,
                "ERROR invalid IP reputation status request\n");
            return -1;
        }
        if (abuseipdb_worker_status(address, &result) != 0 &&
            result.state != ABUSEIPDB_JOB_NOT_FOUND) {
            (void)snprintf(response, response_size,
                "ERROR IP reputation status unavailable\n");
            return -1;
        }
        if (ip_rep_history_ready &&
            result.state == ABUSEIPDB_JOB_COMPLETE &&
            result.completed_at > 0 && result.body_length > 0) {
            struct abuseipdb_report report;
            if (abuseipdb_parse_report(result.body, result.body_length,
                    &report) == 0) {
                if (ip_rep_history_record_abuseipdb(address,
                        report.confidence_score, report.total_reports,
                        report.last_reported_at, result.completed_at) != 0)
                    logger_log("WARN",
                        "Cannot persist AbuseIPDB assessment for %s", address);
            } else {
                logger_log("WARN",
                    "Cannot parse completed AbuseIPDB assessment for %s", address);
            }
        }
        n = snprintf(response, response_size,
            "OK provider=abuseipdb state=%s http_status=%ld body_length=%zu",
            abuseipdb_job_state_name(result.state), result.http_status,
            result.body_length);
        if (n < 0 || (size_t)n >= response_size)
            return -1;
        used = (size_t)n;
        if (result.body_length > 0 &&
            audit_page_append_b64(response, response_size, &used,
                "body_b64", result.body, result.body_length) != 0)
            return -1;
        if (used + 2U > response_size)
            return -1;
        response[used++] = '\n';
        response[used] = '\0';
        return 0;
    }
    return 1;
}

static const char *
spamhaus_dqs_job_state_name(enum spamhaus_dqs_job_state state)
{
    switch (state) {
    case SPAMHAUS_JOB_PENDING: return "PENDING";
    case SPAMHAUS_JOB_LISTED: return "LISTED";
    case SPAMHAUS_JOB_NOT_LISTED: return "NOT_LISTED";
    case SPAMHAUS_JOB_DNS_ERROR: return "DNS_ERROR";
    case SPAMHAUS_JOB_PROVIDER_ERROR: return "PROVIDER_ERROR";
    case SPAMHAUS_JOB_INVALID: return "INVALID";
    case SPAMHAUS_JOB_NO_CREDENTIALS: return "NO_CREDENTIALS";
    case SPAMHAUS_JOB_NOT_FOUND: return "NOT_FOUND";
    default: return "ERROR";
    }
}

static int
readonly_spamhaus_dqs_request(const char *request, char *response,
                              size_t response_size)
{
    const char *address;
    struct spamhaus_dqs_job_result result;
    size_t used, i;
    int n;

    if (strncmp(request, "SPAMHAUS_CHECK ", 15) == 0) {
        address = request + 15;
        if (!*address || strchr(address, ' ') ||
            spamhaus_dqs_worker_request(address) < 0) {
            (void)snprintf(response, response_size,
                "ERROR invalid or unavailable Spamhaus request\n");
            return -1;
        }
        (void)snprintf(response, response_size,
            "OK provider=spamhaus_dqs state=PENDING\n");
        return 0;
    }
    if (strncmp(request, "SPAMHAUS_STATUS ", 16) == 0) {
        address = request + 16;
        if (!*address || strchr(address, ' ')) {
            (void)snprintf(response, response_size,
                "ERROR invalid Spamhaus status request\n");
            return -1;
        }
        if (spamhaus_dqs_worker_status(address, &result) != 0 &&
            result.state != SPAMHAUS_JOB_NOT_FOUND) {
            (void)snprintf(response, response_size,
                "ERROR Spamhaus status unavailable\n");
            return -1;
        }
        n = snprintf(response, response_size,
            "OK provider=spamhaus_dqs state=%s code_count=%zu codes=",
            spamhaus_dqs_job_state_name(result.state), result.code_count);
        if (n < 0 || (size_t)n >= response_size)
            return -1;
        used = (size_t)n;
        for (i = 0; i < result.code_count; i++) {
            n = snprintf(response + used, response_size - used,
                "%s%s", i ? "," : "", result.codes[i]);
            if (n < 0 || (size_t)n >= response_size - used)
                return -1;
            used += (size_t)n;
        }
        if (used + 2U > response_size)
            return -1;
        response[used++] = '\n';
        response[used] = '\0';
        return 0;
    }
    return 1;
}

static const char *
spamcop_job_state_name(enum spamcop_job_state state)
{
    switch (state) {
    case SPAMCOP_JOB_PENDING: return "PENDING";
    case SPAMCOP_JOB_LISTED: return "LISTED";
    case SPAMCOP_JOB_NOT_LISTED: return "NOT_LISTED";
    case SPAMCOP_JOB_DNS_ERROR: return "DNS_ERROR";
    case SPAMCOP_JOB_INVALID: return "INVALID";
    case SPAMCOP_JOB_UNSUPPORTED_IP: return "UNSUPPORTED_IP";
    case SPAMCOP_JOB_NOT_FOUND: return "NOT_FOUND";
    default: return "ERROR";
    }
}


static const char *
psbl_job_state_name(enum psbl_job_state state)
{
    switch (state) {
    case PSBL_JOB_PENDING: return "PENDING";
    case PSBL_JOB_LISTED: return "LISTED";
    case PSBL_JOB_NOT_LISTED: return "NOT_LISTED";
    case PSBL_JOB_DNS_ERROR: return "DNS_ERROR";
    case PSBL_JOB_INVALID: return "INVALID";
    case PSBL_JOB_UNSUPPORTED_IP: return "UNSUPPORTED_IP";
    case PSBL_JOB_NOT_FOUND: return "NOT_FOUND";
    default: return "ERROR";
    }
}

static int
readonly_psbl_request(const char *request, char *response,
                      size_t response_size)
{
    const char *address;
    struct psbl_job_result result;

    if (strncmp(request, "PSBL_CHECK ", 11) == 0) {
        address = request + 11;
        if (!*address || strchr(address, ' ') ||
            psbl_worker_request(address) < 0) {
            (void)snprintf(response, response_size,
                "ERROR invalid or unavailable PSBL request\n");
            return -1;
        }
        (void)snprintf(response, response_size,
            "OK provider=psbl state=PENDING\n");
        return 0;
    }
    if (strncmp(request, "PSBL_STATUS ", 12) == 0) {
        address = request + 12;
        if (!*address || strchr(address, ' ')) {
            (void)snprintf(response, response_size,
                "ERROR invalid PSBL status request\n");
            return -1;
        }
        if (psbl_worker_status(address, &result) != 0 &&
            result.state != PSBL_JOB_NOT_FOUND) {
            (void)snprintf(response, response_size,
                "ERROR PSBL status unavailable\n");
            return -1;
        }
        if (ip_rep_history_ready && result.completed_at > 0) {
            const char *history_status = NULL;
            switch (result.state) {
            case PSBL_JOB_LISTED: history_status = "LISTED"; break;
            case PSBL_JOB_NOT_LISTED: history_status = "NOT_LISTED"; break;
            case PSBL_JOB_DNS_ERROR: history_status = "ERROR"; break;
            case PSBL_JOB_UNSUPPORTED_IP: history_status = "UNSUPPORTED"; break;
            default: break;
            }
            if (history_status &&
                ip_rep_history_record(address, "psbl", history_status,
                    result.completed_at) != 0)
                logger_log("WARN",
                    "Cannot persist PSBL reputation observation for %s",
                    address);
        }
        (void)snprintf(response, response_size,
            "OK provider=psbl state=%s\n",
            psbl_job_state_name(result.state));
        return 0;
    }
    return 1;
}

static const char *
uceprotect_job_state_name(enum uceprotect_job_state state)
{
    switch (state) {
    case UCEPROTECT_JOB_PENDING: return "PENDING";
    case UCEPROTECT_JOB_LISTED: return "LISTED";
    case UCEPROTECT_JOB_NOT_LISTED: return "NOT_LISTED";
    case UCEPROTECT_JOB_DNS_ERROR: return "DNS_ERROR";
    case UCEPROTECT_JOB_UNSUPPORTED_IP: return "UNSUPPORTED_IP";
    case UCEPROTECT_JOB_NOT_FOUND: return "NOT_FOUND";
    default: return "ERROR";
    }
}

static const char *
uceprotect_history_state(enum uceprotect_job_state state)
{
    switch (state) {
    case UCEPROTECT_JOB_LISTED: return "LISTED";
    case UCEPROTECT_JOB_NOT_LISTED: return "NOT_LISTED";
    case UCEPROTECT_JOB_UNSUPPORTED_IP: return "UNSUPPORTED";
    default: return "ERROR";
    }
}

static int
readonly_uceprotect_request(const char *request, char *response,
                            size_t response_size)
{
    const char *address;
    struct uceprotect_job_result result;

    if (strncmp(request, "UCEPROTECT_CHECK ", 17) == 0) {
        address = request + 17;
        if (!*address || strchr(address, ' ') ||
            uceprotect_worker_request(address) < 0) {
            (void)snprintf(response, response_size,
                "ERROR invalid or unavailable UCEPROTECT request\n");
            return -1;
        }
        (void)snprintf(response, response_size,
            "OK provider=uceprotect state=PENDING\n");
        return 0;
    }
    if (strncmp(request, "UCEPROTECT_STATUS ", 18) == 0) {
        address = request + 18;
        if (!*address || strchr(address, ' ')) {
            (void)snprintf(response, response_size,
                "ERROR invalid UCEPROTECT status request\n");
            return -1;
        }
        if (uceprotect_worker_status(address, &result) != 0 &&
            result.level1 != UCEPROTECT_JOB_NOT_FOUND) {
            (void)snprintf(response, response_size,
                "ERROR UCEPROTECT status unavailable\n");
            return -1;
        }
        if (ip_rep_history_ready && result.completed_at > 0) {
            if (ip_rep_history_record(address, "uceprotect_l1",
                    uceprotect_history_state(result.level1), result.completed_at) != 0 ||
                ip_rep_history_record(address, "uceprotect_l2",
                    uceprotect_history_state(result.level2), result.completed_at) != 0 ||
                ip_rep_history_record(address, "uceprotect_l3",
                    uceprotect_history_state(result.level3), result.completed_at) != 0)
                logger_log("WARN", "Cannot persist UCEPROTECT level observations for %s", address);
        }
        (void)snprintf(response, response_size,
            "OK provider=uceprotect l1=%s l2=%s l3=%s\n",
            uceprotect_job_state_name(result.level1),
            uceprotect_job_state_name(result.level2),
            uceprotect_job_state_name(result.level3));
        return 0;
    }
    return 1;
}

static const char *
dronebl_job_state_name(enum dronebl_job_state state)
{
    switch (state) {
    case DRONEBL_JOB_PENDING: return "PENDING";
    case DRONEBL_JOB_LISTED: return "LISTED";
    case DRONEBL_JOB_NOT_LISTED: return "NOT_LISTED";
    case DRONEBL_JOB_DNS_ERROR: return "DNS_ERROR";
    case DRONEBL_JOB_INVALID: return "INVALID";
    case DRONEBL_JOB_UNSUPPORTED_IP: return "UNSUPPORTED_IP";
    case DRONEBL_JOB_NOT_FOUND: return "NOT_FOUND";
    default: return "ERROR";
    }
}

static int
readonly_dronebl_request(const char *request, char *response,
                         size_t response_size)
{
    const char *address;
    struct dronebl_job_result result;

    if (strncmp(request, "DRONEBL_CHECK ", 14) == 0) {
        address = request + 14;
        if (!*address || strchr(address, ' ') ||
            dronebl_worker_request(address) < 0) {
            (void)snprintf(response, response_size,
                "ERROR invalid or unavailable DroneBL request\n");
            return -1;
        }
        (void)snprintf(response, response_size,
            "OK provider=dronebl state=PENDING\n");
        return 0;
    }
    if (strncmp(request, "DRONEBL_STATUS ", 15) == 0) {
        address = request + 15;
        if (!*address || strchr(address, ' ')) {
            (void)snprintf(response, response_size,
                "ERROR invalid DroneBL status request\n");
            return -1;
        }
        if (dronebl_worker_status(address, &result) != 0 &&
            result.state != DRONEBL_JOB_NOT_FOUND) {
            (void)snprintf(response, response_size,
                "ERROR DroneBL status unavailable\n");
            return -1;
        }
        if (ip_rep_history_ready && result.completed_at > 0) {
            const char *history_status = NULL;
            switch (result.state) {
            case DRONEBL_JOB_LISTED: history_status = "LISTED"; break;
            case DRONEBL_JOB_NOT_LISTED: history_status = "NOT_LISTED"; break;
            case DRONEBL_JOB_DNS_ERROR: history_status = "ERROR"; break;
            case DRONEBL_JOB_UNSUPPORTED_IP: history_status = "UNSUPPORTED"; break;
            default: break;
            }
            if (history_status &&
                ip_rep_history_record(address, "dronebl", history_status,
                    result.completed_at) != 0)
                logger_log("WARN",
                    "Cannot persist DroneBL reputation observation for %s",
                    address);
        }
        (void)snprintf(response, response_size,
            "OK provider=dronebl state=%s code=%s\n",
            dronebl_job_state_name(result.state),
            result.listing_code[0] ? result.listing_code : "-");
        return 0;
    }
    return 1;
}

static int
readonly_spamcop_request(const char *request, char *response,
                         size_t response_size)
{
    const char *address;
    struct spamcop_job_result result;

    if (strncmp(request, "SPAMCOP_CHECK ", 14) == 0) {
        address = request + 14;
        if (!*address || strchr(address, ' ') ||
            spamcop_worker_request(address) < 0) {
            (void)snprintf(response, response_size,
                "ERROR invalid or unavailable SpamCop request\n");
            return -1;
        }
        (void)snprintf(response, response_size,
            "OK provider=spamcop_scbl state=PENDING\n");
        return 0;
    }
    if (strncmp(request, "SPAMCOP_STATUS ", 15) == 0) {
        address = request + 15;
        if (!*address || strchr(address, ' ')) {
            (void)snprintf(response, response_size,
                "ERROR invalid SpamCop status request\n");
            return -1;
        }
        if (spamcop_worker_status(address, &result) != 0 &&
            result.state != SPAMCOP_JOB_NOT_FOUND) {
            (void)snprintf(response, response_size,
                "ERROR SpamCop status unavailable\n");
            return -1;
        }
        if (ip_rep_history_ready && result.completed_at > 0) {
            const char *history_status = NULL;
            switch (result.state) {
            case SPAMCOP_JOB_LISTED:
                history_status = "LISTED";
                break;
            case SPAMCOP_JOB_NOT_LISTED:
                history_status = "NOT_LISTED";
                break;
            case SPAMCOP_JOB_DNS_ERROR:
                history_status = "ERROR";
                break;
            case SPAMCOP_JOB_UNSUPPORTED_IP:
                history_status = "UNSUPPORTED";
                break;
            default:
                break;
            }
            if (history_status &&
                ip_rep_history_record(address, "spamcop_scbl",
                    history_status, result.completed_at) != 0)
                logger_log("WARN",
                    "Cannot persist SpamCop reputation observation for %s",
                    address);
        }
        (void)snprintf(response, response_size,
            "OK provider=spamcop_scbl state=%s code=%s\n",
            spamcop_job_state_name(result.state),
            result.listing_code[0] ? result.listing_code : "-");
        return 0;
    }
    return 1;
}

static const char *
ip_rep_feed_approval_state_name(enum ip_rep_feed_approval_state state)
{
    switch (state) {
    case IP_REP_FEED_APPROVAL_REVIEWED: return "REVIEWED";
    case IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED: return "DOWNLOAD_APPROVED";
    case IP_REP_FEED_APPROVAL_REPUTATION_APPROVED: return "REPUTATION_APPROVED";
    case IP_REP_FEED_APPROVAL_SUSPENDED: return "SUSPENDED";
    default: return "UNREVIEWED";
    }
}

static const char *
ip_rep_feed_cycle_result_name(enum ip_rep_feed_cycle_result result)
{
    switch (result) {
    case IP_REP_FEED_CYCLE_SUCCESS: return "SUCCESS";
    case IP_REP_FEED_CYCLE_RETRY: return "RETRY";
    case IP_REP_FEED_CYCLE_BLOCKED: return "BLOCKED";
    case IP_REP_FEED_CYCLE_INVALID: return "INVALID";
    default: return "NEVER";
    }
}

static const char *
ip_rep_feed_snapshot_state_name(
    enum ip_rep_feed_recovery_snapshot_state state)
{
    switch (state) {
    case IP_REP_FEED_RECOVERY_SNAPSHOT_ABSENT: return "ABSENT";
    case IP_REP_FEED_RECOVERY_SNAPSHOT_VALID: return "VALID";
    case IP_REP_FEED_RECOVERY_SNAPSHOT_INVALID: return "INVALID";
    default: return "NOT_AUTHORIZED";
    }
}

/* One bounded, read-only record per recovered approval; no endpoint/secrets. */
static int
readonly_ip_reputation_feeds(char *response, size_t response_size)
{
    size_t used = 0, i;
    int n;
    time_t now = time(NULL);

    if (!response || response_size == 0)
        return -1;
    if (!ip_rep_feed_recovery_ready || !ip_rep_feed_policy_restored) {
        n = snprintf(response, response_size,
            "OK feed_count=0 policy=NOT_CONFIGURED\n");
        return n < 0 || (size_t)n >= response_size ? -1 : 0;
    }
    n = snprintf(response, response_size, "OK feed_count=%zu",
        ip_rep_feed_recovery.approval_count);
    if (n < 0 || (size_t)n >= response_size)
        return -1;
    used = (size_t)n;
    for (i = 0; i < ip_rep_feed_recovery.approval_count; i++) {
        const struct ip_rep_feed_approval *approval =
            &ip_rep_feed_recovery.approvals[i];
        const struct ip_rep_feed_cycle_state *cycle =
            &ip_rep_feed_recovery.cycle_states[i];
        const struct ip_rep_feed_metadata *metadata =
            &ip_rep_feed_recovery.metadata[i];
        const char *approval_state =
            ip_rep_feed_approval_state_name(approval->state);
        const char *cycle_state =
            ip_rep_feed_cycle_result_name(cycle->last_result);
        const char *snapshot_state =
            ip_rep_feed_snapshot_state_name(
                ip_rep_feed_recovery.snapshot_states[i]);
        n = snprintf(response + used, response_size - used,
            " feed%zu=%s,%s,%d,%d,%s,%u,%lld,%lld,%lld,%s,%zu",
            i, approval->source_id, approval_state,
            approval->download_approved, approval->reputation_approved,
            cycle_state, cycle->consecutive_failures,
            (long long)cycle->last_attempt_at,
            (long long)cycle->last_success_at,
            (long long)cycle->retry_after, snapshot_state,
            ip_rep_feed_recovery.snapshot_states[i] ==
                IP_REP_FEED_RECOVERY_SNAPSHOT_VALID ?
                metadata->prefix_count : 0U);
        if (n < 0 || (size_t)n >= response_size - used)
            return -1;
        used += (size_t)n;
    }
    if (used + 2U > response_size)
        return -1;
    response[used++] = '\n';
    response[used] = '\0';
    (void)now;
    return 0;
}

static const char *
feed_admin_approval_state_name(enum ip_rep_feed_approval_state state)
{
    switch (state) {
    case IP_REP_FEED_APPROVAL_REVIEWED: return "REVIEWED";
    case IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED: return "DOWNLOAD_APPROVED";
    case IP_REP_FEED_APPROVAL_REPUTATION_APPROVED: return "REPUTATION_APPROVED";
    case IP_REP_FEED_APPROVAL_SUSPENDED: return "SUSPENDED";
    default: return "UNREVIEWED";
    }
}

static int
feed_admin_parse_size(const char *text, size_t *value)
{
    char *end = NULL;
    unsigned long long parsed;
    if (!text || !*text || !value || *text == '+' || *text == '-')
        return -1;
    errno = 0;
    parsed = strtoull(text, &end, 10);
    if (errno || !end || *end || parsed == 0 || parsed > SIZE_MAX)
        return -1;
    *value = (size_t)parsed;
    return 0;
}

static int
feed_admin_parse_time(const char *text, time_t *value)
{
    size_t parsed;
    if (feed_admin_parse_size(text, &parsed) != 0 ||
        (uintmax_t)parsed > (uintmax_t)LLONG_MAX)
        return -1;
    *value = (time_t)parsed;
    return *value > 0 && (uintmax_t)*value == (uintmax_t)parsed ? 0 : -1;
}

static int
feed_admin_token_valid(const char *value, size_t capacity)
{
    size_t i, length;
    if (!value || (length = strnlen(value, capacity)) == 0 ||
        length >= capacity)
        return 0;
    for (i = 0; i < length; i++) {
        unsigned char c = (unsigned char)value[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' ||
              c == '.' || c == ':' || c == '/'))
            return 0;
    }
    return 1;
}

static int
feed_admin_split_fields(char *input, char **fields, size_t expected)
{
    size_t count = 0;
    char *start, *separator;

    if (!input || !fields || expected == 0)
        return -1;
    start = input;
    for (;;) {
        if (*start == '\0' || count >= expected)
            return -1;
        separator = strchr(start, '|');
        if (separator)
            *separator = '\0';
        fields[count++] = start;
        if (!separator)
            break;
        start = separator + 1;
    }
    return count == expected ? 0 : -1;
}

static int
feed_admin_review(const char *request, char *response, size_t response_size)
{
    char copy[2048], *fields[13];
    struct ip_rep_feed_approval proposed;
    struct ip_rep_feed_approval records[IP_REP_FEED_RECOVERY_MAX_SOURCES];
    const struct ip_rep_feed_candidate *candidate;
    enum ip_rep_feed_approval_state old_state = IP_REP_FEED_APPROVAL_UNREVIEWED;
    size_t count = 0, i, bytes, prefixes;
    unsigned long ttl;
    char *end = NULL;
    time_t now = time(NULL), next_review;
    char actor[32];
    int n, found = 0;

    if (!response || response_size == 0)
        return -1;
    (void)snprintf(response, response_size,
        "ERROR invalid review request or field format\n");
    if (!request || strlen(request) >= sizeof(copy))
        return -1;
    (void)snprintf(copy, sizeof(copy), "%s", request);
    if (feed_admin_split_fields(copy, fields, 13) != 0 ||
        strcmp(fields[0], "FEED_REVIEW") != 0 ||
        !feed_admin_token_valid(fields[1], sizeof(proposed.source_id)) ||
        !feed_admin_token_valid(fields[2], sizeof(proposed.endpoint)) ||
        !feed_admin_token_valid(fields[3], sizeof(proposed.independence_group)) ||
        !feed_admin_token_valid(fields[4], sizeof(proposed.license)) ||
        !feed_admin_token_valid(fields[5], sizeof(proposed.attribution)) ||
        !feed_admin_token_valid(fields[6], sizeof(proposed.reviewer)) ||
        !feed_admin_token_valid(fields[7], sizeof(proposed.evidence_url)) ||
        now <= 0 || feed_admin_parse_time(fields[8], &next_review) != 0 ||
        feed_admin_parse_size(fields[9], &bytes) != 0 ||
        feed_admin_parse_size(fields[10], &prefixes) != 0)
        return -1;

    errno = 0;
    ttl = strtoul(fields[11], &end, 10);
    if (errno || !end || *end || ttl == 0 || ttl > UINT_MAX ||
        strcmp(fields[12], "v1") != 0) {
        (void)snprintf(response, response_size,
            "ERROR invalid TTL or protocol version\n");
        return -1;
    }

    candidate = ip_rep_feed_catalog_find(fields[1]);
    if (!candidate || candidate->kind != IP_REP_FEED_CANDIDATE_COMMUNITY) {
        (void)snprintf(response, response_size,
            "ERROR source is not an approved community catalogue candidate\n");
        return -1;
    }

    memset(&proposed, 0, sizeof(proposed));
    (void)snprintf(proposed.source_id, sizeof(proposed.source_id), "%s", fields[1]);
    proposed.catalog_contract_revision = candidate->approval_contract_revision;
    (void)snprintf(proposed.endpoint, sizeof(proposed.endpoint), "%s", fields[2]);
    (void)snprintf(proposed.independence_group, sizeof(proposed.independence_group), "%s", fields[3]);
    (void)snprintf(proposed.license, sizeof(proposed.license), "%s", fields[4]);
    (void)snprintf(proposed.attribution, sizeof(proposed.attribution), "%s", fields[5]);
    (void)snprintf(proposed.reviewer, sizeof(proposed.reviewer), "%s", fields[6]);
    (void)snprintf(proposed.evidence_url, sizeof(proposed.evidence_url), "%s", fields[7]);
    proposed.reviewed_at = now;
    proposed.next_review_at = next_review;
    proposed.max_bytes = bytes;
    proposed.max_prefixes = prefixes;
    proposed.ttl_seconds = (unsigned int)ttl;
    proposed.state = IP_REP_FEED_APPROVAL_REVIEWED;

    if (!ip_rep_feed_approval_valid(&proposed, now)) {
        (void)snprintf(response, response_size,
            "ERROR review metadata rejected: check HTTPS URLs, limits, TTL and review date\n");
        return -1;
    }

    if (ip_rep_feed_policy_restored) {
        count = ip_rep_feed_recovery.approval_count;
        if (count > IP_REP_FEED_RECOVERY_MAX_SOURCES) {
            (void)snprintf(response, response_size,
                "ERROR approval catalogue capacity exceeded\n");
            return -1;
        }
        memcpy(records, ip_rep_feed_recovery.approvals,
            count * sizeof(records[0]));
    }
    for (i = 0; i < count; i++) {
        if (strcmp(records[i].source_id, proposed.source_id) == 0) {
            found = 1;
            old_state = records[i].state;
            if (old_state != IP_REP_FEED_APPROVAL_SUSPENDED ||
                !ip_rep_feed_approval_transition_valid(&records[i],
                    &proposed, now)) {
                (void)snprintf(response, response_size,
                    "ERROR source already reviewed; only a suspended source can be freshly reviewed\n");
                return -1;
            }
            records[i] = proposed;
            break;
        }
    }
    if (!found) {
        if (count >= IP_REP_FEED_RECOVERY_MAX_SOURCES) {
            (void)snprintf(response, response_size,
                "ERROR approval catalogue capacity exceeded\n");
            return -1;
        }
        records[count++] = proposed;
    }

    n = snprintf(actor, sizeof(actor), "uid_%u", cfg.feed_admin_uid);
    if (n < 0 || (size_t)n >= sizeof(actor) ||
        ip_rep_feed_approval_audit_log(actor, "REVIEW",
            proposed.source_id, old_state, IP_REP_FEED_APPROVAL_REVIEWED,
            "REQUESTED") != 0) {
        (void)snprintf(response, response_size, "ERROR audit unavailable\n");
        return -1;
    }
    if (ip_rep_feed_approval_store_save(records, count, now) != 0) {
        (void)snprintf(response, response_size, "ERROR approval persistence failed\n");
        return -1;
    }
    if (ip_rep_feed_recovery_restore(&ip_rep_feed_recovery, now, 3600U) != 0) {
        ip_rep_feed_policy_restored = 0;
        (void)snprintf(response, response_size,
            "ERROR policy saved but recovery failed; refresh disabled\n");
        return -1;
    }
    /*
     * A fresh review after SUSPENDED is an explicit policy reset. Clear only
     * this source's terminal cycle outcome so a prior INVALID/BLOCKED result
     * cannot suppress the newly reviewed configuration.
     */
    if (found && old_state == IP_REP_FEED_APPROVAL_SUSPENDED) {
        for (i = 0; i < ip_rep_feed_recovery.approval_count; i++) {
            if (strcmp(ip_rep_feed_recovery.approvals[i].source_id,
                    proposed.source_id) == 0)
                break;
        }
        if (i == ip_rep_feed_recovery.approval_count ||
            ip_rep_feed_cycle_reset(&ip_rep_feed_recovery.cycle_states[i]) != 0 ||
            ip_rep_feed_cycle_store_save_for_entries(
                ip_rep_feed_recovery.entries,
                ip_rep_feed_recovery.cycle_states,
                ip_rep_feed_recovery.approval_count) != 0) {
            ip_rep_feed_policy_restored = 0;
            (void)snprintf(response, response_size,
                "ERROR review saved but cycle reset could not be persisted; refresh disabled\n");
            return -1;
        }
    }
    ip_rep_feed_policy_restored = 1;
    (void)snprintf(response, response_size,
        "OK reviewed source=%s state=REVIEWED permissions=NONE\n",
        proposed.source_id);
    return 0;
}

static int
feed_admin_transition(const char *request, char *response,
    size_t response_size)
{
    char copy[256], *fields[4];
    struct ip_rep_feed_approval records[IP_REP_FEED_RECOVERY_MAX_SOURCES];
    struct ip_rep_feed_approval proposed;
    const char *action;
    enum ip_rep_feed_approval_state old_state, new_state;
    size_t count, i;
    time_t now = time(NULL);
    char actor[32];
    int n;

    if (!request || strlen(request) >= sizeof(copy) || now <= 0)
        return -1;
    (void)snprintf(copy, sizeof(copy), "%s", request);
    if (feed_admin_split_fields(copy, fields, 4) != 0 ||
        strcmp(fields[0], "FEED_TRANSITION") != 0 ||
        !feed_admin_token_valid(fields[1], IP_REP_FEED_CATALOG_ID_LEN) ||
        !feed_admin_token_valid(fields[2], 32) ||
        strcmp(fields[3], "v1") != 0 || !ip_rep_feed_policy_restored)
        return -1;

    count = ip_rep_feed_recovery.approval_count;
    if (count == 0 || count > IP_REP_FEED_RECOVERY_MAX_SOURCES)
        return -1;
    memcpy(records, ip_rep_feed_recovery.approvals,
        count * sizeof(records[0]));
    for (i = 0; i < count; i++)
        if (strcmp(records[i].source_id, fields[1]) == 0)
            break;
    if (i == count) {
        (void)snprintf(response, response_size, "ERROR source not reviewed\n");
        return -1;
    }

    proposed = records[i];
    old_state = proposed.state;
    action = fields[2];
    if (strcmp(action, "APPROVE_DOWNLOAD") == 0) {
        new_state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
        proposed.download_approved = 1;
        proposed.reputation_approved = 0;
    } else if (strcmp(action, "APPROVE_REPUTATION") == 0) {
        new_state = IP_REP_FEED_APPROVAL_REPUTATION_APPROVED;
        proposed.download_approved = 1;
        proposed.reputation_approved = 1;
    } else if (strcmp(action, "WITHDRAW_REPUTATION") == 0) {
        new_state = IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED;
        proposed.download_approved = 1;
        proposed.reputation_approved = 0;
    } else if (strcmp(action, "WITHDRAW_ALL") == 0) {
        new_state = IP_REP_FEED_APPROVAL_REVIEWED;
        proposed.download_approved = 0;
        proposed.reputation_approved = 0;
    } else if (strcmp(action, "SUSPEND") == 0) {
        new_state = IP_REP_FEED_APPROVAL_SUSPENDED;
        proposed.download_approved = 0;
        proposed.reputation_approved = 0;
    } else {
        return -1;
    }
    proposed.state = new_state;
    if (!ip_rep_feed_approval_transition_valid(&records[i], &proposed, now)) {
        (void)snprintf(response, response_size,
            "ERROR transition not permitted from %s\n",
            feed_admin_approval_state_name(old_state));
        return -1;
    }

    n = snprintf(actor, sizeof(actor), "uid_%u", cfg.feed_admin_uid);
    if (n < 0 || (size_t)n >= sizeof(actor) ||
        ip_rep_feed_approval_audit_log(actor, action, proposed.source_id,
            old_state, new_state, "REQUESTED") != 0) {
        (void)snprintf(response, response_size, "ERROR audit unavailable\n");
        return -1;
    }
    records[i] = proposed;
    if (ip_rep_feed_approval_store_save(records, count, now) != 0) {
        (void)snprintf(response, response_size,
            "ERROR approval persistence failed\n");
        return -1;
    }
    if (ip_rep_feed_recovery_restore(&ip_rep_feed_recovery, now, 3600U) != 0) {
        ip_rep_feed_policy_restored = 0;
        (void)snprintf(response, response_size,
            "ERROR policy saved but recovery failed; refresh disabled\n");
        return -1;
    }
    ip_rep_feed_policy_restored = 1;
    (void)snprintf(response, response_size,
        "OK source=%s state=%s download=%d reputation=%d\n",
        proposed.source_id, feed_admin_approval_state_name(new_state),
        proposed.download_approved, proposed.reputation_approved);
    return 0;
}


static const char *
feed_admin_cycle_result_name(enum ip_rep_feed_cycle_result result)
{
    switch (result) {
    case IP_REP_FEED_CYCLE_SUCCESS: return "SUCCESS";
    case IP_REP_FEED_CYCLE_RETRY: return "RETRY";
    case IP_REP_FEED_CYCLE_BLOCKED: return "BLOCKED";
    case IP_REP_FEED_CYCLE_INVALID: return "INVALID";
    default: return "NEVER";
    }
}

static int
feed_admin_refresh_now(const char *request, char *response,
    size_t response_size)
{
    char copy[128], *fields[3], actor[32];
    enum ip_rep_feed_cycle_result result = IP_REP_FEED_CYCLE_NONE;
    size_t prefix_count = 0, i;
    enum ip_rep_feed_approval_state approval_state =
        IP_REP_FEED_APPROVAL_UNREVIEWED;
    time_t now = time(NULL);
    int n;

    if (!response || response_size == 0)
        return -1;
    (void)snprintf(response, response_size,
        "ERROR invalid manual feed refresh request\n");
    if (!request || strlen(request) >= sizeof(copy) || now <= 0 ||
        !ip_rep_feed_policy_restored || !ip_rep_feed_recovery_ready)
        return -1;
    (void)snprintf(copy, sizeof(copy), "%s", request);
    if (feed_admin_split_fields(copy, fields, 3) != 0 ||
        strcmp(fields[0], "FEED_REFRESH_NOW") != 0 ||
        !feed_admin_token_valid(fields[1], IP_REP_FEED_CATALOG_ID_LEN) ||
        strcmp(fields[2], "v1") != 0)
        return -1;

    for (i = 0; i < ip_rep_feed_recovery.approval_count; i++) {
        if (strcmp(ip_rep_feed_recovery.approvals[i].source_id, fields[1]) == 0) {
            approval_state = ip_rep_feed_recovery.approvals[i].state;
            break;
        }
    }
    n = snprintf(actor, sizeof(actor), "uid_%u", cfg.feed_admin_uid);
    if (n < 0 || (size_t)n >= sizeof(actor))
        return -1;
    if (ip_rep_feed_recovery_refresh_source_durable(&ip_rep_feed_recovery,
            fields[1], now, &result, &prefix_count) != 0) {
        (void)ip_rep_feed_approval_audit_log(actor, "REFRESH_NOW",
            fields[1], approval_state, approval_state, "REJECTED_OR_FAILED");
        (void)snprintf(response, response_size,
            "ERROR manual refresh rejected or could not be persisted\n");
        return -1;
    }
    if (ip_rep_feed_approval_audit_log(actor, "REFRESH_NOW",
            fields[1], approval_state, approval_state,
            feed_admin_cycle_result_name(result)) != 0) {
        (void)snprintf(response, response_size,
            "ERROR refresh completed but audit record failed\n");
        return -1;
    }
    (void)snprintf(response, response_size,
        "OK refresh source=%s cycle=%s prefixes=%zu\n",
        fields[1], feed_admin_cycle_result_name(result), prefix_count);
    return 0;
}

/* Dedicated authenticated endpoint; only closed, validated feed-policy
 * operations are accepted here. It is not the dashboard read-only channel. */
static int
handle_feed_admin_request(const char *request, char *response,
                          size_t response_size, void *context)
{
    size_t i, j, count = 0, used;
    int n;

    (void)context;
    if (!request || !response || response_size == 0)
        return -1;
    if (strncmp(request, "FEED_REVIEW|", 12) == 0)
        return feed_admin_review(request, response, response_size);
    if (strncmp(request, "FEED_TRANSITION|", 16) == 0)
        return feed_admin_transition(request, response, response_size);
    if (strncmp(request, "FEED_REFRESH_NOW|", 17) == 0)
        return feed_admin_refresh_now(request, response, response_size);
    if (strcmp(request, "FEED_ADMIN_STATUS") != 0)
        return -1;

    n = snprintf(response, response_size, "OK admin=1 policy=%s feed_count=",
        ip_rep_feed_policy_restored ? "RESTORED" : "NOT_CONFIGURED");
    if (n < 0 || (size_t)n >= response_size)
        return -1;
    used = (size_t)n;
    for (i = 0; i < ip_rep_feed_catalog_count(); i++) {
        const struct ip_rep_feed_candidate *candidate =
            ip_rep_feed_catalog_get(i);
        const struct ip_rep_feed_approval *approval = NULL;
        const char *state = "UNREVIEWED";
        int download = 0, reputation = 0;

        if (!candidate || candidate->kind != IP_REP_FEED_CANDIDATE_COMMUNITY)
            continue;
        for (j = 0; j < ip_rep_feed_recovery.approval_count; j++) {
            if (strcmp(ip_rep_feed_recovery.approvals[j].source_id,
                       candidate->source_id) == 0) {
                approval = &ip_rep_feed_recovery.approvals[j];
                break;
            }
        }
        if (approval) {
            state = feed_admin_approval_state_name(approval->state);
            download = approval->download_approved;
            reputation = approval->reputation_approved;
        }
        n = snprintf(response + used, response_size - used,
            " feed%zu=%s,%s,%d,%d", count, candidate->source_id,
            state, download, reputation);
        if (n < 0 || (size_t)n >= response_size - used)
            return -1;
        used += (size_t)n;
        count++;
    }
    n = snprintf(response + used, response_size - used, "\n");
    if (n < 0 || (size_t)n >= response_size - used)
        return -1;
    {
        char *field = strstr(response, "feed_count=");
        char *records_start = strstr(response, " feed0=");
        char count_text[16];
        size_t prefix, suffix;
        int count_length = snprintf(count_text, sizeof(count_text), "%zu", count);
        if (!field || count_length < 0 ||
            (size_t)count_length >= sizeof(count_text))
            return -1;
        prefix = (size_t)(field - response) + strlen("feed_count=");
        suffix = records_start ? (size_t)(records_start - response) :
            strlen(response) - 1U;
        memmove(response + prefix + (size_t)count_length,
            response + suffix, strlen(response + suffix) + 1U);
        memcpy(response + prefix, count_text, (size_t)count_length);
    }
    return 0;
}

static enum ip_rep_status
ip_rep_summary_status(const char *status)
{
    if (!status) return IP_REP_STATUS_UNKNOWN;
    if (strcmp(status, "LISTED") == 0) return IP_REP_STATUS_LISTED;
    if (strcmp(status, "NOT_LISTED") == 0) return IP_REP_STATUS_NOT_LISTED;
    if (strcmp(status, "ERROR") == 0) return IP_REP_STATUS_ERROR;
    if (strcmp(status, "STALE") == 0) return IP_REP_STATUS_STALE;
    if (strcmp(status, "UNSUPPORTED") == 0) return IP_REP_STATUS_UNSUPPORTED;
    if (strcmp(status, "UNAVAILABLE") == 0) return IP_REP_STATUS_UNAVAILABLE;
    return IP_REP_STATUS_UNKNOWN;
}

/* Read-only view over the daemon-owned latest observations. The IPC listener
 * runs in the main loop, matching the history manager's single-thread contract. */
static int
readonly_ip_reputation_summary(const char *request, char *response,
    size_t response_size)
{
    const char *address;
    struct ip_rep_observation observations[IP_REPUTATION_SOURCE_MAX];
    struct ip_rep_summary summary;
    size_t observation_count = 0, i, used;
    time_t now = time(NULL);
    int n;

    if (!request || !response || response_size == 0 ||
        strncmp(request, "IP_REPUTATION_SUMMARY ", 22) != 0)
        return -1;
    address = request + 22;
    if (!*address || strlen(address) >= STORAGE_IP_LEN ||
        strpbrk(address, " \t\r\n") ||
        tor_directory_lookup(NULL, 0, address, NULL) < 0 || now <= 0) {
        (void)snprintf(response, response_size,
            "ERROR invalid IP reputation summary address\n");
        return -1;
    }
    if (!ip_rep_history_ready) {
        (void)snprintf(response, response_size,
            "ERROR IP reputation history not ready\n");
        return -1;
    }

    for (i = 0; i < ip_rep_source_count(); i++) {
        const struct ip_rep_source *source = ip_rep_source_at(i);
        struct storage_ip_reputation_observation stored;

        if (!source)
            continue;
        if (source->category == IP_REP_CATEGORY_MALICIOUS &&
            ip_rep_history_latest(address, source->id, &stored) == 0) {
            if (observation_count >= IP_REPUTATION_SOURCE_MAX)
                return -1;
            observations[observation_count].source_id = source->id;
            observations[observation_count].status =
                ip_rep_summary_status(stored.status);
            observations[observation_count].checked_at = stored.checked_at;
            observations[observation_count].fresh_until = stored.fresh_until;
            observation_count++;
        }
    }

    if (ip_rep_aggregate(IP_REP_CATEGORY_MALICIOUS, observations,
            observation_count, now, &summary) != 0) {
        (void)snprintf(response, response_size,
            "ERROR IP reputation aggregation failed\n");
        return -1;
    }

    n = snprintf(response, response_size,
        "OK provider=multisource category=malicious listed=%u evaluated=%u scope_listed=%u errors=%u stale=%u unsupported=%u",
        summary.listed_sources, summary.evaluated_sources,
        summary.scope_listed_sources, summary.error_sources,
        summary.stale_sources, summary.unsupported_sources);
    if (n < 0 || (size_t)n >= response_size)
        return -1;
    used = (size_t)n;

    /* Keep the per-source observations alongside the ratio for drill-down. */
    for (i = 0; i < ip_rep_source_count(); i++) {
        const struct ip_rep_source *source = ip_rep_source_at(i);
        struct storage_ip_reputation_observation stored;
        const char *state = "NEVER";
        if (!source)
            continue;
        if (ip_rep_history_latest(address, source->id, &stored) == 0)
            state = stored.status;
        n = snprintf(response + used, response_size - used,
            " %s=%s", source->id, state);
        if (n < 0 || (size_t)n >= response_size - used)
            return -1;
        used += (size_t)n;
    }
    if (used + 2U > response_size)
        return -1;
    response[used++] = '\n';
    response[used] = '\0';
    return 0;
}

static int
readonly_tor_directory_status(const char *request, char *response,
    size_t response_size)
{
    const char *address;
    size_t prefix_length = sizeof("TOR_DIRECTORY_STATUS ") - 1U;
    size_t count;
    int is_exit = 0, rc;

    if (!request || !response || response_size == 0 ||
        strncmp(request, "TOR_DIRECTORY_STATUS ", prefix_length) != 0)
        return -1;
    address = request + prefix_length;
    if (!*address || strchr(address, ' ') ||
        tor_directory_lookup(NULL, 0, address, NULL) < 0) {
        (void)snprintf(response, response_size,
            "ERROR invalid Tor directory address\n");
        return -1;
    }
    count = tor_directory_runtime_address_count();
    rc = tor_directory_runtime_lookup(address, &is_exit);
    if (rc < 0) {
        (void)snprintf(response, response_size,
            "OK provider=tor_directory state=INCONCLUSIVE addresses=%zu\n",
            count);
        return 0;
    }
    (void)snprintf(response, response_size,
        "OK provider=tor_directory state=%s is_exit=%d addresses=%zu\n",
        rc == 1 ? "TOR_RELAY" : "NOT_TOR_RELAY",
        rc == 1 ? is_exit : 0, count);
    return 0;
}

static int
readonly_service_dependencies_page(const char *request, char *response,
                                   size_t response_size)
{
    struct rc_dependency_service *services = NULL;
    char payload[40U * 1024U];
    char offset_text[24], extra;
    char *end = NULL;
    size_t count = 0, offset, used = 0, i;
    int parsed, n, rc = -1;

    parsed = sscanf(request, "SERVICE_DEPENDENCIES_PAGE %23s%c",
                    offset_text, &extra);
    errno = 0;
    offset = parsed == 1 ? (size_t)strtoul(offset_text, &end, 10) : 0;
    if (parsed != 1 || errno != 0 || !end || end == offset_text ||
        *end != '\0' || offset_text[0] == '-' || offset > RC_DEPENDENCY_SERVICES_MAX) {
        (void)snprintf(response, response_size,
            "ERROR invalid service dependency page request\n");
        return -1;
    }

    services = calloc(RC_DEPENDENCY_SERVICES_MAX, sizeof(*services));
    if (!services)
        return -1;
    if (rc_dependencies_scan("/etc/rc.d", "/usr/local/etc/rc.d",
            services, RC_DEPENDENCY_SERVICES_MAX, &count) != 0) {
        (void)snprintf(response, response_size,
            "ERROR rc.d dependency inventory unavailable or incomplete\n");
        goto out;
    }
    if (offset > count) {
        (void)snprintf(response, response_size,
            "ERROR service dependency offset exceeds record count %zu\n", count);
        goto out;
    }

    for (i = offset; i < count; i++) {
        const struct rc_dependency_metadata *m = &services[i].metadata;
        size_t j;
        n = snprintf(payload + used, sizeof(payload) - used, "%s|%s|",
            services[i].name, services[i].origin);
        if (n < 0 || (size_t)n >= sizeof(payload) - used) goto out;
        used += (size_t)n;
        for (j = 0; j < m->require_count; j++) {
            n = snprintf(payload + used, sizeof(payload) - used, "%s%s",
                j ? "," : "", m->require[j]);
            if (n < 0 || (size_t)n >= sizeof(payload) - used) goto out;
            used += (size_t)n;
        }
        n = snprintf(payload + used, sizeof(payload) - used, "|");
        if (n < 0 || (size_t)n >= sizeof(payload) - used) goto out;
        used += (size_t)n;
        for (j = 0; j < m->before_count; j++) {
            n = snprintf(payload + used, sizeof(payload) - used, "%s%s",
                j ? "," : "", m->before[j]);
            if (n < 0 || (size_t)n >= sizeof(payload) - used) goto out;
            used += (size_t)n;
        }
        n = snprintf(payload + used, sizeof(payload) - used, "|");
        if (n < 0 || (size_t)n >= sizeof(payload) - used) goto out;
        used += (size_t)n;
        for (j = 0; j < m->keyword_count; j++) {
            n = snprintf(payload + used, sizeof(payload) - used, "%s%s",
                j ? "," : "", m->keyword[j]);
            if (n < 0 || (size_t)n >= sizeof(payload) - used) goto out;
            used += (size_t)n;
        }
        n = snprintf(payload + used, sizeof(payload) - used, "\n");
        if (n < 0 || (size_t)n >= sizeof(payload) - used) goto out;
        used += (size_t)n;
    }

    n = snprintf(response, response_size,
        "OK schema=1 dep_state=available dep_total=%zu dep_offset=%zu dep_count=%zu",
        count, offset, count - offset);
    if (n < 0 || (size_t)n >= response_size) goto out;
    {
        size_t response_used = (size_t)n;
        if (audit_page_append_b64(response, response_size, &response_used,
                "dep_b64", payload, used) != 0 ||
            response_used + 2U > response_size)
            goto out;
        response[response_used++] = '\n';
        response[response_used] = '\0';
    }
    rc = 0;
out:
    free(services);
    return rc;
}

static int
readonly_cleanup_ports_work_fstat(const char *path, char *response,
                                  size_t response_size)
{
    char canonical[PATH_MAX], resolved_root[PATH_MAX];
    struct stat st, root_st;
    FTS *tree = NULL;
    FTSENT *entry;
    char *paths[2];
    unsigned int files = 0;
    int busy = 0, rc = -1;
    time_t started = time(NULL);

    if (!path || strncmp(path, "/usr/ports/", 11) != 0 ||
        strlen(path) >= PATH_MAX || strchr(path, '\n') || strchr(path, '\r') ||
        strstr(path, "/../") || strstr(path, "/./") ||
        strstr(path, "//") || strstr(path, "/work/")) {
        (void)snprintf(response, response_size, "ERROR invalid Ports work path\n");
        return -1;
    }
    {
        char copy[PATH_MAX], *save = NULL, *part;
        int components = 0;
        (void)snprintf(copy, sizeof(copy), "%s", path);
        for (part = strtok_r(copy, "/", &save); part;
             part = strtok_r(NULL, "/", &save)) {
            components++;
            if ((components == 3 || components == 4 || components == 5) &&
                (!*part || strcmp(part, ".") == 0 || strcmp(part, "..") == 0)) {
                (void)snprintf(response, response_size, "ERROR invalid Ports path component\n");
                return -1;
            }
        }
        if (components != 5 || strcmp(strrchr(path, '/') + 1, "work") != 0) {
            (void)snprintf(response, response_size, "ERROR path is not a Ports work directory\n");
            return -1;
        }
    }
    if (lstat("/usr/ports", &root_st) != 0 || !S_ISDIR(root_st.st_mode) ||
        S_ISLNK(root_st.st_mode) || !realpath("/usr/ports", resolved_root) ||
        strcmp(resolved_root, "/usr/ports") != 0 ||
        lstat(path, &st) != 0 || !S_ISDIR(st.st_mode) ||
        S_ISLNK(st.st_mode) || !realpath(path, canonical) ||
        strcmp(canonical, path) != 0) {
        (void)snprintf(response, response_size, "ERROR Ports work directory failed validation\n");
        return -1;
    }

    paths[0] = (char *)canonical;
    paths[1] = NULL;
    tree = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
    if (!tree) {
        (void)snprintf(response, response_size, "ERROR cannot open Ports work tree\n");
        return -1;
    }
    for (;;) {
        errno = 0;
        entry = fts_read(tree);
        if (!entry) break;
        if (time(NULL) - started > 60 || files > 5000) {
            (void)snprintf(response, response_size, "ERROR Ports work inspection limit exceeded\n");
            goto out;
        }
        switch (entry->fts_info) {
        case FTS_D:
            break;
        case FTS_DP:
            break;
        case FTS_F: {
            int pfd[2] = { -1, -1 }, status = 0;
            pid_t child;
            char output[4096];
            size_t used = 0;
            struct pollfd pollfd;
            int done = 0;
            files++;
            if (lstat(entry->fts_path, &st) != 0 || !S_ISREG(st.st_mode) ||
                S_ISLNK(st.st_mode)) {
                (void)snprintf(response, response_size, "ERROR file changed during Ports inspection\n");
                goto out;
            }
            if (pipe(pfd) != 0) {
                (void)snprintf(response, response_size, "ERROR cannot create fstat pipe\n");
                goto out;
            }
            child = fork();
            if (child < 0) {
                close(pfd[0]); close(pfd[1]);
                (void)snprintf(response, response_size, "ERROR cannot start fstat\n");
                goto out;
            }
            if (child == 0) {
                close(pfd[0]);
                if (dup2(pfd[1], STDOUT_FILENO) < 0 ||
                    dup2(pfd[1], STDERR_FILENO) < 0) _exit(126);
                close(pfd[1]);
                execl("/usr/bin/fstat", "fstat", "-m", entry->fts_path, (char *)NULL);
                _exit(127);
            }
            close(pfd[1]);
            {
                int flags = fcntl(pfd[0], F_GETFL, 0);
                if (flags < 0 || fcntl(pfd[0], F_SETFL, flags | O_NONBLOCK) != 0) {
                    kill(child, SIGKILL); waitpid(child, NULL, 0); close(pfd[0]);
                    (void)snprintf(response, response_size, "ERROR fstat pipe setup failed\n");
                    goto out;
                }
            }
            pollfd.fd = pfd[0]; pollfd.events = POLLIN | POLLHUP;
            while (!done) {
                int pr;
                /* Each fstat gets a bounded five-second timeout. The
                 * enclosing traversal enforces the overall 60-second limit. */
                pr = poll(&pollfd, 1, 5000);
                if (pr < 0 && errno == EINTR) continue;
                if (pr <= 0) {
                    kill(child, SIGKILL); waitpid(child, &status, 0); close(pfd[0]);
                    (void)snprintf(response, response_size, "ERROR fstat timeout\n");
                    goto out;
                }
                for (;;) {
                    ssize_t nr = read(pfd[0], output + used, sizeof(output) - used - 1);
                    if (nr > 0) {
                        used += (size_t)nr;
                        if (used >= sizeof(output) - 1) {
                            kill(child, SIGKILL); waitpid(child, &status, 0); close(pfd[0]);
                            (void)snprintf(response, response_size, "ERROR fstat output limit exceeded\n");
                            goto out;
                        }
                    } else {
                        if (nr == 0) done = 1;
                        else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                            done = 1;
                        break;
                    }
                }
            }
            close(pfd[0]); output[used] = '\0';
            if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
                WEXITSTATUS(status) != 0 || used == 0) {
                (void)snprintf(response, response_size, "ERROR fstat failed during Ports inspection\n");
                goto out;
            }
            {
                int lines = 0;
                size_t k;
                for (k = 0; k < used; k++) if (output[k] == '\n') lines++;
                if (used && output[used - 1] != '\n') lines++;
                if (lines > 1) busy = 1;
            }
            break;
        }
        case FTS_SL:
        case FTS_SLNONE:
            (void)snprintf(response, response_size, "ERROR symbolic link found in Ports work tree\n");
            goto out;
        default:
            (void)snprintf(response, response_size, "ERROR incomplete or unsupported entry in Ports work tree\n");
            goto out;
        }
    }
    if (errno != 0) {
        (void)snprintf(response, response_size, "ERROR Ports work traversal failed\n");
        goto out;
    }
    if (files == 0) {
        (void)snprintf(response, response_size, "OK FREE\n");
    } else {
        (void)snprintf(response, response_size, busy ? "OK BUSY\n" : "OK FREE\n");
    }
    rc = 0;
out:
    if (tree) fts_close(tree);
    return rc;
}

static int
readonly_cleanup_ports_work_delete(const char *path, char *response,
                                   size_t response_size)
{
    (void)path;
    (void)snprintf(response, response_size,
        "ERROR Ports work deletion is disabled pending descriptor-based quarantine\n");
    return -1;
}

static int
readonly_cleanup_fstat_header_valid(const char *output)
{
    static const char *const columns[] = {
        "USER", "CMD", "PID", "FD", "MOUNT", "INUM", "MODE"
    };
    size_t i;

    if (!output || strncmp(output, "USER", 4) != 0)
        return 0;
    for (i = 0; i < sizeof(columns) / sizeof(columns[0]); i++)
        if (!strstr(output, columns[i]))
            return 0;
    return 1;
}

static int
readonly_cleanup_distfile_fstat(const char *path, char *response,
                                size_t response_size)
{
    struct stat path_st, final_st;
    char canonical[PATH_MAX], root[PATH_MAX];
    const char *roots[] = { "/usr/ports/distfiles", "/var/ports/distfiles" };
    int pipefd[2] = { -1, -1 }, status = 0;
    pid_t child = -1;
    char output[8192];
    size_t used = 0;
    int i, lines = 0, rc = -1, read_error = 0;

    if (!path || !*path || strlen(path) >= PATH_MAX ||
        strchr(path, '\n') || strchr(path, '\r')) {
        (void)snprintf(response, response_size, "ERROR invalid distfile path\n");
        return -1;
    }
    if (lstat(path, &path_st) != 0 || !S_ISREG(path_st.st_mode) ||
        S_ISLNK(path_st.st_mode) || !realpath(path, canonical)) {
        (void)snprintf(response, response_size, "ERROR distfile is not a regular non-symlink file\n");
        return -1;
    }
    {
        int allowed = 0;
        for (i = 0; i < 2; i++) {
            struct stat root_st;
            size_t root_len;
            if (lstat(roots[i], &root_st) != 0 ||
                !S_ISDIR(root_st.st_mode) || S_ISLNK(root_st.st_mode) ||
                !realpath(roots[i], root))
                continue;
            root_len = strlen(root);
            if (strncmp(canonical, root, root_len) == 0 &&
                canonical[root_len] == '/') {
                allowed = 1;
                break;
            }
        }
        if (!allowed) {
            (void)snprintf(response, response_size, "ERROR distfile path outside approved directories\n");
            return -1;
        }
    }
    if (pipe(pipefd) != 0)
        goto out;
    child = fork();
    if (child < 0)
        goto out;
    if (child == 0) {
        (void)close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0 ||
            dup2(pipefd[1], STDERR_FILENO) < 0)
            _exit(126);
        (void)close(pipefd[1]);
        execl("/usr/bin/fstat", "fstat", "-m", canonical, (char *)NULL);
        _exit(127);
    }
    (void)close(pipefd[1]);
    pipefd[1] = -1;
    {
        int flags = fcntl(pipefd[0], F_GETFL, 0);
        if (flags < 0 || fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK) != 0) {
            (void)kill(child, SIGKILL);
            (void)waitpid(child, NULL, 0);
            child = -1;
            goto out;
        }
    }
    {
        struct pollfd pfd;
        int finished = 0;
        pfd.fd = pipefd[0];
        pfd.events = POLLIN | POLLHUP;
        while (!finished) {
            int pr = poll(&pfd, 1, 5000);
            if (pr < 0 && errno == EINTR)
                continue;
            if (pr <= 0) {
                (void)kill(child, SIGKILL);
                (void)waitpid(child, &status, 0);
                child = -1;
                (void)snprintf(response, response_size, "ERROR fstat timeout\n");
                goto out;
            }
            for (;;) {
                ssize_t nr = read(pipefd[0], output + used,
                                  sizeof(output) - used - 1U);
                if (nr > 0) {
                    used += (size_t)nr;
                    if (used >= sizeof(output) - 1U) {
                        (void)kill(child, SIGKILL);
                        (void)waitpid(child, &status, 0);
                        child = -1;
                        (void)snprintf(response, response_size, "ERROR fstat output exceeded limit\n");
                        goto out;
                    }
                    continue;
                }
                if (nr == 0)
                    finished = 1;
                else if (errno == EINTR)
                    continue;
                else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    read_error = errno;
                    finished = 1;
                }
                break;
            }
        }
    }
    output[used] = '\0';
    if (read_error != 0) {
        errno = read_error;
        (void)snprintf(response, response_size, "ERROR could not read fstat result\n");
        goto out;
    }
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        child = -1;
        (void)snprintf(response, response_size, "ERROR fstat execution failed\n");
        goto out;
    }
    child = -1;
    if (used == 0) {
        (void)snprintf(response, response_size, "ERROR fstat returned no data\n");
        goto out;
    }
    if (lstat(path, &final_st) != 0 ||
        !S_ISREG(final_st.st_mode) || S_ISLNK(final_st.st_mode) ||
        path_st.st_dev != final_st.st_dev || path_st.st_ino != final_st.st_ino ||
        path_st.st_size != final_st.st_size ||
        path_st.st_mtim.tv_sec != final_st.st_mtim.tv_sec ||
        path_st.st_mtim.tv_nsec != final_st.st_mtim.tv_nsec ||
        path_st.st_ctim.tv_sec != final_st.st_ctim.tv_sec ||
        path_st.st_ctim.tv_nsec != final_st.st_ctim.tv_nsec) {
        (void)snprintf(response, response_size, "ERROR distfile changed during fstat\n");
        goto out;
    }
    for (i = 0; (size_t)i < used; i++)
        if (output[i] == '\n')
            lines++;
    if (used > 0 && output[used - 1] != '\n')
        lines++;
    if (lines > 1) {
        (void)snprintf(response, response_size, "OK BUSY\n");
        rc = 0;
    } else if (lines == 1 && readonly_cleanup_fstat_header_valid(output)) {
        (void)snprintf(response, response_size, "OK FREE\n");
        rc = 0;
    } else {
        (void)snprintf(response, response_size, "ERROR fstat output format is ambiguous\n");
        goto out;
    }
out:
    if (child > 0) {
        (void)kill(child, SIGKILL);
        (void)waitpid(child, NULL, 0);
    }
    if (pipefd[0] >= 0) close(pipefd[0]);
    if (pipefd[1] >= 0) close(pipefd[1]);
    return rc;
}


static int
readonly_cleanup_path_is_free(const char *path, const struct stat *expected,
                              char *response, size_t response_size);

static int
readonly_cleanup_distfile_delete(const char *request, char *response,
                                 size_t response_size)
{
    unsigned long long dev, ino, size, uid;
    long long mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
    int consumed = 0, rootfd = -1, parentfd = -1, quarantinefd = -1;
    int walkfd = -1, moved = 0, rc = -1;
    char path[PATH_MAX], canonical[PATH_MAX], root[PATH_MAX];
    char relative[PATH_MAX], parent_relative[PATH_MAX], quarantine_name[96];
    char *slash, *base, *saveptr = NULL, *component;
    const char *roots[] = { "/usr/ports/distfiles", "/var/ports/distfiles" };
    struct stat expected, current, root_st, parent_st, quarantine_st;
    size_t root_len = 0;
    int root_index = -1, i;

    if (response_size > 0)
        response[0] = '\0';
    if (!request || sscanf(request, "%llu %llu %llu %lld %lld %lld %lld %llu %n",
            &dev, &ino, &size, &mtime_sec, &mtime_nsec, &ctime_sec,
            &ctime_nsec, &uid, &consumed) != 8 || consumed <= 0 ||
        !request[consumed] || strlen(request + consumed) >= sizeof(path) ||
        strchr(request + consumed, '\n') || strchr(request + consumed, '\r')) {
        (void)snprintf(response, response_size, "ERROR invalid distfile cleanup request\n");
        return -1;
    }
    (void)snprintf(path, sizeof(path), "%s", request + consumed);
    if (!realpath(path, canonical) || strcmp(path, canonical) != 0 ||
        lstat(path, &current) != 0 || !S_ISREG(current.st_mode) ||
        S_ISLNK(current.st_mode)) {
        (void)snprintf(response, response_size, "ERROR distfile path is not a canonical regular file\n");
        return -1;
    }
    expected.st_dev = (dev_t)dev;
    expected.st_ino = (ino_t)ino;
    expected.st_size = (off_t)size;
    expected.st_uid = (uid_t)uid;
    expected.st_mtim.tv_sec = (time_t)mtime_sec;
    expected.st_mtim.tv_nsec = (long)mtime_nsec;
    expected.st_ctim.tv_sec = (time_t)ctime_sec;
    expected.st_ctim.tv_nsec = (long)ctime_nsec;
    if (current.st_dev != expected.st_dev || current.st_ino != expected.st_ino ||
        current.st_size != expected.st_size || current.st_uid != expected.st_uid ||
        current.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        current.st_mtim.tv_nsec != expected.st_mtim.tv_nsec ||
        current.st_ctim.tv_sec != expected.st_ctim.tv_sec ||
        current.st_ctim.tv_nsec != expected.st_ctim.tv_nsec) {
        (void)snprintf(response, response_size, "ERROR distfile changed since analysis\n");
        return -1;
    }
    for (i = 0; i < 2; i++) {
        struct stat st;
        size_t n;
        if (lstat(roots[i], &st) != 0 || !S_ISDIR(st.st_mode) ||
            S_ISLNK(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0022) != 0 ||
            !realpath(roots[i], root))
            continue;
        n = strlen(root);
        if (strcmp(root, roots[i]) == 0 &&
            strncmp(canonical, root, n) == 0 && canonical[n] == '/') {
            root_index = i;
            root_len = n;
            break;
        }
    }
    if (root_index < 0) {
        (void)snprintf(response, response_size, "ERROR distfile is outside protected approved roots\n");
        return -1;
    }
    (void)snprintf(relative, sizeof(relative), "%s", canonical + root_len + 1);
    slash = strrchr(relative, '/');
    if (slash) {
        if (slash == relative || !slash[1]) {
            (void)snprintf(response, response_size, "ERROR invalid distfile parent path\n");
            return -1;
        }
        *slash = '\0';
        base = slash + 1;
        (void)snprintf(parent_relative, sizeof(parent_relative), "%s", relative);
    } else {
        if (!*relative) {
            (void)snprintf(response, response_size, "ERROR invalid distfile name\n");
            return -1;
        }
        base = relative;
        parent_relative[0] = '\0';
    }
    rootfd = open(roots[root_index], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (rootfd < 0 || fstat(rootfd, &root_st) != 0 ||
        !S_ISDIR(root_st.st_mode) || root_st.st_uid != 0 ||
        (root_st.st_mode & 0022) != 0) {
        (void)snprintf(response, response_size, "ERROR cannot anchor protected distfiles root\n");
        goto out;
    }
    walkfd = dup(rootfd);
    if (walkfd < 0) goto out;
    component = parent_relative[0] ? strtok_r(parent_relative, "/", &saveptr) : NULL;
    while (component) {
        int nextfd;
        if (!*component || strcmp(component, ".") == 0 || strcmp(component, "..") == 0)
            goto out;
        nextfd = openat(walkfd, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (nextfd < 0) goto out;
        if (fstat(nextfd, &parent_st) != 0 || !S_ISDIR(parent_st.st_mode) ||
            parent_st.st_uid != 0 || (parent_st.st_mode & 0022) != 0 ||
            parent_st.st_dev != root_st.st_dev) {
            close(nextfd);
            goto out;
        }
        close(walkfd);
        walkfd = nextfd;
        component = strtok_r(NULL, "/", &saveptr);
    }
    parentfd = walkfd;
    walkfd = -1;
    if (fstatat(parentfd, base, &current, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(current.st_mode) || current.st_dev != expected.st_dev ||
        current.st_ino != expected.st_ino || current.st_size != expected.st_size ||
        current.st_uid != expected.st_uid ||
        current.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        current.st_mtim.tv_nsec != expected.st_mtim.tv_nsec ||
        current.st_ctim.tv_sec != expected.st_ctim.tv_sec ||
        current.st_ctim.tv_nsec != expected.st_ctim.tv_nsec) {
        (void)snprintf(response, response_size, "ERROR distfile changed during path validation\n");
        goto out;
    }
    if (readonly_cleanup_path_is_free(canonical, &expected, response, response_size) != 0)
        goto out;
    if (mkdirat(rootfd, ".airbotz-distfile-quarantine", 0700) != 0 && errno != EEXIST) {
        (void)snprintf(response, response_size, "ERROR cannot create distfile quarantine\n");
        goto out;
    }
    quarantinefd = openat(rootfd, ".airbotz-distfile-quarantine",
                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (quarantinefd < 0 || fstat(quarantinefd, &quarantine_st) != 0 ||
        !S_ISDIR(quarantine_st.st_mode) || quarantine_st.st_uid != 0 ||
        (quarantine_st.st_mode & 0777) != 0700 ||
        quarantine_st.st_dev != root_st.st_dev) {
        (void)snprintf(response, response_size, "ERROR distfile quarantine is not protected\n");
        goto out;
    }
    (void)snprintf(quarantine_name, sizeof(quarantine_name),
                   "dist-%ld-%llu-%llu", (long)getpid(), dev, ino);
    if (fstatat(quarantinefd, quarantine_name, &current, AT_SYMLINK_NOFOLLOW) == 0 ||
        errno != ENOENT) {
        (void)snprintf(response, response_size, "ERROR distfile quarantine name collision\n");
        goto out;
    }
    if (renameat(parentfd, base, quarantinefd, quarantine_name) != 0) {
        (void)snprintf(response, response_size, "ERROR cannot move distfile into quarantine\n");
        goto out;
    }
    moved = 1;
    if (fstatat(quarantinefd, quarantine_name, &current, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(current.st_mode) || current.st_dev != expected.st_dev ||
        current.st_ino != expected.st_ino || current.st_size != expected.st_size ||
        current.st_uid != expected.st_uid ||
        current.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        current.st_mtim.tv_nsec != expected.st_mtim.tv_nsec ||
        current.st_ctim.tv_sec != expected.st_ctim.tv_sec ||
        current.st_ctim.tv_nsec != expected.st_ctim.tv_nsec) {
        if (fstatat(parentfd, base, &current, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT &&
            renameat(quarantinefd, quarantine_name, parentfd, base) == 0) {
            moved = 0;
            (void)snprintf(response, response_size,
                "ERROR distfile changed during quarantine; original was restored\n");
        } else {
            (void)snprintf(response, response_size,
                "ERROR distfile retained in protected quarantine: %s/.airbotz-distfile-quarantine/%s\n",
                roots[root_index], quarantine_name);
        }
        goto out;
    }
    {
        char quarantined_path[PATH_MAX];
        if (fstatat(quarantinefd, quarantine_name, &current, AT_SYMLINK_NOFOLLOW) != 0) {
            (void)snprintf(response, response_size, "ERROR cannot revalidate quarantined distfile\n");
            goto out;
        }
        (void)snprintf(quarantined_path, sizeof(quarantined_path),
            "%s/.airbotz-distfile-quarantine/%s", roots[root_index], quarantine_name);
        if (readonly_cleanup_path_is_free(quarantined_path, &current,
                                          response, response_size) != 0)
            goto out;
    }
    if (unlinkat(quarantinefd, quarantine_name, 0) != 0) {
        (void)snprintf(response, response_size, "ERROR verified distfile remains in protected quarantine\n");
        goto out;
    }
    moved = 0;
    (void)unlinkat(rootfd, ".airbotz-distfile-quarantine", AT_REMOVEDIR);
    (void)snprintf(response, response_size, "OK DELETED\n");
    rc = 0;
out:
    if (rc != 0 && response_size > 0 && response[0] == '\0')
        (void)snprintf(response, response_size,
            "ERROR distfile quarantine validation failed; no deletion was performed\n");
    if (moved && quarantinefd >= 0 && parentfd >= 0) {
        if (fstatat(parentfd, base, &current, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT &&
            renameat(quarantinefd, quarantine_name, parentfd, base) == 0) {
            moved = 0;
            if (rc != 0)
                (void)snprintf(response, response_size,
                    "ERROR distfile cleanup failed; original was restored\n");
        } else {
            (void)snprintf(response, response_size,
                "ERROR distfile retained in protected quarantine\n");
        }
    }
    if (quarantinefd >= 0) close(quarantinefd);
    if (walkfd >= 0) close(walkfd);
    if (parentfd >= 0) close(parentfd);
    if (rootfd >= 0) close(rootfd);
    return rc;
}

static int
readonly_cleanup_path_is_free(const char *path, const struct stat *expected,
                              char *response, size_t response_size)
{
    int pipefd[2] = { -1, -1 }, status = 0, lines = 0, rc = -1, read_error = 0;
    pid_t child = -1;
    char output[8192];
    size_t used = 0;
    struct stat after;

    if (!path || !expected || strlen(path) >= PATH_MAX ||
        strchr(path, '\n') || strchr(path, '\r')) {
        (void)snprintf(response, response_size, "ERROR invalid active-file check path\n");
        return -1;
    }
    if (pipe(pipefd) != 0) {
        (void)snprintf(response, response_size, "ERROR cannot start active-file check\n");
        return -1;
    }
    child = fork();
    if (child < 0) {
        (void)snprintf(response, response_size, "ERROR cannot start active-file check\n");
        goto out;
    }
    if (child == 0) {
        (void)close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0 ||
            dup2(pipefd[1], STDERR_FILENO) < 0)
            _exit(126);
        (void)close(pipefd[1]);
        execl("/usr/bin/fstat", "fstat", "-m", path, (char *)NULL);
        _exit(127);
    }
    (void)close(pipefd[1]);
    pipefd[1] = -1;
    {
        int flags = fcntl(pipefd[0], F_GETFL, 0);
        if (flags < 0 || fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK) != 0) {
            (void)snprintf(response, response_size, "ERROR cannot monitor active-file check\n");
            goto out;
        }
    }
    {
        struct pollfd pfd;
        int finished = 0;
        pfd.fd = pipefd[0];
        pfd.events = POLLIN | POLLHUP;
        while (!finished) {
            int pr = poll(&pfd, 1, 5000);
            if (pr < 0 && errno == EINTR)
                continue;
            if (pr <= 0) {
                (void)snprintf(response, response_size, "ERROR active-file check timed out\n");
                goto out;
            }
            for (;;) {
                ssize_t nr = read(pipefd[0], output + used,
                                  sizeof(output) - used - 1U);
                if (nr > 0) {
                    used += (size_t)nr;
                    if (used >= sizeof(output) - 1U) {
                        (void)snprintf(response, response_size, "ERROR active-file check output exceeded limit\n");
                        goto out;
                    }
                    continue;
                }
                if (nr == 0)
                    finished = 1;
                else if (errno == EINTR)
                    continue;
                else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    read_error = errno;
                    finished = 1;
                }
                break;
            }
        }
    }
    output[used] = '\0';
    if (read_error != 0) {
        errno = read_error;
        (void)snprintf(response, response_size, "ERROR could not read active-file check result\n");
        goto out;
    }
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        child = -1;
        (void)snprintf(response, response_size, "ERROR active-file check failed\n");
        goto out;
    }
    child = -1;
    if (used == 0) {
        (void)snprintf(response, response_size, "ERROR active-file check returned no data\n");
        goto out;
    }
    if (lstat(path, &after) != 0 ||
        (!S_ISREG(after.st_mode) && !S_ISDIR(after.st_mode)) ||
        S_ISLNK(after.st_mode) || after.st_dev != expected->st_dev ||
        after.st_ino != expected->st_ino || after.st_size != expected->st_size ||
        after.st_uid != expected->st_uid ||
        after.st_mtim.tv_sec != expected->st_mtim.tv_sec ||
        after.st_mtim.tv_nsec != expected->st_mtim.tv_nsec ||
        after.st_ctim.tv_sec != expected->st_ctim.tv_sec ||
        after.st_ctim.tv_nsec != expected->st_ctim.tv_nsec) {
        (void)snprintf(response, response_size, "ERROR file changed during active-file check\n");
        goto out;
    }
    {
        size_t i;
        for (i = 0; i < used; i++)
            if (output[i] == '\n')
                lines++;
        if (used > 0 && output[used - 1] != '\n')
            lines++;
    }
    if (lines > 1) {
        (void)snprintf(response, response_size, "ERROR file is currently in use; it was not deleted\n");
        goto out;
    }
    if (lines != 1 || !readonly_cleanup_fstat_header_valid(output)) {
        (void)snprintf(response, response_size, "ERROR active-file check result is ambiguous\n");
        goto out;
    }
    rc = 0;
out:
    if (child > 0) {
        (void)kill(child, SIGKILL);
        (void)waitpid(child, NULL, 0);
    }
    if (pipefd[0] >= 0) close(pipefd[0]);
    if (pipefd[1] >= 0) close(pipefd[1]);
    return rc;
}


static int
readonly_cleanup_tmp_delete(const char *request, char *response,
                            size_t response_size)
{
    unsigned long long dev, ino, size, uid;
    long long mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
    int consumed = 0, tmpfd = -1, parentfd = -1, quarantinefd = -1;
    int moved = 0, rc = -1, walkfd = -1;
    char path[PATH_MAX], parent[PATH_MAX], canonical_parent[PATH_MAX];
    char relative_parent[PATH_MAX], quarantine_name[96], *slash, *base;
    char *saveptr = NULL, *component;
    struct stat expected, current, parent_st, tmp_st, quarantine_st;

    if (!request || sscanf(request, "%llu %llu %llu %lld %lld %lld %lld %llu %n",
            &dev, &ino, &size, &mtime_sec, &mtime_nsec, &ctime_sec,
            &ctime_nsec, &uid, &consumed) != 8 || consumed <= 0 ||
        !request[consumed] || strlen(request + consumed) >= sizeof(path) ||
        strchr(request + consumed, '\n') || strchr(request + consumed, '\r')) {
        (void)snprintf(response, response_size, "ERROR invalid temporary cleanup request\n");
        return -1;
    }
    (void)snprintf(path, sizeof(path), "%s", request + consumed);
    if (uid != (unsigned long long)cfg.readonly_socket_uid) {
        (void)snprintf(response, response_size,
                       "ERROR cleanup request UID does not match the dashboard owner\n");
        return -1;
    }
    if (strncmp(path, "/tmp/", 5) != 0 || strstr(path, "/../") ||
        strcmp(path + strlen(path) - 3, "/..") == 0 ||
        lstat("/tmp", &tmp_st) != 0 || !S_ISDIR(tmp_st.st_mode) ||
        S_ISLNK(tmp_st.st_mode) || tmp_st.st_uid != 0 ||
        (tmp_st.st_mode & S_ISVTX) == 0 || !realpath("/tmp", parent) ||
        strcmp(parent, "/tmp") != 0) {
        (void)snprintf(response, response_size, "ERROR path is not a protected /tmp entry\n");
        return -1;
    }
    if (lstat(path, &current) != 0 || !S_ISREG(current.st_mode) ||
        S_ISLNK(current.st_mode)) {
        (void)snprintf(response, response_size, "ERROR temporary file is not a regular file\n");
        return -1;
    }
    expected.st_dev = (dev_t)dev;
    expected.st_ino = (ino_t)ino;
    expected.st_size = (off_t)size;
    expected.st_uid = (uid_t)uid;
    expected.st_mtim.tv_sec = (time_t)mtime_sec;
    expected.st_mtim.tv_nsec = (long)mtime_nsec;
    expected.st_ctim.tv_sec = (time_t)ctime_sec;
    expected.st_ctim.tv_nsec = (long)ctime_nsec;
    if (current.st_dev != expected.st_dev || current.st_ino != expected.st_ino ||
        current.st_size != expected.st_size || current.st_uid != expected.st_uid ||
        current.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        current.st_mtim.tv_nsec != expected.st_mtim.tv_nsec ||
        current.st_ctim.tv_sec != expected.st_ctim.tv_sec ||
        current.st_ctim.tv_nsec != expected.st_ctim.tv_nsec) {
        (void)snprintf(response, response_size, "ERROR temporary file changed since analysis\n");
        return -1;
    }

    (void)snprintf(parent, sizeof(parent), "%s", path);
    slash = strrchr(parent, '/');
    if (!slash || slash == parent) {
        (void)snprintf(response, response_size, "ERROR invalid temporary parent\n");
        return -1;
    }
    *slash = '\0';
    base = slash + 1;
    if (!*base || !realpath(parent, canonical_parent) ||
        (strcmp(canonical_parent, "/tmp") != 0 &&
         strncmp(canonical_parent, "/tmp/", 5) != 0)) {
        (void)snprintf(response, response_size, "ERROR temporary parent escaped /tmp\n");
        return -1;
    }
    tmpfd = open("/tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tmpfd < 0 || fstat(tmpfd, &tmp_st) != 0) {
        (void)snprintf(response, response_size, "ERROR cannot anchor /tmp\n");
        goto out;
    }
    walkfd = dup(tmpfd);
    if (walkfd < 0) {
        (void)snprintf(response, response_size, "ERROR cannot duplicate /tmp descriptor\n");
        goto out;
    }
    if (strcmp(canonical_parent, "/tmp") != 0) {
        (void)snprintf(relative_parent, sizeof(relative_parent), "%s", canonical_parent + 5);
        component = strtok_r(relative_parent, "/", &saveptr);
        while (component) {
            int nextfd;
            if (!*component || strcmp(component, ".") == 0 ||
                strcmp(component, "..") == 0) {
                (void)snprintf(response, response_size, "ERROR invalid temporary parent component\n");
                goto out;
            }
            nextfd = openat(walkfd, component,
                            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (nextfd < 0) {
                (void)snprintf(response, response_size, "ERROR temporary parent changed during validation\n");
                goto out;
            }
            close(walkfd);
            walkfd = nextfd;
            component = strtok_r(NULL, "/", &saveptr);
        }
    }
    parentfd = walkfd;
    walkfd = -1;
    if (fstat(parentfd, &parent_st) != 0 || !S_ISDIR(parent_st.st_mode) ||
        tmp_st.st_dev != parent_st.st_dev) {
        (void)snprintf(response, response_size, "ERROR cannot anchor temporary parent\n");
        goto out;
    }
    if (readonly_cleanup_path_is_free(path, &expected, response, response_size) != 0)
        goto out;
    if (mkdirat(tmpfd, ".airbotz-cleanup-quarantine", 0700) != 0 && errno != EEXIST) {
        (void)snprintf(response, response_size, "ERROR cannot create protected cleanup quarantine\n");
        goto out;
    }
    quarantinefd = openat(tmpfd, ".airbotz-cleanup-quarantine",
                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (quarantinefd < 0 || fstat(quarantinefd, &quarantine_st) != 0 ||
        !S_ISDIR(quarantine_st.st_mode) || quarantine_st.st_uid != 0 ||
        (quarantine_st.st_mode & 0777) != 0700 ||
        quarantine_st.st_dev != tmp_st.st_dev) {
        (void)snprintf(response, response_size, "ERROR cleanup quarantine is not protected\n");
        goto out;
    }

    (void)snprintf(quarantine_name, sizeof(quarantine_name),
                   "tmp-%ld-%llu-%llu", (long)getpid(), dev, ino);
    if (fstatat(quarantinefd, quarantine_name, &current, AT_SYMLINK_NOFOLLOW) == 0 ||
        errno != ENOENT) {
        (void)snprintf(response, response_size, "ERROR quarantine name collision\n");
        goto out;
    }
    if (renameat(parentfd, base, quarantinefd, quarantine_name) != 0) {
        (void)snprintf(response, response_size, "ERROR cannot move temporary file into quarantine\n");
        goto out;
    }
    moved = 1;
    if (fstatat(quarantinefd, quarantine_name, &current, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(current.st_mode) || current.st_dev != expected.st_dev ||
        current.st_ino != expected.st_ino || current.st_size != expected.st_size ||
        current.st_uid != expected.st_uid ||
        current.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        current.st_mtim.tv_nsec != expected.st_mtim.tv_nsec) {
        /*
         * Rename may update ctime on the moved inode. The pre-rename
         * comparison checked ctime; after the move, dev/inode/size/uid/mtime
         * bind the quarantined object to the analyzed file.
         */
        if (fstatat(parentfd, base, &current, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT &&
            renameat(quarantinefd, quarantine_name, parentfd, base) == 0) {
            moved = 0;
            (void)snprintf(response, response_size,
                           "ERROR file changed during quarantine; original file was restored\n");
        } else {
            (void)snprintf(response, response_size,
                           "ERROR file changed; retained in protected quarantine: /tmp/.airbotz-cleanup-quarantine/%s\n",
                           quarantine_name);
        }
        goto out;
    }
    {
        char quarantined_path[PATH_MAX];
        if (fstatat(quarantinefd, quarantine_name, &current, AT_SYMLINK_NOFOLLOW) != 0) {
            (void)snprintf(response, response_size, "ERROR cannot revalidate quarantined temporary file\n");
            goto out;
        }
        (void)snprintf(quarantined_path, sizeof(quarantined_path),
                       "/tmp/.airbotz-cleanup-quarantine/%s", quarantine_name);
        if (readonly_cleanup_path_is_free(quarantined_path, &current,
                                          response, response_size) != 0)
            goto out;
    }
    if (unlinkat(quarantinefd, quarantine_name, 0) != 0) {
        (void)snprintf(response, response_size,
                       "ERROR verified file remains in protected quarantine\n");
        goto out;
    }
    moved = 0;
    /*
     * The quarantine is private and this IPC handler serializes requests.
     * Remove the empty directory after a successful operation; if anything
     * unexpected remains, leave it protected rather than forcing cleanup.
     */
    (void)unlinkat(tmpfd, ".airbotz-cleanup-quarantine", AT_REMOVEDIR);
    (void)snprintf(response, response_size, "OK DELETED\n");
    rc = 0;
out:
    if (moved && quarantinefd >= 0 && parentfd >= 0) {
        if (fstatat(parentfd, base, &current, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT &&
            renameat(quarantinefd, quarantine_name, parentfd, base) == 0) {
            moved = 0;
            if (rc != 0)
                (void)snprintf(response, response_size,
                               "ERROR cleanup failed; original file was restored\n");
        } else {
            (void)snprintf(response, response_size,
                           "ERROR file retained in protected quarantine: /tmp/.airbotz-cleanup-quarantine/%s\n",
                           quarantine_name);
        }
    }
    if (quarantinefd >= 0) close(quarantinefd);
    if (walkfd >= 0) close(walkfd);
    if (parentfd >= 0) close(parentfd);
    if (tmpfd >= 0) close(tmpfd);
    return rc;
}

static int
readonly_cleanup_tmp_empty_dir_delete(const char *request, char *response,
                            size_t response_size)
{
    unsigned long long dev, ino, size, uid;
    long long mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
    int consumed = 0, tmpfd = -1, parentfd = -1, quarantinefd = -1;
    int moved = 0, rc = -1, walkfd = -1;
    char path[PATH_MAX], parent[PATH_MAX], canonical_parent[PATH_MAX];
    char relative_parent[PATH_MAX], quarantine_name[96], *slash, *base;
    char *saveptr = NULL, *component;
    struct stat expected, current, parent_st, tmp_st, quarantine_st;

    if (!request || sscanf(request, "%llu %llu %llu %lld %lld %lld %lld %llu %n",
            &dev, &ino, &size, &mtime_sec, &mtime_nsec, &ctime_sec,
            &ctime_nsec, &uid, &consumed) != 8 || consumed <= 0 ||
        !request[consumed] || strlen(request + consumed) >= sizeof(path) ||
        strchr(request + consumed, '\n') || strchr(request + consumed, '\r')) {
        (void)snprintf(response, response_size, "ERROR invalid temporary directory cleanup request\n");
        return -1;
    }
    (void)snprintf(path, sizeof(path), "%s", request + consumed);
    if (uid != (unsigned long long)cfg.readonly_socket_uid) {
        (void)snprintf(response, response_size,
                       "ERROR cleanup request UID does not match the dashboard owner\n");
        return -1;
    }
    if (strncmp(path, "/tmp/", 5) != 0 || strstr(path, "/../") ||
        strcmp(path + strlen(path) - 3, "/..") == 0 ||
        lstat("/tmp", &tmp_st) != 0 || !S_ISDIR(tmp_st.st_mode) ||
        S_ISLNK(tmp_st.st_mode) || tmp_st.st_uid != 0 ||
        (tmp_st.st_mode & S_ISVTX) == 0 || !realpath("/tmp", parent) ||
        strcmp(parent, "/tmp") != 0) {
        (void)snprintf(response, response_size, "ERROR path is not a protected /tmp entry\n");
        return -1;
    }
    if (lstat(path, &current) != 0 || !S_ISDIR(current.st_mode) ||
        S_ISLNK(current.st_mode)) {
        (void)snprintf(response, response_size, "ERROR temporary directory is not a directory\n");
        return -1;
    }
    expected.st_dev = (dev_t)dev;
    expected.st_ino = (ino_t)ino;
    expected.st_size = (off_t)size;
    expected.st_uid = (uid_t)uid;
    expected.st_mtim.tv_sec = (time_t)mtime_sec;
    expected.st_mtim.tv_nsec = (long)mtime_nsec;
    expected.st_ctim.tv_sec = (time_t)ctime_sec;
    expected.st_ctim.tv_nsec = (long)ctime_nsec;
    if (current.st_dev != expected.st_dev || current.st_ino != expected.st_ino ||
        current.st_size != expected.st_size || current.st_uid != expected.st_uid ||
        current.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        current.st_mtim.tv_nsec != expected.st_mtim.tv_nsec ||
        current.st_ctim.tv_sec != expected.st_ctim.tv_sec ||
        current.st_ctim.tv_nsec != expected.st_ctim.tv_nsec) {
        (void)snprintf(response, response_size, "ERROR temporary directory changed since analysis\n");
        return -1;
    }

    (void)snprintf(parent, sizeof(parent), "%s", path);
    slash = strrchr(parent, '/');
    if (!slash || slash == parent) {
        (void)snprintf(response, response_size, "ERROR invalid temporary parent\n");
        return -1;
    }
    *slash = '\0';
    base = slash + 1;
    if (!*base || !realpath(parent, canonical_parent) ||
        (strcmp(canonical_parent, "/tmp") != 0 &&
         strncmp(canonical_parent, "/tmp/", 5) != 0)) {
        (void)snprintf(response, response_size, "ERROR temporary parent escaped /tmp\n");
        return -1;
    }
    tmpfd = open("/tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tmpfd < 0 || fstat(tmpfd, &tmp_st) != 0) {
        (void)snprintf(response, response_size, "ERROR cannot anchor /tmp\n");
        goto out;
    }
    walkfd = dup(tmpfd);
    if (walkfd < 0) {
        (void)snprintf(response, response_size, "ERROR cannot duplicate /tmp descriptor\n");
        goto out;
    }
    if (strcmp(canonical_parent, "/tmp") != 0) {
        (void)snprintf(relative_parent, sizeof(relative_parent), "%s", canonical_parent + 5);
        component = strtok_r(relative_parent, "/", &saveptr);
        while (component) {
            int nextfd;
            if (!*component || strcmp(component, ".") == 0 ||
                strcmp(component, "..") == 0) {
                (void)snprintf(response, response_size, "ERROR invalid temporary parent component\n");
                goto out;
            }
            nextfd = openat(walkfd, component,
                            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (nextfd < 0) {
                (void)snprintf(response, response_size, "ERROR temporary parent changed during validation\n");
                goto out;
            }
            close(walkfd);
            walkfd = nextfd;
            component = strtok_r(NULL, "/", &saveptr);
        }
    }
    parentfd = walkfd;
    walkfd = -1;
    if (fstat(parentfd, &parent_st) != 0 || !S_ISDIR(parent_st.st_mode) ||
        tmp_st.st_dev != parent_st.st_dev) {
        (void)snprintf(response, response_size, "ERROR cannot anchor temporary parent\n");
        goto out;
    }
    if (mkdirat(tmpfd, ".airbotz-cleanup-quarantine", 0700) != 0 && errno != EEXIST) {
        (void)snprintf(response, response_size, "ERROR cannot create protected cleanup quarantine\n");
        goto out;
    }
    quarantinefd = openat(tmpfd, ".airbotz-cleanup-quarantine",
                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (quarantinefd < 0 || fstat(quarantinefd, &quarantine_st) != 0 ||
        !S_ISDIR(quarantine_st.st_mode) || quarantine_st.st_uid != 0 ||
        (quarantine_st.st_mode & 0777) != 0700 ||
        quarantine_st.st_dev != tmp_st.st_dev) {
        (void)snprintf(response, response_size, "ERROR cleanup quarantine is not protected\n");
        goto out;
    }

    (void)snprintf(quarantine_name, sizeof(quarantine_name),
                   "dir-%ld-%llu-%llu", (long)getpid(), dev, ino);
    if (fstatat(quarantinefd, quarantine_name, &current, AT_SYMLINK_NOFOLLOW) == 0 ||
        errno != ENOENT) {
        (void)snprintf(response, response_size, "ERROR quarantine name collision\n");
        goto out;
    }
    if (renameat(parentfd, base, quarantinefd, quarantine_name) != 0) {
        (void)snprintf(response, response_size, "ERROR cannot move temporary directory into quarantine\n");
        goto out;
    }
    moved = 1;
    if (fstatat(quarantinefd, quarantine_name, &current, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISDIR(current.st_mode) || current.st_dev != expected.st_dev ||
        current.st_ino != expected.st_ino || current.st_size != expected.st_size ||
        current.st_uid != expected.st_uid ||
        current.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        current.st_mtim.tv_nsec != expected.st_mtim.tv_nsec) {
        /*
         * Rename may update ctime on the moved inode. The pre-rename
         * comparison checked ctime; after the move, dev/inode/size/uid/mtime
         * bind the quarantined object to the analyzed file.
         */
        if (fstatat(parentfd, base, &current, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT &&
            renameat(quarantinefd, quarantine_name, parentfd, base) == 0) {
            moved = 0;
            (void)snprintf(response, response_size,
                           "ERROR directory changed during quarantine; original directory was restored\n");
        } else {
            (void)snprintf(response, response_size,
                           "ERROR directory changed; retained in protected quarantine: /tmp/.airbotz-cleanup-quarantine/%s\n",
                           quarantine_name);
        }
        goto out;
    }
    {
        int dirfd = openat(quarantinefd, quarantine_name,
                           O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        DIR *entries = NULL;
        struct dirent *entry;
        int empty = 1, read_error = 0;
        if (dirfd < 0 || (entries = fdopendir(dirfd)) == NULL) {
            if (dirfd >= 0) close(dirfd);
            (void)snprintf(response, response_size,
                           "ERROR cannot inspect quarantined directory\n");
            goto out;
        }
        errno = 0;
        while ((entry = readdir(entries)) != NULL) {
            if (strcmp(entry->d_name, ".") != 0 &&
                strcmp(entry->d_name, "..") != 0) {
                empty = 0;
                break;
            }
        }
        if (entry == NULL && errno != 0)
            read_error = errno;
        closedir(entries);
        if (read_error != 0) {
            errno = read_error;
            (void)snprintf(response, response_size,
                           "ERROR could not verify directory contents; it was not deleted\n");
            goto out;
        }
        if (!empty) {
            (void)snprintf(response, response_size,
                           "ERROR directory is no longer empty; it was not deleted\n");
            goto out;
        }
        {
            char quarantined_path[PATH_MAX];
            struct stat quarantined_stat;
            if (fstatat(quarantinefd, quarantine_name, &quarantined_stat,
                        AT_SYMLINK_NOFOLLOW) != 0 ||
                !S_ISDIR(quarantined_stat.st_mode)) {
                (void)snprintf(response, response_size,
                               "ERROR cannot verify quarantined directory\n");
                goto out;
            }
            (void)snprintf(quarantined_path, sizeof(quarantined_path),
                           "/tmp/.airbotz-cleanup-quarantine/%s", quarantine_name);
            if (readonly_cleanup_path_is_free(quarantined_path, &quarantined_stat,
                                              response, response_size) != 0)
                goto out;
        }
        if (unlinkat(quarantinefd, quarantine_name, AT_REMOVEDIR) != 0) {
            (void)snprintf(response, response_size,
                           "ERROR directory could not be removed; it was not deleted\n");
            goto out;
        }
    }
    moved = 0;
    /*
     * The quarantine is private and this IPC handler serializes requests.
     * Remove the empty directory after a successful operation; if anything
     * unexpected remains, leave it protected rather than forcing cleanup.
     */
    (void)unlinkat(tmpfd, ".airbotz-cleanup-quarantine", AT_REMOVEDIR);
    (void)snprintf(response, response_size, "OK DELETED\n");
    rc = 0;
out:
    if (moved && quarantinefd >= 0 && parentfd >= 0) {
        if (fstatat(parentfd, base, &current, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT &&
            renameat(quarantinefd, quarantine_name, parentfd, base) == 0) {
            moved = 0;
            if (rc != 0)
                (void)snprintf(response, response_size,
                               "ERROR cleanup failed; original directory was restored\n");
        } else {
            (void)snprintf(response, response_size,
                           "ERROR directory retained in protected quarantine: /tmp/.airbotz-cleanup-quarantine/%s\n",
                           quarantine_name);
        }
    }
    if (quarantinefd >= 0) close(quarantinefd);
    if (walkfd >= 0) close(walkfd);
    if (parentfd >= 0) close(parentfd);
    if (tmpfd >= 0) close(tmpfd);
    return rc;
}

static int
readonly_cleanup_recovery_delete(const char *request, char *response,
                            size_t response_size)
{
    unsigned long long dev, ino, size, uid;
    long long mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
    int consumed = 0, tmpfd = -1, parentfd = -1, quarantinefd = -1;
    int moved = 0, rc = -1, walkfd = -1;
    char path[PATH_MAX], parent[PATH_MAX], canonical_parent[PATH_MAX];
    char recovery_component[256];
    const char *relative_path, *component_end;
    char relative_parent[PATH_MAX], quarantine_name[96], *slash, *base;
    char *saveptr = NULL, *component;
    struct stat expected, current, parent_st, tmp_st, quarantine_st;

    if (!request || sscanf(request, "%llu %llu %llu %lld %lld %lld %lld %llu %n",
            &dev, &ino, &size, &mtime_sec, &mtime_nsec, &ctime_sec,
            &ctime_nsec, &uid, &consumed) != 8 || consumed <= 0 ||
        !request[consumed] || strlen(request + consumed) >= sizeof(path) ||
        strchr(request + consumed, '\n') || strchr(request + consumed, '\r')) {
        (void)snprintf(response, response_size, "ERROR invalid recovery cleanup request\n");
        return -1;
    }
    (void)snprintf(path, sizeof(path), "%s", request + consumed);
    if (uid != (unsigned long long)cfg.readonly_socket_uid) {
        (void)snprintf(response, response_size,
                       "ERROR cleanup request UID does not match the dashboard owner\n");
        return -1;
    }
    if (strncmp(path, "/var/tmp/", 9) != 0 || strstr(path, "/../") ||
        strcmp(path + strlen(path) - 3, "/..") == 0 ||
        lstat("/var/tmp", &tmp_st) != 0 || !S_ISDIR(tmp_st.st_mode) ||
        S_ISLNK(tmp_st.st_mode) || tmp_st.st_uid != 0 ||
        (tmp_st.st_mode & S_ISVTX) == 0 || !realpath("/var/tmp", parent) ||
        strcmp(parent, "/var/tmp") != 0) {
        (void)snprintf(response, response_size, "ERROR path is not a protected /var/tmp entry\n");
        return -1;
    }
    /*
     * Do not let the privileged IPC endpoint turn this operation into a
     * generic /var/tmp file remover. Only named recovery directories qualify.
     */
    relative_path = path + 9;
    component_end = strchr(relative_path, '/');
    if (!component_end || component_end == relative_path ||
        (size_t)(component_end - relative_path) >= sizeof(recovery_component)) {
        (void)snprintf(response, response_size, "ERROR path is not inside a recovery directory\n");
        return -1;
    }
    memcpy(recovery_component, relative_path,
           (size_t)(component_end - relative_path));
    recovery_component[component_end - relative_path] = '\0';
    if (!strcasestr(recovery_component, "recover")) {
        (void)snprintf(response, response_size, "ERROR parent is not a named recovery directory\n");
        return -1;
    }
    if (lstat(path, &current) != 0 || !S_ISREG(current.st_mode) ||
        S_ISLNK(current.st_mode)) {
        (void)snprintf(response, response_size, "ERROR recovery file is not a regular file\n");
        return -1;
    }
    expected.st_dev = (dev_t)dev;
    expected.st_ino = (ino_t)ino;
    expected.st_size = (off_t)size;
    expected.st_uid = (uid_t)uid;
    expected.st_mtim.tv_sec = (time_t)mtime_sec;
    expected.st_mtim.tv_nsec = (long)mtime_nsec;
    expected.st_ctim.tv_sec = (time_t)ctime_sec;
    expected.st_ctim.tv_nsec = (long)ctime_nsec;
    if (current.st_dev != expected.st_dev || current.st_ino != expected.st_ino ||
        current.st_size != expected.st_size || current.st_uid != expected.st_uid ||
        current.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        current.st_mtim.tv_nsec != expected.st_mtim.tv_nsec ||
        current.st_ctim.tv_sec != expected.st_ctim.tv_sec ||
        current.st_ctim.tv_nsec != expected.st_ctim.tv_nsec) {
        (void)snprintf(response, response_size, "ERROR recovery file changed since analysis\n");
        return -1;
    }

    (void)snprintf(parent, sizeof(parent), "%s", path);
    slash = strrchr(parent, '/');
    if (!slash || slash == parent) {
        (void)snprintf(response, response_size, "ERROR invalid temporary parent\n");
        return -1;
    }
    *slash = '\0';
    base = slash + 1;
    if (!*base || !realpath(parent, canonical_parent) ||
        (strcmp(canonical_parent, "/var/tmp") != 0 &&
         strncmp(canonical_parent, "/var/tmp/", 9) != 0)) {
        (void)snprintf(response, response_size, "ERROR recovery parent escaped /var/tmp\n");
        return -1;
    }
    tmpfd = open("/var/tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tmpfd < 0 || fstat(tmpfd, &tmp_st) != 0) {
        (void)snprintf(response, response_size, "ERROR cannot anchor /var/tmp\n");
        goto out;
    }
    walkfd = dup(tmpfd);
    if (walkfd < 0) {
        (void)snprintf(response, response_size, "ERROR cannot duplicate /var/tmp descriptor\n");
        goto out;
    }
    if (strcmp(canonical_parent, "/var/tmp") != 0) {
        (void)snprintf(relative_parent, sizeof(relative_parent), "%s", canonical_parent + 9);
        component = strtok_r(relative_parent, "/", &saveptr);
        while (component) {
            int nextfd;
            if (!*component || strcmp(component, ".") == 0 ||
                strcmp(component, "..") == 0) {
                (void)snprintf(response, response_size, "ERROR invalid recovery parent component\n");
                goto out;
            }
            nextfd = openat(walkfd, component,
                            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (nextfd < 0) {
                (void)snprintf(response, response_size, "ERROR recovery parent changed during validation\n");
                goto out;
            }
            close(walkfd);
            walkfd = nextfd;
            component = strtok_r(NULL, "/", &saveptr);
        }
    }
    parentfd = walkfd;
    walkfd = -1;
    if (fstat(parentfd, &parent_st) != 0 || !S_ISDIR(parent_st.st_mode) ||
        tmp_st.st_dev != parent_st.st_dev) {
        (void)snprintf(response, response_size, "ERROR cannot anchor recovery parent\n");
        goto out;
    }
    if (readonly_cleanup_path_is_free(path, &expected, response, response_size) != 0)
        goto out;
    if (mkdirat(tmpfd, ".airbotz-recovery-quarantine", 0700) != 0 && errno != EEXIST) {
        (void)snprintf(response, response_size, "ERROR cannot create protected cleanup quarantine\n");
        goto out;
    }
    quarantinefd = openat(tmpfd, ".airbotz-recovery-quarantine",
                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (quarantinefd < 0 || fstat(quarantinefd, &quarantine_st) != 0 ||
        !S_ISDIR(quarantine_st.st_mode) || quarantine_st.st_uid != 0 ||
        (quarantine_st.st_mode & 0777) != 0700 ||
        quarantine_st.st_dev != tmp_st.st_dev) {
        (void)snprintf(response, response_size, "ERROR cleanup quarantine is not protected\n");
        goto out;
    }

    (void)snprintf(quarantine_name, sizeof(quarantine_name),
                   "tmp-%ld-%llu-%llu", (long)getpid(), dev, ino);
    if (fstatat(quarantinefd, quarantine_name, &current, AT_SYMLINK_NOFOLLOW) == 0 ||
        errno != ENOENT) {
        (void)snprintf(response, response_size, "ERROR quarantine name collision\n");
        goto out;
    }
    if (renameat(parentfd, base, quarantinefd, quarantine_name) != 0) {
        (void)snprintf(response, response_size, "ERROR cannot move temporary file into quarantine\n");
        goto out;
    }
    moved = 1;
    if (fstatat(quarantinefd, quarantine_name, &current, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(current.st_mode) || current.st_dev != expected.st_dev ||
        current.st_ino != expected.st_ino || current.st_size != expected.st_size ||
        current.st_uid != expected.st_uid ||
        current.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        current.st_mtim.tv_nsec != expected.st_mtim.tv_nsec) {
        /*
         * Rename may update ctime on the moved inode. The pre-rename
         * comparison checked ctime; after the move, dev/inode/size/uid/mtime
         * bind the quarantined object to the analyzed file.
         */
        if (fstatat(parentfd, base, &current, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT &&
            renameat(quarantinefd, quarantine_name, parentfd, base) == 0) {
            moved = 0;
            (void)snprintf(response, response_size,
                           "ERROR recovery file changed during quarantine; original file was restored\n");
        } else {
            (void)snprintf(response, response_size,
                           "ERROR recovery file changed; retained in protected quarantine: /var/tmp/.airbotz-recovery-quarantine/%s\n",
                           quarantine_name);
        }
        goto out;
    }
    {
        char quarantined_path[PATH_MAX];
        if (fstatat(quarantinefd, quarantine_name, &current, AT_SYMLINK_NOFOLLOW) != 0) {
            (void)snprintf(response, response_size, "ERROR cannot revalidate quarantined recovery file\n");
            goto out;
        }
        (void)snprintf(quarantined_path, sizeof(quarantined_path),
                       "/var/tmp/.airbotz-recovery-quarantine/%s", quarantine_name);
        if (readonly_cleanup_path_is_free(quarantined_path, &current,
                                          response, response_size) != 0)
            goto out;
    }
    if (unlinkat(quarantinefd, quarantine_name, 0) != 0) {
        (void)snprintf(response, response_size,
                       "ERROR verified file remains in protected quarantine\n");
        goto out;
    }
    moved = 0;
    /*
     * The quarantine is private and this IPC handler serializes requests.
     * Remove the empty directory after a successful operation; if anything
     * unexpected remains, leave it protected rather than forcing cleanup.
     */
    (void)unlinkat(tmpfd, ".airbotz-recovery-quarantine", AT_REMOVEDIR);
    (void)snprintf(response, response_size, "OK DELETED\n");
    rc = 0;
out:
    if (moved && quarantinefd >= 0 && parentfd >= 0) {
        if (fstatat(parentfd, base, &current, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT &&
            renameat(quarantinefd, quarantine_name, parentfd, base) == 0) {
            moved = 0;
            if (rc != 0)
                (void)snprintf(response, response_size,
                               "ERROR cleanup failed; recovery file was restored\n");
        } else {
            (void)snprintf(response, response_size,
                           "ERROR recovery file retained in protected quarantine: /var/tmp/.airbotz-recovery-quarantine/%s\n",
                           quarantine_name);
        }
    }
    if (quarantinefd >= 0) close(quarantinefd);
    if (walkfd >= 0) close(walkfd);
    if (parentfd >= 0) close(parentfd);
    if (tmpfd >= 0) close(tmpfd);
    return rc;
}


static int
readonly_cleanup_open_user_cache_parent(const char *home, const char *canonical,
                                        uid_t owner, char *base,
                                        size_t base_size)
{
    char relative[PATH_MAX], *slash, *saveptr = NULL, *component;
    struct stat st;
    int dirfd = -1;

    if (!home || !canonical || !base || base_size == 0 ||
        strncmp(canonical, home, strlen(home)) != 0 ||
        canonical[strlen(home)] != '/' ||
        strlen(canonical + strlen(home) + 1) >= sizeof(relative))
        return -1;

    (void)snprintf(relative, sizeof(relative), "%s",
                   canonical + strlen(home) + 1);
    slash = strrchr(relative, '/');
    if (!slash || slash == relative || !slash[1] ||
        strlen(slash + 1) >= base_size)
        return -1;
    (void)snprintf(base, base_size, "%s", slash + 1);
    *slash = '\0';

    dirfd = open(home, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0 || fstat(dirfd, &st) != 0 ||
        !S_ISDIR(st.st_mode) || st.st_uid != owner) {
        if (dirfd >= 0) close(dirfd);
        return -1;
    }

    component = strtok_r(relative, "/", &saveptr);
    while (component) {
        int nextfd;
        if (!*component || strcmp(component, ".") == 0 ||
            strcmp(component, "..") == 0) {
            close(dirfd);
            return -1;
        }
        nextfd = openat(dirfd, component,
                        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (nextfd < 0 || fstat(nextfd, &st) != 0 ||
            !S_ISDIR(st.st_mode) || st.st_uid != owner) {
            if (nextfd >= 0) close(nextfd);
            close(dirfd);
            return -1;
        }
        close(dirfd);
        dirfd = nextfd;
        component = strtok_r(NULL, "/", &saveptr);
    }
    return dirfd;
}


static int
readonly_cleanup_build_cache_delete(const char *request, char *response,
                                    size_t response_size)
{
    unsigned long long dev, ino, size, uid;
    long long msec, mnsec, csec, cnsec;
    int consumed = 0, parentfd = -1, tmpfd = -1, qfd = -1, moved = 0, rc = -1;
    char path[PATH_MAX], home[PATH_MAX], cache1[PATH_MAX], cache2[PATH_MAX], parent[PATH_MAX];
    char canonical[PATH_MAX], qname[96], base[PATH_MAX];
    struct passwd *pw;
    struct stat expected, st, parentst, tmpst, qst, rootst, cacheparentst;

    if (!request || sscanf(request, "%llu %llu %llu %lld %lld %lld %lld %llu %n",
            &dev, &ino, &size, &msec, &mnsec, &csec, &cnsec, &uid, &consumed) != 8 ||
        consumed <= 0 || !request[consumed] ||
        strlen(request + consumed) >= sizeof(path) ||
        strchr(request + consumed, '\n') || strchr(request + consumed, '\r')) {
        (void)snprintf(response, response_size, "ERROR invalid build-cache cleanup request\n");
        return -1;
    }
    (void)snprintf(path, sizeof(path), "%s", request + consumed);
    if (uid != (unsigned long long)cfg.readonly_socket_uid) {
        (void)snprintf(response, response_size,
                       "ERROR cleanup request UID does not match the dashboard owner\n");
        return -1;
    }
    if (uid > (unsigned long long)(uid_t)-1 ||
        !(pw = getpwuid((uid_t)uid)) || !pw->pw_dir || !*pw->pw_dir ||
        strlen(pw->pw_dir) >= sizeof(home) ||
        !realpath(pw->pw_dir, home) || home[0] != '/' || strcmp(home, "/") == 0) {
        (void)snprintf(response, response_size, "ERROR cannot resolve build-cache owner home\n");
        return -1;
    }
    if (snprintf(cache1, sizeof(cache1), "%s/.ccache", home) >= (int)sizeof(cache1) ||
        snprintf(cache2, sizeof(cache2), "%s/.cache/ccache", home) >= (int)sizeof(cache2)) {
        (void)snprintf(response, response_size, "ERROR invalid build-cache root\n");
        return -1;
    }
    if (lstat(cache1, &rootst) == 0 &&
        (!S_ISDIR(rootst.st_mode) || S_ISLNK(rootst.st_mode) || rootst.st_uid != (uid_t)uid)) {
        (void)snprintf(response, response_size, "ERROR .ccache root is not a real user-owned directory\n");
        return -1;
    }
    if (lstat(cache2, &rootst) == 0 &&
        (!S_ISDIR(rootst.st_mode) || S_ISLNK(rootst.st_mode) || rootst.st_uid != (uid_t)uid ||
         snprintf(parent, sizeof(parent), "%s/.cache", home) >= (int)sizeof(parent) ||
         lstat(parent, &cacheparentst) != 0 || !S_ISDIR(cacheparentst.st_mode) ||
         S_ISLNK(cacheparentst.st_mode) || cacheparentst.st_uid != (uid_t)uid)) {
        (void)snprintf(response, response_size, "ERROR .cache/ccache root is not a real user-owned directory\n");
        return -1;
    }
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode) || S_ISLNK(st.st_mode) ||
        st.st_uid != (uid_t)uid) {
        (void)snprintf(response, response_size, "ERROR build-cache candidate is not an owned regular file\n");
        return -1;
    }
    expected.st_dev = (dev_t)dev;
    expected.st_ino = (ino_t)ino;
    expected.st_size = (off_t)size;
    expected.st_uid = (uid_t)uid;
    expected.st_mtim.tv_sec = (time_t)msec;
    expected.st_mtim.tv_nsec = (long)mnsec;
    expected.st_ctim.tv_sec = (time_t)csec;
    expected.st_ctim.tv_nsec = (long)cnsec;
    if (st.st_dev != expected.st_dev || st.st_ino != expected.st_ino ||
        st.st_size != expected.st_size || st.st_uid != expected.st_uid ||
        st.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        st.st_mtim.tv_nsec != expected.st_mtim.tv_nsec ||
        st.st_ctim.tv_sec != expected.st_ctim.tv_sec ||
        st.st_ctim.tv_nsec != expected.st_ctim.tv_nsec) {
        (void)snprintf(response, response_size, "ERROR build-cache file changed since analysis\n");
        return -1;
    }
    if (!realpath(path, canonical) ||
        !((strncmp(canonical, cache1, strlen(cache1)) == 0 &&
           canonical[strlen(cache1)] == '/') ||
          (strncmp(canonical, cache2, strlen(cache2)) == 0 &&
           canonical[strlen(cache2)] == '/'))) {
        (void)snprintf(response, response_size, "ERROR build-cache path is outside approved roots\n");
        return -1;
    }
    parentfd = readonly_cleanup_open_user_cache_parent(home, canonical,
        (uid_t)uid, base, sizeof(canonical));
    if (parentfd < 0 || fstat(parentfd, &parentst) != 0 ||
        !S_ISDIR(parentst.st_mode) || parentst.st_dev != expected.st_dev) {
        (void)snprintf(response, response_size, "ERROR cannot anchor approved cache parent without following links\n");
        goto out;
    }
    tmpfd = open("/var/tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tmpfd < 0 || fstat(tmpfd, &tmpst) != 0 || tmpst.st_uid != 0 ||
        (tmpst.st_mode & S_ISVTX) == 0 || tmpst.st_dev != expected.st_dev) {
        (void)snprintf(response, response_size,
                       "ERROR protected quarantine is unavailable on the cache filesystem\n");
        goto out;
    }
    if (readonly_cleanup_path_is_free(canonical, &expected, response, response_size) != 0)
        goto out;
    if (mkdirat(tmpfd, ".airbotz-user-cache-quarantine", 0700) != 0 && errno != EEXIST) {
        (void)snprintf(response, response_size, "ERROR cannot create user-cache quarantine\n");
        goto out;
    }
    qfd = openat(tmpfd, ".airbotz-user-cache-quarantine",
                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (qfd < 0 || fstat(qfd, &qst) != 0 || qst.st_uid != 0 ||
        (qst.st_mode & 0777) != 0700 || qst.st_dev != expected.st_dev) {
        (void)snprintf(response, response_size, "ERROR user-cache quarantine is not protected\n");
        goto out;
    }
    (void)snprintf(qname, sizeof(qname), "ccache-%ld-%llu-%llu",
                   (long)getpid(), dev, ino);
    if (fstatat(qfd, qname, &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        (void)snprintf(response, response_size, "ERROR user-cache quarantine name collision\n");
        goto out;
    }
    if (renameat(parentfd, base, qfd, qname) != 0) {
        (void)snprintf(response, response_size, "ERROR cannot move build-cache file into quarantine\n");
        goto out;
    }
    moved = 1;
    if (fstatat(qfd, qname, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(st.st_mode) || st.st_dev != expected.st_dev ||
        st.st_ino != expected.st_ino || st.st_size != expected.st_size ||
        st.st_uid != expected.st_uid || st.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        st.st_mtim.tv_nsec != expected.st_mtim.tv_nsec) {
        if (fstatat(parentfd, base, &st, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT && renameat(qfd, qname, parentfd, base) == 0) {
            moved = 0;
            (void)snprintf(response, response_size, "ERROR build-cache file changed; original restored\n");
        } else {
            (void)snprintf(response, response_size,
                "ERROR build-cache file retained in protected quarantine: /var/tmp/.airbotz-user-cache-quarantine/%s\n", qname);
        }
        goto out;
    }
    {
        char quarantined_path[PATH_MAX];
        if (fstatat(qfd, qname, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            (void)snprintf(response, response_size, "ERROR cannot revalidate quarantined cache file\n");
            goto out;
        }
        (void)snprintf(quarantined_path, sizeof(quarantined_path),
                       "/var/tmp/.airbotz-user-cache-quarantine/%s", qname);
        if (readonly_cleanup_path_is_free(quarantined_path, &st,
                                          response, response_size) != 0)
            goto out;
    }
    if (unlinkat(qfd, qname, 0) != 0) {
        (void)snprintf(response, response_size, "ERROR verified build-cache file remains in quarantine\n");
        goto out;
    }
    moved = 0;
    (void)unlinkat(tmpfd, ".airbotz-user-cache-quarantine", AT_REMOVEDIR);
    (void)snprintf(response, response_size, "OK DELETED\n");
    rc = 0;
out:
    if (moved && qfd >= 0 && parentfd >= 0) {
        if (fstatat(parentfd, base, &st, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT && renameat(qfd, qname, parentfd, base) == 0) {
            moved = 0;
            (void)snprintf(response, response_size, "ERROR cleanup failed; original build-cache file restored\n");
        } else {
            (void)snprintf(response, response_size,
                "ERROR build-cache file retained in protected quarantine: /var/tmp/.airbotz-user-cache-quarantine/%s\n", qname);
        }
    }
    if (qfd >= 0) close(qfd);
    if (tmpfd >= 0) close(tmpfd);
    if (parentfd >= 0) close(parentfd);
    return rc;
}


static int
readonly_cleanup_application_cache_delete(const char *request, char *response,
                                    size_t response_size)
{
    unsigned long long dev, ino, size, uid;
    long long msec, mnsec, csec, cnsec;
    int consumed = 0, parentfd = -1, tmpfd = -1, qfd = -1, moved = 0, rc = -1;
    char path[PATH_MAX], home[PATH_MAX], cache_root[PATH_MAX];
    static const char *const cache_names[] = { "fontconfig", "mesa_shader_cache", "mesa_shader_cache_db", "gstreamer-1.0", "qtshadercache" };
    size_t cache_index;
    char canonical[PATH_MAX], qname[96], base[PATH_MAX];
    struct passwd *pw;
    struct stat expected, st, parentst, tmpst, qst, rootst, cacheparentst;

    if (!request || sscanf(request, "%llu %llu %llu %lld %lld %lld %lld %llu %n",
            &dev, &ino, &size, &msec, &mnsec, &csec, &cnsec, &uid, &consumed) != 8 ||
        consumed <= 0 || !request[consumed] ||
        strlen(request + consumed) >= sizeof(path) ||
        strchr(request + consumed, '\n') || strchr(request + consumed, '\r')) {
        (void)snprintf(response, response_size, "ERROR invalid application-cache cleanup request\n");
        return -1;
    }
    (void)snprintf(path, sizeof(path), "%s", request + consumed);
    if (uid != (unsigned long long)cfg.readonly_socket_uid) {
        (void)snprintf(response, response_size,
                       "ERROR cleanup request UID does not match the dashboard owner\n");
        return -1;
    }
    if (uid > (unsigned long long)(uid_t)-1 ||
        !(pw = getpwuid((uid_t)uid)) || !pw->pw_dir || !*pw->pw_dir ||
        strlen(pw->pw_dir) >= sizeof(home) ||
        !realpath(pw->pw_dir, home) || home[0] != '/' || strcmp(home, "/") == 0) {
        (void)snprintf(response, response_size, "ERROR cannot resolve application-cache owner home\n");
        return -1;
    }
    if (snprintf(cache_root, sizeof(cache_root), "%s/.cache", home) >= (int)sizeof(cache_root) ||
        lstat(cache_root, &cacheparentst) != 0 || !S_ISDIR(cacheparentst.st_mode) ||
        S_ISLNK(cacheparentst.st_mode) || cacheparentst.st_uid != (uid_t)uid) {
        (void)snprintf(response, response_size, "ERROR application-cache parent is not a real user-owned directory\n");
        return -1;
    }
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode) || S_ISLNK(st.st_mode) ||
        st.st_uid != (uid_t)uid) {
        (void)snprintf(response, response_size, "ERROR application-cache candidate is not an owned regular file\n");
        return -1;
    }
    expected.st_dev = (dev_t)dev;
    expected.st_ino = (ino_t)ino;
    expected.st_size = (off_t)size;
    expected.st_uid = (uid_t)uid;
    expected.st_mtim.tv_sec = (time_t)msec;
    expected.st_mtim.tv_nsec = (long)mnsec;
    expected.st_ctim.tv_sec = (time_t)csec;
    expected.st_ctim.tv_nsec = (long)cnsec;
    if (st.st_dev != expected.st_dev || st.st_ino != expected.st_ino ||
        st.st_size != expected.st_size || st.st_uid != expected.st_uid ||
        st.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        st.st_mtim.tv_nsec != expected.st_mtim.tv_nsec ||
        st.st_ctim.tv_sec != expected.st_ctim.tv_sec ||
        st.st_ctim.tv_nsec != expected.st_ctim.tv_nsec) {
        (void)snprintf(response, response_size, "ERROR application-cache file changed since analysis\n");
        return -1;
    }
    if (!realpath(path, canonical)) {
        (void)snprintf(response, response_size, "ERROR application-cache path cannot be resolved\n");
        return -1;
    }
    {
        int allowed = 0;
        for (cache_index = 0; cache_index < sizeof(cache_names) / sizeof(cache_names[0]); cache_index++) {
            char candidate_root[PATH_MAX];
            if (snprintf(candidate_root, sizeof(candidate_root), "%s/%s", cache_root, cache_names[cache_index]) >= (int)sizeof(candidate_root))
                continue;
            if (lstat(candidate_root, &rootst) != 0 || !S_ISDIR(rootst.st_mode) ||
                S_ISLNK(rootst.st_mode) || rootst.st_uid != (uid_t)uid)
                continue;
            if (strncmp(canonical, candidate_root, strlen(candidate_root)) == 0 &&
                canonical[strlen(candidate_root)] == '/') {
                allowed = 1;
                break;
            }
        }
        if (!allowed) {
            (void)snprintf(response, response_size, "ERROR application-cache path is outside approved roots\n");
            return -1;
        }
    }
    parentfd = readonly_cleanup_open_user_cache_parent(home, canonical,
        (uid_t)uid, base, sizeof(canonical));
    if (parentfd < 0 || fstat(parentfd, &parentst) != 0 ||
        !S_ISDIR(parentst.st_mode) || parentst.st_dev != expected.st_dev) {
        (void)snprintf(response, response_size, "ERROR cannot anchor approved cache parent without following links\n");
        goto out;
    }
    tmpfd = open("/var/tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tmpfd < 0 || fstat(tmpfd, &tmpst) != 0 || tmpst.st_uid != 0 ||
        (tmpst.st_mode & S_ISVTX) == 0 || tmpst.st_dev != expected.st_dev) {
        (void)snprintf(response, response_size,
                       "ERROR protected quarantine is unavailable on the cache filesystem\n");
        goto out;
    }
    if (readonly_cleanup_path_is_free(canonical, &expected, response, response_size) != 0)
        goto out;
    if (mkdirat(tmpfd, ".airbotz-user-cache-quarantine", 0700) != 0 && errno != EEXIST) {
        (void)snprintf(response, response_size, "ERROR cannot create user-cache quarantine\n");
        goto out;
    }
    qfd = openat(tmpfd, ".airbotz-user-cache-quarantine",
                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (qfd < 0 || fstat(qfd, &qst) != 0 || qst.st_uid != 0 ||
        (qst.st_mode & 0777) != 0700 || qst.st_dev != expected.st_dev) {
        (void)snprintf(response, response_size, "ERROR user-cache quarantine is not protected\n");
        goto out;
    }
    (void)snprintf(qname, sizeof(qname), "appcache-%ld-%llu-%llu",
                   (long)getpid(), dev, ino);
    if (fstatat(qfd, qname, &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        (void)snprintf(response, response_size, "ERROR user-cache quarantine name collision\n");
        goto out;
    }
    if (renameat(parentfd, base, qfd, qname) != 0) {
        (void)snprintf(response, response_size, "ERROR cannot move application-cache file into quarantine\n");
        goto out;
    }
    moved = 1;
    if (fstatat(qfd, qname, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(st.st_mode) || st.st_dev != expected.st_dev ||
        st.st_ino != expected.st_ino || st.st_size != expected.st_size ||
        st.st_uid != expected.st_uid || st.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        st.st_mtim.tv_nsec != expected.st_mtim.tv_nsec) {
        if (fstatat(parentfd, base, &st, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT && renameat(qfd, qname, parentfd, base) == 0) {
            moved = 0;
            (void)snprintf(response, response_size, "ERROR application-cache file changed; original restored\n");
        } else {
            (void)snprintf(response, response_size,
                "ERROR application-cache file retained in protected quarantine: /var/tmp/.airbotz-user-cache-quarantine/%s\n", qname);
        }
        goto out;
    }
    {
        char quarantined_path[PATH_MAX];
        if (fstatat(qfd, qname, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            (void)snprintf(response, response_size, "ERROR cannot revalidate quarantined cache file\n");
            goto out;
        }
        (void)snprintf(quarantined_path, sizeof(quarantined_path),
                       "/var/tmp/.airbotz-user-cache-quarantine/%s", qname);
        if (readonly_cleanup_path_is_free(quarantined_path, &st,
                                          response, response_size) != 0)
            goto out;
    }
    if (unlinkat(qfd, qname, 0) != 0) {
        (void)snprintf(response, response_size, "ERROR verified application-cache file remains in quarantine\n");
        goto out;
    }
    moved = 0;
    (void)unlinkat(tmpfd, ".airbotz-user-cache-quarantine", AT_REMOVEDIR);
    (void)snprintf(response, response_size, "OK DELETED\n");
    rc = 0;
out:
    if (moved && qfd >= 0 && parentfd >= 0) {
        if (fstatat(parentfd, base, &st, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT && renameat(qfd, qname, parentfd, base) == 0) {
            moved = 0;
            (void)snprintf(response, response_size, "ERROR cleanup failed; original application-cache file restored\n");
        } else {
            (void)snprintf(response, response_size,
                "ERROR application-cache file retained in protected quarantine: /var/tmp/.airbotz-user-cache-quarantine/%s\n", qname);
        }
    }
    if (qfd >= 0) close(qfd);
    if (tmpfd >= 0) close(tmpfd);
    if (parentfd >= 0) close(parentfd);
    return rc;
}


static int
readonly_cleanup_browser_cache_delete(const char *request, char *response,
                                    size_t response_size)
{
    unsigned long long dev, ino, size, uid;
    long long msec, mnsec, csec, cnsec;
    int consumed = 0, parentfd = -1, tmpfd = -1, qfd = -1, moved = 0, rc = -1;
    char path[PATH_MAX], home[PATH_MAX], cache_root[PATH_MAX];
    static const char *const cache_names[] = { ".cache/google-chrome", ".cache/chromium", ".cache/mozilla/firefox", ".cache/librewolf" };
    size_t cache_index;
    char canonical[PATH_MAX], qname[96], base[PATH_MAX];
    struct passwd *pw;
    struct stat expected, st, parentst, tmpst, qst, rootst, cacheparentst;

    if (!request || sscanf(request, "%llu %llu %llu %lld %lld %lld %lld %llu %n",
            &dev, &ino, &size, &msec, &mnsec, &csec, &cnsec, &uid, &consumed) != 8 ||
        consumed <= 0 || !request[consumed] ||
        strlen(request + consumed) >= sizeof(path) ||
        strchr(request + consumed, '\n') || strchr(request + consumed, '\r')) {
        (void)snprintf(response, response_size, "ERROR invalid browser-cache cleanup request\n");
        return -1;
    }
    (void)snprintf(path, sizeof(path), "%s", request + consumed);
    if (uid != (unsigned long long)cfg.readonly_socket_uid) {
        (void)snprintf(response, response_size,
                       "ERROR cleanup request UID does not match the dashboard owner\n");
        return -1;
    }
    if (uid > (unsigned long long)(uid_t)-1 ||
        !(pw = getpwuid((uid_t)uid)) || !pw->pw_dir || !*pw->pw_dir ||
        strlen(pw->pw_dir) >= sizeof(home) ||
        !realpath(pw->pw_dir, home) || home[0] != '/' || strcmp(home, "/") == 0) {
        (void)snprintf(response, response_size, "ERROR cannot resolve browser-cache owner home\n");
        return -1;
    }
    if (snprintf(cache_root, sizeof(cache_root), "%s/.cache", home) >= (int)sizeof(cache_root) ||
        lstat(cache_root, &cacheparentst) != 0 || !S_ISDIR(cacheparentst.st_mode) ||
        S_ISLNK(cacheparentst.st_mode) || cacheparentst.st_uid != (uid_t)uid) {
        (void)snprintf(response, response_size, "ERROR browser-cache parent is not a real user-owned directory\n");
        return -1;
    }
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode) || S_ISLNK(st.st_mode) ||
        st.st_uid != (uid_t)uid) {
        (void)snprintf(response, response_size, "ERROR browser-cache candidate is not an owned regular file\n");
        return -1;
    }
    expected.st_dev = (dev_t)dev;
    expected.st_ino = (ino_t)ino;
    expected.st_size = (off_t)size;
    expected.st_uid = (uid_t)uid;
    expected.st_mtim.tv_sec = (time_t)msec;
    expected.st_mtim.tv_nsec = (long)mnsec;
    expected.st_ctim.tv_sec = (time_t)csec;
    expected.st_ctim.tv_nsec = (long)cnsec;
    if (st.st_dev != expected.st_dev || st.st_ino != expected.st_ino ||
        st.st_size != expected.st_size || st.st_uid != expected.st_uid ||
        st.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        st.st_mtim.tv_nsec != expected.st_mtim.tv_nsec ||
        st.st_ctim.tv_sec != expected.st_ctim.tv_sec ||
        st.st_ctim.tv_nsec != expected.st_ctim.tv_nsec) {
        (void)snprintf(response, response_size, "ERROR browser-cache file changed since analysis\n");
        return -1;
    }
    if (!realpath(path, canonical)) {
        (void)snprintf(response, response_size, "ERROR browser-cache path cannot be resolved\n");
        return -1;
    }
    {
        int allowed = 0;
        for (cache_index = 0; cache_index < sizeof(cache_names) / sizeof(cache_names[0]); cache_index++) {
            char candidate_root[PATH_MAX];
            char parent_root[PATH_MAX];
            if (snprintf(candidate_root, sizeof(candidate_root), "%s/%s", home, cache_names[cache_index]) >= (int)sizeof(candidate_root))
                continue;
            if (snprintf(parent_root, sizeof(parent_root), "%s/.cache", home) >= (int)sizeof(parent_root))
                continue;
            if (lstat(candidate_root, &rootst) != 0 || !S_ISDIR(rootst.st_mode) ||
                S_ISLNK(rootst.st_mode) || rootst.st_uid != (uid_t)uid)
                continue;
            if (strncmp(cache_names[cache_index], ".cache/mozilla/", 14) == 0) {
                struct stat mozst;
                if (lstat(parent_root, &mozst) != 0 || !S_ISDIR(mozst.st_mode) ||
                    S_ISLNK(mozst.st_mode) || mozst.st_uid != (uid_t)uid)
                    continue;
                if (snprintf(parent_root, sizeof(parent_root), "%s/.cache/mozilla", home) >= (int)sizeof(parent_root) ||
                    lstat(parent_root, &mozst) != 0 || !S_ISDIR(mozst.st_mode) ||
                    S_ISLNK(mozst.st_mode) || mozst.st_uid != (uid_t)uid)
                    continue;
            }
            if (strncmp(canonical, candidate_root, strlen(candidate_root)) == 0 &&
                canonical[strlen(candidate_root)] == '/') {
                allowed = 1;
                break;
            }
        }
        if (!allowed) {
            (void)snprintf(response, response_size, "ERROR browser-cache path is outside approved roots\n");
            return -1;
        }
    }
    parentfd = readonly_cleanup_open_user_cache_parent(home, canonical,
        (uid_t)uid, base, sizeof(canonical));
    if (parentfd < 0 || fstat(parentfd, &parentst) != 0 ||
        !S_ISDIR(parentst.st_mode) || parentst.st_dev != expected.st_dev) {
        (void)snprintf(response, response_size, "ERROR cannot anchor approved cache parent without following links\n");
        goto out;
    }
    tmpfd = open("/var/tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tmpfd < 0 || fstat(tmpfd, &tmpst) != 0 || tmpst.st_uid != 0 ||
        (tmpst.st_mode & S_ISVTX) == 0 || tmpst.st_dev != expected.st_dev) {
        (void)snprintf(response, response_size,
                       "ERROR protected quarantine is unavailable on the cache filesystem\n");
        goto out;
    }
    if (readonly_cleanup_path_is_free(canonical, &expected, response, response_size) != 0)
        goto out;
    if (mkdirat(tmpfd, ".airbotz-user-cache-quarantine", 0700) != 0 && errno != EEXIST) {
        (void)snprintf(response, response_size, "ERROR cannot create user-cache quarantine\n");
        goto out;
    }
    qfd = openat(tmpfd, ".airbotz-user-cache-quarantine",
                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (qfd < 0 || fstat(qfd, &qst) != 0 || qst.st_uid != 0 ||
        (qst.st_mode & 0777) != 0700 || qst.st_dev != expected.st_dev) {
        (void)snprintf(response, response_size, "ERROR user-cache quarantine is not protected\n");
        goto out;
    }
    (void)snprintf(qname, sizeof(qname), "browsercache-%ld-%llu-%llu",
                   (long)getpid(), dev, ino);
    if (fstatat(qfd, qname, &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        (void)snprintf(response, response_size, "ERROR user-cache quarantine name collision\n");
        goto out;
    }
    if (renameat(parentfd, base, qfd, qname) != 0) {
        (void)snprintf(response, response_size, "ERROR cannot move browser-cache file into quarantine\n");
        goto out;
    }
    moved = 1;
    if (fstatat(qfd, qname, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(st.st_mode) || st.st_dev != expected.st_dev ||
        st.st_ino != expected.st_ino || st.st_size != expected.st_size ||
        st.st_uid != expected.st_uid || st.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        st.st_mtim.tv_nsec != expected.st_mtim.tv_nsec) {
        if (fstatat(parentfd, base, &st, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT && renameat(qfd, qname, parentfd, base) == 0) {
            moved = 0;
            (void)snprintf(response, response_size, "ERROR browser-cache file changed; original restored\n");
        } else {
            (void)snprintf(response, response_size,
                "ERROR browser-cache file retained in protected quarantine: /var/tmp/.airbotz-user-cache-quarantine/%s\n", qname);
        }
        goto out;
    }
    {
        char quarantined_path[PATH_MAX];
        if (fstatat(qfd, qname, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            (void)snprintf(response, response_size, "ERROR cannot revalidate quarantined cache file\n");
            goto out;
        }
        (void)snprintf(quarantined_path, sizeof(quarantined_path),
                       "/var/tmp/.airbotz-user-cache-quarantine/%s", qname);
        if (readonly_cleanup_path_is_free(quarantined_path, &st,
                                          response, response_size) != 0)
            goto out;
    }
    if (unlinkat(qfd, qname, 0) != 0) {
        (void)snprintf(response, response_size, "ERROR verified browser-cache file remains in quarantine\n");
        goto out;
    }
    moved = 0;
    (void)unlinkat(tmpfd, ".airbotz-user-cache-quarantine", AT_REMOVEDIR);
    (void)snprintf(response, response_size, "OK DELETED\n");
    rc = 0;
out:
    if (moved && qfd >= 0 && parentfd >= 0) {
        if (fstatat(parentfd, base, &st, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT && renameat(qfd, qname, parentfd, base) == 0) {
            moved = 0;
            (void)snprintf(response, response_size, "ERROR cleanup failed; original browser-cache file restored\n");
        } else {
            (void)snprintf(response, response_size,
                "ERROR browser-cache file retained in protected quarantine: /var/tmp/.airbotz-user-cache-quarantine/%s\n", qname);
        }
    }
    if (qfd >= 0) close(qfd);
    if (tmpfd >= 0) close(tmpfd);
    if (parentfd >= 0) close(parentfd);
    return rc;
}


static int
readonly_cleanup_thumbnail_delete(const char *request, char *response,
                                    size_t response_size)
{
    unsigned long long dev, ino, size, uid;
    long long msec, mnsec, csec, cnsec;
    int consumed = 0, parentfd = -1, tmpfd = -1, qfd = -1, moved = 0, rc = -1;
    char path[PATH_MAX], home[PATH_MAX], cache_root[PATH_MAX];
    static const char *const cache_names[] = { "thumbnails" };
    size_t cache_index;
    char canonical[PATH_MAX], qname[96], base[PATH_MAX];
    struct passwd *pw;
    struct stat expected, st, parentst, tmpst, qst, rootst, cacheparentst;

    if (!request || sscanf(request, "%llu %llu %llu %lld %lld %lld %lld %llu %n",
            &dev, &ino, &size, &msec, &mnsec, &csec, &cnsec, &uid, &consumed) != 8 ||
        consumed <= 0 || !request[consumed] ||
        strlen(request + consumed) >= sizeof(path) ||
        strchr(request + consumed, '\n') || strchr(request + consumed, '\r')) {
        (void)snprintf(response, response_size, "ERROR invalid thumbnail-cache cleanup request\n");
        return -1;
    }
    (void)snprintf(path, sizeof(path), "%s", request + consumed);
    if (uid != (unsigned long long)cfg.readonly_socket_uid) {
        (void)snprintf(response, response_size,
                       "ERROR cleanup request UID does not match the dashboard owner\n");
        return -1;
    }
    if (uid > (unsigned long long)(uid_t)-1 ||
        !(pw = getpwuid((uid_t)uid)) || !pw->pw_dir || !*pw->pw_dir ||
        strlen(pw->pw_dir) >= sizeof(home) ||
        !realpath(pw->pw_dir, home) || home[0] != '/' || strcmp(home, "/") == 0) {
        (void)snprintf(response, response_size, "ERROR cannot resolve thumbnail-cache owner home\n");
        return -1;
    }
    if (snprintf(cache_root, sizeof(cache_root), "%s/.cache", home) >= (int)sizeof(cache_root) ||
        lstat(cache_root, &cacheparentst) != 0 || !S_ISDIR(cacheparentst.st_mode) ||
        S_ISLNK(cacheparentst.st_mode) || cacheparentst.st_uid != (uid_t)uid) {
        (void)snprintf(response, response_size, "ERROR thumbnail-cache parent is not a real user-owned directory\n");
        return -1;
    }
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode) || S_ISLNK(st.st_mode) ||
        st.st_uid != (uid_t)uid) {
        (void)snprintf(response, response_size, "ERROR thumbnail-cache candidate is not an owned regular file\n");
        return -1;
    }
    expected.st_dev = (dev_t)dev;
    expected.st_ino = (ino_t)ino;
    expected.st_size = (off_t)size;
    expected.st_uid = (uid_t)uid;
    expected.st_mtim.tv_sec = (time_t)msec;
    expected.st_mtim.tv_nsec = (long)mnsec;
    expected.st_ctim.tv_sec = (time_t)csec;
    expected.st_ctim.tv_nsec = (long)cnsec;
    if (st.st_dev != expected.st_dev || st.st_ino != expected.st_ino ||
        st.st_size != expected.st_size || st.st_uid != expected.st_uid ||
        st.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        st.st_mtim.tv_nsec != expected.st_mtim.tv_nsec ||
        st.st_ctim.tv_sec != expected.st_ctim.tv_sec ||
        st.st_ctim.tv_nsec != expected.st_ctim.tv_nsec) {
        (void)snprintf(response, response_size, "ERROR thumbnail-cache file changed since analysis\n");
        return -1;
    }
    if (!realpath(path, canonical)) {
        (void)snprintf(response, response_size, "ERROR thumbnail-cache path cannot be resolved\n");
        return -1;
    }
    {
        int allowed = 0;
        for (cache_index = 0; cache_index < sizeof(cache_names) / sizeof(cache_names[0]); cache_index++) {
            char candidate_root[PATH_MAX];
            if (snprintf(candidate_root, sizeof(candidate_root), "%s/%s", cache_root, cache_names[cache_index]) >= (int)sizeof(candidate_root))
                continue;
            if (lstat(candidate_root, &rootst) != 0 || !S_ISDIR(rootst.st_mode) ||
                S_ISLNK(rootst.st_mode) || rootst.st_uid != (uid_t)uid)
                continue;
            if (strncmp(canonical, candidate_root, strlen(candidate_root)) == 0 &&
                canonical[strlen(candidate_root)] == '/') {
                allowed = 1;
                break;
            }
        }
        if (!allowed) {
            (void)snprintf(response, response_size, "ERROR thumbnail-cache path is outside approved roots\n");
            return -1;
        }
    }
    parentfd = readonly_cleanup_open_user_cache_parent(home, canonical,
        (uid_t)uid, base, sizeof(base));
    if (parentfd < 0 || fstat(parentfd, &parentst) != 0 ||
        !S_ISDIR(parentst.st_mode) || parentst.st_dev != expected.st_dev) {
        (void)snprintf(response, response_size, "ERROR cannot anchor approved thumbnail-cache parent without following links\n");
        goto out;
    }
    tmpfd = open("/var/tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tmpfd < 0 || fstat(tmpfd, &tmpst) != 0 || tmpst.st_uid != 0 ||
        (tmpst.st_mode & S_ISVTX) == 0 || tmpst.st_dev != expected.st_dev) {
        (void)snprintf(response, response_size,
                       "ERROR protected quarantine is unavailable on the cache filesystem\n");
        goto out;
    }
    if (readonly_cleanup_path_is_free(canonical, &expected, response, response_size) != 0)
        goto out;
    if (mkdirat(tmpfd, ".airbotz-user-cache-quarantine", 0700) != 0 && errno != EEXIST) {
        (void)snprintf(response, response_size, "ERROR cannot create user-cache quarantine\n");
        goto out;
    }
    qfd = openat(tmpfd, ".airbotz-user-cache-quarantine",
                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (qfd < 0 || fstat(qfd, &qst) != 0 || qst.st_uid != 0 ||
        (qst.st_mode & 0777) != 0700 || qst.st_dev != expected.st_dev) {
        (void)snprintf(response, response_size, "ERROR user-cache quarantine is not protected\n");
        goto out;
    }
    (void)snprintf(qname, sizeof(qname), "thumbnail-%ld-%llu-%llu",
                   (long)getpid(), dev, ino);
    if (fstatat(qfd, qname, &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        (void)snprintf(response, response_size, "ERROR user-cache quarantine name collision\n");
        goto out;
    }
    if (renameat(parentfd, base, qfd, qname) != 0) {
        (void)snprintf(response, response_size, "ERROR cannot move thumbnail-cache file into quarantine\n");
        goto out;
    }
    moved = 1;
    if (fstatat(qfd, qname, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(st.st_mode) || st.st_dev != expected.st_dev ||
        st.st_ino != expected.st_ino || st.st_size != expected.st_size ||
        st.st_uid != expected.st_uid || st.st_mtim.tv_sec != expected.st_mtim.tv_sec ||
        st.st_mtim.tv_nsec != expected.st_mtim.tv_nsec) {
        if (fstatat(parentfd, base, &st, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT && renameat(qfd, qname, parentfd, base) == 0) {
            moved = 0;
            (void)snprintf(response, response_size, "ERROR thumbnail-cache file changed; original restored\n");
        } else {
            (void)snprintf(response, response_size,
                "ERROR thumbnail-cache file retained in protected quarantine: /var/tmp/.airbotz-user-cache-quarantine/%s\n", qname);
        }
        goto out;
    }
    {
        char quarantined_path[PATH_MAX];
        if (fstatat(qfd, qname, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            (void)snprintf(response, response_size, "ERROR cannot revalidate quarantined cache file\n");
            goto out;
        }
        (void)snprintf(quarantined_path, sizeof(quarantined_path),
                       "/var/tmp/.airbotz-user-cache-quarantine/%s", qname);
        if (readonly_cleanup_path_is_free(quarantined_path, &st,
                                          response, response_size) != 0)
            goto out;
    }
    if (unlinkat(qfd, qname, 0) != 0) {
        (void)snprintf(response, response_size, "ERROR verified thumbnail-cache file remains in quarantine\n");
        goto out;
    }
    moved = 0;
    (void)unlinkat(tmpfd, ".airbotz-user-cache-quarantine", AT_REMOVEDIR);
    (void)snprintf(response, response_size, "OK DELETED\n");
    rc = 0;
out:
    if (moved && qfd >= 0 && parentfd >= 0) {
        if (fstatat(parentfd, base, &st, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT && renameat(qfd, qname, parentfd, base) == 0) {
            moved = 0;
            (void)snprintf(response, response_size, "ERROR cleanup failed; original thumbnail-cache file restored\n");
        } else {
            (void)snprintf(response, response_size,
                "ERROR thumbnail-cache file retained in protected quarantine: /var/tmp/.airbotz-user-cache-quarantine/%s\n", qname);
        }
    }
    if (qfd >= 0) close(qfd);
    if (tmpfd >= 0) close(tmpfd);
    if (parentfd >= 0) close(parentfd);
    return rc;
}


static int
handle_readonly_status(const char *request, char *response,
                       size_t response_size, void *context)
{
    if (request && strncmp(request, "CLEANUP_THUMBNAIL_DELETE ", 25) == 0)
        return readonly_cleanup_thumbnail_delete(request + 25, response, response_size);
    if (request && strncmp(request, "CLEANUP_BROWSER_CACHE_DELETE ", 29) == 0)
        return readonly_cleanup_browser_cache_delete(request + 29, response, response_size);
    if (request && strncmp(request, "CLEANUP_APPLICATION_CACHE_DELETE ", 33) == 0)
        return readonly_cleanup_application_cache_delete(request + 33, response, response_size);
    if (request && strncmp(request, "CLEANUP_BUILD_CACHE_DELETE ", 27) == 0)
        return readonly_cleanup_build_cache_delete(request + 27, response, response_size);
    if (request && strncmp(request, "CLEANUP_TMP_EMPTY_DIR_DELETE ", 29) == 0)
        return readonly_cleanup_tmp_empty_dir_delete(request + 29, response, response_size);
    if (request && strncmp(request, "CLEANUP_RECOVERY_DELETE ", 24) == 0)
        return readonly_cleanup_recovery_delete(request + 24, response, response_size);

    if (request && strncmp(request, "CLEANUP_TMP_DELETE ", 19) == 0)
        return readonly_cleanup_tmp_delete(request + 19, response, response_size);
    if (request && strncmp(request, "CLEANUP_PORTS_WORK_FSTAT ", 25) == 0)
        return readonly_cleanup_ports_work_fstat(request + 25, response, response_size);
    if (request && strncmp(request, "CLEANUP_PORTS_WORK_DELETE ", 26) == 0)
        return readonly_cleanup_ports_work_delete(request + 26, response, response_size);
    if (request && strncmp(request, "CLEANUP_DISTFILE_FSTAT ", 23) == 0)
        return readonly_cleanup_distfile_fstat(request + 23, response, response_size);
    if (request && strncmp(request, "CLEANUP_DISTFILE_DELETE ", 24) == 0)
        return readonly_cleanup_distfile_delete(request + 24, response, response_size);
    if (request && strcmp(request, "INTERFACES_PAGE") == 0)
        return readonly_interfaces_page(response, response_size);
    if (request && strcmp(request, "CONNECTIONS_PAGE") == 0)
        return readonly_connections_page(response, response_size);
    if (request && strcmp(request, "SERVICES_PAGE") == 0)
        return readonly_services_page(response, response_size);
    if (request && strncmp(request, "SERVICE_DEPENDENCIES_PAGE ", 26) == 0)
        return readonly_service_dependencies_page(request, response, response_size);
    if (request && strcmp(request, "IP_REPUTATION_FEEDS_PAGE") == 0)
        return readonly_ip_reputation_feeds(response, response_size);
    if (request && strncmp(request, "TOR_DIRECTORY_STATUS ", 21) == 0)
        return readonly_tor_directory_status(request, response, response_size);
    if (request && strncmp(request, "IP_REPUTATION_SUMMARY ", 22) == 0)
        return readonly_ip_reputation_summary(request, response, response_size);
    if (request && (strncmp(request, "IP_REPUTATION_CHECK ", 20) == 0 ||
                    strncmp(request, "IP_REPUTATION_STATUS ", 21) == 0))
        return readonly_abuseipdb_request(request, response, response_size);
    if (request && (strncmp(request, "SPAMHAUS_CHECK ", 15) == 0 ||
                    strncmp(request, "SPAMHAUS_STATUS ", 16) == 0))
        return readonly_spamhaus_dqs_request(request, response, response_size);
    if (request && (strncmp(request, "SPAMCOP_CHECK ", 14) == 0 ||
                    strncmp(request, "SPAMCOP_STATUS ", 15) == 0))
        return readonly_spamcop_request(request, response, response_size);
    if (request && (strncmp(request, "UCEPROTECT_CHECK ", 17) == 0 ||
                    strncmp(request, "UCEPROTECT_STATUS ", 18) == 0))
        return readonly_uceprotect_request(request, response, response_size);
    if (request && (strncmp(request, "DRONEBL_CHECK ", 14) == 0 ||
                    strncmp(request, "DRONEBL_STATUS ", 15) == 0))
        return readonly_dronebl_request(request, response, response_size);
    if (request && (strncmp(request, "PSBL_CHECK ", 11) == 0 ||
                    strncmp(request, "PSBL_STATUS ", 12) == 0))
        return readonly_psbl_request(request, response, response_size);
    static const char *const allowed[] = {
        "pf=", "pf_temp_entries=", "pf_perm_entries=",
        "pf_temp_drift=", "pf_perm_drift=", "ssh_auto_blocking=", "ssh_source=", "ssh_auth_failures=",
        "ssh_bruteforce_findings=", "ssh_password_spray_findings=",
        "ssh_invalid_account_enumeration_findings=",
        "ssh_success_after_failure_findings=", "ssh_detection_partial=",
        "network_capture=", "network_packets=", "network_scan_findings=",
        "network_scan_enabled=", "network_arp_neighbor_count=",
        "network_device_inventory_count=",
        "network_findings_retained=", "ipv6_network_findings_retained=",
        "network_context_interface=", "network_context_ipv4=",
        "network_context_network=", "network_context_prefix=",
        "network_context_ssid_hex=", "network_context_bssid=",
        "network_context_wireless=", "audit_worker_active=",
        "network_ipv6_udp_scan_threshold_alerts=",
        "network_ipv6_udp_scan_active=", "network_kernel_dropped=",
        "network_truncated_packets=", "network_read_errors=",
        "arp_gateway_state=", "arp_gateway_ip=", "arp_gateway_mac=",
        "arp_gateway_changes="
    };
    char full[IPC_RESPONSE_SIZE], *save = NULL, *token;
    size_t used = 0, i;

    if (!request) {
        (void)snprintf(response, response_size, "ERROR command not allowed\n");
        return -1;
    }
    if (strncmp(request, "PF_RULES_PAGE ", 14) == 0) {
        char *end = NULL;
        char payload[25U * (PF_RULE_TEXT_MAX + 128U)];
        unsigned long offset;
        struct pf_rules_report report;
        size_t emitted, count, payload_used = 0, used_local = 0, i;
        int n;

        errno = 0;
        offset = strtoul(request + 14, &end, 10);
        if (errno != 0 || !end || end == request + 14 || *end != '\0' ||
            request[14] == '-' || offset > PF_RULES_MAX) {
            (void)snprintf(response, response_size,
                "ERROR invalid PF rules page request\n");
            return -1;
        }
        if (pf_rules_snapshot(&report) != 0) {
            (void)snprintf(response, response_size,
                "ERROR active PF rules unavailable\n");
            return -1;
        }
        count = report.rule_count;
        if ((size_t)offset > count) {            (void)snprintf(response, response_size,
                "ERROR PF rules offset exceeds record count %zu\n", count);
            return -1;
        }
        emitted = count - (size_t)offset;
        if (emitted > 25U) emitted = 25U;
        for (i = 0; i < emitted; i++) {
            const struct pf_rule_record *rule = &report.rules[(size_t)offset + i];
            const char *action = rule->action == PF_RULE_ACTION_PASS ? "pass" : "block";
            const char *direction = rule->direction == PF_RULE_DIRECTION_IN ? "in" :
                rule->direction == PF_RULE_DIRECTION_OUT ? "out" : "any";
            const char *family = rule->family == PF_RULE_FAMILY_INET ? "inet" :
                rule->family == PF_RULE_FAMILY_INET6 ? "inet6" : "any";
            n = snprintf(payload + payload_used, sizeof(payload) - payload_used,
                "%u|%s|%s|%s|%llu|%llu|%s\n",
                rule->number, action, direction, family,
                (unsigned long long)rule->packets,
                (unsigned long long)rule->bytes, rule->text);
            if (n < 0 || (size_t)n >= sizeof(payload) - payload_used) return -1;
            payload_used += (size_t)n;
        }
        n = snprintf(response, response_size,
            "OK schema=1 rules_total=%zu rules_offset=%lu rules_count=%zu rules_next=",
            count, offset, emitted);
        if (n < 0 || (size_t)n >= response_size) return -1;
        used_local = (size_t)n;
        n = snprintf(response + used_local, response_size - used_local,
            "%s", (size_t)offset + emitted < count ? "more" : "end");
        if (n < 0 || (size_t)n >= response_size - used_local) return -1;
        used_local += (size_t)n;
        if (audit_page_append_b64(response, response_size, &used_local,
                "rules_b64", payload, payload_used) != 0)
            return -1;
        if (used_local + 2U > response_size) return -1;
        response[used_local++] = '\n';
        response[used_local] = '\0';
        return 0;
    }
    if (strncmp(request, "LAN_DEVICE ", 11) == 0) {
        char mac_text[32], offset_text[32], canonical_ip[16];
        char canonical_mac[18], *end = NULL, extra;
        unsigned long offset;
        size_t i, matches = 0, skipped = 0, emitted = 0, used_local = 0;
        int parsed;

        parsed = sscanf(request, "LAN_DEVICE %31s %31s%c",
                        mac_text, offset_text, &extra);
        errno = 0;
        offset = parsed == 2 ? strtoul(offset_text, &end, 10) : 0;
        if (parsed != 2 || !end || end == offset_text || *end != '\0' ||
            offset_text[0] == '-' || errno != 0 ||
            offset > NETWORK_DEVICE_INVENTORY_MAX ||
            arp_trusted_parse_identity("192.0.2.1", mac_text,
                                       canonical_ip, canonical_mac) != 0) {
            (void)snprintf(response, response_size,
                "ERROR invalid LAN device request or MAC address\n");
            return -1;
        }
        for (i = 0; i < network_device_inventory_count; i++) {
            if (strcmp(network_device_inventory[i].mac, canonical_mac) == 0)
                matches++;
        }
        if ((size_t)offset > matches) {
            (void)snprintf(response, response_size,
                "ERROR LAN device offset exceeds record count %zu\n", matches);
            return -1;
        }
        {
            int n = snprintf(response, response_size,
                "OK schema=1 device_mac=%s device_records=%zu device_offset=%lu device_next=",
                canonical_mac, matches, offset);
            if (n < 0 || (size_t)n >= response_size) return -1;
            used_local = (size_t)n;
        }
        if ((size_t)offset + 25U < matches) {
            int n = snprintf(response + used_local, response_size - used_local,
                "%zu device_rows=", (size_t)offset + 25U);
            if (n < 0 || (size_t)n >= response_size - used_local) return -1;
            used_local += (size_t)n;
        } else {
            int n = snprintf(response + used_local, response_size - used_local,
                "end device_rows=");
            if (n < 0 || (size_t)n >= response_size - used_local) return -1;
            used_local += (size_t)n;
        }
        for (i = 0; i < network_device_inventory_count && emitted < 25U; i++) {
            const struct storage_network_device *d = &network_device_inventory[i];
            int n;
            if (strcmp(d->mac, canonical_mac) != 0)
                continue;
            if (skipped++ < (size_t)offset)
                continue;
            n = snprintf(response + used_local, response_size - used_local,
                "%s%s@%s@%lld@%lld@%llu@%s@%s@%u@%s@%u",
                emitted ? ";" : "", d->interface_name, d->ipv4,
                (long long)d->first_seen, (long long)d->last_seen,
                (unsigned long long)d->observations, d->network_ssid_hex,
                d->network_ipv4, d->network_prefix, d->network_source,
                (unsigned)d->reappearances);
            if (n < 0 || (size_t)n >= response_size - used_local) return -1;
            used_local += (size_t)n;
            emitted++;
        }
        if (used_local + 2U > response_size) return -1;
        response[used_local++] = '\n';
        response[used_local] = '\0';
        return 0;
    }
    if (strncmp(request, "LAN_PAGE ", 9) == 0) {
        struct lan_device_group {
            char mac[18];
            char latest_ipv4[16];
            time_t first_seen;
            time_t last_seen;
            uint64_t observations;
            uint32_t reappearances;
            size_t ip_records, ip_count, network_count;
        } groups[NETWORK_DEVICE_INVENTORY_MAX];
        char *end = NULL, *cursor;
        unsigned long offset;
        char state_filter[16] = "ALL";
        char class_filter[16] = "ALL";
        char search[128] = "";
        size_t search_length = 0;
        size_t group_count = 0, all_count = 0, emitted = 0, j, k;
        size_t online_count = 0, offline_count = 0;
        time_t now = time(NULL);

        errno = 0;
        offset = strtoul(request + 9, &end, 10);
        if (errno != 0 || !end || end == request + 9 || request[9] == '-' ||
            offset > NETWORK_DEVICE_INVENTORY_MAX || now <= 0 ||
            (*end != '\0' && *end != ' ')) {
            (void)snprintf(response, response_size,
                "ERROR invalid LAN page request or clock unavailable\n");
            return -1;
        }
        cursor = end;
        while (*cursor == ' ') cursor++;
        if (*cursor != '\0') {
            size_t state_length;
            end = cursor;
            while (*end && *end != ' ') end++;
            state_length = (size_t)(end - cursor);
            if (state_length == 0 || state_length >= sizeof(state_filter))
                return -1;
            memcpy(state_filter, cursor, state_length);
            state_filter[state_length] = '\0';
            if (strcmp(state_filter, "ALL") != 0 &&
                strcmp(state_filter, "ONLINE") != 0 &&
                strcmp(state_filter, "OFFLINE") != 0)
                return -1;
            cursor = end;
            while (*cursor == ' ') cursor++;
            if (*cursor != '\0') {
                size_t class_length;
                end = cursor;
                while (*end && *end != ' ') end++;
                class_length = (size_t)(end - cursor);
                if (class_length == 0 || class_length >= sizeof(class_filter))
                    return -1;
                memcpy(class_filter, cursor, class_length);
                class_filter[class_length] = '\0';
                if (strcmp(class_filter, "ALL") != 0 &&
                    strcmp(class_filter, "NEW") != 0 &&
                    strcmp(class_filter, "KNOWN") != 0 &&
                    strcmp(class_filter, "RECURRENT") != 0 &&
                    strcmp(class_filter, "REAPPEARED") != 0)
                    return -1;
                cursor = end;
                while (*cursor == ' ') cursor++;
            }
            if (*cursor != '\0') {
                size_t hex_length, i;
                end = cursor;
                while (*end && *end != ' ') end++;
                hex_length = (size_t)(end - cursor);
                if (*end != '\0' || hex_length == 0 ||
                    (strcmp(cursor, "-") != 0 &&
                     (hex_length % 2 != 0 || hex_length / 2 >= sizeof(search))))
                    return -1;
                if (strcmp(cursor, "-") != 0) {
                    for (i = 0; i < hex_length; i += 2) {
                        int high = isdigit((unsigned char)cursor[i]) ? cursor[i] - '0' :
                            (tolower((unsigned char)cursor[i]) >= 'a' &&
                             tolower((unsigned char)cursor[i]) <= 'f' ?
                             tolower((unsigned char)cursor[i]) - 'a' + 10 : -1);
                        int low = isdigit((unsigned char)cursor[i + 1]) ? cursor[i + 1] - '0' :
                            (tolower((unsigned char)cursor[i + 1]) >= 'a' &&
                             tolower((unsigned char)cursor[i + 1]) <= 'f' ?
                             tolower((unsigned char)cursor[i + 1]) - 'a' + 10 : -1);
                        if (high < 0 || low < 0 || (high == 0 && low == 0))
                            return -1;
                        search[search_length++] = (char)((high << 4) | low);
                    }
                    search[search_length] = '\0';
                }
            }
        }

        /*
         * Historical inventory belongs to this user's single known LAN.
         * Do not discard older rows just because their IP is outside the
         * observer's current lease/subnet. MAC is the primary identity;
         * each stored interface/IP row contributes to its aggregate.
         */
        for (j = 0; j < network_device_inventory_count; j++) {
            const struct storage_network_device *device =
                &network_device_inventory[j];
            size_t found = group_count;
            for (k = 0; k < group_count; k++) {
                if (strcmp(groups[k].mac, device->mac) == 0) {
                    found = k;
                    break;
                }
            }
            if (found == group_count) {
                if (group_count >= NETWORK_DEVICE_INVENTORY_MAX)
                    return -1;
                memset(&groups[group_count], 0, sizeof(groups[group_count]));
                snprintf(groups[group_count].mac,
                    sizeof(groups[group_count].mac), "%s", device->mac);
                snprintf(groups[group_count].latest_ipv4,
                    sizeof(groups[group_count].latest_ipv4), "%s", device->ipv4);
                groups[group_count].first_seen = device->first_seen;
                groups[group_count].last_seen = device->last_seen;
                groups[group_count].observations = device->observations;
                groups[group_count].reappearances = device->reappearances;
                groups[group_count].ip_records = 1;
                group_count++;
            } else {
                struct lan_device_group *group = &groups[found];
                if (device->first_seen < group->first_seen)
                    group->first_seen = device->first_seen;
                if (device->last_seen > group->last_seen) {
                    group->last_seen = device->last_seen;
                    snprintf(group->latest_ipv4,
                        sizeof(group->latest_ipv4), "%s", device->ipv4);
                }
                if (UINT64_MAX - group->observations < device->observations)
                    group->observations = UINT64_MAX;
                else
                    group->observations += device->observations;
                if (UINT32_MAX - group->reappearances < device->reappearances)
                    group->reappearances = UINT32_MAX;
                else
                    group->reappearances += device->reappearances;
                if (group->ip_records < SIZE_MAX)
                    group->ip_records++;
            }
        }

        /* Count distinct addresses and network contexts per MAC. */
        for (j = 0; j < network_device_inventory_count; j++) {
            const struct storage_network_device *d = &network_device_inventory[j];
            size_t group_index = group_count, prior_index, k;
            int seen_ip = 0, seen_network = 0;
            for (k = 0; k < group_count; k++) {
                if (strcmp(groups[k].mac, d->mac) == 0) {
                    group_index = k;
                    break;
                }
            }
            if (group_index == group_count)
                continue;
            for (prior_index = 0; prior_index < j; prior_index++) {
                const struct storage_network_device *prior = &network_device_inventory[prior_index];
                if (strcmp(prior->mac, d->mac) != 0)
                    continue;
                if (strcmp(prior->ipv4, d->ipv4) == 0)
                    seen_ip = 1;
                if (strcmp(prior->network_ssid_hex, d->network_ssid_hex) == 0 &&
                    strcmp(prior->network_ipv4, d->network_ipv4) == 0 &&
                    prior->network_prefix == d->network_prefix)
                    seen_network = 1;
            }
            if (!seen_ip && groups[group_index].ip_count < SIZE_MAX)
                groups[group_index].ip_count++;
            if (!seen_network && groups[group_index].network_count < SIZE_MAX)
                groups[group_index].network_count++;
        }

        /* Stable MAC ordering makes pagination predictable. */
        for (j = 1; j < group_count; j++) {
            struct lan_device_group value = groups[j];
            k = j;
            while (k > 0 && strcmp(groups[k - 1].mac, value.mac) > 0) {
                groups[k] = groups[k - 1];
                k--;
            }
            groups[k] = value;
        }
        all_count = group_count;
        group_count = 0;
        for (j = 0; j < all_count; j++) {
            const struct lan_device_group *group = &groups[j];
            const char *state = group->last_seen <= now &&
                now - group->last_seen < 300 ? "ONLINE" : "OFFLINE";
            if (strcmp(state, "ONLINE") == 0)
                online_count++;
            else
                offline_count++;
            const char *classification = group->reappearances > 0 ? "REAPPEARED" :
                (group->observations >= 10 || group->ip_count > 1 ? "RECURRENT" :
                 (group->first_seen <= now && now - group->first_seen <= 86400 ? "NEW" : "KNOWN"));
            int state_match = strcmp(state_filter, "ALL") == 0 ||
                strcmp(state_filter, state) == 0;
            int class_match = strcmp(class_filter, "ALL") == 0 ||
                strcmp(class_filter, classification) == 0;
            int text_match = search_length == 0 ||
                strcasestr(group->mac, search) != NULL ||
                strcasestr(group->latest_ipv4, search) != NULL ||
                strcasestr(state, search) != NULL ||
                strcasestr(classification, search) != NULL;
            if (state_match && class_match && text_match) {
                if (group_count != j)
                    groups[group_count] = groups[j];
                group_count++;
            }
        }
        if ((size_t)offset > group_count) {
            (void)snprintf(response, response_size,
                "ERROR LAN page offset exceeds device count %zu\n",
                group_count);
            return -1;
        }
        {
            int n = snprintf(response, response_size,
                "OK schema=4 lan_offset=%lu lan_matched=%zu lan_total=%zu lan_ip_records=%zu lan_online=%zu lan_offline=%zu lan_next=",
                offset, group_count, all_count, network_device_inventory_count,
                online_count, offline_count);
            if (n < 0 || (size_t)n >= response_size) return -1;
            used = (size_t)n;
        }
        if ((size_t)offset + 25U < group_count) {
            int n = snprintf(response + used, response_size - used,
                "%zu lan_records=", (size_t)offset + 25U);
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
        } else {
            int n = snprintf(response + used, response_size - used,
                "end lan_records=");
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
        }
        for (j = (size_t)offset; j < group_count && emitted < 25U;
             j++, emitted++) {
            const struct lan_device_group *group = &groups[j];
            const char *state = group->last_seen <= now &&
                now - group->last_seen < 300 ? "ONLINE" : "OFFLINE";
            int n = snprintf(response + used, response_size - used,
                "%s%s@%s@%lld@%lld@%llu@%zu@%s@%zu@%zu@%u@%s",
                emitted ? ";" : "", group->mac, group->latest_ipv4,
                (long long)group->first_seen, (long long)group->last_seen,
                (unsigned long long)group->observations,
                group->ip_records, state, group->ip_count,
                group->network_count, (unsigned)group->reappearances,
                group->reappearances > 0 ? "REAPPEARED" :
                (group->observations >= 10 || group->ip_count > 1 ? "RECURRENT" :
                 (group->first_seen <= now && now - group->first_seen <= 86400 ? "NEW" : "KNOWN")));
            if (n < 0 || (size_t)n >= response_size - used) return -1;
            used += (size_t)n;
        }
        if (used + 2U > response_size) return -1;
        response[used++] = '\n';
        response[used] = '\0';
        return 0;
    }
    if (strcmp(request, "INTEGRITY_SUMMARY") == 0) {
        struct integrity_db_profile profile;
        struct integrity_entry *entries = NULL;
        size_t count = 0, i, files = 0, directories = 0, symlinks = 0, other = 0;
        int dirfd, n;
        dirfd = path_open_file(cfg.storage_dir, O_RDONLY | O_DIRECTORY, 0);
        if (dirfd < 0 || integrity_db_read_at(dirfd,
                INTEGRITY_BASELINE_DEFAULT_NAME, 0, &profile,
                &entries, &count) != 0) {
            if (dirfd >= 0) close(dirfd);
            (void)snprintf(response, response_size,
                "OK schema=1 integrity_state=missing integrity_entries=0 integrity_files=0 integrity_directories=0 integrity_symlinks=0 integrity_other=0\n");
            return 0;
        }
        close(dirfd);
        for (i = 0; i < count; i++) {
            switch (entries[i].type) {
            case INTEGRITY_OBJECT_REGULAR: files++; break;
            case INTEGRITY_OBJECT_DIRECTORY: directories++; break;
            case INTEGRITY_OBJECT_SYMLINK: symlinks++; break;
            default: other++; break;
            }
        }
        n = snprintf(response, response_size,
            "OK schema=1 integrity_state=available integrity_entries=%zu integrity_files=%zu integrity_directories=%zu integrity_symlinks=%zu integrity_other=%zu integrity_policy=%u integrity_roots=%u\n",
            count, files, directories, symlinks, other,
            profile.policy_version, profile.root_count);
        integrity_db_free(entries);
        return n < 0 || (size_t)n >= response_size ? -1 : 0;
    }
    if (strcmp(request, "INTEGRITY_RESULT") == 0) {
        struct stat report_st;
        char report[65536];
        size_t used = 0;
        int dirfd = -1, fd = -1;
        ssize_t got;
        dirfd = path_open_file(cfg.storage_dir, O_RDONLY | O_DIRECTORY, 0);
        if (dirfd >= 0)
            fd = openat(dirfd, "integrity-verify.db",
                O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0 || fstat(fd, &report_st) != 0 ||
            !S_ISREG(report_st.st_mode) || report_st.st_uid != 0 ||
            (report_st.st_mode & 0077) != 0 || report_st.st_size <= 0 ||
            (uintmax_t)report_st.st_size >= sizeof(report)) {
            if (fd >= 0) close(fd);
            if (dirfd >= 0) close(dirfd);
            (void)snprintf(response, response_size,
                "OK schema=1 integrity_report_state=none integrity_count=0\n");
            return 0;
        }
        while (used < (size_t)report_st.st_size) {
            got = read(fd, report + used, (size_t)report_st.st_size - used);
            if (got > 0) used += (size_t)got;
            else if (got < 0 && errno == EINTR) continue;
            else break;
        }
        close(fd);
        close(dirfd);
        if (used != (size_t)report_st.st_size ||
            used + sizeof("OK schema=1 ") > response_size ||
            memchr(report, '\0', used) != NULL) {
            (void)snprintf(response, response_size,
                "ERROR integrity report unreadable\n");
            return -1;
        }
        report[used] = '\0';
        if (strncmp(report, "integrity_report=1 ", 19) != 0 ||
            report[used - 1] != '\n') {
            (void)snprintf(response, response_size,
                "ERROR integrity report invalid\n");
            return -1;
        }
        memcpy(response, "OK schema=1 ", sizeof("OK schema=1 ") - 1);
        memcpy(response + sizeof("OK schema=1 ") - 1, report, used + 1);
        return 0;
    }
    if (strncmp(request, "VULN_PAGE ", 10) == 0)
        return handle_readonly_vulnerability_page(request, response, response_size);
    if (strncmp(request, "AUDIT_PAGE ", 11) == 0) {
        char *end = NULL;
        const char *cursor = request + 11;
        unsigned long offset, page_limit = 1;
        const char *line;
        size_t total = 0, index = 0, pass_count = 0, warn_count = 0;
        size_t fail_count = 0, error_count = 0, info_count = 0;
        size_t batch_count, emitted = 0, used = 0;
        int n;

        audit_worker_poll();
        /*
         * Never replace an active or freshly completed worker buffer: the
         * CLI still needs that exact response to persist this run. Reload
         * disk only when no successful in-memory report is available.
         */
        if (audit_worker_pid <= 0 && !audit_worker_pending &&
            strncmp(audit_worker_report, "OK", 2) != 0)
            (void)audit_load_persisted_report();

        errno = 0;
        offset = strtoul(cursor, &end, 10);
        if (errno != 0 || !end || end == cursor || *cursor == '-' ||
            (*end != '\0' && *end != ' ' && *end != '\t')) {
            (void)snprintf(response, response_size,
                "ERROR invalid audit page request\n");
            return -1;
        }
        cursor = end;
        while (*cursor == ' ' || *cursor == '\t') cursor++;
        if (*cursor != '\0') {
            errno = 0;
            page_limit = strtoul(cursor, &end, 10);
            if (errno != 0 || !end || end == cursor || *cursor == '-' ||
                page_limit == 0 || page_limit > 25) {
                (void)snprintf(response, response_size,
                    "ERROR invalid audit page limit\n");
                return -1;
            }
            cursor = end;
            while (*cursor == ' ' || *cursor == '\t') cursor++;
            if (*cursor != '\0') {
                (void)snprintf(response, response_size,
                    "ERROR invalid audit page request\n");
                return -1;
            }
        }
        if (offset > 1024UL) {
            (void)snprintf(response, response_size,
                "ERROR invalid audit page offset\n");
            return -1;
        }
        if (audit_worker_pid > 0 || audit_worker_pending) {
            (void)snprintf(response, response_size,
                "OK schema=1 audit_state=running audit_total=0 audit_offset=%lu audit_count=0\n",
                offset);
            return 0;
        }
        if (!audit_worker_done || strncmp(audit_worker_report, "OK", 2) != 0) {
            (void)snprintf(response, response_size,
                "OK schema=1 audit_state=none audit_total=0 audit_offset=%lu audit_count=0\n",
                offset);
            return 0;
        }

        line = audit_worker_report;
        while (*line) {
            const char *next = strchr(line, '\n');
            size_t length = next ? (size_t)(next - line) : strlen(line);
            if ((length >= 7 && strncmp(line, "schema=", 7) == 0) ||
                (length >= 6 && strncmp(line, "check=", 6) == 0)) {
                total++;
                {
                    const char *status = strstr(line, " status=");
                    if (status) {
                        status += 8;
                        if ((strncasecmp(status, "PASS", 4) == 0 && (status[4] == ' ' || status[4] == '\0')) ||
                            (strncasecmp(status, "OK", 2) == 0 && (status[2] == ' ' || status[2] == '\0')))
                            pass_count++;
                        else if ((strncasecmp(status, "WARN", 4) == 0 && (status[4] == ' ' || status[4] == '\0')) ||
                                 (strncasecmp(status, "WARNING", 7) == 0 && (status[7] == ' ' || status[7] == '\0')))
                            warn_count++;
                        else if (strncasecmp(status, "FAIL", 4) == 0 && (status[4] == ' ' || status[4] == '\0'))
                            fail_count++;
                        else if (strncasecmp(status, "ERROR", 5) == 0 && (status[5] == ' ' || status[5] == '\0'))
                            error_count++;
                        else if (strncasecmp(status, "INFO", 4) == 0 && (status[4] == ' ' || status[4] == '\0'))
                            info_count++;
                    }
                }
            }
            if (!next) break;
            line = next + 1;
        }
        if ((size_t)offset >= total) batch_count = 0;
        else {
            batch_count = total - (size_t)offset;
            if (batch_count > (size_t)page_limit) batch_count = (size_t)page_limit;
        }

        n = snprintf(response, response_size,
            "OK schema=1 audit_state=complete audit_total=%zu audit_offset=%lu audit_count=%zu audit_pass=%zu audit_warn=%zu audit_fail=%zu audit_error=%zu audit_info=%zu\n",
            total, offset, batch_count, pass_count, warn_count, fail_count,
            error_count, info_count);
        if (n < 0 || (size_t)n >= response_size) return -1;
        used = (size_t)n;

        line = audit_worker_report;
        while (*line && emitted < batch_count) {
            const char *next = strchr(line, '\n');
            size_t length = next ? (size_t)(next - line) : strlen(line);
            if ((length >= 7 && strncmp(line, "schema=", 7) == 0) ||
                (length >= 6 && strncmp(line, "check=", 6) == 0)) {
                if (index++ >= (size_t)offset) {
                    char *record;
                    const char *value;
                    size_t value_length, record_used;
                    int rc = 0;

                    record = malloc(length + 1U);
                    if (!record) return -1;
                    memcpy(record, line, length);
                    record[length] = '\0';
                    n = snprintf(response + used, response_size - used,
                        "OK schema=1 audit_state=complete audit_total=%zu audit_offset=%lu",
                        total, offset + (unsigned long)emitted);
                    if (n < 0 || (size_t)n >= response_size - used) {
                        free(record); return -1;
                    }
                    record_used = used + (size_t)n;

#define AUDIT_PAGE_APPEND(key, next_key, outkey, fallback) do { \
    value = NULL; value_length = 0; \
    if (audit_page_field_span(record, key, next_key, &value, &value_length) != 0) { \
        value = fallback; value_length = strlen(fallback); \
    } \
    if (audit_page_append_span(response, response_size, &record_used, \
            outkey, value, value_length) != 0) rc = -1; \
} while (0)
#define AUDIT_PAGE_APPEND_B64(key, next_key, outkey, fallback) do { \
    value = NULL; value_length = 0; \
    if (audit_page_field_span(record, key, next_key, &value, &value_length) != 0) { \
        value = fallback; value_length = strlen(fallback); \
    } \
    if (audit_page_append_b64(response, response_size, &record_used, \
            outkey, value, value_length) != 0) rc = -1; \
} while (0)

                    AUDIT_PAGE_APPEND("check=", " category=", "audit_check", "unknown");
                    AUDIT_PAGE_APPEND("category=", " status=", "audit_category", "daemon");
                    AUDIT_PAGE_APPEND("status=", " severity=", "audit_status", "unknown");
                    AUDIT_PAGE_APPEND("severity=", " summary=", "audit_severity", "info");
                    AUDIT_PAGE_APPEND_B64("summary=", " evidence=", "audit_summary_b64",
                        "Daemon IPC respondió correctamente.");
                    AUDIT_PAGE_APPEND_B64("evidence=", " recommendation=", "audit_evidence_b64",
                        "request_served_by_existing_root_only_daemon");
                    AUDIT_PAGE_APPEND_B64("recommendation=", " source=", "audit_recommendation_b64",
                        "none");
                    AUDIT_PAGE_APPEND("source=", " required_privilege=", "audit_source", "daemon_ipc");
                    AUDIT_PAGE_APPEND("required_privilege=", " execution_context=", "audit_privilege", "none");
                    AUDIT_PAGE_APPEND("execution_context=", " duration_ms=", "audit_context", "root");
                    AUDIT_PAGE_APPEND("duration_ms=", " timestamp=", "audit_duration_ms", "0");
                    AUDIT_PAGE_APPEND("timestamp=", NULL, "audit_timestamp", "unavailable");
#undef AUDIT_PAGE_APPEND
#undef AUDIT_PAGE_APPEND_B64
                    free(record);
                    if (rc != 0 || record_used + 1U >= response_size) return -1;
                    response[record_used++] = '\n';
                    response[record_used] = '\0';
                    used = record_used;
                    emitted++;
                }
            }
            if (!next) break;
            line = next + 1;
        }
        return emitted == batch_count ? 0 : -1;
    }
    if (strcmp(request, "STATUS") != 0) {
        (void)snprintf(response, response_size, "ERROR command not allowed\n");
        return -1;
    }
    memset(full, 0, sizeof(full));
    if (handle_ipc_request("STATUS", full, sizeof(full), context) != 0 ||
        strncmp(full, "OK running ", 11) != 0) {
        (void)snprintf(response, response_size, "ERROR status unavailable\n");
        return -1;
    }
    {
        int n = snprintf(response, response_size, "OK schema=1");
        if (n < 0 || (size_t)n >= response_size)
            return -1;
        used = (size_t)n;
    }
    token = strtok_r(full, " \n", &save);
    while ((token = strtok_r(NULL, " \n", &save)) != NULL) {
        for (i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
            size_t key_length = strlen(allowed[i]);
            if (strncmp(token, allowed[i], key_length) == 0) {
                int n = snprintf(response + used, response_size - used,
                                 " %s", token);
                if (n < 0 || (size_t)n >= response_size - used)
                    return -1;
                used += (size_t)n;
                break;
            }
        }
    }
    if (used + 2 > response_size)
        return -1;
    response[used++] = '\n';
    response[used] = '\0';
    return 0;
}

static const char *
ssh_event_name(enum ssh_event_type type)
{
    switch (type) {
    case SSH_EVENT_FAILED_PASSWORD: return "failed_password";
    case SSH_EVENT_FAILED_NONE: return "failed_none";
    case SSH_EVENT_FAILED_PUBLICKEY: return "failed_publickey";
    case SSH_EVENT_FAILED_KEYBOARD_INTERACTIVE: return "failed_keyboard_interactive";
    case SSH_EVENT_FAILED_GSSAPI: return "failed_gssapi";
    case SSH_EVENT_FAILED_HOSTBASED: return "failed_hostbased";
    case SSH_EVENT_ACCEPTED_PASSWORD: return "accepted_password";
    case SSH_EVENT_ACCEPTED_PUBLICKEY: return "accepted_publickey";
    case SSH_EVENT_ACCEPTED_KEYBOARD_INTERACTIVE: return "accepted_keyboard_interactive";
    case SSH_EVENT_ACCEPTED_HOSTBASED: return "accepted_hostbased";
    case SSH_EVENT_ACCEPTED_GSSAPI: return "accepted_gssapi";
    case SSH_EVENT_PARTIAL_AUTH: return "partial_auth";
    case SSH_EVENT_POSTPONED_AUTH: return "postponed_auth";
    case SSH_EVENT_INVALID_USER: return "invalid_user";
    case SSH_EVENT_PAM_AUTH_FAILURE: return "pam_auth_failure";
    case SSH_EVENT_PAM_ACCOUNT_DENIED: return "pam_account_denied";
    case SSH_EVENT_PAM_SESSION_ERROR: return "pam_session_error";
    case SSH_EVENT_RECEIVED_DISCONNECT: return "received_disconnect";
    case SSH_EVENT_SERVER_DISCONNECT: return "server_disconnect";
    case SSH_EVENT_CONNECTION_CLOSED: return "connection_closed";
    case SSH_EVENT_SESSION_OPENED: return "session_opened";
    case SSH_EVENT_SESSION_CLOSED: return "session_closed";
    case SSH_EVENT_PAM_CHECK_PASS: return "pam_check_pass";
    case SSH_EVENT_PAM_FAILURE_SUMMARY: return "pam_failure_summary";
    case SSH_EVENT_PAM_MAX_RETRIES: return "pam_max_retries";
    case SSH_EVENT_REVERSE_DNS_WARNING: return "reverse_dns_warning";
    case SSH_EVENT_IDENTIFICATION_MISSING: return "identification_missing";
    case SSH_EVENT_SSHD_ERROR: return "sshd_error";
    case SSH_EVENT_SSHD_FATAL: return "sshd_fatal";
    case SSH_EVENT_TRANSPORT_ERROR: return "transport_error";
    case SSH_EVENT_BAD_PROTOCOL_VERSION: return "bad_protocol_version";
    case SSH_EVENT_BAD_PACKET_LENGTH: return "bad_packet_length";
    case SSH_EVENT_CORRUPTED_MAC: return "corrupted_mac";
    case SSH_EVENT_SERVER_LISTENING: return "server_listening";
    case SSH_EVENT_SYSLOGIN_LOGOUT_ERROR: return "syslogin_logout_error";
    case SSH_EVENT_MAXSTARTUPS_THROTTLING: return "maxstartups_throttling";
    case SSH_EVENT_MAXSTARTUPS_DROP: return "maxstartups_drop";
    case SSH_EVENT_MAXSTARTUPS_RECOVERED: return "maxstartups_recovered";
    case SSH_EVENT_PERSOURCE_PENALTY_DROP: return "persource_penalty_drop";
    case SSH_EVENT_PERSOURCE_PENALTY_SUMMARY: return "persource_penalty_summary";
    case SSH_EVENT_PERSOURCE_PENALTY_DEFERRED: return "persource_penalty_deferred";
    case SSH_EVENT_PERSOURCE_PENALTY_ACTIVATED: return "persource_penalty_activated";
    case SSH_EVENT_UNKNOWN:
    default: return "unknown";
    }
}

static const char *
ssh_auth_method_name(enum ssh_auth_method method)
{
    switch (method) {
    case SSH_AUTH_METHOD_NONE: return "none";
    case SSH_AUTH_METHOD_PASSWORD: return "password";
    case SSH_AUTH_METHOD_PUBLICKEY: return "publickey";
    case SSH_AUTH_METHOD_KEYBOARD_INTERACTIVE: return "keyboard_interactive";
    case SSH_AUTH_METHOD_GSSAPI: return "gssapi";
    case SSH_AUTH_METHOD_HOSTBASED: return "hostbased";
    case SSH_AUTH_METHOD_UNKNOWN:
    default: return "unknown";
    }
}

static const char *
ssh_auth_result_name(enum ssh_auth_result result)
{
    switch (result) {
    case SSH_AUTH_RESULT_FAILED: return "failed";
    case SSH_AUTH_RESULT_ACCEPTED: return "accepted";
    case SSH_AUTH_RESULT_PARTIAL: return "partial";
    case SSH_AUTH_RESULT_POSTPONED: return "postponed";
    case SSH_AUTH_RESULT_UNKNOWN:
    default: return "unknown";
    }
}

static void
handle_ssh_event(const struct ssh_event *event, void *context)
{
    const char *severity = "unknown";
    const char *phase = "unknown";
    const char *operation = "unknown";
    const char *cause = "unknown";
    char port[16];

    (void)context;
    if (!event)
        return;
    ssh_detection_handle(event);
    if (cfg.automatic_blocking) {
        enum ssh_blocking_action action =
            ssh_blocking_handle(&addresses, event);
        if (action == SSH_BLOCKING_TEMPORARY)
            logger_log("SSH_BLOCK", "action=temporary address=%s levels_seconds=%u,%u,%u threshold=%u window_seconds=%u promotion_window_seconds=%u",
                       event->address, cfg.ssh_block_temp_seconds,
                       cfg.ssh_block_temp_level2_seconds,
                       cfg.ssh_block_temp_level3_seconds,
                       cfg.ssh_block_threshold, cfg.ssh_block_window_seconds,
                       cfg.ssh_block_promotion_window_seconds);
        else if (action == SSH_BLOCKING_PERMANENT)
            logger_log("SSH_BLOCK", "action=permanent address=%s reason=repeated_threshold threshold=%u window_seconds=%u",
                       event->address, cfg.ssh_block_threshold,
                       cfg.ssh_block_window_seconds);
        else if (action == SSH_BLOCKING_ERROR)
            logger_log("ERROR", "SSH automatic block or escalation persistence failed for source address %s",
                       event->address);
    }
    if (event->type == SSH_EVENT_UNKNOWN)
        return;

    if (event->severity == SSH_LOG_SEVERITY_ERROR)
        severity = "error";
    else if (event->severity == SSH_LOG_SEVERITY_FATAL)
        severity = "fatal";
    if (event->auth_phase == SSH_AUTH_PHASE_PREAUTH)
        phase = "preauth";

    switch (event->transport_operation) {
    case SSH_TRANSPORT_OP_READ: operation = "read"; break;
    case SSH_TRANSPORT_OP_WRITE: operation = "write"; break;
    case SSH_TRANSPORT_OP_IDENTIFICATION: operation = "identification"; break;
    case SSH_TRANSPORT_OP_KEY_EXCHANGE: operation = "key_exchange"; break;
    case SSH_TRANSPORT_OP_NEGOTIATION: operation = "negotiation"; break;
    default: break;
    }
    switch (event->transport_cause) {
    case SSH_TRANSPORT_CAUSE_CONNECTION_RESET: cause = "connection_reset"; break;
    case SSH_TRANSPORT_CAUSE_TIMEOUT: cause = "timeout"; break;
    case SSH_TRANSPORT_CAUSE_BROKEN_PIPE: cause = "broken_pipe"; break;
    case SSH_TRANSPORT_CAUSE_EOF: cause = "eof"; break;
    default: break;
    }

    if (event->has_port)
        (void)snprintf(port, sizeof(port), "%u", event->port);
    else
        (void)snprintf(port, sizeof(port), "-");

    logger_log("SSH",
        "type=%s auth_method=%s auth_result=%s severity=%s phase=%s pid=%s user=%s address=%s port=%s operation=%s cause=%s packet_length=%u has_packet_length=%u repetition_summary=%u repetition_count=%u",
        ssh_event_name(event->type),
        ssh_auth_method_name(event->auth_method),
        ssh_auth_result_name(event->auth_result), severity, phase,
        event->has_pid ? event->pid : "-",
        event->has_username ? event->username : "-",
        event->has_address ? event->address : "-",
        port, operation, cause, event->packet_length, event->has_packet_length,
        event->is_repetition_summary, event->repetition_count);
}

static void
ip_reputation_scheduler_poll_pending(void)
{
    size_t i = 0;

    while (i < ip_rep_pending_jobs.count) {
        const char *source_id = ip_rep_pending_jobs.entries[i].source_id;
        const char *address = ip_rep_pending_jobs.entries[i].ip;
        int terminal = 0;
        int persisted = 0;


        if (strcmp(source_id, "uceprotect_l1") == 0 && uceprotect_worker_ready) {
            struct uceprotect_job_result result;
            int status_rc = uceprotect_worker_status(address, &result);
            if (status_rc < 0 ||
                (status_rc > 0 && result.level1 != UCEPROTECT_JOB_NOT_FOUND) ||
                result.level1 == UCEPROTECT_JOB_PENDING ||
                result.level2 == UCEPROTECT_JOB_PENDING ||
                result.level3 == UCEPROTECT_JOB_PENDING) {
                i++;
                continue;
            }
            if (result.level1 == UCEPROTECT_JOB_NOT_FOUND) {
                time_t missing_at = time(NULL);
                terminal = 1;
                persisted = missing_at > 0 &&
                    ip_rep_history_record(address, "uceprotect_l1", "ERROR", missing_at) == 0 &&
                    ip_rep_history_record(address, "uceprotect_l2", "ERROR", missing_at) == 0 &&
                    ip_rep_history_record(address, "uceprotect_l3", "ERROR", missing_at) == 0;
            } else if (result.completed_at > 0) {
                terminal = 1;
                persisted =
                    ip_rep_history_record(address, "uceprotect_l1", uceprotect_history_state(result.level1), result.completed_at) == 0 &&
                    ip_rep_history_record(address, "uceprotect_l2", uceprotect_history_state(result.level2), result.completed_at) == 0 &&
                    ip_rep_history_record(address, "uceprotect_l3", uceprotect_history_state(result.level3), result.completed_at) == 0;
            } else {
                terminal = 1;
                persisted = 1;
            }
        } else if (strcmp(source_id, "psbl") == 0 && psbl_worker_ready) {
            struct psbl_job_result result;
            int status_rc = psbl_worker_status(address, &result);
            if (status_rc < 0 ||
                (status_rc > 0 && result.state != PSBL_JOB_NOT_FOUND) ||
                result.state == PSBL_JOB_PENDING) {
                i++;
                continue;
            }
            if (result.state == PSBL_JOB_NOT_FOUND) {
                time_t missing_at = time(NULL);
                terminal = 1;
                persisted = missing_at > 0 &&
                    ip_rep_history_record(address, source_id, "ERROR",
                        missing_at) == 0;
            } else if (result.completed_at > 0) {
                const char *status = "ERROR";
                if (result.state == PSBL_JOB_LISTED) status = "LISTED";
                else if (result.state == PSBL_JOB_NOT_LISTED) status = "NOT_LISTED";
                else if (result.state == PSBL_JOB_UNSUPPORTED_IP) status = "UNSUPPORTED";
                terminal = 1;
                persisted = ip_rep_history_record(address, source_id,
                    status, result.completed_at) == 0;
            } else {
                terminal = 1;
                persisted = 1;
            }
        } else if (strcmp(source_id, "dronebl") == 0 && dronebl_worker_ready) {
            struct dronebl_job_result result;
            int status_rc = dronebl_worker_status(address, &result);
            if (status_rc < 0 ||
                (status_rc > 0 &&
                    result.state != DRONEBL_JOB_NOT_FOUND) ||
                result.state == DRONEBL_JOB_PENDING) {
                i++;
                continue;
            }
            if (result.state == DRONEBL_JOB_NOT_FOUND) {
                time_t missing_at = time(NULL);
                terminal = 1;
                persisted = missing_at > 0 &&
                    ip_rep_history_record(address, source_id, "ERROR",
                        missing_at) == 0;
                logger_log("WARN",
                    "Scheduled DroneBL result missing for %s; retry deferred",
                    address);
            } else if (result.completed_at > 0) {
                const char *status = NULL;
                switch (result.state) {
                case DRONEBL_JOB_LISTED: status = "LISTED"; break;
                case DRONEBL_JOB_NOT_LISTED: status = "NOT_LISTED"; break;
                case DRONEBL_JOB_DNS_ERROR: status = "ERROR"; break;
                case DRONEBL_JOB_UNSUPPORTED_IP: status = "UNSUPPORTED"; break;
                default: status = "ERROR"; break;
                }
                terminal = 1;
                persisted = ip_rep_history_record(address, source_id,
                    status, result.completed_at) == 0;
            } else {
                terminal = 1;
                persisted = 1;
            }
        } else if (strcmp(source_id, "spamcop_scbl") == 0 && spamcop_worker_ready) {
            struct spamcop_job_result result;
            int status_rc = spamcop_worker_status(address, &result);
            if (status_rc < 0 ||
                (status_rc > 0 &&
                    result.state != SPAMCOP_JOB_NOT_FOUND) ||
                result.state == SPAMCOP_JOB_PENDING) {
                i++;
                continue;
            }
            if (result.state == SPAMCOP_JOB_NOT_FOUND) {
                time_t missing_at = time(NULL);
                terminal = 1;
                persisted = missing_at > 0 &&
                    ip_rep_history_record(address, source_id, "ERROR",
                        missing_at) == 0;
                logger_log("WARN",
                    "Scheduled SpamCop result missing for %s; retry deferred",
                    address);
            } else if (result.completed_at > 0) {
                const char *status = NULL;
                switch (result.state) {
                case SPAMCOP_JOB_LISTED: status = "LISTED"; break;
                case SPAMCOP_JOB_NOT_LISTED: status = "NOT_LISTED"; break;
                case SPAMCOP_JOB_DNS_ERROR: status = "ERROR"; break;
                case SPAMCOP_JOB_UNSUPPORTED_IP: status = "UNSUPPORTED"; break;
                default: status = "ERROR"; break;
                }
                terminal = 1;
                persisted = ip_rep_history_record(address, source_id,
                    status, result.completed_at) == 0;
            } else {
                terminal = 1;
                persisted = 1;
            }
        } else if (strcmp(source_id, "abuseipdb") == 0 &&
                   abuseipdb_worker_ready) {
            struct abuseipdb_job_result result;
            int status_rc = abuseipdb_worker_status(address, &result);
            if (status_rc < 0 ||
                (status_rc > 0 &&
                    result.state != ABUSEIPDB_JOB_NOT_FOUND) ||
                result.state == ABUSEIPDB_JOB_PENDING) {
                i++;
                continue;
            }
            if ((result.rate_limit_present &
                    (ABUSEIPDB_RATE_LIMIT_HEADER_LIMIT |
                     ABUSEIPDB_RATE_LIMIT_HEADER_REMAINING |
                     ABUSEIPDB_RATE_LIMIT_HEADER_RESET)) ==
                    (ABUSEIPDB_RATE_LIMIT_HEADER_LIMIT |
                     ABUSEIPDB_RATE_LIMIT_HEADER_REMAINING |
                     ABUSEIPDB_RATE_LIMIT_HEADER_RESET) &&
                result.rate_limit_limit > 0 &&
                result.rate_limit_remaining >= 0 &&
                result.rate_limit_remaining <= result.rate_limit_limit &&
                result.rate_limit_reset > 0) {
                ip_rep_abuseipdb_quota_limit = result.rate_limit_limit;
                ip_rep_abuseipdb_quota_remaining =
                    result.rate_limit_remaining;
                ip_rep_abuseipdb_quota_reset =
                    (time_t)result.rate_limit_reset;
                ip_rep_abuseipdb_quota_headers = result.rate_limit_present;
                logger_log("INFO",
                    "AbuseIPDB quota snapshot limit=%ld remaining=%ld reset_epoch=%ld",
                    ip_rep_abuseipdb_quota_limit,
                    ip_rep_abuseipdb_quota_remaining,
                    (long)ip_rep_abuseipdb_quota_reset);
            }
            if (result.state == ABUSEIPDB_JOB_NOT_FOUND) {
                time_t missing_at = time(NULL);
                terminal = 1;
                persisted = missing_at > 0 &&
                    ip_rep_history_record(address, source_id, "ERROR",
                        missing_at) == 0;
                logger_log("WARN",
                    "Scheduled AbuseIPDB result missing for %s; retry deferred",
                    address);
            } else if (result.completed_at > 0) {
                terminal = 1;
                if (result.state == ABUSEIPDB_JOB_COMPLETE &&
                    result.body_length > 0) {
                    struct abuseipdb_report report;
                    if (abuseipdb_parse_report(result.body,
                            result.body_length, &report) == 0) {
                        persisted = ip_rep_history_record_abuseipdb(address,
                            report.confidence_score, report.total_reports,
                            report.last_reported_at, result.completed_at) == 0;
                    } else {
                        persisted = ip_rep_history_record(address, source_id,
                            "ERROR", result.completed_at) == 0;
                    }
                } else {
                    persisted = ip_rep_history_record(address, source_id,
                        "ERROR", result.completed_at) == 0;
                }
            } else {
                terminal = 1;
                persisted = 1;
            }
        } else {
            terminal = 1;
        }

        if (terminal && persisted) {
            (void)ip_rep_pending_remove(&ip_rep_pending_jobs, source_id, address);
            continue;
        }
        if (terminal && !persisted) {
            logger_log("WARN",
                "Cannot persist scheduled IP reputation result for %s (%s)",
                address, source_id);
        }
        i++;
    }
}

static void
ip_reputation_scheduler_dispatch(const char *source_id, char *cursor,
                                 size_t cursor_size, int provider_ready,
                                 time_t *last_dispatch,
                                 unsigned min_interval_seconds)
{
    struct ip_rep_schedule_batch batch;
    time_t now = time(NULL);
    unsigned effective_interval = min_interval_seconds;
    enum ip_rep_quota_state quota_state = IP_REP_QUOTA_UNKNOWN;
    int is_abuseipdb = strcmp(source_id, "abuseipdb") == 0;
    int request_rc, pending_rc;

    if (is_abuseipdb) {
        quota_state = ip_rep_scheduler_quota_state(
            ip_rep_abuseipdb_quota_headers,
            ip_rep_abuseipdb_quota_limit,
            ip_rep_abuseipdb_quota_remaining,
            ip_rep_abuseipdb_quota_reset, now);
        if (quota_state == IP_REP_QUOTA_AVAILABLE)
            effective_interval = ip_rep_scheduler_quota_interval(
                ip_rep_abuseipdb_quota_limit,
                ip_rep_abuseipdb_quota_remaining,
                ip_rep_abuseipdb_quota_reset, now, min_interval_seconds);
    }

    if (!provider_ready || !last_dispatch ||
        ip_rep_pending_count(&ip_rep_pending_jobs) >= IP_REP_PENDING_MAX)
        return;
    if (is_abuseipdb &&
        (quota_state == IP_REP_QUOTA_EXHAUSTED ||
         quota_state == IP_REP_QUOTA_MANUAL_RESERVE ||
         quota_state == IP_REP_QUOTA_INVALID)) {
        if (ip_rep_abuseipdb_quota_pause_last_log == 0 ||
            (now >= ip_rep_abuseipdb_quota_pause_last_log &&
             now - ip_rep_abuseipdb_quota_pause_last_log >= 300)) {
            const char *reason =
                quota_state == IP_REP_QUOTA_EXHAUSTED ? "quota_exhausted" :
                quota_state == IP_REP_QUOTA_MANUAL_RESERVE ? "manual_reserve" :
                "quota_invalid";
            logger_log("INFO",
                "AbuseIPDB scheduler quota_pause remaining=%ld reset_epoch=%ld reason=%s",
                ip_rep_abuseipdb_quota_remaining,
                (long)ip_rep_abuseipdb_quota_reset, reason);
            ip_rep_abuseipdb_quota_pause_last_log = now;
        }
        return;
    }
    if (!ip_rep_scheduler_can_dispatch(*last_dispatch, now,
            effective_interval))
        return;
    if (ip_rep_scheduler_plan(source_id, now,
            cursor[0] ? cursor : NULL, 1, &batch) != 0) {
        logger_log("WARN", "Cannot plan scheduled IP reputation checks for %s",
            source_id);
        return;
    }
    if (batch.count == 0) {
        cursor[0] = '\0';
        return;
    }
    pending_rc = ip_rep_pending_add(&ip_rep_pending_jobs, source_id,
        batch.ips[0]);
    if (pending_rc < 0)
        return;
    if (pending_rc == 1) {
        (void)snprintf(cursor, cursor_size, "%s", batch.next_cursor);
        return;
    }
    if (strcmp(source_id, "uceprotect_l1") == 0)
        request_rc = uceprotect_worker_request(batch.ips[0]);
    else if (strcmp(source_id, "psbl") == 0)
        request_rc = psbl_worker_request(batch.ips[0]);
    else if (strcmp(source_id, "dronebl") == 0)
        request_rc = dronebl_worker_request(batch.ips[0]);
    else if (strcmp(source_id, "spamcop_scbl") == 0)
        request_rc = spamcop_worker_request(batch.ips[0]);
    else if (strcmp(source_id, "abuseipdb") == 0)
        request_rc = abuseipdb_worker_request(batch.ips[0]);
    else
        request_rc = -1;

    if (request_rc < 0) {
        (void)ip_rep_pending_remove(&ip_rep_pending_jobs, source_id,
            batch.ips[0]);
        return;
    }
    (void)snprintf(cursor, cursor_size, "%s", batch.next_cursor);
    if (request_rc == 0) {
        *last_dispatch = now;
        if (strcmp(source_id, "abuseipdb") == 0) {
            const char *reason = quota_state == IP_REP_QUOTA_UNKNOWN ?
                "quota_unknown" : "quota_adaptive_pacing";
            logger_log("INFO",
                "AbuseIPDB scheduler automatic_dispatch effective_interval_seconds=%u remaining=%ld reset_epoch=%ld reason=%s",
                effective_interval, ip_rep_abuseipdb_quota_remaining,
                (long)ip_rep_abuseipdb_quota_reset, reason);
        }
    }
}

#define IP_REP_DISCOVERY_INTERVAL_SECONDS 60U
#define IP_REP_DISCOVERY_OUTPUT_MAX 65535U
#define IP_REP_DISCOVERY_IP_MAX 128U

/*
 * Discover public remote peers independently of dashboard requests. The
 * command is read-only, bounded by a two-second deadline and a 64 KB cap.
 * Nothing is persisted unless sockstat exits successfully and the complete
 * output parses successfully.
 */
static void
ip_reputation_discovery_tick(void)
{
    int pipefd[2], status = 0, flags, failed = 0, eof = 0;
    pid_t pid;
    char output[IP_REP_DISCOVERY_OUTPUT_MAX + 1U];
    char ips[IP_REP_DISCOVERY_IP_MAX][IP_REP_DISCOVERY_IP_LEN];
    size_t output_used = 0, ip_count = 0, i;
    struct timespec started, now;
    time_t wall_now = time(NULL);

    if (!ip_rep_history_ready ||
        (ip_rep_discovery_last_run != 0 &&
         wall_now >= ip_rep_discovery_last_run &&
         (unsigned long)(wall_now - ip_rep_discovery_last_run) <
             IP_REP_DISCOVERY_INTERVAL_SECONDS))
        return;
    ip_rep_discovery_last_run = wall_now;

    if (pipe(pipefd) != 0)
        return;
    pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return;
    }
    if (pid == 0) {
        int nullfd;
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0)
            _exit(127);
        close(pipefd[1]);
        nullfd = open("/dev/null", O_WRONLY);
        if (nullfd >= 0) {
            (void)dup2(nullfd, STDERR_FILENO);
            close(nullfd);
        }
        execl("/usr/bin/sockstat", "sockstat", "-46", (char *)NULL);
        _exit(127);
    }

    close(pipefd[1]);
    flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags < 0 || fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK) != 0 ||
        clock_gettime(CLOCK_MONOTONIC, &started) != 0)
        failed = 1;

    while (!failed && !eof) {
        struct pollfd pfd;
        long elapsed_ms, remaining_ms;
        int poll_rc;
        ssize_t got;

        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            failed = 1;
            break;
        }
        elapsed_ms = (long)(now.tv_sec - started.tv_sec) * 1000L +
            (long)(now.tv_nsec - started.tv_nsec) / 1000000L;
        remaining_ms = 2000L - elapsed_ms;
        if (remaining_ms <= 0) {
            failed = 1;
            break;
        }
        pfd.fd = pipefd[0];
        pfd.events = POLLIN | POLLHUP;
        pfd.revents = 0;
        poll_rc = poll(&pfd, 1, (int)remaining_ms);
        if (poll_rc < 0 && errno == EINTR)
            continue;
        if (poll_rc <= 0) {
            failed = 1;
            break;
        }
        got = read(pipefd[0], output + output_used,
            IP_REP_DISCOVERY_OUTPUT_MAX - output_used);
        if (got > 0) {
            output_used += (size_t)got;
            if (output_used == IP_REP_DISCOVERY_OUTPUT_MAX)
                failed = 1;
        } else if (got == 0) {
            eof = 1;
        } else if (errno != EAGAIN && errno != EWOULDBLOCK &&
                   errno != EINTR) {
            failed = 1;
        }
    }
    close(pipefd[0]);

    if (failed) {
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, &status, 0);
        logger_log("WARN", "Automatic IP discovery failed or exceeded its limits");
        return;
    }
    for (;;) {
        pid_t waited = waitpid(pid, &status, WNOHANG);
        long elapsed_ms;

        if (waited == pid)
            break;
        if (waited < 0 && errno != EINTR) {
            logger_log("WARN", "Automatic IP discovery: cannot collect sockstat process");
            return;
        }
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            (void)kill(pid, SIGKILL);
            (void)waitpid(pid, &status, 0);
            return;
        }
        elapsed_ms = (long)(now.tv_sec - started.tv_sec) * 1000L +
            (long)(now.tv_nsec - started.tv_nsec) / 1000000L;
        if (elapsed_ms >= 2000L) {
            (void)kill(pid, SIGKILL);
            (void)waitpid(pid, &status, 0);
            logger_log("WARN", "Automatic IP discovery: sockstat process timed out");
            return;
        }
        {
            struct timespec pause = { 0, 10000000L };
            (void)nanosleep(&pause, NULL);
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        output_used == 0) {
        logger_log("WARN", "Automatic IP discovery: sockstat did not complete successfully");
        return;
    }

    output[output_used] = '\0';
    if (ip_rep_discovery_parse_sockstat(output, ips,
            IP_REP_DISCOVERY_IP_MAX, &ip_count) != 0) {
        logger_log("WARN", "Automatic IP discovery: invalid or oversized sockstat output");
        return;
    }
    for (i = 0; i < ip_count; i++) {
        if (ip_rep_history_record_discovered(ips[i], wall_now) != 0)
            logger_log("WARN", "Cannot persist discovered remote IP %s", ips[i]);
    }
}

#define IP_REP_FEED_TICK_INTERVAL_SECONDS 60L
#define IP_REP_FEED_TICK_MAX_DISPATCH 1U
#define IP_REP_FEED_RETRY_BASE_SECONDS 300U

/*
 * Refresh one explicitly approved feed at a time. The monotonic gate prevents
 * wall-clock changes and the durable runner commits each result before any
 * later source can be dispatched.
 */
static void
ip_reputation_feed_tick(void)
{
    struct timespec now_mono;
    time_t wall_now;
    size_t executed = 0, next_cursor = ip_rep_feed_cursor;
    int rc;

    if (!ip_rep_feed_recovery_ready || !ip_rep_feed_policy_restored ||
        ip_rep_feed_recovery.approval_count == 0)
        return;
    if (clock_gettime(CLOCK_MONOTONIC, &now_mono) != 0)
        return;
    if (ip_rep_feed_tick_started) {
        time_t seconds = now_mono.tv_sec - ip_rep_feed_last_tick.tv_sec;
        long nanoseconds = now_mono.tv_nsec - ip_rep_feed_last_tick.tv_nsec;
        if (seconds < IP_REP_FEED_TICK_INTERVAL_SECONDS ||
            (seconds == IP_REP_FEED_TICK_INTERVAL_SECONDS &&
             nanoseconds < 0))
            return;
    }
    ip_rep_feed_last_tick = now_mono;
    ip_rep_feed_tick_started = 1;
    wall_now = time(NULL);
    if (wall_now <= 0)
        return;

    rc = ip_rep_feed_recovery_run_batch_durable(&ip_rep_feed_recovery,
        wall_now, IP_REP_FEED_TICK_MAX_DISPATCH, ip_rep_feed_cursor,
        IP_REP_FEED_RETRY_BASE_SECONDS,
        IP_REP_FEED_BATCH_MAX_RETRY_SECONDS, &executed, &next_cursor);
    if (rc != 0) {
        logger_log("WARN",
            "Approved IP reputation feed refresh batch failed; later sources were not dispatched");
        return;
    }
    ip_rep_feed_cursor = next_cursor;
    if (executed != 0)
        logger_log("INFO",
            "IP reputation feed refresh batch durably recorded %zu source result(s)",
            executed);
}

static void
ip_reputation_scheduler_tick(void)
{
    ip_reputation_scheduler_poll_pending();
    ip_reputation_scheduler_dispatch("uceprotect_l1",
        ip_rep_uceprotect_cursor, sizeof(ip_rep_uceprotect_cursor),
        uceprotect_worker_ready, &ip_rep_uceprotect_last_dispatch,
        IP_REP_SCHEDULER_SPAMCOP_MIN_INTERVAL_SECONDS);
    ip_reputation_scheduler_dispatch("psbl",
        ip_rep_psbl_cursor, sizeof(ip_rep_psbl_cursor),
        psbl_worker_ready, &ip_rep_psbl_last_dispatch,
        IP_REP_SCHEDULER_SPAMCOP_MIN_INTERVAL_SECONDS);
    ip_reputation_scheduler_dispatch("dronebl",
        ip_rep_dronebl_cursor, sizeof(ip_rep_dronebl_cursor),
        dronebl_worker_ready, &ip_rep_dronebl_last_dispatch,
        IP_REP_SCHEDULER_SPAMCOP_MIN_INTERVAL_SECONDS);
    ip_reputation_scheduler_dispatch("spamcop_scbl",
        ip_rep_spamcop_cursor, sizeof(ip_rep_spamcop_cursor),
        spamcop_worker_ready, &ip_rep_spamcop_last_dispatch,
        IP_REP_SCHEDULER_SPAMCOP_MIN_INTERVAL_SECONDS);
    ip_reputation_scheduler_dispatch("abuseipdb",
        ip_rep_abuseipdb_cursor, sizeof(ip_rep_abuseipdb_cursor),
        abuseipdb_worker_ready, &ip_rep_abuseipdb_last_dispatch,
        IP_REP_SCHEDULER_ABUSEIPDB_MIN_INTERVAL_SECONDS);
}

int
core_init(const char *path)
{
    struct sigaction action;

    /* A second initialization would overwrite saved handlers and live state. */
    if (sigint_handler_ready || sigterm_handler_ready || logger_ready ||
        pf_ready || ssh_ready || ipc_ready || readonly_ipc_ready ||
        feed_admin_ipc_ready)
        return -1;

    stopping = 0;
    logger_ready = 0;
    storage_ready = 0;
    ip_rep_history_ready = 0;
    ip_rep_feed_recovery_ready = 0;
    ip_rep_feed_policy_restored = 0;
    ip_rep_feed_tick_started = 0;
    ip_rep_feed_cursor = 0;
    memset(&ip_rep_feed_last_tick, 0, sizeof(ip_rep_feed_last_tick));
    ip_rep_pending_init(&ip_rep_pending_jobs);
    ip_rep_spamcop_cursor[0] = '\0';
    ip_rep_dronebl_cursor[0] = '\0';
    ip_rep_psbl_cursor[0] = '\0';
    ip_rep_uceprotect_cursor[0] = '\0';
    ip_rep_abuseipdb_cursor[0] = '\0';
    ip_rep_spamcop_last_dispatch = 0;
    ip_rep_dronebl_last_dispatch = 0;
    ip_rep_psbl_last_dispatch = 0;
    ip_rep_uceprotect_last_dispatch = 0;
    ip_rep_abuseipdb_last_dispatch = 0;
    ip_rep_abuseipdb_quota_limit = 0;
    ip_rep_abuseipdb_quota_remaining = 0;
    ip_rep_abuseipdb_quota_reset = 0;
    ip_rep_abuseipdb_quota_headers = 0;
    ip_rep_abuseipdb_quota_pause_last_log = 0;
    ip_rep_discovery_last_run = 0;
    pf_ready = 0;
    ssh_ready = 0;
    ipc_ready = 0;
    readonly_ipc_ready = 0;
    feed_admin_ipc_ready = 0;
    abuseipdb_worker_ready = 0;
    spamhaus_dqs_worker_ready = 0;
    spamcop_worker_ready = 0;
    dronebl_worker_ready = 0;
    psbl_worker_ready = 0;
    uceprotect_worker_ready = 0;
    network_capture_shutdown();
    ssh_detection_reset();
    ssh_blocking_reset();

    /*
     * Install termination handlers before touching configuration or runtime
     * resources. A signal only sets this flag; cleanup remains in normal
     * process context through core_shutdown().
     */
    sigint_handler_ready = 0;
    sigterm_handler_ready = 0;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_signal;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, &previous_sigint) != 0)
        return -1;
    sigint_handler_ready = 1;
    if (sigaction(SIGTERM, &action, &previous_sigterm) != 0) {
        restore_signal_handlers();
        return -1;
    }
    sigterm_handler_ready = 1;

    if (config_load(path, &cfg) != 0 || stopping) {
        core_shutdown();
        return -1;
    }
    {
        const struct ssh_detection_config detection_cfg = {
            cfg.ssh_detection_window_seconds,
            cfg.ssh_bruteforce_window_seconds, cfg.ssh_spray_window_seconds,
            cfg.ssh_distributed_bruteforce_window_seconds,
            cfg.ssh_distributed_spray_window_seconds,
            cfg.ssh_invalid_account_window_seconds,
            cfg.ssh_success_after_failures_window_seconds,
            cfg.ssh_bruteforce_threshold,
            cfg.ssh_spray_attempt_threshold, cfg.ssh_spray_account_threshold,
            cfg.ssh_spray_per_account_max, cfg.ssh_distributed_bruteforce_attempt_threshold,
            cfg.ssh_distributed_bruteforce_source_threshold,
            cfg.ssh_distributed_bruteforce_per_source_max,
            cfg.ssh_distributed_spray_attempt_threshold, cfg.ssh_distributed_spray_account_threshold,
            cfg.ssh_distributed_spray_source_threshold,
            cfg.ssh_distributed_spray_per_account_max,
            cfg.ssh_distributed_spray_per_source_max,
            cfg.ssh_invalid_account_attempt_threshold, cfg.ssh_invalid_account_threshold,
            cfg.ssh_invalid_account_per_account_max, cfg.ssh_success_after_failures_threshold
        };
        if (ssh_detection_configure(&detection_cfg) != 0) {
            core_shutdown();
            return -1;
        }
    }
    if (ssh_blocking_configure(cfg.ssh_block_threshold,
            cfg.ssh_block_window_seconds, cfg.ssh_block_temp_seconds,
            cfg.ssh_block_temp_level2_seconds,
            cfg.ssh_block_temp_level3_seconds,
            cfg.ssh_block_promotion_window_seconds,
            cfg.ssh_block_permanent_after) != 0 ||
        ssh_blocking_set_exemptions(
            (const char (*)[46])cfg.ssh_block_exempt_addresses,
            cfg.ssh_block_exempt_count) != 0) {
        core_shutdown();
        return -1;
    }

    if (logger_init(cfg.log_file) != 0) {
        core_shutdown();
        return -1;
    }
    logger_ready = 1;
    if (stopping) {
        core_shutdown();
        return -1;
    }

    if (cfg.enable_pf && cfg.automatic_blocking &&
        cfg.ssh_block_exempt_count == 0) {
        logger_log("WARN",
            "Automatic SSH blocking is enabled with no trusted-source exemptions; legitimate management addresses may be blocked");
    }

    if (storage_init(cfg.storage_dir) != 0) {
        logger_log("ERROR", "Cannot initialize persistence directory %s",
                   cfg.storage_dir);
        core_shutdown();
        return -1;
    }
    storage_ready = 1;
    {
        int tor_cache_rc = tor_directory_runtime_init();
        if (tor_cache_rc == 0) {
            logger_log("INFO", "Restored Tor relay directory cache: %zu addresses",
                tor_directory_runtime_address_count());
        } else if (tor_cache_rc == 1) {
            logger_log("INFO", "No Tor relay directory cache is available yet");
        } else {
            logger_log("WARN", "Tor relay directory cache is unavailable or invalid; Tor lookups remain inconclusive");
        }
    }
    if (ip_rep_history_init() != 0) {
        logger_log("ERROR", "Cannot restore IP reputation history");
        core_shutdown();
        return -1;
    }
    ip_rep_history_ready = 1;
    ip_rep_feed_recovery_init(&ip_rep_feed_recovery);
    ip_rep_feed_recovery_ready = 1;
    {
        int feed_recovery_rc = ip_rep_feed_recovery_restore(
            &ip_rep_feed_recovery, time(NULL), 3600U);
        if (feed_recovery_rc < 0) {
            logger_log("ERROR",
                "Cannot restore approved IP reputation feed policy/state; automatic feed refresh remains disabled");
            core_shutdown();
            return -1;
        }
        if (feed_recovery_rc == 1) {
            logger_log("INFO",
                "No approved IP reputation feed policy found; feed candidates remain inactive");
        } else {
            ip_rep_feed_policy_restored = 1;
            logger_log("INFO",
                "Restored %zu approved IP reputation feed policy records",
                ip_rep_feed_recovery.approval_count);
        }
    }
    if (network_device_inventory_restore() != 0) {
        logger_log("ERROR", "Cannot restore persistent network device inventory");
        core_shutdown();
        return -1;
    }
    /* Commit the one-time legacy network attribution before starting capture. */
    network_device_inventory_flush(1);
    if (ipv6_device_inventory_restore() != 0) {
        logger_log("ERROR", "Could not restore IPv6 device inventory");
        core_shutdown();
        return -1;
    }
    if (device_labels_restore() != 0) {
        logger_log("ERROR", "Cannot restore persistent device labels");
        core_shutdown();
        return -1;
    }
    if (arp_trusted_dynamic_restore() != 0) {
        logger_log("ERROR", "Cannot restore persistent dynamic ARP trusted mappings");
        core_shutdown();
        return -1;
    }
    if (ipv6_trusted_dynamic_restore() != 0) {
        logger_log("ERROR", "Cannot restore persistent dynamic IPv6 trusted routers");
        core_shutdown();
        return -1;
    }
    if (network_findings_restore() != 0) {
        logger_log("ERROR", "Cannot restore persistent network finding history");
        core_shutdown();
        return -1;
    }
    if (network_ipv6_findings_restore() != 0) {
        logger_log("ERROR", "Cannot restore persistent IPv6 network finding history");
        core_shutdown();
        return -1;
    }
    if (stopping) {
        core_shutdown();
        return -1;
    }

    if (cfg.enable_pf) {
        if (pf_init(cfg.pf_temp_table, cfg.pf_perm_table) != 0) {
            logger_log("ERROR", "Invalid or duplicate PF table names");
            core_shutdown();
            return -1;
        }
        pf_ready = 1;
    }
    if (stopping) {
        core_shutdown();
        return -1;
    }

    {
        int manager_rc = address_manager_init(&addresses, &pf_ops, pf_ready);
        if (manager_rc == 0 || manager_rc == -3) {
            int history_rc = ssh_blocking_restore(time(NULL));
            if (history_rc != 0)
                manager_rc = -1;
        }
        if (manager_rc == -3) {
            logger_log("WARN", "Managed IP expiry cleanup committed; storage durability is uncertain");
        } else if (manager_rc != 0) {
            logger_log("ERROR", "Cannot initialize or restore managed IP addresses");
            core_shutdown();
            return -1;
        }
    }
    if (stopping) {
        core_shutdown();
        return -1;
    }

    if (ssh_init(cfg.ssh_log, handle_ssh_event, NULL) != 0) {
        logger_log("ERROR", "Cannot open SSH log %s", cfg.ssh_log);
        core_shutdown();
        return -1;
    }
    ssh_ready = 1;
    if (stopping) {
        core_shutdown();
        return -1;
    }

    network_capture_init();
    if (cfg.arp_gateway_monitor_enabled && arp_gateway_init() != 0) {
        logger_log("ERROR", "ARP gateway monitor initialization failed; baseline was not replaced");
    }
    if (ipc_init(cfg.socket_path, handle_ipc_request, &addresses) != 0) {
        logger_log("ERROR", "Cannot create root-only control socket %s",
                   cfg.socket_path);
        core_shutdown();
        return -1;
    }
    ipc_ready = 1;
    if (cfg.readonly_socket_uid != 0) {
        char readonly_path[104];
        int path_length = snprintf(readonly_path, sizeof(readonly_path),
            "/var/run/airbotz-readonly-%u.sock", cfg.readonly_socket_uid);
        if (abuseipdb_worker_init("/usr/local/etc/airbotz/provider-secrets.conf") != 0) {
            logger_log("ERROR", "Cannot initialize asynchronous AbuseIPDB worker");
            core_shutdown();
            return -1;
        }
        abuseipdb_worker_ready = 1;
        if (spamhaus_dqs_worker_init("/usr/local/etc/airbotz/provider-secrets.conf") != 0) {
            logger_log("ERROR", "Cannot initialize asynchronous Spamhaus DQS worker");
            core_shutdown();
            return -1;
        }
        spamhaus_dqs_worker_ready = 1;
        if (spamcop_worker_init() != 0) {
            logger_log("ERROR", "Cannot initialize asynchronous SpamCop SCBL worker");
            core_shutdown();
            return -1;
        }
        spamcop_worker_ready = 1;
        if (dronebl_worker_init() != 0) {
            logger_log("ERROR", "Cannot initialize asynchronous DroneBL worker");
            core_shutdown();
            return -1;
        }
        dronebl_worker_ready = 1;
        if (psbl_worker_init() != 0) {
            logger_log("ERROR", "Cannot initialize asynchronous PSBL worker");
            core_shutdown();
            return -1;
        }
        psbl_worker_ready = 1;
        if (uceprotect_worker_init() != 0) {
            logger_log("ERROR", "Cannot initialize asynchronous UCEPROTECT worker");
            core_shutdown();
            return -1;
        }
        uceprotect_worker_ready = 1;
        if (path_length < 0 || (size_t)path_length >= sizeof(readonly_path) ||
            readonly_ipc_init(readonly_path, (uid_t)cfg.readonly_socket_uid,
                              handle_readonly_status, &addresses) != 0) {
            logger_log("ERROR",
                "Cannot create dashboard read-only socket for configured UID %u",
                cfg.readonly_socket_uid);
            core_shutdown();
            return -1;
        }
        readonly_ipc_ready = 1;
        logger_log("INFO", "Dashboard read-only socket ready for UID %u",
                   cfg.readonly_socket_uid);
    }
    if (cfg.feed_admin_uid != 0) {
        char admin_path[104];
        int path_length = snprintf(admin_path, sizeof(admin_path),
            "/var/run/airbotz-feed-admin-%u.sock", cfg.feed_admin_uid);
        if (path_length < 0 || (size_t)path_length >= sizeof(admin_path) ||
            feed_admin_ipc_init(admin_path, (uid_t)cfg.feed_admin_uid,
                handle_feed_admin_request, NULL) != 0) {
            logger_log("ERROR",
                "Cannot create feed administration socket for configured UID %u",
                cfg.feed_admin_uid);
            core_shutdown();
            return -1;
        }
        feed_admin_ipc_ready = 1;
        logger_log("INFO", "Feed administration socket ready for UID %u",
                   cfg.feed_admin_uid);
    }

    logger_log("INFO",
        "Persistence restored: %zu permanent, %zu temporary IPs",
        addresses.permanent_count, addresses.temporary_count);
    logger_log("INFO",
        "Control socket ready at %s; automatic SSH blocking %s",
        cfg.socket_path, cfg.automatic_blocking ? "enabled" : "disabled");
    return 0;
}

int
core_run(void)
{
#ifndef AIRBOTZ_PF_TESTING
    if (tor_directory_runtime_start_refresh() != 0)
        logger_log("WARN", "Could not start background Tor relay directory refresh; cached results remain available");
#endif
    while (!stopping) {
        size_t expired = 0;
        unsigned capture_tick;
        struct timespec capture_interval = { 0, 100000000L };

        ssh_process();
        network_capture_process();
        network_device_inventory_flush(0);
        ipv6_device_inventory_flush(0);
        network_findings_flush(0);
        network_ipv6_findings_flush(0);
        if (cfg.arp_gateway_monitor_enabled)
            arp_gateway_poll();
        audit_worker_poll();
        if (ipc_process() != 0)
            logger_log("ERROR", "Control socket processing failed");
        if (readonly_ipc_ready && readonly_ipc_process() != 0)
            logger_log("ERROR", "Dashboard read-only socket processing failed");
        if (feed_admin_ipc_ready && feed_admin_ipc_process() != 0)
            logger_log("ERROR", "Feed administration socket processing failed");
        audit_worker_launch_pending();
        if (ip_rep_history_ready) {
            ip_reputation_discovery_tick();
            ip_reputation_scheduler_tick();
        }
        ip_reputation_feed_tick();
        {
            int expire_rc = address_manager_expire(&addresses, time(NULL), &expired);
            if (expire_rc == -3)
                logger_log("ERROR", "Temporary IP expiry committed, but storage durability is uncertain");
            else if (expire_rc != 0)
                logger_log("ERROR", "Could not expire temporary PF addresses");
            else if (expired)
                logger_log("INFO", "Expired %zu temporary IP addresses", expired);
        }
        /*
         * Keep packet capture responsive without changing the configured
         * cadence of SSH, IPC, PF expiry, and persistence maintenance.
         */
        for (capture_tick = 0;
             capture_tick < cfg.poll_interval * 10U && !stopping;
             capture_tick++) {
            (void)nanosleep(&capture_interval, NULL);
            if (!stopping) {
                network_capture_process();
                audit_worker_poll();
                /*
                 * Service dashboard IPC during the capture wait as well as                 * at the start of each maintenance cycle. This keeps bursts
                 * of read-only GUI requests from overflowing the listen queue.
                 */
                if (readonly_ipc_ready && readonly_ipc_process() != 0)
                    logger_log("ERROR",
                        "Dashboard read-only socket processing failed");
            }
        }
    }
    return 0;
}

void
core_shutdown(void)
{
    audit_worker_shutdown();
    tor_directory_runtime_shutdown();
    if (storage_ready) {
        network_device_inventory_flush(1);
        ipv6_device_inventory_flush(1);
        network_findings_flush(1);
        network_ipv6_findings_flush(1);
    }
    network_capture_shutdown();
    arp_gateway_shutdown();
    if (readonly_ipc_ready) {
        readonly_ipc_shutdown();
        readonly_ipc_ready = 0;
    }
    if (feed_admin_ipc_ready) {
        feed_admin_ipc_shutdown();
        feed_admin_ipc_ready = 0;
    }
    if (abuseipdb_worker_ready) {
        abuseipdb_worker_shutdown();
        abuseipdb_worker_ready = 0;
    }
    if (spamhaus_dqs_worker_ready) {
        spamhaus_dqs_worker_shutdown();
        spamhaus_dqs_worker_ready = 0;
    }
    if (spamcop_worker_ready) {
        spamcop_worker_shutdown();
        spamcop_worker_ready = 0;
    }
    if (uceprotect_worker_ready) {
        uceprotect_worker_shutdown();
        uceprotect_worker_ready = 0;
    }
    if (psbl_worker_ready) {
        psbl_worker_shutdown();
        psbl_worker_ready = 0;
    }
    if (dronebl_worker_ready) {
        dronebl_worker_shutdown();
        dronebl_worker_ready = 0;
    }
    if (ipc_ready) {
        ipc_shutdown();
        ipc_ready = 0;
    }
    if (ssh_ready) {
        ssh_shutdown();
        ssh_ready = 0;
    }
    if (pf_ready) {
        pf_shutdown();
        pf_ready = 0;
    }
    if (ip_rep_feed_recovery_ready) {
        ip_rep_feed_recovery_destroy(&ip_rep_feed_recovery);
        ip_rep_feed_recovery_ready = 0;
    }
    if (ip_rep_history_ready) {
        ip_rep_history_shutdown();
        ip_rep_history_ready = 0;
    }
    if (storage_shutdown() != 0 && logger_ready)
        logger_log("ERROR", "Could not close persistence directory descriptor");
    storage_ready = 0;
    if (logger_ready) {
        logger_log("INFO", "AirBotz stopped");
        logger_close();
        logger_ready = 0;
    }
    restore_signal_handlers();
}
