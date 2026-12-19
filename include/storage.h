#ifndef AIRBOTZ_STORAGE_H
#define AIRBOTZ_STORAGE_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <netinet/in.h>

#define STORAGE_IP_LEN 46
#define STORAGE_MAX_ENTRIES 4096
#define STORAGE_IP_REPUTATION_HISTORY_MAX 16384
#define STORAGE_IP_REPUTATION_SOURCE_ID_LEN 32
#define STORAGE_IP_REPUTATION_STATUS_LEN 16
#define STORAGE_IP_REPUTATION_LAST_REPORTED_LEN 40
#define STORAGE_IP_REPUTATION_FEED_ID_LEN 32
#define STORAGE_IP_REPUTATION_FEED_MAX_BYTES (16U * 1024U * 1024U + 1024U)
#define STORAGE_TOR_DIRECTORY_CACHE_MAX_BYTES (16U * 1024U * 1024U + 128U)

struct storage_ip_reputation_observation {
    char ip[STORAGE_IP_LEN];
    char source_id[STORAGE_IP_REPUTATION_SOURCE_ID_LEN];
    char status[STORAGE_IP_REPUTATION_STATUS_LEN];
    time_t checked_at;
    time_t fresh_until;
    time_t last_seen;
    uint32_t abuse_confidence_score;
    uint32_t abuse_total_reports;
    char abuse_last_reported_at[STORAGE_IP_REPUTATION_LAST_REPORTED_LEN];
    int abuse_metrics_present;
};

struct storage_temporary {
    char ip[STORAGE_IP_LEN];
    time_t expires_at;
};

struct storage_blocking_state {
    char ip[STORAGE_IP_LEN];
    unsigned escalation_level;
    time_t last_seen;
};

struct storage_arp_gateway {
    char interface_name[16];
    char ipv4[16];
    char mac[18];
    int confirmed;
};

#define STORAGE_NETWORK_DEVICE_MAX 512
#define STORAGE_IPV6_DEVICE_MAX 512
#define STORAGE_NETWORK_FINDING_MAX 512
#define STORAGE_DEVICE_LABEL_MAX 128
#define STORAGE_ARP_TRUSTED_MAX 32
#define STORAGE_IPV6_TRUSTED_ROUTER_MAX 32
struct storage_ipv6_trusted_router {
    char address[INET6_ADDRSTRLEN];
    char mac[18];
};
int storage_load_ipv6_trusted_routers(struct storage_ipv6_trusted_router *entries,
                                      size_t capacity, size_t *count);
int storage_save_ipv6_trusted_routers(const struct storage_ipv6_trusted_router *entries,
                                      size_t count);
struct storage_arp_trusted_mapping {
    char ipv4[16];
    char mac[18];
};
int storage_load_arp_trusted(struct storage_arp_trusted_mapping *entries,
                              size_t capacity, size_t *count);
int storage_save_arp_trusted(const struct storage_arp_trusted_mapping *entries,
                              size_t count);
struct storage_device_label {
    char interface_name[16];
    char ipv4[16];
    char mac[18];
    char label[33];
};
int storage_load_device_labels(struct storage_device_label *entries,
                               size_t capacity, size_t *count);
int storage_save_device_labels(const struct storage_device_label *entries,
                               size_t count);
struct storage_network_finding {
    time_t timestamp;
    char interface_name[16];
    char ipv4[16];
    char mac[18];
    char rule[40];
    char severity[12];
    char confidence[12];
};
struct storage_ipv6_network_finding {
    time_t timestamp;
    char interface_name[16];
    char ipv6[INET6_ADDRSTRLEN];
    char mac[18];
    char rule[48];
    char severity[12];
    char confidence[12];
};
int storage_load_ipv6_network_findings(struct storage_ipv6_network_finding *entries,
                                       size_t capacity, size_t *count);
int storage_save_ipv6_network_findings(const struct storage_ipv6_network_finding *entries,
                                       size_t count);

struct storage_ipv6_device {
    char interface_name[16];
    char ipv6[INET6_ADDRSTRLEN];
    char mac[18];
    time_t first_seen;
    time_t last_seen;
    uint64_t observations;
};

struct storage_network_device {
    char interface_name[16];
    char ipv4[16];
    char mac[18];
    /* SSID is stored as lowercase hexadecimal so persistence stays token-safe. */
    char network_ssid_hex[65];
    char network_ipv4[16];
    unsigned network_prefix;
    char network_source[16]; /* observed, legacy_assumed, or unknown */
    uint32_t reappearances; /* passive observations after >=5 min unseen */
    time_t first_seen;
    time_t last_seen;
    uint64_t observations;
};

/* Creates/validates a private, owner-only persistence directory. */
int storage_init(const char *directory);
/* Releases the process-global validated directory descriptor; safe to repeat. */
int storage_shutdown(void);

/* Load functions return 0 on success; capacity overflow or malformed data is an error.
 * Storage uses one process-global directory and has no internal locking.
 * The daemon's current event loop accesses it serially; callers must serialize
 * access if using these functions from multiple threads or processes. */
int storage_load_permanent(char ips[][STORAGE_IP_LEN], size_t capacity, size_t *count);
int storage_load_temporary(struct storage_temporary *entries, size_t capacity, size_t *count);
int storage_load_blocking_state(struct storage_blocking_state *entries,
                                size_t capacity, size_t *count);

/* Save functions replace the complete corresponding list atomically.
 * Return 0 when the file and directory entry are durable; -1 if the
 * destination was not replaced; -2 if rename succeeded but directory
 * fsync/close failed, so the replacement is visible but durability is
 * uncertain. Callers must treat -2 as committed-but-uncertain, not rollback. */
int storage_save_permanent(const char ips[][STORAGE_IP_LEN], size_t count);
int storage_save_temporary(const struct storage_temporary *entries, size_t count);
int storage_save_blocking_state(const struct storage_blocking_state *entries,
                                size_t count);
/* Bounded, append-history snapshot; repeated IP/source pairs are intentional. */
int storage_load_ip_reputation_history(
    struct storage_ip_reputation_observation *entries,
    size_t capacity, size_t *count);
int storage_save_ip_reputation_history(
    const struct storage_ip_reputation_observation *entries, size_t count);
/* Opaque, bounded feed snapshot bytes; callers validate the envelope and digest. */
int storage_save_ip_reputation_feed_snapshot(const char *source_id,
                                             const void *data, size_t length);
int storage_load_ip_reputation_feed_snapshot(const char *source_id,
                                             void *data, size_t capacity,
                                             size_t *length);
/* Optional variant: 0 loaded, 1 absent (ENOENT), -1 invalid/corrupt/I/O error. */
int storage_load_ip_reputation_feed_snapshot_optional(const char *source_id,
                                             void *data, size_t capacity,
                                             size_t *length);
/* Official Tor relay directory cache; opaque bytes, bounded and atomically stored. */
int storage_save_tor_directory_cache(const void *data, size_t length);
int storage_load_tor_directory_cache(void *data, size_t capacity, size_t *length);
int storage_load_tor_directory_cache_optional(void *data, size_t capacity, size_t *length);
/* ARP gateway baseline: load returns 1 when no baseline exists. */
int storage_load_arp_gateway(struct storage_arp_gateway *entry);
int storage_save_arp_gateway(const struct storage_arp_gateway *entry);
int storage_load_network_devices(struct storage_network_device *entries,
                                 size_t capacity, size_t *count);
int storage_load_ipv6_devices(struct storage_ipv6_device *entries,
                               size_t capacity, size_t *count);
int storage_save_ipv6_devices(const struct storage_ipv6_device *entries,
                               size_t count);
int storage_save_network_devices(const struct storage_network_device *entries,
                                 size_t count);
int storage_load_network_findings(struct storage_network_finding *entries,
                                  size_t capacity, size_t *count);
int storage_save_network_findings(const struct storage_network_finding *entries,
                                  size_t count);

/* Internal stage identifiers are harmless in production builds; the
 * setter that activates fault injection exists only in test builds. */
enum storage_test_failure {
    STORAGE_TEST_FAIL_NONE = 0,
    STORAGE_TEST_FAIL_WRITE,
    STORAGE_TEST_FAIL_FLUSH,
    STORAGE_TEST_FAIL_FILE_FSYNC,
    STORAGE_TEST_FAIL_FILE_CLOSE,
    STORAGE_TEST_FAIL_RENAME,
    STORAGE_TEST_FAIL_DIRECTORY_FSYNC,
    STORAGE_TEST_FAIL_DIRECTORY_CLOSE,
    STORAGE_TEST_FAIL_INIT_CLOSE,
    STORAGE_TEST_FAIL_READ_CLOSE
};
enum storage_test_crash {
    STORAGE_TEST_CRASH_NONE = 0,
    STORAGE_TEST_CRASH_BEFORE_RENAME,
    STORAGE_TEST_CRASH_AFTER_RENAME
};
#ifdef AIRBOTZ_STORAGE_TESTING
void storage_test_fail_stage(int stage);
/* Skip matching stage occurrences, then fail once; test builds only. */
void storage_test_fail_stage_after(int stage, unsigned occurrences);
void storage_test_crash_stage(int stage);
#endif

#endif
