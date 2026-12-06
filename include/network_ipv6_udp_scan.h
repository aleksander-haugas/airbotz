#ifndef AIRBOTZ_NETWORK_IPV6_UDP_SCAN_H
#define AIRBOTZ_NETWORK_IPV6_UDP_SCAN_H

#include "net_packet.h"

#include <stdint.h>
#include <stddef.h>
#include <time.h>

struct network_ipv6_udp_scan_stats {
    uint64_t observations;
    uint64_t campaigns_started;
    uint64_t campaigns_expired;
    uint64_t capacity_evictions;
    uint64_t mac_resets;
    uint64_t threshold_alerts;
    size_t active_campaigns;
};

struct network_ipv6_udp_scan_result {
    uint8_t source[16];
    uint8_t destination[16];
    uint8_t source_mac[6];
    unsigned unique_ports;
    unsigned packets;
};

/*
 * Returns 1 only on the first threshold crossing in a campaign, 0 otherwise,
 * and -1 for invalid input. State is bounded and keyed by interface and IPv6
 * source/destination. A source-MAC change resets that campaign.
 */
int network_ipv6_udp_scan_observe(const char *interface_name,
    const struct net_ipv6_udp_observation *observation,
    const struct timespec *now, unsigned window_seconds,
    unsigned unique_port_threshold,
    struct network_ipv6_udp_scan_result *result);

/* Clears bounded in-memory state; intended for deterministic tests/startup. */
void network_ipv6_udp_scan_reset(void);
void network_ipv6_udp_scan_get_stats(struct network_ipv6_udp_scan_stats *stats,
    const struct timespec *now, unsigned window_seconds);

/* Exact mDNS IPv6 multicast group/UDP destination-port classifier. */
int network_ipv6_udp_scan_is_mdns_multicast(const uint8_t destination[16],
    uint16_t destination_port);

#endif
