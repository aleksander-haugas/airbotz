#ifndef AIRBOTZ_NET_PACKET_H
#define AIRBOTZ_NET_PACKET_H

#include "net_capture.h"

#include <stdint.h>

struct net_ipv4_observation {
    uint8_t source[4];
    uint8_t destination[4];
    uint8_t protocol;
    uint8_t ttl;
    uint8_t tcp_flags;
    uint8_t icmp_type, icmp_code;
    int has_icmp;
    int has_icmp_quoted_ports;
    uint8_t icmp_quoted_protocol;
    uint8_t icmp_quoted_source[4];
    uint8_t icmp_quoted_destination[4];
    uint16_t icmp_quoted_source_port;
    uint16_t icmp_quoted_destination_port;
    uint16_t source_port;
    uint16_t destination_port;
    uint32_t tcp_sequence;
    uint32_t tcp_acknowledgment;
    int has_tcp_sequence;
    int has_ports;
    int fragmented;
};

struct net_arp_observation {
    uint16_t operation;
    uint8_t sender_mac[6];
    uint8_t sender_ipv4[4];
    uint8_t target_mac[6];
    uint8_t target_ipv4[4];
    int gratuitous;
    int probe;
};

/* Returns 1 for valid IPv4; ports are absent for fragments/truncated L4 headers. */
int net_packet_parse_ipv4(const struct net_capture_packet *packet,
    struct net_ipv4_observation *observation);

/* Returns 1 for a valid Ethernet ARP observation, 0 for non-ARP, -1 malformed. */
int net_packet_parse_arp(const struct net_capture_packet *packet,
    struct net_arp_observation *observation);

#endif
