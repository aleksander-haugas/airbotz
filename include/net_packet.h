#ifndef AIRBOTZ_NET_PACKET_H
#define AIRBOTZ_NET_PACKET_H

#include "net_capture.h"

#include <stdint.h>

struct net_arp_observation {
    uint16_t operation;
    uint8_t sender_mac[6];
    uint8_t sender_ipv4[4];
    uint8_t target_mac[6];
    uint8_t target_ipv4[4];
    int gratuitous;
    int probe;
};

/* Returns 1 for a valid Ethernet ARP observation, 0 for non-ARP, -1 malformed. */
int net_packet_parse_arp(const struct net_capture_packet *packet,
    struct net_arp_observation *observation);

#endif
