#include "net_packet.h"

#include <string.h>

int
net_packet_parse_arp(const struct net_capture_packet *packet,
    struct net_arp_observation *observation)
{
    size_t offset = 14;
    uint16_t ether_type, hardware_type, protocol_type, operation;
    const unsigned char *arp;

    if (!packet || !observation || !packet->data)
        return -1;
    if (packet->link_type != 1U) /* DLT_EN10MB */
        return -1;
    if (packet->captured_length < 14)
        return -1;

    ether_type = (uint16_t)(((uint16_t)packet->data[12] << 8) |
                            packet->data[13]);
    while (ether_type == 0x8100 || ether_type == 0x88a8 ||
           ether_type == 0x9100) {
        if (packet->captured_length < offset + 4)
            return -1;
        ether_type = (uint16_t)(((uint16_t)packet->data[offset + 2] << 8) |
                                packet->data[offset + 3]);
        offset += 4;
    }
    if (ether_type != 0x0806)
        return 0;
    if (packet->captured_length < offset + 28)
        return -1;

    arp = packet->data + offset;
    hardware_type = (uint16_t)(((uint16_t)arp[0] << 8) | arp[1]);
    protocol_type = (uint16_t)(((uint16_t)arp[2] << 8) | arp[3]);
    operation = (uint16_t)(((uint16_t)arp[6] << 8) | arp[7]);
    if (hardware_type != 1 || protocol_type != 0x0800 ||
        arp[4] != 6 || arp[5] != 4 ||
        (operation != 1 && operation != 2))
        return -1;

    memset(observation, 0, sizeof(*observation));
    observation->operation = operation;
    memcpy(observation->sender_mac, arp + 8, 6);
    memcpy(observation->sender_ipv4, arp + 14, 4);
    memcpy(observation->target_mac, arp + 18, 6);
    memcpy(observation->target_ipv4, arp + 24, 4);
    observation->gratuitous =
        memcmp(observation->sender_ipv4, observation->target_ipv4, 4) == 0;
    observation->probe =
        observation->sender_ipv4[0] == 0 &&
        observation->sender_ipv4[1] == 0 &&
        observation->sender_ipv4[2] == 0 &&
        observation->sender_ipv4[3] == 0;
    return 1;
}
