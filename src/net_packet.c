#include "net_packet.h"

#include <string.h>

static uint16_t
read_be16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static int
ipv6_icmp6_checksum_valid(const unsigned char *ip6,
                          const unsigned char *icmp, size_t length)
{
    uint32_t sum = 0;
    size_t i;
    const unsigned char *parts[3];
    size_t lengths[3];

    parts[0] = ip6 + 8;
    lengths[0] = 32;
    parts[1] = (const unsigned char *)"\0\0\0\0\0\0\0\0";
    lengths[1] = 8;
    parts[2] = icmp;
    lengths[2] = length;

    for (i = 0; i < 3; i++) {
        size_t j;
        for (j = 0; j + 1 < lengths[i]; j += 2)
            sum += read_be16(parts[i] + j);
        if (j < lengths[i])
            sum += (uint16_t)((uint16_t)parts[i][j] << 8);
    }
    sum += (uint16_t)((length >> 16) & 0xffffU);
    sum += (uint16_t)(length & 0xffffU);
    sum += 58U;
    while (sum >> 16)
        sum = (sum & 0xffffU) + (sum >> 16);
    return sum == 0xffffU;
}

int
net_packet_parse_ipv4(const struct net_capture_packet *packet,
    struct net_ipv4_observation *observation)
{
    size_t offset = 14, available, ihl, total, transport_offset, transport_length;
    uint16_t ether_type, fragment;
    const unsigned char *ip, *transport;

    if (!packet || !observation || !packet->data || packet->link_type != 1U ||
        packet->captured_length < 14)
        return -1;
    ether_type = read_be16(packet->data + 12);
    while (ether_type == 0x8100 || ether_type == 0x88a8 || ether_type == 0x9100) {
        if (packet->captured_length < offset + 4)
            return -1;
        ether_type = read_be16(packet->data + offset + 2);
        offset += 4;
    }
    if (ether_type != 0x0800)
        return 0;
    available = packet->captured_length - offset;
    if (available < 20)
        return -1;
    ip = packet->data + offset;
    if ((ip[0] >> 4) != 4)
        return -1;
    ihl = (size_t)(ip[0] & 0x0fU) * 4U;
    total = read_be16(ip + 2);
    if (ihl < 20 || ihl > available || total < ihl)
        return -1;

    memset(observation, 0, sizeof(*observation));
    memcpy(observation->source, ip + 12, 4);
    memcpy(observation->destination, ip + 16, 4);
    observation->protocol = ip[9];
    observation->ttl = ip[8];
    fragment = read_be16(ip + 6);
    observation->fragmented = (fragment & 0x3fffU) != 0;
    observation->fragment_id = read_be16(ip + 4);
    observation->fragment_offset = (uint16_t)((fragment & 0x1fffU) * 8U);
    observation->more_fragments = (fragment & 0x2000U) != 0;
    if (observation->fragment_offset != 0)
        return 1;

    transport_offset = offset + ihl;
    transport_length = total - ihl;
    if (transport_length > available - ihl)
        transport_length = available - ihl;
    transport = packet->data + transport_offset;
    /*
     * A first fragment may not contain a complete TCP/UDP header. The first
     * four transport bytes are nevertheless sufficient to retain the port
     * tuple for fragment-aware scan correlation. Do not mark this as a
     * complete transport observation.
     */
    if (observation->fragmented && observation->more_fragments &&
        transport_length >= 4 &&
        (observation->protocol == 6 || observation->protocol == 17)) {
        observation->fragment_destination_port = read_be16(transport + 2);
        observation->has_fragment_ports = 1;
    }
    if (observation->protocol == 6) {
        size_t tcp_header_length;
        if (transport_length < 20)
            return 1;
        tcp_header_length = (size_t)(transport[12] >> 4) * 4U;
        if (tcp_header_length < 20 || tcp_header_length > transport_length)
            return -1;
        observation->source_port = read_be16(transport);
        observation->destination_port = read_be16(transport + 2);
        observation->tcp_sequence = ((uint32_t)transport[4] << 24) |
            ((uint32_t)transport[5] << 16) |
            ((uint32_t)transport[6] << 8) | transport[7];
        observation->tcp_acknowledgment = ((uint32_t)transport[8] << 24) |
            ((uint32_t)transport[9] << 16) |
            ((uint32_t)transport[10] << 8) | transport[11];
        observation->has_tcp_sequence = 1;
        observation->tcp_flags = transport[13];
        observation->has_ports = 1;
    } else if (observation->protocol == 1) {
        if (transport_length < 2)
            return 1;
        observation->icmp_type = transport[0];
        observation->icmp_code = transport[1];
        observation->has_icmp = 1;
        /*
         * ICMP destination-unreachable includes the original IP header and
         * at least eight bytes of its transport header. Preserve only the
         * quoted tuple needed to correlate UDP scan responses; never inspect
         * payload beyond the captured and declared IPv4/ICMP lengths.
         */
        if (observation->icmp_type == 3 && transport_length >= 8 + 20) {
            const unsigned char *quoted = transport + 8;
            size_t quoted_available = transport_length - 8;
            size_t quoted_ihl;
            uint16_t quoted_total;
            if ((quoted[0] >> 4) == 4) {
                quoted_ihl = (size_t)(quoted[0] & 0x0fU) * 4U;
                quoted_total = read_be16(quoted + 2);
                if (quoted_ihl >= 20 && quoted_ihl <= quoted_available &&
                    quoted_total >= quoted_ihl + 8 &&
                    quoted_available >= quoted_ihl + 8 &&
                    (read_be16(quoted + 6) & 0x1fffU) == 0 &&
                    (quoted[9] == 6 || quoted[9] == 17)) {
                    const unsigned char *quoted_transport = quoted + quoted_ihl;
                    memcpy(observation->icmp_quoted_source, quoted + 12, 4);
                    memcpy(observation->icmp_quoted_destination, quoted + 16, 4);
                    observation->icmp_quoted_protocol = quoted[9];
                    observation->icmp_quoted_source_port =
                        read_be16(quoted_transport);
                    observation->icmp_quoted_destination_port =
                        read_be16(quoted_transport + 2);
                    observation->has_icmp_quoted_ports = 1;
                }
            }
        }
    } else if (observation->protocol == 17) {
        uint16_t udp_length;
        if (transport_length < 8)
            return 1;
        udp_length = read_be16(transport + 4);
        if (udp_length < 8)
            return -1;
        observation->source_port = read_be16(transport);
        observation->destination_port = read_be16(transport + 2);
        observation->has_ports = 1;
    }
    return 1;
}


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


int
net_packet_parse_ipv6_udp(const struct net_capture_packet *packet,
    struct net_ipv6_udp_observation *observation)
{
    size_t offset = 14, available, payload_length;
    uint16_t ether_type, udp_length;
    const unsigned char *ip6, *udp;

    if (!packet || !observation || !packet->data ||
        packet->link_type != 1U || packet->captured_length < 14)
        return -1;

    ether_type = read_be16(packet->data + 12);
    while (ether_type == 0x8100 || ether_type == 0x88a8 ||
           ether_type == 0x9100) {
        if (packet->captured_length < offset + 4)
            return -1;
        ether_type = read_be16(packet->data + offset + 2);
        offset += 4;
    }
    if (ether_type != 0x86dd)
        return 0;
    available = packet->captured_length - offset;
    if (available < 40)
        return -1;
    ip6 = packet->data + offset;
    if ((ip6[0] >> 4) != 6)
        return -1;

    /* Keep this first implementation deliberately bounded: no extension
     * header traversal, fragment reassembly, or payload inspection. */
    if (ip6[6] != 17)
        return 0;
    payload_length = read_be16(ip6 + 4);
    if (payload_length < 8 || payload_length > available - 40)
        return -1;
    udp = ip6 + 40;
    udp_length = read_be16(udp + 4);
    /* UDP checksum is mandatory and must not be zero in IPv6. */
    if (udp_length < 8 || udp_length > payload_length ||
        read_be16(udp + 6) == 0)
        return -1;

    memset(observation, 0, sizeof(*observation));
    memcpy(observation->source, ip6 + 8, 16);
    memcpy(observation->destination, ip6 + 24, 16);
    observation->source_port = read_be16(udp);
    observation->destination_port = read_be16(udp + 2);
    return 1;
}

int
net_packet_parse_ipv6_icmp_error(const struct net_capture_packet *packet,
    struct net_ipv6_icmp_error_observation *observation)
{
    size_t offset = 14, available, payload_length;
    uint16_t ether_type;
    const unsigned char *ip6, *icmp, *quoted;

    if (!packet || !observation || !packet->data ||
        packet->link_type != 1U || packet->captured_length < 14)
        return -1;
    ether_type = read_be16(packet->data + 12);
    while (ether_type == 0x8100 || ether_type == 0x88a8 ||
           ether_type == 0x9100) {
        if (packet->captured_length < offset + 4)
            return -1;
        ether_type = read_be16(packet->data + offset + 2);
        offset += 4;
    }
    if (ether_type != 0x86dd)
        return 0;
    available = packet->captured_length - offset;
    if (available < 40)
        return -1;
    ip6 = packet->data + offset;
    if ((ip6[0] >> 4) != 6)
        return -1;
    if (ip6[6] != 58)
        return 0; /* Extension headers are deliberately not traversed. */
    payload_length = read_be16(ip6 + 4);
    if (payload_length < 8 || payload_length > available - 40)
        return -1;
    icmp = ip6 + 40;
    if (icmp[0] < 1 || icmp[0] > 4)
        return 0;
    if (!ipv6_icmp6_checksum_valid(ip6, icmp, payload_length))
        return -1;
    if (payload_length < 56)
        return -1;
    quoted = icmp + 8;
    if ((quoted[0] >> 4) != 6 || quoted[6] != 17 ||
        read_be16(quoted + 4) < 8)
        return 0; /* Only direct IPv6/UDP quotations are correlated. */

    memset(observation, 0, sizeof(*observation));
    memcpy(observation->reporter, ip6 + 8, 16);
    observation->type = icmp[0];
    observation->code = icmp[1];
    memcpy(observation->quoted_source, quoted + 8, 16);
    memcpy(observation->quoted_destination, quoted + 24, 16);
    observation->quoted_source_port = read_be16(quoted + 40);
    observation->quoted_destination_port = read_be16(quoted + 42);
    return 1;
}

int
net_packet_parse_ipv6_nd(const struct net_capture_packet *packet,
    struct net_ipv6_nd_observation *observation)
{
    size_t offset = 14, available, payload_length, icmp_offset, option_offset;
    uint16_t ether_type;
    const unsigned char *ip6, *icmp;

    if (!packet || !observation || !packet->data ||
        packet->link_type != 1U || packet->captured_length < 14)
        return -1;

    ether_type = read_be16(packet->data + 12);
    while (ether_type == 0x8100 || ether_type == 0x88a8 ||
           ether_type == 0x9100) {
        if (packet->captured_length < offset + 4)
            return -1;
        ether_type = read_be16(packet->data + offset + 2);
        offset += 4;
    }
    if (ether_type != 0x86dd)
        return 0;
    available = packet->captured_length - offset;
    if (available < 40)
        return -1;
    ip6 = packet->data + offset;
    if ((ip6[0] >> 4) != 6)
        return -1;
    payload_length = read_be16(ip6 + 4);
    if (ip6[6] != 58)
        return 0; /* Extension headers are not traversed in this version. */
    if (payload_length < 8 || payload_length > available - 40)
        return -1;
    icmp_offset = offset + 40;
    icmp = packet->data + icmp_offset;
    if (icmp[1] != 0)
        return 0;
    if (icmp[0] < 133 || icmp[0] > 137)
        return 0;
    if (ip6[7] != 255)
        return -1; /* RFC 4861 requires hop limit 255 for ND. */
    if (!ipv6_icmp6_checksum_valid(ip6, icmp, payload_length))
        return -1;
    if ((icmp[0] == 133 && payload_length < 8) ||
        (icmp[0] == 134 && payload_length < 16) ||
        ((icmp[0] == 135 || icmp[0] == 136) && payload_length < 24) ||
        (icmp[0] == 137 && payload_length < 40))
        return -1;

    memset(observation, 0, sizeof(*observation));
    memcpy(observation->source, ip6 + 8, 16);
    memcpy(observation->destination, ip6 + 24, 16);
    memcpy(observation->ethernet_source, packet->data + 6, 6);
    observation->icmpv6_type = icmp[0];
    if (icmp[0] == 134) {
        observation->router_flags = icmp[5];
        observation->router_lifetime = read_be16(icmp + 6);
    }
    if (icmp[0] == 135 || icmp[0] == 136)
        memcpy(observation->target, icmp + 8, 16);
    else if (icmp[0] == 134)
        memcpy(observation->target, ip6 + 8, 16);

    option_offset = (icmp[0] == 133 ? 8 :
                     icmp[0] == 134 ? 16 :
                     icmp[0] == 137 ? 40 : 24);
    while (option_offset < payload_length) {
        const unsigned char *option = icmp + option_offset;
        size_t option_length;
        if (payload_length - option_offset < 2 || option[1] == 0)
            return -1;
        option_length = (size_t)option[1] * 8U;
        if (option_length > payload_length - option_offset)
            return -1;
        if (((icmp[0] == 133 || icmp[0] == 134 || icmp[0] == 135) &&
             option[0] == 1) ||
            (icmp[0] == 136 && option[0] == 2)) {
            if (option_length != 8)
                return -1;
            memcpy(observation->link_layer_address, option + 2, 6);
            observation->has_link_layer_address = 1;
        }
        option_offset += option_length;
    }
    return 1;
}
