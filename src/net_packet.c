#include "net_packet.h"

#include <string.h>
#include <stdio.h>
#include <time.h>
#include <limits.h>
#include <stddef.h>
#include <sys/types.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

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


#define IPV6_FRAG_CONTEXTS 8
#define IPV6_FRAG_MAX 65535U
#define IPV6_FRAG_BITMAP_SIZE ((IPV6_FRAG_MAX + 7U) / 8U)
#define IPV6_FRAG_PREFIX_MAX 256U
#define IPV6_FRAG_TIMEOUT 30

struct ipv6_frag_context {
    int used;
    char interface_name[16];
    unsigned char source[16], destination[16], next_header;
    uint32_t identification;
    unsigned char prefix[IPV6_FRAG_PREFIX_MAX];
    size_t prefix_length, previous_next_header_offset;
    size_t final_length;
    int have_final_length;
    unsigned fragment_count;
    struct timespec last_seen;
    unsigned char seen[IPV6_FRAG_BITMAP_SIZE];
    /*
     * Payload bytes are read only where the bitmap marks them as received.
     * Keep this large buffer last so resetting a context need not clear it.
     */
    unsigned char data[IPV6_FRAG_MAX];
};

static struct ipv6_frag_context ipv6_fragments[IPV6_FRAG_CONTEXTS];
static struct net_ipv6_reassembly_stats ipv6_reassembly_stats;

/*
 * The data array is intentionally retained across context reuse. Every
 * readable byte must first be marked in the freshly cleared bitmap.
 */
static void
ipv6_frag_context_reset(struct ipv6_frag_context *entry)
{
    memset(entry, 0, offsetof(struct ipv6_frag_context, data));
}

/*
 * Fragment offsets are eight-byte aligned, but a final fragment may end at
 * any byte. Range checks therefore handle both aligned starts and partial
 * bitmap bytes at either boundary.
 */
static int
ipv6_frag_range_has_data(const unsigned char *bitmap, size_t offset,
    size_t length)
{
    size_t first, last, i, end;
    unsigned first_bit, end_bit;

    if (length == 0)
        return 0;
    end = offset + length;
    first = offset / 8U;
    last = (end - 1U) / 8U;
    first_bit = (unsigned)(offset % 8U);
    end_bit = (unsigned)(end % 8U);

    for (i = first; i <= last; i++) {
        unsigned mask = 0xffU;

        if (i == first)
            mask &= 0xffU << first_bit;
        if (i == last && end_bit != 0)
            mask &= (1U << end_bit) - 1U;
        if ((bitmap[i] & mask) != 0)
            return 1;
    }
    return 0;
}

static int
ipv6_frag_range_complete(const unsigned char *bitmap, size_t length)
{
    size_t full_bytes = length / 8U, i;
    unsigned tail_bits = (unsigned)(length % 8U);

    for (i = 0; i < full_bytes; i++)
        if (bitmap[i] != 0xffU)
            return 0;
    if (tail_bits != 0 &&
        (bitmap[full_bytes] & ((1U << tail_bits) - 1U)) !=
        ((1U << tail_bits) - 1U))
        return 0;
    return 1;
}

static void
ipv6_frag_range_mark(unsigned char *bitmap, size_t offset, size_t length)
{
    size_t first = offset / 8U, full_bytes = length / 8U;
    unsigned tail_bits = (unsigned)(length % 8U);

    if (full_bytes != 0)
        memset(bitmap + first, 0xff, full_bytes);
    if (tail_bits != 0)
        bitmap[first + full_bytes] |= (unsigned char)((1U << tail_bits) - 1U);
}

static void
ipv6_reassembly_increment(uint64_t *counter)
{
    if (*counter < UINT64_MAX)
        (*counter)++;
}

void
net_packet_ipv6_reassembly_get_stats(
    struct net_ipv6_reassembly_stats *stats)
{
    size_t i;
    struct timespec now;
    int have_time;

    if (!stats)
        return;
    have_time = clock_gettime(CLOCK_MONOTONIC, &now) == 0;
    for (i = 0; i < IPV6_FRAG_CONTEXTS; i++) {
        struct ipv6_frag_context *entry = &ipv6_fragments[i];

        if (entry->used && have_time &&
            now.tv_sec - entry->last_seen.tv_sec > IPV6_FRAG_TIMEOUT) {
            ipv6_reassembly_increment(
                &ipv6_reassembly_stats.datagrams_expired);
            ipv6_frag_context_reset(entry);
        }
    }
    *stats = ipv6_reassembly_stats;
    stats->active_datagrams = 0;
    for (i = 0; i < IPV6_FRAG_CONTEXTS; i++)
        if (ipv6_fragments[i].used)
            stats->active_datagrams++;
}

static int
net_packet_reassemble_ipv6_impl(const char *interface_name,
    const struct net_capture_packet *packet, unsigned char *output,
    size_t output_capacity, struct net_capture_packet *output_packet)
{
    size_t eth = 14, ipoff, available, off = 40, prev_next = 6;
    size_t frag_offset, frag_length, end, i, output_length;
    size_t extension_count = 0;
    uint16_t ether_type, payload_length, field;
    uint32_t identification;
    unsigned char next, fragment_next;
    const unsigned char *ip6, *fragment_data;
    struct ipv6_frag_context *entry = NULL, *free_entry = NULL, *oldest = NULL;
    struct timespec now;

    if (!interface_name || !packet || !packet->data || !output ||
        !output_packet || packet->link_type != 1U || packet->captured_length < 14)
        return -1;
    ether_type = read_be16(packet->data + 12);
    while (ether_type == 0x8100 || ether_type == 0x88a8 || ether_type == 0x9100) {
        if (packet->captured_length < eth + 4)
            return -1;
        ether_type = read_be16(packet->data + eth + 2);
        eth += 4;
    }
    if (ether_type != 0x86dd)
        return 0;
    ipoff = eth;
    available = packet->captured_length - ipoff;
    if (available < 40)
        return -1;
    ip6 = packet->data + ipoff;
    if ((ip6[0] >> 4) != 6)
        return -1;
    payload_length = read_be16(ip6 + 4);
    if ((size_t)payload_length > available - 40)
        return -1;

    next = ip6[6];
    while (next == 0 || next == 43 || next == 60 || next == 51) {
        size_t length;
        if (++extension_count > 8U)
            return -1;
        if (off + 2 > 40U + payload_length)
            return -1;
        length = next == 51 ? ((size_t)ip6[off + 1] + 2U) * 4U :
                 ((size_t)ip6[off + 1] + 1U) * 8U;
        if (length < 8 || length > 40U + payload_length - off)
            return -1;
        prev_next = off;
        next = ip6[off];
        off += length;
    }
    if (next != 44)
        return 0;
    /* Count the Fragment header too, matching the transport parser's limit. */
    if (extension_count >= 8U)
        return -1;
    if (off + 8 > 40U + payload_length)
        return -1;
    fragment_next = ip6[off];
    field = read_be16(ip6 + off + 2);
    if (ip6[off + 1] != 0 || (field & 0x0006U) != 0)
        return -1;
    frag_offset = (size_t)(field & 0xfff8U);
    frag_length = 40U + payload_length - off - 8U;
    if (frag_length == 0 || frag_offset > IPV6_FRAG_MAX ||
        frag_length > IPV6_FRAG_MAX - frag_offset ||
        ((field & 1U) && (frag_length & 7U)))
        return -1;
    end = frag_offset + frag_length;
    fragment_data = ip6 + off + 8;
    identification = ((uint32_t)ip6[off + 4] << 24) |
        ((uint32_t)ip6[off + 5] << 16) |
        ((uint32_t)ip6[off + 6] << 8) | ip6[off + 7];
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return -1;

    for (i = 0; i < IPV6_FRAG_CONTEXTS; i++) {
        struct ipv6_frag_context *candidate = &ipv6_fragments[i];
        if (candidate->used &&
            now.tv_sec - candidate->last_seen.tv_sec > IPV6_FRAG_TIMEOUT)
            {
                ipv6_reassembly_increment(
                    &ipv6_reassembly_stats.datagrams_expired);
                ipv6_frag_context_reset(candidate);
            }
        if (!candidate->used) {
            if (!free_entry) free_entry = candidate;
        } else if (strcmp(candidate->interface_name, interface_name) == 0 &&
            candidate->identification == identification &&
            candidate->next_header == fragment_next &&
            memcmp(candidate->source, ip6 + 8, 16) == 0 &&
            memcmp(candidate->destination, ip6 + 24, 16) == 0) {
            entry = candidate;
        } else if (!oldest || candidate->last_seen.tv_sec < oldest->last_seen.tv_sec) {
            oldest = candidate;
        }
    }
    if (!entry) {
        entry = free_entry ? free_entry : oldest;
        if (!free_entry && entry)
            ipv6_reassembly_increment(
                &ipv6_reassembly_stats.datagrams_evicted);
        if (!entry)
            return -1;
        ipv6_frag_context_reset(entry);
        entry->used = 1;
        (void)snprintf(entry->interface_name, sizeof(entry->interface_name),
                       "%s", interface_name);
        memcpy(entry->source, ip6 + 8, 16);
        memcpy(entry->destination, ip6 + 24, 16);
        entry->identification = identification;
        entry->next_header = fragment_next;
        entry->prefix_length = ipoff + off;
        if (entry->prefix_length > IPV6_FRAG_PREFIX_MAX) {
            ipv6_frag_context_reset(entry);
            return -1;
        }
        memcpy(entry->prefix, packet->data, entry->prefix_length);
        entry->previous_next_header_offset = ipoff + prev_next;
    } else {
        /* Payload length varies per fragment; all other unfragmentable
         * header bytes must match exactly. */
        if (entry->prefix_length != ipoff + off ||
            entry->previous_next_header_offset != ipoff + prev_next ||
            memcmp(entry->prefix, packet->data, ipoff + 4) != 0 ||
            memcmp(entry->prefix + ipoff + 6, packet->data + ipoff + 6,
                   entry->prefix_length - ipoff - 6) != 0) {
            ipv6_frag_context_reset(entry);
            return -1;
        }
    }
    if (entry->fragment_count >= 256U ||
        (entry->have_final_length && end > entry->final_length)) {
        ipv6_frag_context_reset(entry);
        return -1;
    }
    if (ipv6_frag_range_has_data(entry->seen, frag_offset, frag_length)) {
        ipv6_frag_context_reset(entry);
        return -1;
    }
    memcpy(entry->data + frag_offset, fragment_data, frag_length);
    entry->fragment_count++;
    ipv6_frag_range_mark(entry->seen, frag_offset, frag_length);
    entry->last_seen = now;
    if ((field & 1U) == 0) {
        if (entry->have_final_length) {
            ipv6_frag_context_reset(entry);
            return -1;
        }
        if (ipv6_frag_range_has_data(entry->seen, end,
            IPV6_FRAG_MAX - end)) {
            ipv6_frag_context_reset(entry);
            return -1;
        }
        entry->final_length = end;
        entry->have_final_length = 1;
    }
    if (!entry->have_final_length)
        return 2;
    if (!ipv6_frag_range_complete(entry->seen, entry->final_length))
        return 2;

    output_length = entry->prefix_length + entry->final_length;
    if (output_length > output_capacity ||
        output_length - ipoff - 40U > 65535U) {
        ipv6_frag_context_reset(entry);
        return -1;
    }
    memcpy(output, entry->prefix, entry->prefix_length);
    memcpy(output + entry->prefix_length, entry->data, entry->final_length);
    output[entry->previous_next_header_offset] = entry->next_header;
    output[ipoff + 4] = (unsigned char)((output_length - ipoff - 40U) >> 8);
    output[ipoff + 5] = (unsigned char)(output_length - ipoff - 40U);
    output_packet->data = output;
    output_packet->captured_length = output_length;
    output_packet->wire_length = output_length;
    output_packet->link_type = packet->link_type;
    ipv6_frag_context_reset(entry);
    return 1;
}

int
net_packet_reassemble_ipv6(const char *interface_name,
    const struct net_capture_packet *packet, unsigned char *output,
    size_t output_capacity, struct net_capture_packet *output_packet)
{
    int result = net_packet_reassemble_ipv6_impl(interface_name, packet,
        output, output_capacity, output_packet);

    if (result == 1) {
        ipv6_reassembly_increment(&ipv6_reassembly_stats.fragments_received);
        ipv6_reassembly_increment(&ipv6_reassembly_stats.datagrams_completed);
    } else if (result == 2) {
        ipv6_reassembly_increment(&ipv6_reassembly_stats.fragments_received);
        ipv6_reassembly_increment(&ipv6_reassembly_stats.fragments_queued);
    } else if (result < 0) {
        ipv6_reassembly_increment(&ipv6_reassembly_stats.fragments_received);
        ipv6_reassembly_increment(&ipv6_reassembly_stats.fragments_rejected);
    }
    return result;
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


/*
 * Walk a bounded IPv6 extension-header chain. Fragmented datagrams are
 * intentionally excluded (including first fragments): no reassembly is
 * attempted, so transport tuples are only emitted for complete packets.
 * Returns 1 with next-header/offset, 0 for unsupported traffic, -1 malformed.
 */
static int
ipv6_transport_offset(const unsigned char *ip6, size_t payload_length,
    size_t available_payload_length, uint8_t *next_header,
    size_t *transport_offset)
{
    size_t offset = 40, walked = 0;
    uint8_t next;

    if (!ip6 || !next_header || !transport_offset || payload_length > 65535U ||
        available_payload_length > payload_length)
        return -1;
    next = ip6[6];
    while (next == 0 || next == 43 || next == 60 || next == 51 ||
           next == 44) {
        size_t header_length;
        uint8_t following;

        if (++walked > 8 || offset > 40 + payload_length ||
            offset > 40 + available_payload_length)
            return -1;
        if (next == 44) {
            uint16_t fragment;
            if (40 + available_payload_length - offset < 8)
                return -1;
            following = ip6[offset];
            fragment = read_be16(ip6 + offset + 2);
            /* Do not correlate fragmented traffic without full reassembly. */
            if ((fragment & 0xfff9U) != 0)
                return 0;
            header_length = 8;
        } else {
            if (40 + available_payload_length - offset < 2)
                return -1;
            following = ip6[offset];
            header_length = next == 51 ?
                ((size_t)ip6[offset + 1] + 2U) * 4U :
                ((size_t)ip6[offset + 1] + 1U) * 8U;
            if (header_length < 8 ||
                header_length > 40 + available_payload_length - offset)
                return -1;
        }
        offset += header_length;
        next = following;
    }
    if (next == 50 || next == 59)
        return 0; /* ESP is encrypted; No Next Header has no transport. */
    *next_header = next;
    *transport_offset = offset;
    return 1;
}

int
net_packet_parse_ipv6_udp(const struct net_capture_packet *packet,
    struct net_ipv6_udp_observation *observation)
{
    size_t offset = 14, available, payload_length, transport_offset;
    size_t transport_length;
    uint16_t ether_type, udp_length;
    uint8_t next_header;
    const unsigned char *ip6, *udp;
    int walk_result;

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
    if (payload_length > available - 40)
        return -1;
    walk_result = ipv6_transport_offset(ip6, payload_length, payload_length, &next_header,
                                        &transport_offset);
    if (walk_result <= 0)
        return walk_result;
    if (next_header != 17)
        return 0;
    transport_length = 40 + payload_length - transport_offset;
    if (transport_length < 8)
        return -1;
    udp = ip6 + transport_offset;
    udp_length = read_be16(udp + 4);
    /* UDP checksum is mandatory and must not be zero in IPv6. */
    if (udp_length < 8 || udp_length > transport_length ||
        read_be16(udp + 6) == 0)
        return -1;

    memset(observation, 0, sizeof(*observation));
    memcpy(observation->source, ip6 + 8, 16);
    memcpy(observation->destination, ip6 + 24, 16);
    observation->source_port = read_be16(udp);
    observation->destination_port = read_be16(udp + 2);
    memcpy(observation->ethernet_source, packet->data + 6, 6);
    return 1;
}


int
net_packet_parse_ipv6_tcp(const struct net_capture_packet *packet,
    struct net_ipv6_tcp_observation *observation)
{
    size_t offset = 14, available, payload_length, transport_offset;
    size_t transport_length, tcp_header_length;
    uint16_t ether_type;
    uint8_t next_header;
    const unsigned char *ip6, *tcp;
    int walk_result;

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
    if (payload_length > available - 40)
        return -1;
    walk_result = ipv6_transport_offset(ip6, payload_length, payload_length,
                                        &next_header, &transport_offset);
    if (walk_result <= 0)
        return walk_result;
    if (next_header != 6)
        return 0;
    transport_length = 40 + payload_length - transport_offset;
    if (transport_length < 20)
        return -1;
    tcp = ip6 + transport_offset;
    tcp_header_length = (size_t)(tcp[12] >> 4) * 4U;
    if (tcp_header_length < 20 || tcp_header_length > transport_length)
        return -1;

    memset(observation, 0, sizeof(*observation));
    memcpy(observation->source, ip6 + 8, 16);
    memcpy(observation->destination, ip6 + 24, 16);
    observation->source_port = read_be16(tcp);
    observation->destination_port = read_be16(tcp + 2);
    observation->sequence = ((uint32_t)tcp[4] << 24) |
        ((uint32_t)tcp[5] << 16) | ((uint32_t)tcp[6] << 8) | tcp[7];
    observation->acknowledgment = ((uint32_t)tcp[8] << 24) |
        ((uint32_t)tcp[9] << 16) | ((uint32_t)tcp[10] << 8) | tcp[11];
    observation->flags = tcp[13];
    memcpy(observation->ethernet_source, packet->data + 6, 6);
    return 1;
}

int
net_packet_parse_ipv6_icmp_error(const struct net_capture_packet *packet,
    struct net_ipv6_icmp_error_observation *observation)
{
    size_t offset = 14, available, payload_length, transport_offset;
    size_t icmp_length;
    uint16_t ether_type;
    uint8_t next_header;
    const unsigned char *ip6, *icmp, *quoted;
    int walk_result;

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
    if (payload_length > available - 40)
        return -1;
    walk_result = ipv6_transport_offset(ip6, payload_length, payload_length, &next_header,
                                        &transport_offset);
    if (walk_result <= 0)
        return walk_result;
    if (next_header != 58)
        return 0;
    icmp_length = 40 + payload_length - transport_offset;
    if (icmp_length < 8)
        return -1;
    icmp = ip6 + transport_offset;
    if (icmp[0] < 1 || icmp[0] > 4)
        return 0;
    if (!ipv6_icmp6_checksum_valid(ip6, icmp, icmp_length))
        return -1;
    if (icmp_length < 56)
        return -1;
    quoted = icmp + 8;
    {
        size_t quoted_available = icmp_length - 8;
        size_t quoted_payload_length, quoted_transport_offset;
        size_t quoted_transport_length;
        uint8_t quoted_next_header;
        int quoted_walk_result;

        if (quoted_available < 48 || (quoted[0] >> 4) != 6)
            return -1;
        quoted_payload_length = read_be16(quoted + 4);
        if (quoted_payload_length < 8)
            return 0;
        quoted_available -= 40;
        if (quoted_available > quoted_payload_length)
            quoted_available = quoted_payload_length;
        quoted_walk_result = ipv6_transport_offset(quoted,
            quoted_payload_length, quoted_available, &quoted_next_header,
            &quoted_transport_offset);
        if (quoted_walk_result <= 0)
            return quoted_walk_result;
        if ((quoted_next_header != 6 && quoted_next_header != 17) ||
            quoted_transport_offset > 40 + quoted_available)
            return 0;
        quoted_transport_length =
            40 + quoted_available - quoted_transport_offset;
        if (quoted_transport_length < 8)
            return 0;

        memset(observation, 0, sizeof(*observation));
        memcpy(observation->reporter, ip6 + 8, 16);
        observation->type = icmp[0];
        observation->code = icmp[1];
        memcpy(observation->quoted_source, quoted + 8, 16);
        memcpy(observation->quoted_destination, quoted + 24, 16);
        observation->quoted_protocol = quoted_next_header;
        observation->quoted_source_port =
            read_be16(quoted + quoted_transport_offset);
        observation->quoted_destination_port =
            read_be16(quoted + quoted_transport_offset + 2);
    }
    return 1;
}

/*
 * Read one DER SEQUENCE header without decoding its ASN.1 contents.
 * Returns 1 when a complete, minimally encoded definite-length object fits,
 * otherwise 0. The caller decides whether trailing option padding is valid.
 */
static int
ipv6_send_der_sequence_length(const unsigned char *data, size_t available,
    size_t *object_length)
{
    size_t header_length = 2, content_length = 0, count, i;

    if (!data || !object_length || available < 2 || data[0] != 0x30)
        return 0;
    if ((data[1] & 0x80U) == 0) {
        content_length = data[1];
    } else {
        count = (size_t)(data[1] & 0x7fU);
        if (count == 0 || count > sizeof(size_t) ||
            count > available - 2 || data[2] == 0)
            return 0;
        header_length += count;
        for (i = 0; i < count; i++) {
            if (content_length > (SIZE_MAX - data[2 + i]) / 256U)
                return 0;
            content_length = content_length * 256U + data[2 + i];
        }
        if (content_length < 128U)
            return 0;
    }
    if (content_length == 0 || content_length > available - header_length)
        return 0;
    *object_length = header_length + content_length;
    return 1;
}

/* Validate an uncompressed DNS wire-format FQDN (including root label). */
/*
 * Validate the fixed CGA Parameters prefix and the bounded DER
 * SubjectPublicKeyInfo object. Unknown extension bytes after the public key
 * are retained as opaque data, as required for forward compatibility.
 * This is structural validation only; it does not verify either CGA hash.
 */
static int
ipv6_send_cga_option_valid(const unsigned char *option,
    size_t option_length)
{
    size_t padding_length, parameters_length, public_key_length;

    if (!option || option_length < 32U || option[0] != 11)
        return 0;
    padding_length = option[2];
    if (padding_length > 7U || padding_length > option_length - 4U)
        return 0;

    parameters_length = option_length - 4U - padding_length;
    /* Modifier (16), subnet prefix (8), collision count (1), SPKI (DER). */
    if (parameters_length < 27U || option[28] > 2U)
        return 0;
    if (!ipv6_send_der_sequence_length(option + 29,
            parameters_length - 25U, &public_key_length))
        return 0;
    if (public_key_length > parameters_length - 25U)
        return 0;
    return 1;
}

static int
ipv6_send_sha1_parts(const unsigned char *part1, size_t length1,
    const unsigned char *part2, size_t length2,
    const unsigned char *part3, size_t length3,
    unsigned char digest[20])
{
    EVP_MD_CTX *context;
    unsigned int digest_length = 0;
    int ok = 0;

    context = EVP_MD_CTX_new();
    if (!context)
        return 0;
    if (EVP_DigestInit_ex(context, EVP_sha1(), NULL) != 1 ||
        (length1 != 0 && EVP_DigestUpdate(context, part1, length1) != 1) ||
        (length2 != 0 && EVP_DigestUpdate(context, part2, length2) != 1) ||
        (length3 != 0 && EVP_DigestUpdate(context, part3, length3) != 1) ||
        EVP_DigestFinal_ex(context, digest, &digest_length) != 1 ||
        digest_length != 20U)
        goto done;
    ok = 1;

done:
    EVP_MD_CTX_free(context);
    return ok;
}

static int
ipv6_send_cga_matches_address(const unsigned char *parameters,
    size_t parameters_length, const unsigned char *address)
{
    static const unsigned char zeroes[9] = { 0 };
    static const unsigned char mask1[8] = {
        0x1c, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    };
    unsigned char hash1[20], hash2[20];
    unsigned int security_parameter;
    size_t i, hash2_zero_bytes;

    if (!parameters || !address || parameters_length < 27U ||
        parameters[24] > 2U || memcmp(parameters + 16, address, 8) != 0)
        return 0;
    if (!ipv6_send_sha1_parts(parameters, parameters_length,
            NULL, 0, NULL, 0, hash1))
        return 0;
    for (i = 0; i < 8U; i++) {
        if ((hash1[i] & mask1[i]) != (address[8U + i] & mask1[i]))
            return 0;
    }

    security_parameter = (unsigned int)(address[8] >> 5);
    if (security_parameter == 0U)
        return 1;
    if (!ipv6_send_sha1_parts(parameters, 16U, zeroes, sizeof(zeroes),
            parameters + 25U, parameters_length - 25U, hash2))
        return 0;
    hash2_zero_bytes = (size_t)security_parameter * 2U;
    for (i = 0; i < hash2_zero_bytes; i++) {
        if (hash2[i] != 0)
            return 0;
    }
    return 1;
}

static int
ipv6_send_key_hash_matches(const unsigned char *public_key,
    size_t public_key_length, const unsigned char *rsa_option)
{
    unsigned char digest[20];

    if (!public_key || !rsa_option || public_key_length == 0 ||
        !ipv6_send_sha1_parts(public_key, public_key_length,
            NULL, 0, NULL, 0, digest))
        return 0;
    /* RFC 3971: leftmost 128 bits of SHA-1 over the DER SPKI field. */
    return memcmp(digest, rsa_option + 4, 16) == 0;
}

/*
 * Verify the RFC 3971 SEND signature when its CGA key is carried in this
 * message. The signature covers the fixed SEND tag, IPv6 addresses, ICMPv6
 * header, ND fixed header, and options preceding the RSA Signature option.
 */
static int
ipv6_send_signature_valid(const unsigned char *public_key,
    size_t public_key_length, const unsigned char *rsa_option,
    size_t rsa_option_length, const unsigned char *ip6,
    const unsigned char *icmp, const unsigned char signature_tag[16])
{
    const unsigned char *der_cursor = public_key;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *context = NULL;
    EVP_PKEY_CTX *key_context = NULL;
    int signature_length, result = 0;

    if (!public_key || !rsa_option || !ip6 || !icmp || !signature_tag ||
        public_key_length == 0 || public_key_length > LONG_MAX)
        return 0;

    key = d2i_PUBKEY(NULL, &der_cursor, (long)public_key_length);
    if (!key || der_cursor != public_key + public_key_length ||
        EVP_PKEY_base_id(key) != EVP_PKEY_RSA)
        goto done;

    signature_length = EVP_PKEY_get_size(key);
    if (signature_length < 128 || signature_length > 1024 ||
        rsa_option_length < 20U + (size_t)signature_length ||
        rsa_option_length - 20U - (size_t)signature_length > 7U)
        goto done;

    context = EVP_MD_CTX_new();
    if (!context ||
        EVP_DigestVerifyInit(context, &key_context, EVP_sha1(), NULL,
            key) != 1 ||
        !key_context ||
        EVP_PKEY_CTX_set_rsa_padding(key_context, RSA_PKCS1_PADDING) <= 0)
        goto done;

    if (EVP_DigestVerifyUpdate(context, signature_tag, 16U) != 1 ||
        EVP_DigestVerifyUpdate(context, ip6 + 8, 32U) != 1 ||
        EVP_DigestVerifyUpdate(context, icmp, 4U) != 1 ||
        EVP_DigestVerifyUpdate(context, icmp + 4,
            (size_t)(rsa_option - (icmp + 4))) != 1)
        goto done;

    result = EVP_DigestVerifyFinal(context, rsa_option + 20,
        (size_t)signature_length) == 1;

done:
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(key);
    return result;
}

/*
 * RFC 6496 proxy signatures exclude any CGA and RSA Signature options
 * preceding PS from the signed input, although all other preceding NDP
 * options remain covered.
 */
static int
ipv6_send_proxy_signature_valid(const unsigned char *public_key,
    size_t public_key_length, const unsigned char *proxy_option,
    size_t proxy_option_length, size_t fixed_length,
    const unsigned char *ip6, const unsigned char *icmp,
    const unsigned char signature_tag[16])
{
    const unsigned char *der_cursor = public_key;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *context = NULL;
    EVP_PKEY_CTX *key_context = NULL;
    size_t option_offset, signature_length;
    int result = 0;

    if (!public_key || !proxy_option || !ip6 || !icmp || !signature_tag ||
        public_key_length == 0 || public_key_length > LONG_MAX ||
        fixed_length < 4U || proxy_option < icmp + fixed_length ||
        proxy_option_length < 24U)
        return 0;

    key = d2i_PUBKEY(NULL, &der_cursor, (long)public_key_length);
    if (!key || der_cursor != public_key + public_key_length ||
        EVP_PKEY_base_id(key) != EVP_PKEY_RSA)
        goto done;

    signature_length = (size_t)EVP_PKEY_get_size(key);
    if (signature_length < 128U || signature_length > 1024U ||
        proxy_option_length < 20U + signature_length ||
        proxy_option_length - 20U - signature_length > 7U)
        goto done;

    context = EVP_MD_CTX_new();
    if (!context ||
        EVP_DigestVerifyInit(context, &key_context, EVP_sha1(), NULL,
            key) != 1 ||
        !key_context ||
        EVP_PKEY_CTX_set_rsa_padding(key_context, RSA_PKCS1_PADDING) <= 0)
        goto done;

    if (EVP_DigestVerifyUpdate(context, signature_tag, 16U) != 1 ||
        EVP_DigestVerifyUpdate(context, ip6 + 8, 32U) != 1 ||
        EVP_DigestVerifyUpdate(context, icmp, 4U) != 1 ||
        EVP_DigestVerifyUpdate(context, icmp + 4,
            fixed_length - 4U) != 1)
        goto done;

    option_offset = fixed_length;
    while (icmp + option_offset < proxy_option) {
        const unsigned char *option = icmp + option_offset;
        size_t option_length;

        if ((size_t)(proxy_option - option) < 2U || option[1] == 0)
            goto done;
        option_length = (size_t)option[1] * 8U;
        if (option_length > (size_t)(proxy_option - option))
            goto done;
        if (option[0] != 11U && option[0] != 12U &&
            EVP_DigestVerifyUpdate(context, option, option_length) != 1)
            goto done;
        option_offset += option_length;
    }
    if (icmp + option_offset != proxy_option)
        goto done;

    result = EVP_DigestVerifyFinal(context, proxy_option + 20U,
        signature_length) == 1;

done:
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(key);
    return result;
}

/*
 * Bounded volatile SEND public-key cache. Keys are learned only after either
 * CGA parameters, Key Hash and RSA signature verify in one packet, or a full
 * local X.509 certification path has validated. This cache alone is not an
 * authorization decision.
 */
#define IPV6_SEND_KEY_CACHE_MAX 256
#define IPV6_SEND_KEY_CACHE_KEY_MAX 2048U
#define IPV6_SEND_KEY_CACHE_LIFETIME_SECONDS 3600
struct ipv6_send_key_cache_entry {
    int used;
    unsigned char key_hash[16];
    size_t public_key_length;
    unsigned char public_key[IPV6_SEND_KEY_CACHE_KEY_MAX];
    struct timespec learned_at;
};
static struct ipv6_send_key_cache_entry
    ipv6_send_key_cache[IPV6_SEND_KEY_CACHE_MAX];

static void
ipv6_send_key_cache_store(const unsigned char *public_key,
    size_t public_key_length, const unsigned char key_hash[16])
{
    struct timespec now;
    struct ipv6_send_key_cache_entry *free_slot = NULL;
    size_t i;

    if (!public_key || !key_hash || public_key_length == 0 ||
        public_key_length > IPV6_SEND_KEY_CACHE_KEY_MAX ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return;

    for (i = 0; i < IPV6_SEND_KEY_CACHE_MAX; i++) {
        struct ipv6_send_key_cache_entry *entry = &ipv6_send_key_cache[i];
        time_t age;

        if (!entry->used) {
            if (!free_slot)
                free_slot = entry;
            continue;
        }
        age = now.tv_sec - entry->learned_at.tv_sec;
        if (age > IPV6_SEND_KEY_CACHE_LIFETIME_SECONDS) {
            memset(entry, 0, sizeof(*entry));
            if (!free_slot)
                free_slot = entry;
            continue;
        }
        if (memcmp(entry->key_hash, key_hash, 16) == 0) {
            /* Never replace a different key under an existing Key Hash. */
            if (entry->public_key_length == public_key_length &&
                memcmp(entry->public_key, public_key, public_key_length) == 0)
                entry->learned_at = now;
            return;
        }
    }

    /* Refuse new keys under pressure; do not evict a still-live entry. */
    if (!free_slot)
        return;
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = 1;
    memcpy(free_slot->key_hash, key_hash, 16);
    memcpy(free_slot->public_key, public_key, public_key_length);
    free_slot->public_key_length = public_key_length;
    free_slot->learned_at = now;
}

void
net_packet_ipv6_send_trusted_key_store(const unsigned char *public_key,
    size_t public_key_length, const unsigned char key_hash[16])
{
    ipv6_send_key_cache_store(public_key, public_key_length, key_hash);
}

static const unsigned char *
ipv6_send_key_cache_lookup(const unsigned char key_hash[16],
    size_t *public_key_length)
{
    struct timespec now;
    size_t i;

    if (!key_hash || !public_key_length ||
        clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return NULL;

    for (i = 0; i < IPV6_SEND_KEY_CACHE_MAX; i++) {
        struct ipv6_send_key_cache_entry *entry = &ipv6_send_key_cache[i];
        time_t age;

        if (!entry->used)
            continue;
        age = now.tv_sec - entry->learned_at.tv_sec;
        if (age > IPV6_SEND_KEY_CACHE_LIFETIME_SECONDS) {
            memset(entry, 0, sizeof(*entry));
            continue;
        }
        if (memcmp(entry->key_hash, key_hash, 16) == 0) {
            *public_key_length = entry->public_key_length;
            return entry->public_key;
        }
    }
    return NULL;
}

static int
ipv6_send_dns_name_valid(const unsigned char *name, size_t length)
{
    size_t offset = 0;

    if (!name || length < 2 || length > 255)
        return 0;
    while (offset < length) {
        size_t label_length = name[offset++];
        size_t i;

        if (label_length == 0)
            return offset == length;
        if (label_length > 63 || label_length > length - offset)
            return 0;
        /*
         * RFC 5280 preferred DNS name syntax: labels contain only
         * letters, digits and hyphens, and cannot begin or end with '-'.
         * This also keeps the DNS wire name unambiguous when compared with
         * the textual dNSName form in subjectAltName.
         */
        if (name[offset] == '-' || name[offset + label_length - 1U] == '-')
            return 0;
        for (i = 0; i < label_length; i++) {
            unsigned char ch = name[offset + i];
            if (!((ch >= 'A' && ch <= 'Z') ||
                  (ch >= 'a' && ch <= 'z') ||
                  (ch >= '0' && ch <= '9') || ch == '-'))
                return 0;
        }
        offset += label_length;
    }
    return 0;
}

static int
ipv6_send_trust_anchor_option_valid(const unsigned char *option,
    size_t option_length, size_t *name_length_out)
{
    size_t padding_length, name_length, der_length;

    if (!option || option_length < 8 || option[0] != 15)
        return 0;
    padding_length = option[3];
    if (padding_length > 7U || padding_length > option_length - 4U)
        return 0;
    name_length = option_length - 4U - padding_length;
    if (name_length == 0)
        return 0;

    if (option[2] == 1) {
        if (!ipv6_send_der_sequence_length(option + 4, name_length,
                &der_length) || der_length != name_length)
            return 0;
    } else if (option[2] == 2) {
        if (!ipv6_send_dns_name_valid(option + 4, name_length))
            return 0;
    } else {
        return 0;
    }
    if (name_length_out)
        *name_length_out = name_length;
    return 1;
}

static int
ipv6_send_certificate_option_valid(const unsigned char *option,
    size_t option_length, size_t *certificate_der_length)
{
    const unsigned char *der_cursor;
    X509 *certificate = NULL;
    EVP_PKEY *public_key = NULL;
    size_t der_length, padding_length;
    int valid = 0, key_bits;

    if (!option || option_length < 8 || option[0] != 16 ||
        option[2] != 1)
        return 0;
    /* Reserved byte option[3] is ignored as required by RFC 3971. */
    if (!ipv6_send_der_sequence_length(option + 4, option_length - 4U,
            &der_length))
        return 0;
    padding_length = option_length - 4U - der_length;
    if (padding_length !=
        ((8U - ((4U + der_length) & 7U)) & 7U) ||
        der_length > LONG_MAX)
        return 0;

    /*
     * Decode the complete DER object rather than accepting any SEQUENCE.
     * SEND RSA signatures require an RSA certificate public key. This checks
     * certificate syntax/version, validity interval and key type. Issuer
     * signatures are checked later when CPA components are correlated; this
     * parser alone does not establish a path or local trust.
     */
    der_cursor = option + 4;
    certificate = d2i_X509(NULL, &der_cursor, (long)der_length);
    if (!certificate || der_cursor != option + 4 + der_length ||
        X509_get_version(certificate) != 2)
        goto done;

    /* Reject certificates outside their declared validity interval. */
    if (X509_cmp_current_time(X509_get0_notBefore(certificate)) > 0 ||
        X509_cmp_current_time(X509_get0_notAfter(certificate)) < 0)
        goto done;

    public_key = X509_get_pubkey(certificate);
    if (!public_key || EVP_PKEY_base_id(public_key) != EVP_PKEY_RSA)
        goto done;
    key_bits = EVP_PKEY_get_bits(public_key);
    if (key_bits < 1024 || key_bits > 8192)
        goto done;
    valid = 1;
    if (certificate_der_length)
        *certificate_der_length = der_length;

done:
    EVP_PKEY_free(public_key);
    X509_free(certificate);
    return valid;
}

int
net_packet_parse_ipv6_nd(const struct net_capture_packet *packet,
    struct net_ipv6_nd_observation *observation)
{
    size_t offset = 14, available, payload_length, transport_offset = 40;
    size_t icmp_length, option_offset, fixed_length;
    unsigned extension_count = 0;
    uint16_t ether_type;
    uint8_t next_header, message_type;
    const unsigned char *ip6, *icmp, *cga_public_key = NULL;
    size_t cga_public_key_length = 0;
    int is_cert_discovery, trust_anchor_seen = 0;
    int proxy_option_present = 0;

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
    if (payload_length > available - 40)
        return -1;
    next_header = ip6[6];
    while (next_header == 0 || next_header == 43 ||
           next_header == 60 || next_header == 51) {
        size_t extension_length;
        if (extension_count++ >= 8 ||
            transport_offset + 2 > 40U + payload_length)
            return -1;
        extension_length = next_header == 51 ?
            ((size_t)ip6[transport_offset + 1] + 2U) * 4U :
            ((size_t)ip6[transport_offset + 1] + 1U) * 8U;
        if (extension_length < 8 ||
            extension_length > 40U + payload_length - transport_offset)
            return -1;
        next_header = ip6[transport_offset];
        transport_offset += extension_length;
    }
    if (next_header == 44)
        return 0;
    if (next_header != 58)
        return 0;
    if (transport_offset + 8 > 40U + payload_length)
        return -1;
    icmp_length = 40U + payload_length - transport_offset;
    icmp = ip6 + transport_offset;
    message_type = icmp[0];
    is_cert_discovery = message_type == 148 || message_type == 149;
    if (icmp[1] != 0)
        return 0;
    if (!is_cert_discovery && (message_type < 133 || message_type > 137))
        return 0;
    if (ip6[7] != 255)
        return -1;
    if (!ipv6_icmp6_checksum_valid(ip6, icmp, icmp_length))
        return -1;

    if (is_cert_discovery) {
        uint16_t identifier;
        static const unsigned char all_nodes[16] = {
            0xff, 0x02, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 1
        };

        fixed_length = message_type == 148 ? 8U : 12U;
        if (icmp_length < fixed_length)
            return -1;
        identifier = read_be16(icmp + 4);
        /*
         * RFC 3971: CPS identifiers are nonzero. CPA identifiers are zero
         * only when sent to the link-scoped All-Nodes multicast address.
         * The CPA Reserved field is deliberately ignored by receivers.
         */
        if ((message_type == 148 && identifier == 0) ||
            (message_type == 149 &&
             ((memcmp(ip6 + 24, all_nodes, sizeof(all_nodes)) == 0 &&
               identifier != 0) ||
              (memcmp(ip6 + 24, all_nodes, sizeof(all_nodes)) != 0 &&
               identifier == 0))))
            return -1;
    } else {
        if ((message_type == 133 && icmp_length < 8) ||
            (message_type == 134 && icmp_length < 16) ||
            ((message_type == 135 || message_type == 136) &&
             icmp_length < 24) ||
            (message_type == 137 && icmp_length < 40))
            return -1;
        fixed_length = message_type == 133 ? 8U :
                       message_type == 134 ? 16U :
                       message_type == 137 ? 40U : 24U;
    }

    memset(observation, 0, sizeof(*observation));
    memcpy(observation->source, ip6 + 8, 16);
    memcpy(observation->destination, ip6 + 24, 16);
    memcpy(observation->ethernet_source, packet->data + 6, 6);
    observation->icmpv6_type = message_type;
    if (message_type == 149) {
        uint16_t all_components = read_be16(icmp + 6);
        uint16_t component = read_be16(icmp + 8);
        observation->send_cert_identifier = read_be16(icmp + 4);
        observation->send_cert_all_components = all_components;
        observation->send_cert_component = component;
        if ((all_components == 0 && component == 0) ||
            (all_components != 0 &&
             component == (uint16_t)(all_components - 1U)))
            observation->send_trust_anchor_list_present = 1;
    }
    if (!is_cert_discovery) {
        if (message_type == 134) {
            observation->router_flags = icmp[5];
            observation->router_lifetime = read_be16(icmp + 6);
        }
        if (message_type == 135 || message_type == 136)
            memcpy(observation->target, icmp + 8, 16);
        else if (message_type == 134)
            memcpy(observation->target, ip6 + 8, 16);
        else if (message_type == 137) {
            memcpy(observation->redirect_target, icmp + 8, 16);
            memcpy(observation->redirect_destination, icmp + 24, 16);
        }
    }

    /*
     * RFC 6496 receiver processing gives PS precedence: CGA and RSA
     * Signature options are ignored, even when they precede PS. Discover
     * PS first so those options are not semantically validated as SEND.
     */
    if (!is_cert_discovery) {
        size_t scan_offset = fixed_length;
        while (scan_offset < icmp_length) {
            const unsigned char *scan_option = icmp + scan_offset;
            size_t scan_length;
            if (icmp_length - scan_offset < 2 || scan_option[1] == 0)
                return -1;
            scan_length = (size_t)scan_option[1] * 8U;
            if (scan_length > icmp_length - scan_offset)
                return -1;
            if (scan_option[0] == 32) {
                proxy_option_present = 1;
                break;
            }
            scan_offset += scan_length;
        }
    }

    option_offset = fixed_length;
    while (option_offset < icmp_length) {
        const unsigned char *option = icmp + option_offset;
        size_t option_length;
        if (icmp_length - option_offset < 2 || option[1] == 0)
            return -1;
        option_length = (size_t)option[1] * 8U;
        if (option_length > icmp_length - option_offset)
            return -1;
        /*
         * With PS present RFC 6496 requires CGA and RSA options to be
         * ignored for both signature verification and ND processing.
         */
        if (proxy_option_present &&
            (option[0] == 11U || option[0] == 12U)) {
            option_offset += option_length;
            continue;
        }
        if (!is_cert_discovery && message_type == 134 &&
            option[0] == 3) {
            if (option_length != 32U || option[2] > 128U)
                return -1;
            /*
             * RFC 6496 resource authorization applies to prefixes used for
             * on-link determination (L) or SLAAC (A). A PIO with neither
             * flag set is still structurally validated, but does not make
             * an address prefix claim that the proxy certificate must cover.
             */
            if ((option[3] & 0xc0U) != 0) {
                if ((unsigned int)observation->ra_prefix_count <
                    NET_IPV6_ND_RA_PREFIX_MAX) {
                    struct net_ipv6_nd_prefix *prefix =
                        &observation->ra_prefixes[
                            observation->ra_prefix_count++];
                    prefix->length = option[2];
                    memcpy(prefix->address, option + 16, 16);
                } else {
                    observation->ra_prefix_overflow = 1;
                }
            }
        }
        if (is_cert_discovery) {
            if (option[0] == 15) {
                size_t trust_anchor_name_length = 0;
                if (!ipv6_send_trust_anchor_option_valid(option,
                        option_length, &trust_anchor_name_length))
                    return -1;
                if (message_type == 148 && !trust_anchor_seen &&
                    option[2] != 1)
                    return -1;
                if (message_type == 149) {
                    uint16_t all_components = read_be16(icmp + 6);
                    uint16_t component = read_be16(icmp + 8);
                    /*
                     * RFC 3971 permits zero or more Trust Anchor options
                     * in the first CPA component (Component = N - 1).
                     * Retain every candidate within the fixed observation
                     * bounds; overflow is reported and fails closed later.
                     */
                    if ((all_components == 0 && component != 0) ||
                        (all_components != 0 &&
                         component != (uint16_t)(all_components - 1U)))
                        return -1;
                    observation->send_trust_anchor_list_present = 1;
                    if (trust_anchor_name_length >
                        NET_IPV6_SEND_TRUST_ANCHOR_NAME_MAX ||
                        observation->send_trust_anchor_count >=
                        NET_IPV6_SEND_TRUST_ANCHOR_MAX) {
                        observation->send_trust_anchor_overflow = 1;
                    } else {
                        uint8_t anchor_index =
                            observation->send_trust_anchor_count++;
                        observation->send_trust_anchor_name_type[anchor_index] =
                            option[2];
                        observation->send_trust_anchor_name_length[anchor_index] =
                            (uint16_t)trust_anchor_name_length;
                        memcpy(observation->send_trust_anchor_name[anchor_index],
                            option + 4, trust_anchor_name_length);
                    }
                }
                trust_anchor_seen = 1;
                observation->send_option_flags |=
                    NET_IPV6_ND_SEND_TRUST_ANCHOR;
            } else if (message_type == 149 && option[0] == 16) {
                size_t certificate_der_length = 0;
                if (read_be16(icmp + 6) == 0 ||
                    read_be16(icmp + 8) >= read_be16(icmp + 6) ||
                    observation->send_cert_der_length != 0 ||
                    observation->send_cert_der_oversize ||
                    !ipv6_send_certificate_option_valid(option,
                        option_length, &certificate_der_length))
                    return -1;
                if (certificate_der_length <=
                    NET_IPV6_SEND_CERT_DER_MAX) {
                    memcpy(observation->send_cert_der, option + 4,
                        certificate_der_length);
                    observation->send_cert_der_length =
                        (uint16_t)certificate_der_length;
                } else {
                    observation->send_cert_der_oversize = 1;
                }
                observation->send_option_flags |=
                    NET_IPV6_ND_SEND_CERTIFICATE;
            }
        } else {
            switch (option[0]) {
            case 11: {
                size_t parameters_length;
                if (proxy_option_present)
                    break;
                if ((observation->send_option_flags &
                     NET_IPV6_ND_SEND_CGA) != 0 ||
                    !ipv6_send_cga_option_valid(option, option_length))
                    return -1;
                parameters_length = option_length - 4U - option[2];
                {
                    static const unsigned char unspecified[16] = { 0 };
                    const unsigned char *claimed_address = ip6 + 8;
                    if (message_type == 135 &&
                        memcmp(ip6 + 8, unspecified,
                            sizeof(unspecified)) == 0)
                        claimed_address = icmp + 8;
                    else if ((message_type == 133 || message_type == 134 ||
                              message_type == 135 || message_type == 136 ||
                              message_type == 137) &&
                             memcmp(ip6 + 8, unspecified,
                                 sizeof(unspecified)) == 0)
                        return -1;
                    if (!ipv6_send_cga_matches_address(option + 4,
                            parameters_length, claimed_address))
                        return -1;
                }
                if (!ipv6_send_der_sequence_length(option + 29,
                        parameters_length - 25U,
                        &cga_public_key_length))
                    return -1;
                cga_public_key = option + 29;
                observation->send_option_flags |= NET_IPV6_ND_SEND_CGA;
                break;
            }
            case 12: {
                static const unsigned char send_tag[16] = {
                    0x08, 0x6f, 0xca, 0x5e, 0x10, 0xb2, 0x00, 0xc9,
                    0x9c, 0x8c, 0xe0, 0x01, 0x64, 0x27, 0x7c, 0x08
                };
                /* RFC 6496: ignore RSA Signature when PS is present. */
                if (proxy_option_present)
                    break;
                /* Header + 128-bit Key Hash + non-empty signature. */
                if (option_length < 24)
                    return -1;
                if ((observation->send_option_flags &
                     NET_IPV6_ND_SEND_CGA) != 0) {
                    if (!ipv6_send_key_hash_matches(cga_public_key,
                            cga_public_key_length, option))
                        return -1;
                    if (ipv6_send_signature_valid(cga_public_key,
                            cga_public_key_length, option, option_length,
                            ip6, icmp, send_tag)) {
                        observation->send_option_flags |=
                            NET_IPV6_ND_SEND_SIGNATURE_VERIFIED;
                        observation->send_signature_key_source = 1U;
                        ipv6_send_key_cache_store(cga_public_key,
                            cga_public_key_length, option + 4);
                    } else {
                        observation->send_option_flags |=
                            NET_IPV6_ND_SEND_SIGNATURE_INVALID;
                    }
                } else {
                    size_t cached_key_length = 0;
                    const unsigned char *cached_key =
                        ipv6_send_key_cache_lookup(option + 4,
                            &cached_key_length);
                    if (cached_key) {
                        if (ipv6_send_signature_valid(cached_key,
                                cached_key_length, option, option_length,
                                ip6, icmp, send_tag)) {
                            observation->send_option_flags |=
                                NET_IPV6_ND_SEND_SIGNATURE_VERIFIED;
                            observation->send_signature_key_source = 2U;
                        } else {
                            observation->send_option_flags |=
                                NET_IPV6_ND_SEND_SIGNATURE_INVALID;
                        }
                    }
                }
                memcpy(observation->send_key_hash, option + 4, 16);
                observation->send_option_flags |=
                    NET_IPV6_ND_SEND_RSA_SIGNATURE;
                break;
            }
            case 13:
                /* RFC 3971 Timestamp is exactly two 8-byte units. */
                if (option_length != 16U ||
                    (observation->send_option_flags &
                     NET_IPV6_ND_SEND_TIMESTAMP) != 0)
                    return -1;
                {
                    size_t i;
                    uint64_t seconds = 0;
                    /* The first 48 bits of the Timestamp value are seconds;
                     * the final 16 bits are 1/65536-second fractions.
                     * The preceding 48 Reserved bits are ignored (RFC 3971). */
                    for (i = 0; i < 6; i++)
                        seconds = (seconds << 8) | option[8U + i];
                    observation->send_timestamp_seconds = seconds;
                    observation->send_timestamp_fraction =
                        read_be16(option + 14);
                }
                observation->send_option_flags |= NET_IPV6_ND_SEND_TIMESTAMP;
                break;
            case 14:
                /* Nonce carries at least six random bytes after its 2-byte TLV. */
                if (option_length < 8U ||
                    (observation->send_option_flags &
                     NET_IPV6_ND_SEND_NONCE) != 0)
                    return -1;
                {
                    unsigned int digest_length = 0;
                    if (EVP_Digest(option + 2, option_length - 2U,
                            observation->send_nonce_digest, &digest_length,
                            EVP_sha256(), NULL) != 1 ||
                        digest_length != sizeof(observation->send_nonce_digest))
                        return -1;
                }
                observation->send_nonce_length =
                    (uint16_t)(option_length - 2U);
                observation->send_option_flags |= NET_IPV6_ND_SEND_NONCE;
                break;
            case 32: {
                static const unsigned char proxy_tag[16] = {
                    0x09, 0xf5, 0x2b, 0xe5, 0x3b, 0x62, 0x4c, 0x76,
                    0xcb, 0x96, 0x4e, 0x7f, 0xcd, 0xc9, 0x28, 0x04
                };
                size_t proxy_key_length = 0;
                const unsigned char *proxy_key;

                /*
                 * RFC 6496: CGA and RSA Signature options are ignored for
                 * PS processing; the first PS terminates option processing.
                 */
                if (option_length < 24U)
                    return -1;
                observation->send_option_flags &=
                    (uint8_t)~(NET_IPV6_ND_SEND_CGA |
                        NET_IPV6_ND_SEND_RSA_SIGNATURE |
                        NET_IPV6_ND_SEND_SIGNATURE_VERIFIED |
                        NET_IPV6_ND_SEND_SIGNATURE_INVALID);
                observation->send_signature_key_source = 0;
                memcpy(observation->send_key_hash, option + 4, 16);
                observation->send_proxy_flags |=
                    NET_IPV6_ND_SEND_PROXY_SIGNATURE;
                proxy_key = ipv6_send_key_cache_lookup(option + 4,
                    &proxy_key_length);
                if (proxy_key && ipv6_send_proxy_signature_valid(proxy_key,
                        proxy_key_length, option, option_length, fixed_length,
                        ip6, icmp, proxy_tag))
                    observation->send_proxy_flags |=
                        NET_IPV6_ND_SEND_PROXY_VERIFIED;
                break;
            }
            default:
                break;
            }
            if (((message_type == 133 || message_type == 134 ||
                  message_type == 135) && option[0] == 1) ||
                ((message_type == 136 || message_type == 137) &&
                 option[0] == 2)) {
                if (option_length != 8 || observation->has_link_layer_address)
                    return -1;
                memcpy(observation->link_layer_address, option + 2, 6);
                observation->has_link_layer_address = 1;
            }
            /*
             * A preceding RSA Signature option is ignored when a later
             * Proxy Signature option is present. Do not let it terminate
             * the scan before the PS option is reached.
             */
            if ((option[0] == 12 && !proxy_option_present) ||
                option[0] == 32)
                break;
        }
        option_offset += option_length;
    }

    /*
     * RFC 3971 section 5.3.4: an RSA-signed ND message without a Timestamp
     * is discarded. Signed Router/Neighbor Solicitations also require a
     * Nonce so that a later advertisement can be matched to the request.
     * This parser validates mandatory option presence; the core maintains
     * the bounded Nonce correlation and Timestamp replay state.
     */
    if (((observation->send_option_flags &
          NET_IPV6_ND_SEND_RSA_SIGNATURE) != 0 ||
         (observation->send_proxy_flags &
          NET_IPV6_ND_SEND_PROXY_SIGNATURE) != 0) &&
        (observation->send_option_flags &
         NET_IPV6_ND_SEND_TIMESTAMP) == 0)
        return -1;
    if ((message_type == 133 || message_type == 135) &&
        ((observation->send_option_flags &
          NET_IPV6_ND_SEND_RSA_SIGNATURE) != 0 ||
         (observation->send_proxy_flags &
          NET_IPV6_ND_SEND_PROXY_SIGNATURE) != 0) &&
        (observation->send_option_flags &
         NET_IPV6_ND_SEND_NONCE) == 0)
        return -1;

    return 1;
}
