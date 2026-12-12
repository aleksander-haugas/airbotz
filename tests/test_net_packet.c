#include "net_packet.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void
put16(unsigned char *p, unsigned value)
{
    p[0] = (unsigned char)(value >> 8);
    p[1] = (unsigned char)value;
}

static void
put32(unsigned char *p, unsigned value)
{
    p[0] = (unsigned char)(value >> 24);
    p[1] = (unsigned char)(value >> 16);
    p[2] = (unsigned char)(value >> 8);
    p[3] = (unsigned char)value;
}

static void
ethernet(unsigned char *p, unsigned type)
{
    static const unsigned char destination[6] =
        { 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 };
    static const unsigned char source[6] =
        { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };

    memcpy(p, destination, sizeof(destination));
    memcpy(p + 6, source, sizeof(source));
    put16(p + 12, type);
}

static struct net_capture_packet
packet_view(const unsigned char *data, size_t length)
{
    struct net_capture_packet packet;

    packet.data = data;
    packet.captured_length = length;
    packet.wire_length = length;
    packet.link_type = 1U; /* DLT_EN10MB */
    return packet;
}

static void
test_ipv4_tcp_vlan(void)
{
    unsigned char bytes[18 + 20 + 20] = { 0 };
    struct net_capture_packet packet;
    struct net_ipv4_observation observation;

    ethernet(bytes, 0x8100);
    put16(bytes + 14, 7);       /* VLAN tag control information */
    put16(bytes + 16, 0x0800);  /* Inner IPv4 */
    bytes[18] = 0x45;
    put16(bytes + 20, 40);
    put16(bytes + 22, 0x1234);
    bytes[26] = 64;
    bytes[27] = 6;
    bytes[30] = 192; bytes[31] = 0; bytes[32] = 2; bytes[33] = 10;
    bytes[34] = 198; bytes[35] = 51; bytes[36] = 100; bytes[37] = 20;
    put16(bytes + 38, 49152);
    put16(bytes + 40, 22);
    put32(bytes + 42, 0x01020304);
    put32(bytes + 46, 0x05060708);
    bytes[50] = 0x50;
    bytes[51] = 0x02; /* SYN */

    packet = packet_view(bytes, sizeof(bytes));
    assert(net_packet_parse_ipv4(&packet, &observation) == 1);
    assert(observation.protocol == 6);
    assert(observation.ttl == 64);
    assert(observation.has_ports && observation.has_tcp_sequence);
    assert(observation.source_port == 49152);
    assert(observation.destination_port == 22);
    assert(observation.tcp_sequence == 0x01020304U);
    assert(observation.tcp_acknowledgment == 0x05060708U);
    assert(observation.tcp_flags == 0x02);
    assert(observation.source[0] == 192 && observation.source[3] == 10);
    assert(observation.destination[0] == 198 &&
        observation.destination[3] == 20);
}

static void
test_stacked_vlan_and_truncated_tag(void)
{
    unsigned char bytes[22 + 20 + 20] = { 0 };
    struct net_capture_packet packet;
    struct net_ipv4_observation observation;

    /* Provider VLAN followed by customer VLAN (QinQ). */
    ethernet(bytes, 0x88a8);
    put16(bytes + 14, 100);
    put16(bytes + 16, 0x8100);
    put16(bytes + 18, 200);
    put16(bytes + 20, 0x0800);
    bytes[22] = 0x45;
    put16(bytes + 24, 40);
    bytes[30] = 64;
    bytes[31] = 6;
    bytes[34] = 192; bytes[37] = 1;
    bytes[38] = 198; bytes[41] = 2;
    put16(bytes + 42, 49152);
    put16(bytes + 44, 443);
    bytes[54] = 0x50;

    packet = packet_view(bytes, sizeof(bytes));
    assert(net_packet_parse_ipv4(&packet, &observation) == 1);
    assert(observation.has_ports);
    assert(observation.source_port == 49152);
    assert(observation.destination_port == 443);

    /* A VLAN EtherType without its complete four-byte tag is malformed. */
    ethernet(bytes, 0x8100);
    packet = packet_view(bytes, 16);
    assert(net_packet_parse_ipv4(&packet, &observation) == -1);
}

static void
test_ipv4_first_fragment(void)
{
    unsigned char bytes[14 + 24] = { 0 };
    struct net_capture_packet packet;
    struct net_ipv4_observation observation;

    ethernet(bytes, 0x0800);
    bytes[14] = 0x45;
    put16(bytes + 16, 24);
    put16(bytes + 18, 0x3344);
    put16(bytes + 20, 0x2000); /* More fragments, offset zero */
    bytes[22] = 64;
    bytes[23] = 17;
    bytes[26] = 192; bytes[29] = 1;
    bytes[30] = 198; bytes[33] = 2;
    put16(bytes + 34, 53000);
    put16(bytes + 36, 53);

    packet = packet_view(bytes, sizeof(bytes));
    assert(net_packet_parse_ipv4(&packet, &observation) == 1);
    assert(observation.fragmented && observation.more_fragments);
    assert(observation.has_fragment_ports);
    assert(observation.fragment_destination_port == 53);
    assert(!observation.has_ports);
}

static void
test_ipv4_udp_declared_length(void)
{
    unsigned char bytes[14 + 20 + 8] = { 0 };
    struct net_capture_packet packet;
    struct net_ipv4_observation observation;

    ethernet(bytes, 0x0800);
    bytes[14] = 0x45;
    put16(bytes + 16, 28);
    bytes[22] = 64;
    bytes[23] = 17;
    put16(bytes + 34, 53000);
    put16(bytes + 36, 53);
    put16(bytes + 38, 16); /* Claims more data than this unfragmented IP packet. */

    packet = packet_view(bytes, sizeof(bytes));
    assert(net_packet_parse_ipv4(&packet, &observation) == -1);

    /* Capture truncation does not invalidate a complete UDP header. */
    put16(bytes + 16, 60); /* IPv4 declares 40 payload bytes; UDP uses 32. */
    put16(bytes + 38, 32);
    packet = packet_view(bytes, 14 + 20 + 8);
    packet.wire_length = 14 + 60;
    assert(net_packet_parse_ipv4(&packet, &observation) == 1);
    assert(observation.has_ports);

    /* A first fragment may legitimately advertise the full UDP datagram size. */
    put16(bytes + 16, 28);
    packet = packet_view(bytes, sizeof(bytes));
    put16(bytes + 20, 0x2000);
    assert(net_packet_parse_ipv4(&packet, &observation) == 1);
    assert(observation.fragmented && observation.more_fragments);
    assert(observation.has_ports);
    assert(observation.source_port == 53000);
    assert(observation.destination_port == 53);

    /*
     * The first fragment cannot contain more UDP payload than the UDP
     * datagram's declared length, even when the fragment is otherwise valid.
     */
    {
        unsigned char fragmented[14 + 20 + 40] = { 0 };
        ethernet(fragmented, 0x0800);
        fragmented[14] = 0x45;
        put16(fragmented + 16, 60);
        put16(fragmented + 20, 0x2000);
        fragmented[22] = 64;
        fragmented[23] = 17;
        put16(fragmented + 34, 53000);
        put16(fragmented + 36, 53);
        put16(fragmented + 38, 32);
        packet = packet_view(fragmented, sizeof(fragmented));
        assert(net_packet_parse_ipv4(&packet, &observation) == -1);
    }
}

static void
test_ipv4_malformed_and_non_ip(void)
{
    unsigned char bytes[64] = { 0 };
    struct net_capture_packet packet;
    struct net_ipv4_observation observation;

    ethernet(bytes, 0x0800);
    bytes[14] = 0x44; /* Invalid IPv4 IHL */
    put16(bytes + 16, 20);
    packet = packet_view(bytes, 34);
    assert(net_packet_parse_ipv4(&packet, &observation) == -1);

    ethernet(bytes, 0x86dd);
    packet = packet_view(bytes, 14);
    assert(net_packet_parse_ipv4(&packet, &observation) == 0);
}

static void
test_ipv6_tcp_with_hop_by_hop(void)
{
    unsigned char bytes[14 + 40 + 8 + 20] = { 0 };
    struct net_capture_packet packet;
    struct net_ipv6_tcp_observation observation;

    ethernet(bytes, 0x86dd);
    bytes[6] = 0x02; /* unicast source MAC for finding attribution */
    bytes[14] = 0x60;
    put16(bytes + 18, 28);
    bytes[20] = 0; /* Hop-by-Hop extension */
    bytes[21] = 64;
    bytes[22] = 0x20; bytes[23] = 0x01; bytes[37] = 1;
    bytes[38] = 0x20; bytes[39] = 0x01; bytes[53] = 2;
    bytes[54] = 6; /* Extension's next header: TCP */
    bytes[55] = 0; /* Eight-byte extension */
    put16(bytes + 62, 443);
    put16(bytes + 64, 50000);
    put32(bytes + 66, 0x11223344);
    put32(bytes + 70, 0x55667788);
    bytes[74] = 0x50;
    bytes[75] = 0x12; /* SYN+ACK */

    packet = packet_view(bytes, sizeof(bytes));
    assert(net_packet_parse_ipv6_tcp(&packet, &observation) == 1);
    assert(observation.source_port == 443);
    assert(observation.destination_port == 50000);
    assert(observation.sequence == 0x11223344U);
    assert(observation.acknowledgment == 0x55667788U);
    assert(observation.flags == 0x12);
    assert(observation.source[15] == 1);
    assert(observation.destination[15] == 2);
    assert(observation.ethernet_source[0] == 0x02);
}

static void
test_ipv6_udp_and_bad_checksum(void)
{
    unsigned char bytes[14 + 40 + 8] = { 0 };
    struct net_capture_packet packet;
    struct net_ipv6_udp_observation observation;

    ethernet(bytes, 0x86dd);
    bytes[6] = 0x02; /* unicast source MAC for finding attribution */
    bytes[14] = 0x60;
    put16(bytes + 18, 8);
    bytes[20] = 17;
    bytes[21] = 64;
    bytes[22] = 0x20; bytes[23] = 0x01; bytes[37] = 1;
    bytes[38] = 0x20; bytes[39] = 0x01; bytes[53] = 2;
    put16(bytes + 54, 5353);
    put16(bytes + 56, 5353);
    put16(bytes + 58, 8);
    put16(bytes + 60, 0x1234); /* IPv6 UDP checksum must be nonzero */

    packet = packet_view(bytes, sizeof(bytes));
    assert(net_packet_parse_ipv6_udp(&packet, &observation) == 1);
    assert(observation.source_port == 5353);
    assert(observation.destination_port == 5353);
    assert(observation.source[15] == 1);
    assert(observation.destination[15] == 2);
    assert(observation.ethernet_source[0] == 0x02);

    put16(bytes + 60, 0);
    assert(net_packet_parse_ipv6_udp(&packet, &observation) == -1);
}

static void
test_ipv6_udp_tcp_snaplen_truncation(void)
{
    unsigned char udp_bytes[14 + 40 + 32] = { 0 };
    unsigned char tcp_bytes[14 + 40 + 40] = { 0 };
    struct net_capture_packet packet;
    struct net_ipv6_udp_observation udp_observation;
    struct net_ipv6_tcp_observation tcp_observation;

    ethernet(udp_bytes, 0x86dd);
    udp_bytes[14] = 0x60;
    put16(udp_bytes + 18, 32); /* Original IPv6 payload exceeds captured bytes. */
    udp_bytes[20] = 17;
    udp_bytes[21] = 64;
    put16(udp_bytes + 54, 53000);
    put16(udp_bytes + 56, 53);
    put16(udp_bytes + 58, 32);
    put16(udp_bytes + 60, 0x1234);
    packet = packet_view(udp_bytes, 14 + 40 + 8);
    packet.wire_length = 14 + 40 + 32;
    assert(net_packet_parse_ipv6_udp(&packet, &udp_observation) == 1);
    assert(udp_observation.source_port == 53000);
    assert(udp_observation.destination_port == 53);

    /* A capture ending inside the UDP header is still unusable. */
    packet.captured_length = 14 + 40 + 6;
    assert(net_packet_parse_ipv6_udp(&packet, &udp_observation) == -1);

    ethernet(tcp_bytes, 0x86dd);
    tcp_bytes[14] = 0x60;
    put16(tcp_bytes + 18, 40);
    tcp_bytes[20] = 6;
    tcp_bytes[21] = 64;
    put16(tcp_bytes + 54, 49152);
    put16(tcp_bytes + 56, 443);
    put32(tcp_bytes + 58, 0x11223344);
    tcp_bytes[66] = 0x50;
    tcp_bytes[67] = 0x02;
    packet = packet_view(tcp_bytes, 14 + 40 + 20);
    packet.wire_length = 14 + 40 + 40;
    assert(net_packet_parse_ipv6_tcp(&packet, &tcp_observation) == 1);
    assert(tcp_observation.source_port == 49152);
    assert(tcp_observation.destination_port == 443);
    assert(tcp_observation.sequence == 0x11223344U);

    /* A truncated TCP base header cannot produce an observation. */
    packet.captured_length = 14 + 40 + 19;
    assert(net_packet_parse_ipv6_tcp(&packet, &tcp_observation) == -1);
}


static void
test_ipv6_fragment_reserved_bits(void)
{
    unsigned char bytes[14 + 40 + 8 + 8] = { 0 };
    struct net_capture_packet packet;
    struct net_ipv6_udp_observation observation;

    ethernet(bytes, 0x86dd);
    bytes[14] = 0x60;
    put16(bytes + 18, 16);
    bytes[20] = 44; /* Atomic Fragment header, followed by UDP. */
    bytes[21] = 64;
    bytes[54] = 17;
    put16(bytes + 62, 53000);
    put16(bytes + 64, 53);
    put16(bytes + 66, 8);
    put16(bytes + 68, 0x1234);

    packet = packet_view(bytes, sizeof(bytes));
    assert(net_packet_parse_ipv6_udp(&packet, &observation) == 1);

    bytes[55] = 1; /* Reserved octet must be zero. */
    assert(net_packet_parse_ipv6_udp(&packet, &observation) == -1);
    bytes[55] = 0;

    put16(bytes + 56, 0x0002); /* Reserved bits in offset/flags field. */
    assert(net_packet_parse_ipv6_udp(&packet, &observation) == -1);
}


static void
test_ipv6_extension_chain_limit(void)
{
    unsigned char bytes[14 + 40 + 9 * 8 + 20] = { 0 };
    struct net_capture_packet packet;
    struct net_ipv6_tcp_observation observation;
    size_t i;

    ethernet(bytes, 0x86dd);
    bytes[14] = 0x60;
    put16(bytes + 18, 9 * 8 + 20);
    bytes[20] = 0; /* First Hop-by-Hop header */
    bytes[21] = 64;
    for (i = 0; i < 9; i++) {
        size_t offset = 14 + 40 + i * 8;
        bytes[offset] = i == 8 ? 6 : 60;
        bytes[offset + 1] = 0;
    }
    packet = packet_view(bytes, sizeof(bytes));
    assert(net_packet_parse_ipv6_tcp(&packet, &observation) == -1);
}


static void
test_ipv4_icmp_unreachable_quote(void)
{
    unsigned char bytes[14 + 56] = { 0 };
    struct net_capture_packet packet;
    struct net_ipv4_observation observation;
    unsigned char *outer, *icmp, *quoted;

    ethernet(bytes, 0x0800);
    outer = bytes + 14;
    outer[0] = 0x45;
    put16(outer + 2, 56);
    outer[8] = 64;
    outer[9] = 1; /* ICMP */
    outer[12] = 192; outer[15] = 1;
    outer[16] = 192; outer[19] = 2;

    icmp = outer + 20;
    icmp[0] = 3; /* Destination unreachable */
    icmp[1] = 3; /* Port unreachable */
    quoted = icmp + 8;
    quoted[0] = 0x45;
    put16(quoted + 2, 28);
    quoted[8] = 32;
    quoted[9] = 17; /* Quoted UDP */
    quoted[12] = 198; quoted[15] = 10;
    quoted[16] = 203; quoted[19] = 20;
    put16(quoted + 20, 53000);
    put16(quoted + 22, 33434);
    put16(quoted + 24, 8);

    packet = packet_view(bytes, sizeof(bytes));
    assert(net_packet_parse_ipv4(&packet, &observation) == 1);
    assert(observation.has_icmp);
    assert(observation.icmp_type == 3 && observation.icmp_code == 3);
    assert(observation.has_icmp_quoted_ports);
    assert(observation.icmp_quoted_protocol == 17);
    assert(observation.icmp_quoted_source_port == 53000);
    assert(observation.icmp_quoted_destination_port == 33434);
    assert(observation.icmp_quoted_source[3] == 10);
    assert(observation.icmp_quoted_destination[3] == 20);
}

static void
test_arp_request_and_probe(void)
{
    unsigned char bytes[14 + 28] = { 0 };
    struct net_capture_packet packet;
    struct net_arp_observation observation;
    unsigned char *arp;

    ethernet(bytes, 0x0806);
    arp = bytes + 14;
    put16(arp, 1);       /* Ethernet */
    put16(arp + 2, 0x0800);
    arp[4] = 6;
    arp[5] = 4;
    put16(arp + 6, 1);   /* Request */
    arp[8] = 0x02; arp[13] = 1;
    arp[14] = 192; arp[17] = 10;
    arp[24] = 192; arp[27] = 1;

    packet = packet_view(bytes, sizeof(bytes));
    assert(net_packet_parse_arp(&packet, &observation) == 1);
    assert(observation.operation == 1);
    assert(observation.sender_mac[0] == 0x02);
    assert(observation.sender_ipv4[3] == 10);
    assert(observation.target_ipv4[3] == 1);
    assert(!observation.gratuitous && !observation.probe);

    memset(arp + 14, 0, 4); /* RFC 5227-style probe sender address */
    assert(net_packet_parse_arp(&packet, &observation) == 1);
    assert(observation.probe);
}

static void
test_arp_malformed_and_non_arp(void)
{
    unsigned char bytes[14 + 28] = { 0 };
    struct net_capture_packet packet;
    struct net_arp_observation observation;

    ethernet(bytes, 0x0806);
    packet = packet_view(bytes, 14 + 10);
    assert(net_packet_parse_arp(&packet, &observation) == -1);

    ethernet(bytes, 0x0800);
    packet = packet_view(bytes, 14);
    assert(net_packet_parse_arp(&packet, &observation) == 0);
}


static void
build_ipv6_fragment(unsigned char *bytes, unsigned identification,
    unsigned offset, int more, unsigned char fill)
{
    unsigned char *ip6, *fragment;
    size_t i;

    memset(bytes, 0, 14 + 40 + 8 + 8);
    ethernet(bytes, 0x86dd);
    ip6 = bytes + 14;
    ip6[0] = 0x60;
    put16(ip6 + 4, 16);
    ip6[6] = 44; /* Fragment header */
    ip6[7] = 64;
    ip6[8] = 0x20; ip6[23] = 1;
    ip6[24] = 0x20; ip6[39] = 2;
    fragment = ip6 + 40;
    fragment[0] = 17; /* Reassembled payload is UDP */
    put16(fragment + 2, (offset & 0xfff8U) | (more ? 1U : 0U));
    put32(fragment + 4, identification);
    for (i = 0; i < 8; i++)
        fragment[8 + i] = (unsigned char)(fill + i);
}

static size_t
build_ipv6_fragment_with_extensions(unsigned char *bytes,
    unsigned identification, size_t extension_count)
{
    unsigned char *ip6, *fragment;
    size_t i, length = 14 + 40 + extension_count * 8 + 8 + 8;

    memset(bytes, 0, 14 + 40 + 8 * 8 + 8 + 8);
    ethernet(bytes, 0x86dd);
    ip6 = bytes + 14;
    ip6[0] = 0x60;
    put16(ip6 + 4, (unsigned)(extension_count * 8 + 16));
    ip6[6] = extension_count ? 60 : 44;
    ip6[7] = 64;
    ip6[8] = 0x20; ip6[23] = 1;
    ip6[24] = 0x20; ip6[39] = 2;

    for (i = 0; i < extension_count; i++) {
        unsigned char *extension = ip6 + 40 + i * 8;
        extension[0] = i + 1 == extension_count ? 44 : 60;
        extension[1] = 0;
    }
    fragment = ip6 + 40 + extension_count * 8;
    fragment[0] = 17;
    put32(fragment + 4, identification);
    memset(fragment + 8, 0x5a, 8);
    return length;
}

static size_t
build_ipv6_fragment_payload(unsigned char *bytes, unsigned identification,
    unsigned offset, int more, unsigned char fill, size_t data_length)
{
    unsigned char *ip6, *fragment;
    size_t i, length = 14 + 40 + 8 + data_length;

    memset(bytes, 0, length);
    ethernet(bytes, 0x86dd);
    ip6 = bytes + 14;
    ip6[0] = 0x60;
    put16(ip6 + 4, (unsigned)(8 + data_length));
    ip6[6] = 44;
    ip6[7] = 64;
    ip6[8] = 0x20; ip6[23] = 1;
    ip6[24] = 0x20; ip6[39] = 2;
    fragment = ip6 + 40;
    fragment[0] = 17;
    put16(fragment + 2, (offset & 0xfff8U) | (more ? 1U : 0U));
    put32(fragment + 4, identification);
    for (i = 0; i < data_length; i++)
        fragment[8 + i] = (unsigned char)(fill + i);
    return length;
}

static void
test_ipv6_fragment_partial_final_byte(void)
{
    unsigned char first[14 + 40 + 8 + 8];
    unsigned char last[14 + 40 + 8 + 8];
    unsigned char output[128];
    struct net_capture_packet packet, output_packet;
    size_t length, i;

    length = build_ipv6_fragment_payload(last, 0x10203060U, 8, 0,
        0x30, 3);
    packet = packet_view(last, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 2);

    length = build_ipv6_fragment_payload(first, 0x10203060U, 0, 1,
        0x20, 8);
    packet = packet_view(first, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 1);
    assert(output_packet.captured_length == 14 + 40 + 11);
    assert(output[14 + 4] == 0 && output[14 + 5] == 11);
    for (i = 0; i < 8; i++)
        assert(output[14 + 40 + i] == (unsigned char)(0x20 + i));
    for (i = 0; i < 3; i++)
        assert(output[14 + 40 + 8 + i] == (unsigned char)(0x30 + i));
}


static void
test_ipv6_fragment_bitmap_gap_and_unaligned_end(void)
{
    unsigned char first[14 + 40 + 8 + 8];
    unsigned char middle[14 + 40 + 8 + 8];
    unsigned char last[14 + 40 + 8 + 8];
    unsigned char beyond[14 + 40 + 8 + 8];
    unsigned char output[128];
    struct net_capture_packet packet, output_packet;
    size_t length, i;

    /*
     * A fragment already queued beyond a later, unaligned final end must
     * invalidate the datagram. This exercises the bitmap range's partial
     * starting-byte mask.
     */
    length = build_ipv6_fragment_payload(beyond, 0x10203061U, 16, 1,
        0x40, 8);
    packet = packet_view(beyond, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 2);

    length = build_ipv6_fragment_payload(last, 0x10203061U, 8, 0,
        0x30, 3);
    packet = packet_view(last, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == -1);

    /*
     * A final fragment plus the first fragment still leaves a gap. The
     * datagram must remain queued until the missing middle range arrives.
     */
    length = build_ipv6_fragment_payload(last, 0x10203062U, 16, 0,
        0x30, 3);
    packet = packet_view(last, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 2);

    length = build_ipv6_fragment_payload(first, 0x10203062U, 0, 1,
        0x10, 8);
    packet = packet_view(first, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 2);

    length = build_ipv6_fragment_payload(middle, 0x10203062U, 8, 1,
        0x20, 8);
    packet = packet_view(middle, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 1);
    assert(output_packet.captured_length == 14 + 40 + 19);
    assert(output[14 + 4] == 0 && output[14 + 5] == 19);
    for (i = 0; i < 8; i++) {
        assert(output[14 + 40 + i] == (unsigned char)(0x10 + i));
        assert(output[14 + 40 + 8 + i] == (unsigned char)(0x20 + i));
    }
    for (i = 0; i < 3; i++)
        assert(output[14 + 40 + 16 + i] == (unsigned char)(0x30 + i));
}


static void
test_ipv6_fragment_context_reuse(void)
{
    unsigned char first[14 + 40 + 8 + 8];
    unsigned char middle[14 + 40 + 8 + 8];
    unsigned char last[14 + 40 + 8 + 8];
    unsigned char output[128];
    struct net_capture_packet packet, output_packet;
    size_t length, i;

    /* Complete one datagram so its context slot becomes reusable. */
    length = build_ipv6_fragment_payload(first, 0x10203070U, 0, 1,
        0x10, 8);
    packet = packet_view(first, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 2);

    length = build_ipv6_fragment_payload(last, 0x10203070U, 8, 0,
        0x18, 8);
    packet = packet_view(last, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 1);

    /*
     * Reuse the freed slot with a datagram that has a gap at bytes 8..15.
     * Stale payload bytes from the completed datagram must not count as
     * received; only the freshly reset bitmap determines completeness.
     */
    length = build_ipv6_fragment_payload(last, 0x10203071U, 16, 0,
        0x30, 3);
    packet = packet_view(last, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 2);

    length = build_ipv6_fragment_payload(first, 0x10203071U, 0, 1,
        0x20, 8);
    packet = packet_view(first, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 2);

    length = build_ipv6_fragment_payload(middle, 0x10203071U, 8, 1,
        0x28, 8);
    packet = packet_view(middle, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 1);
    assert(output_packet.captured_length == 14 + 40 + 19);
    for (i = 0; i < 8; i++) {
        assert(output[14 + 40 + i] == (unsigned char)(0x20 + i));
        assert(output[14 + 40 + 8 + i] == (unsigned char)(0x28 + i));
    }
    for (i = 0; i < 3; i++)
        assert(output[14 + 40 + 16 + i] == (unsigned char)(0x30 + i));
}

static void
test_ipv6_fragment_extension_chain_limit(void)
{
    unsigned char bytes[14 + 40 + 8 * 8 + 8 + 8];
    unsigned char output[256];
    struct net_capture_packet packet, output_packet;
    size_t length;

    /* Seven pre-fragment headers plus Fragment = the supported limit of 8. */
    length = build_ipv6_fragment_with_extensions(bytes, 0x10203050U, 7);
    packet = packet_view(bytes, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 1);

    /* Eight pre-fragment headers plus Fragment would exceed that limit. */
    length = build_ipv6_fragment_with_extensions(bytes, 0x10203051U, 8);
    packet = packet_view(bytes, length);
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == -1);
}

static void
test_ipv6_fragment_reassembly(void)
{
    unsigned char first[14 + 40 + 8 + 8];
    unsigned char last[14 + 40 + 8 + 8];
    unsigned char output[128];
    struct net_capture_packet packet, output_packet;
    size_t i;

    /* Out-of-order arrival must still produce one complete datagram. */
    build_ipv6_fragment(last, 0x10203040U, 8, 0, 0x20);
    packet = packet_view(last, sizeof(last));
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 2);

    build_ipv6_fragment(first, 0x10203040U, 0, 1, 0x10);
    packet = packet_view(first, sizeof(first));
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 1);
    assert(output_packet.captured_length == 14 + 40 + 16);
    assert(output[14 + 6] == 17);
    assert(output[14 + 4] == 0 && output[14 + 5] == 16);
    for (i = 0; i < 8; i++) {
        assert(output[14 + 40 + i] == (unsigned char)(0x10 + i));
        assert(output[14 + 40 + 8 + i] == (unsigned char)(0x20 + i));
    }

    /* A duplicate/overlapping fragment invalidates the datagram. */
    build_ipv6_fragment(first, 0x10203041U, 0, 1, 0x30);
    packet = packet_view(first, sizeof(first));
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == 2);
    build_ipv6_fragment(last, 0x10203041U, 0, 0, 0x40);
    packet = packet_view(last, sizeof(last));
    assert(net_packet_reassemble_ipv6("test0", &packet, output,
        sizeof(output), &output_packet) == -1);
}


int
main(void)
{
    test_ipv4_tcp_vlan();
    test_stacked_vlan_and_truncated_tag();
    test_ipv4_first_fragment();
    test_ipv4_udp_declared_length();
    test_ipv4_malformed_and_non_ip();
    test_ipv4_icmp_unreachable_quote();
    test_arp_request_and_probe();
    test_arp_malformed_and_non_arp();
    test_ipv6_tcp_with_hop_by_hop();
    test_ipv6_udp_and_bad_checksum();
    test_ipv6_udp_tcp_snaplen_truncation();
    test_ipv6_fragment_reserved_bits();
    test_ipv6_extension_chain_limit();
    test_ipv6_fragment_partial_final_byte();
    test_ipv6_fragment_context_reuse();
    test_ipv6_fragment_bitmap_gap_and_unaligned_end();
    test_ipv6_fragment_extension_chain_limit();
    test_ipv6_fragment_reassembly();
    puts("PASS: bounded Ethernet/VLAN, IPv4 ICMP/UDP/TCP, IPv6 TCP/UDP, ARP and malformed packet parsing");
    return 0;
}
