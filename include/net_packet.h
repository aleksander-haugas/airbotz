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
    uint16_t fragment_id;
    uint16_t fragment_offset;
    int more_fragments;
    uint16_t fragment_destination_port;
    int has_fragment_ports;
};

struct net_ipv6_udp_observation {
    uint8_t source[16];
    uint8_t destination[16];
    uint16_t source_port;
    uint16_t destination_port;
    uint8_t ethernet_source[6];
};

struct net_ipv6_tcp_observation {
    uint8_t source[16];
    uint8_t destination[16];
    uint16_t source_port;
    uint16_t destination_port;
    uint32_t sequence;
    uint32_t acknowledgment;
    uint8_t flags;
    uint8_t ethernet_source[6];
};

struct net_ipv6_icmp_error_observation {
    uint8_t reporter[16];
    uint8_t quoted_source[16];
    uint8_t quoted_destination[16];
    uint16_t quoted_source_port;
    uint16_t quoted_destination_port;
    uint8_t type;
    uint8_t code;
    uint8_t quoted_protocol;
};

#define NET_IPV6_SEND_CERT_DER_MAX 8192U
#define NET_IPV6_SEND_TRUST_ANCHOR_MAX 8U
#define NET_IPV6_SEND_TRUST_ANCHOR_NAME_MAX 512U
#define NET_IPV6_ND_RA_PREFIX_MAX 32U

struct net_ipv6_nd_prefix {
    uint8_t length;
    uint8_t address[16];
};

struct net_ipv6_nd_observation {
    uint8_t source[16];
    uint8_t destination[16];
    uint8_t target[16];
    uint8_t redirect_target[16];
    uint8_t redirect_destination[16];
    uint8_t ethernet_source[6];
    uint8_t link_layer_address[6];
    uint8_t icmpv6_type;
    uint8_t router_flags;
    uint16_t router_lifetime;
    uint8_t ra_prefix_count;
    uint8_t ra_prefix_overflow;
    struct net_ipv6_nd_prefix ra_prefixes[NET_IPV6_ND_RA_PREFIX_MAX];
    int has_link_layer_address;
    /* SEND metadata is advisory until signature and trust checks complete. */
    uint8_t send_option_flags;
    uint64_t send_timestamp_seconds;
    uint16_t send_timestamp_fraction;
    uint8_t send_key_hash[16];
    /* 0=unknown, 1=inline CGA key, 2=previously verified cached key. */
    uint8_t send_signature_key_source;
    uint8_t send_proxy_flags;
    uint8_t send_nonce_digest[32];
    uint16_t send_nonce_length;
    uint16_t send_cert_identifier;
    uint16_t send_cert_all_components;
    uint16_t send_cert_component;
    uint8_t send_trust_anchor_list_present;
    uint8_t send_trust_anchor_count;
    uint8_t send_trust_anchor_overflow;
    uint8_t send_trust_anchor_name_type[NET_IPV6_SEND_TRUST_ANCHOR_MAX];
    uint16_t send_trust_anchor_name_length[NET_IPV6_SEND_TRUST_ANCHOR_MAX];
    unsigned char send_trust_anchor_name[NET_IPV6_SEND_TRUST_ANCHOR_MAX]
        [NET_IPV6_SEND_TRUST_ANCHOR_NAME_MAX];
    uint16_t send_cert_der_length;
    uint8_t send_cert_der_oversize;
    unsigned char send_cert_der[NET_IPV6_SEND_CERT_DER_MAX];
};

#define NET_IPV6_ND_SEND_CGA             0x01U
#define NET_IPV6_ND_SEND_RSA_SIGNATURE   0x02U
#define NET_IPV6_ND_SEND_TIMESTAMP       0x04U
#define NET_IPV6_ND_SEND_NONCE           0x08U
#define NET_IPV6_ND_SEND_TRUST_ANCHOR    0x10U
#define NET_IPV6_ND_SEND_CERTIFICATE     0x20U
#define NET_IPV6_ND_SEND_SIGNATURE_VERIFIED 0x40U
#define NET_IPV6_ND_SEND_SIGNATURE_INVALID  0x80U
#define NET_IPV6_ND_SEND_PROXY_SIGNATURE   0x01U
#define NET_IPV6_ND_SEND_PROXY_VERIFIED    0x02U

struct net_arp_observation {
    uint16_t operation;
    uint8_t sender_mac[6];
    uint8_t sender_ipv4[4];
    uint8_t target_mac[6];
    uint8_t target_ipv4[4];
    int gratuitous;
    int probe;
};

struct net_ipv6_reassembly_stats {
    uint64_t fragments_received;
    uint64_t fragments_queued;
    uint64_t fragments_rejected;
    uint64_t datagrams_completed;
    uint64_t datagrams_expired;
    uint64_t datagrams_evicted;
    size_t active_datagrams;
};

/* Snapshot cumulative IPv6 fragment reassembly counters. */
void net_packet_ipv6_reassembly_get_stats(
    struct net_ipv6_reassembly_stats *stats);

/* Reassemble IPv6 fragments for passive analysis.
 * 0=unfragmented, 1=complete output, 2=queued/incomplete, -1=invalid or overlap. */
int net_packet_reassemble_ipv6(const char *interface_name,
    const struct net_capture_packet *packet, unsigned char *output,
    size_t output_capacity, struct net_capture_packet *output_packet);

/* Returns 1 for valid IPv4; ports are absent for fragments/truncated L4 headers. */
int net_packet_parse_ipv4(const struct net_capture_packet *packet,
    struct net_ipv4_observation *observation);

/* Returns 1 for IPv6 TCP, 0 for other/unsupported traffic, -1 malformed.
 * Uses the same bounded extension-header parser as IPv6 UDP. */
int net_packet_parse_ipv6_tcp(const struct net_capture_packet *packet,
    struct net_ipv6_tcp_observation *observation);

/* Returns 1 for IPv6 UDP, 0 for other/unsupported traffic, -1 malformed.
 * Walks up to 8 Hop-by-Hop, Routing, Destination Options, AH and atomic
 * Fragment headers. Fragmented datagrams are excluded (no reassembly). */
int net_packet_parse_ipv6_udp(const struct net_capture_packet *packet,
    struct net_ipv6_udp_observation *observation);

/* Returns 1 for ICMPv6 error (including outer extension headers) quoting a
 * direct IPv6/TCP or IPv6/UDP tuple. Quoted extension-header chains are traversed. */
int net_packet_parse_ipv6_icmp_error(const struct net_capture_packet *packet,
    struct net_ipv6_icmp_error_observation *observation);

/* Cache an RSA key from a certificate after its complete local trust path validates. */
void net_packet_ipv6_send_trusted_key_store(const unsigned char *public_key,
    size_t public_key_length, const unsigned char key_hash[16]);

/* Returns 1 for valid ICMPv6 ND (133-137) or SEND certification-path
 * discovery (CPS/CPA, 148/149), 0 for other traffic, and -1 for malformed
 * messages. Traverses up to 8 Hop-by-Hop, Routing, Destination Options and AH
 * headers. Fragment headers are left to the bounded IPv6 reassembler. */
int net_packet_parse_ipv6_nd(const struct net_capture_packet *packet,
    struct net_ipv6_nd_observation *observation);

/* Returns 1 for a valid Ethernet ARP observation, 0 for non-ARP, -1 malformed. */
int net_packet_parse_arp(const struct net_capture_packet *packet,
    struct net_arp_observation *observation);

#endif
