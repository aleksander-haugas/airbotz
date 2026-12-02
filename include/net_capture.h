#ifndef AIRBOTZ_NET_CAPTURE_H
#define AIRBOTZ_NET_CAPTURE_H

#include <stddef.h>
#include <stdint.h>

#define NET_CAPTURE_INTERFACE_MAX 16
#define NET_CAPTURE_PACKET_MAX 1048576
#define NET_CAPTURE_READ_MAX 1048576

struct net_capture_stats {
    uint64_t packets;
    uint64_t bytes;
    uint64_t read_errors;
    uint64_t malformed_records;
    uint64_t truncated_packets;
    uint64_t kernel_received;
    uint64_t kernel_dropped;
    uint64_t kernel_stats_errors;
    int kernel_stats_valid;
    uint64_t unsupported_linktypes;
};

struct net_capture_packet {
    const unsigned char *data;
    size_t captured_length;
    size_t wire_length;
    unsigned int link_type;
};

typedef void (*net_capture_packet_fn)(const char *interface_name,
    const struct net_capture_packet *packet, void *context);

/* Native FreeBSD BPF capture. No promiscuous mode is enabled. */
int net_capture_open(const char *interface_name, size_t buffer_bytes,
    size_t *read_buffer_size);
int net_capture_process(int descriptor, const char *interface_name,
    size_t read_buffer_size, net_capture_packet_fn callback, void *context,
    struct net_capture_stats *stats);
void net_capture_close(int descriptor);

#endif
