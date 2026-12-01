#include "net_capture.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>

#ifdef __FreeBSD__
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/bpf.h>
#include <fcntl.h>
#include <stdio.h>

int
net_capture_open(const char *interface_name, size_t buffer_bytes)
{
    struct ifreq ifr;
    int fd = -1, i, immediate = 1, dlt, requested;

    if (!interface_name || !*interface_name ||
        strlen(interface_name) >= sizeof(ifr.ifr_name) ||
        buffer_bytes < 4096 || buffer_bytes > NET_CAPTURE_PACKET_MAX)
        return -1;

    requested = (int)buffer_bytes;
    for (i = 0; i < 256; i++) {
        char device[32];
        (void)snprintf(device, sizeof(device), "/dev/bpf%d", i);
        fd = open(device, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0)
            break;
        if (errno != EBUSY && errno != EACCES && errno != EEXIST)
            return -1;
    }
    if (fd < 0)
        return -1;

    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", interface_name);
    if (ioctl(fd, BIOCSBLEN, &requested) < 0 ||
        ioctl(fd, BIOCSETIF, &ifr) < 0 ||
        ioctl(fd, BIOCIMMEDIATE, &immediate) < 0 ||
        ioctl(fd, BIOCGDLT, &dlt) < 0) {
        close(fd);
        return -1;
    }
    /* The first decoder supports Ethernet frames, including 802.1Q tags. */
    if (dlt != DLT_EN10MB) {
        close(fd);
        errno = EPROTONOSUPPORT;
        return -1;
    }
    return fd;
}

int
net_capture_process(int descriptor, const char *interface_name,
    net_capture_packet_fn callback, void *context,
    struct net_capture_stats *stats)
{
    unsigned char buffer[NET_CAPTURE_PACKET_MAX];
    ssize_t received;
    size_t offset = 0;

    if (descriptor < 0 || !interface_name || !callback || !stats)
        return -1;
    received = read(descriptor, buffer, sizeof(buffer));
    if (received < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return 0;
        stats->read_errors++;
        return -1;
    }
    if (received == 0)
        return 0;

    while (offset < (size_t)received) {
        struct bpf_hdr header;
        size_t record_length, aligned_length;
        struct net_capture_packet packet;

        if ((size_t)received - offset < sizeof(header)) {
            stats->malformed_records++;
            break;
        }
        memcpy(&header, buffer + offset, sizeof(header));
        if (header.bh_hdrlen < sizeof(header) ||
            header.bh_hdrlen > (size_t)received - offset ||
            header.bh_caplen > (size_t)received - offset - header.bh_hdrlen) {
            stats->malformed_records++;
            break;
        }
        record_length = (size_t)header.bh_hdrlen + header.bh_caplen;
        aligned_length = BPF_WORDALIGN(record_length);
        if (aligned_length > (size_t)received - offset) {
            /* The final record may omit trailing alignment padding. */
            if (record_length != (size_t)received - offset) {
                stats->malformed_records++;
                break;
            }
            aligned_length = record_length;
        }

        packet.data = buffer + offset + header.bh_hdrlen;
        packet.captured_length = header.bh_caplen;
        packet.wire_length = header.bh_datalen;
        packet.link_type = DLT_EN10MB;
        if (packet.captured_length < packet.wire_length)
            stats->truncated_packets++;
        callback(interface_name, &packet, context);
        stats->packets++;
        stats->bytes += packet.wire_length;
        offset += aligned_length;
    }
    return 0;
}

void
net_capture_close(int descriptor)
{
    if (descriptor >= 0)
        (void)close(descriptor);
}

#else

int
net_capture_open(const char *interface_name, size_t buffer_bytes)
{
    (void)interface_name;
    (void)buffer_bytes;
    errno = ENOTSUP;
    return -1;
}

int
net_capture_process(int descriptor, const char *interface_name,
    net_capture_packet_fn callback, void *context,
    struct net_capture_stats *stats)
{
    (void)descriptor;
    (void)interface_name;
    (void)callback;
    (void)context;
    (void)stats;
    errno = ENOTSUP;
    return -1;
}

void
net_capture_close(int descriptor)
{
    (void)descriptor;
}

#endif
