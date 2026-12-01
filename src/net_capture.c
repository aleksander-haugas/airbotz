/* FreeBSD BPF and interface ioctls require BSD-visible system types. */
#ifdef __FreeBSD__
#undef _POSIX_C_SOURCE
#endif

#include "net_capture.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>

#ifdef __FreeBSD__
#include <sys/types.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/bpf.h>
#include <fcntl.h>
#include <stdio.h>

int
net_capture_open(const char *interface_name, size_t buffer_bytes,
    size_t *read_buffer_size)
{
    struct ifreq ifr;
    int fd;
    u_int immediate = 1, dlt, requested, actual_buffer;

    if (!interface_name || !*interface_name ||
        strlen(interface_name) >= sizeof(ifr.ifr_name) ||
        !read_buffer_size || buffer_bytes < 4096 ||
        buffer_bytes > NET_CAPTURE_PACKET_MAX)
        return -1;

    requested = (int)buffer_bytes;
    /* FreeBSD exposes BPF through its cloning device, /dev/bpf. */
    fd = open("/dev/bpf", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;

    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", interface_name);
    if (ioctl(fd, BIOCSBLEN, &requested) < 0 ||
        ioctl(fd, BIOCGBLEN, &actual_buffer) < 0 ||
        actual_buffer < 4096 || actual_buffer > NET_CAPTURE_READ_MAX ||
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
    *read_buffer_size = (size_t)actual_buffer;
    return fd;
}

int
net_capture_process(int descriptor, const char *interface_name,
    size_t read_buffer_size, net_capture_packet_fn callback, void *context,
    struct net_capture_stats *stats)
{
    unsigned char buffer[NET_CAPTURE_READ_MAX];
    struct bpf_stat kernel_stats;
    unsigned batch;

    if (descriptor < 0 || !interface_name || !callback || !stats ||
        read_buffer_size < 4096 || read_buffer_size > sizeof(buffer))
        return -1;

    for (batch = 0; batch < 16; batch++) {
        ssize_t received;
        size_t offset = 0;

        received = read(descriptor, buffer, read_buffer_size);
        if (received < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                break;
            stats->read_errors++;
            return -1;
        }
        if (received == 0)
            break;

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
    }

    /* These are cumulative kernel counters, not per-read increments. */
    if (ioctl(descriptor, BIOCGSTATS, &kernel_stats) == 0) {
        stats->kernel_received = kernel_stats.bs_recv;
        stats->kernel_dropped = kernel_stats.bs_drop;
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
net_capture_open(const char *interface_name, size_t buffer_bytes,
    size_t *read_buffer_size)
{
    (void)interface_name;
    (void)buffer_bytes;
    (void)read_buffer_size;
    errno = ENOTSUP;
    return -1;
}

int
net_capture_process(int descriptor, const char *interface_name,
    size_t read_buffer_size, net_capture_packet_fn callback, void *context,
    struct net_capture_stats *stats)
{
    (void)descriptor;
    (void)interface_name;
    (void)read_buffer_size;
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
