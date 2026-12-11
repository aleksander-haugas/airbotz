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
    u_int immediate = 1, timestamp = BPF_T_MICROTIME;
    u_int dlt, requested, actual_buffer;
    int buffer_configured = 0;

    if (!interface_name || !*interface_name ||
        strlen(interface_name) >= sizeof(ifr.ifr_name) ||
        !read_buffer_size || buffer_bytes < 4096 ||
        buffer_bytes > NET_CAPTURE_PACKET_MAX) {
        errno = EINVAL;
        return -1;
    }

    requested = (u_int)buffer_bytes;
    /* FreeBSD exposes BPF through its cloning device, /dev/bpf. */
    fd = open("/dev/bpf", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;

    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", interface_name);

    /*
     * A requested BPF buffer can exceed the kernel's available allocation.
     * Retry with progressively smaller buffers rather than losing capture
     * for the interface entirely. STATUS reports the effective size returned
     * by BIOCGBLEN, so a fallback is visible to the operator.
     */
    for (;;) {
        if (ioctl(fd, BIOCSBLEN, &requested) == 0) {
            int buffer_query_result;

            errno = 0;
            buffer_query_result = ioctl(fd, BIOCGBLEN, &actual_buffer);
            if (buffer_query_result < 0)
                break;
            if (actual_buffer < 4096 ||
                actual_buffer > NET_CAPTURE_READ_MAX) {
                errno = EIO;
                break;
            }
            buffer_configured = 1;
            break;
        }
        if (requested <= 4096)
            break;
        requested /= 2;
        if (requested < 4096)
            requested = 4096;
    }

    if (!buffer_configured ||
        /* Keep the legacy timeval header layout used by struct bpf_hdr. */
        ioctl(fd, BIOCSTSTAMP, &timestamp) < 0 ||
        ioctl(fd, BIOCSETIF, &ifr) < 0 ||
        ioctl(fd, BIOCIMMEDIATE, &immediate) < 0 ||
        ioctl(fd, BIOCGDLT, &dlt) < 0) {
        int open_error = errno;
        if (!buffer_configured && open_error == 0)
            open_error = EIO;
        (void)close(fd);
        errno = open_error;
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
    /*
     * Capture processing is serialized by core.c. Keep the bounded BPF read
     * buffer in static storage instead of reserving up to 1 MiB on the stack
     * on every poll. The callback is synchronous and must not re-enter this
     * function.
     */
    static union {
        max_align_t alignment;
        unsigned char bytes[NET_CAPTURE_READ_MAX];
    } buffer;
    struct bpf_stat kernel_stats;
    unsigned batch;

    if (descriptor < 0 || !interface_name || !callback || !stats ||
        read_buffer_size < 4096 || read_buffer_size > sizeof(buffer.bytes)) {
        errno = EINVAL;
        return -1;
    }

    for (batch = 0; batch < 256; batch++) {
        ssize_t received;
        size_t offset = 0;

        received = read(descriptor, buffer.bytes, read_buffer_size);
        if (received < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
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

            /* bh_hdrlen is authoritative: it may be smaller than sizeof(struct bpf_hdr)
             * because the kernel ABI permits header layouts without trailing padding. */
            {
                const size_t minimum_header_length =
                    offsetof(struct bpf_hdr, bh_hdrlen) + sizeof(header.bh_hdrlen);
                if ((size_t)received - offset < minimum_header_length) {
                    stats->malformed_records++;
                    break;
                }
                memset(&header, 0, sizeof(header));
                memcpy(&header, buffer.bytes + offset, minimum_header_length);
                if (header.bh_hdrlen < minimum_header_length ||
                header.bh_hdrlen > (size_t)received - offset ||
                    header.bh_caplen > (size_t)received - offset - header.bh_hdrlen) {
                    stats->malformed_records++;
                    break;
                }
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

            packet.data = buffer.bytes + offset + header.bh_hdrlen;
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
        stats->kernel_stats_valid = 1;
    } else {
        if (stats->kernel_stats_errors < UINT64_MAX)
            stats->kernel_stats_errors++;
        stats->kernel_received = 0;
        stats->kernel_dropped = 0;
        stats->kernel_stats_valid = 0;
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
