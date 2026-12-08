#ifdef __FreeBSD__
/* net80211's public ioctl ABI uses BSD-visible typedefs and IFNAMSIZ.
 * The project is otherwise built with _POSIX_C_SOURCE for strict C APIs. */
#ifndef __BSD_VISIBLE
#define __BSD_VISIBLE 1
#endif
#endif

#include "network_context.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <unistd.h>

#ifdef __FreeBSD__
#include <net80211/ieee80211_ioctl.h>
#endif

static int
ipv4_mask_prefix(uint32_t mask, unsigned *prefix)
{
    unsigned bits = 0;
    int zero_seen = 0;
    unsigned i;

    if (!prefix)
        return -1;
    for (i = 0; i < 32; i++) {
        unsigned bit = (unsigned)((ntohl(mask) >> (31U - i)) & 1U);
        if (!bit)
            zero_seen = 1;
        else if (zero_seen)
            return -1;
        else
            bits++;
    }
    *prefix = bits;
    return 0;
}

int
airbotz_ipv4_in_subnet(const char *address, const char *network,
                       unsigned prefix)
{
    struct in_addr a, n;
    uint32_t mask;

    if (!address || !network || prefix > 32 ||
        inet_pton(AF_INET, address, &a) != 1 ||
        inet_pton(AF_INET, network, &n) != 1)
        return 0;
    mask = prefix == 0 ? 0U : htonl(UINT32_MAX << (32U - prefix));
    return (a.s_addr & mask) == (n.s_addr & mask);
}

#ifdef __FreeBSD__
static void
read_wireless_context(const char *name,
                      struct airbotz_network_context *context)
{
    struct ieee80211req request;
    unsigned char ssid[AIRBOTZ_NETWORK_SSID_MAX];
    unsigned char bssid[6];
    int fd;
    size_t i;
    unsigned char nonzero = 0;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return;

    memset(&request, 0, sizeof(request));
    (void)snprintf(request.i_name, sizeof(request.i_name), "%s", name);
    request.i_type = IEEE80211_IOC_SSID;
    request.i_val = -1; /* request the currently active SSID */
    request.i_len = sizeof(ssid);
    request.i_data = ssid;
    memset(ssid, 0, sizeof(ssid));
    if (ioctl(fd, SIOCG80211, &request) == 0 &&
        request.i_len > 0 && request.i_len < sizeof(ssid)) {
        size_t length = request.i_len;
        if (length < sizeof(context->ssid)) {
            for (i = 0; i < length; i++)
                context->ssid[i] = (ssid[i] == 0 || ssid[i] < 0x20 ||
                    ssid[i] == 0x7f) ? '?' : (char)ssid[i];
            context->ssid[length] = '\0';
        }
    }

    memset(&request, 0, sizeof(request));
    (void)snprintf(request.i_name, sizeof(request.i_name), "%s", name);
    request.i_type = IEEE80211_IOC_BSSID;
    request.i_len = sizeof(bssid);
    request.i_data = bssid;
    if (ioctl(fd, SIOCG80211, &request) == 0 &&
        request.i_len == sizeof(bssid) && (bssid[0] & 1U) == 0) {
        for (i = 0; i < sizeof(bssid); i++)
            nonzero |= bssid[i];
    }
    if (nonzero != 0) {
        (void)snprintf(context->bssid, sizeof(context->bssid),
            "%02x:%02x:%02x:%02x:%02x:%02x",
            bssid[0], bssid[1], bssid[2],
            bssid[3], bssid[4], bssid[5]);
        context->wireless_context_available = 1;
    }
    (void)close(fd);
}
#endif

int
airbotz_network_context_read(const char *interface_name,
                             struct airbotz_network_context *context)
{
    struct ifaddrs *addresses = NULL, *item;
    struct in_addr address, mask, network;
    unsigned prefix;
    int found = 0;

    if (!interface_name || !context ||
        !interface_name[0] ||
        strnlen(interface_name, sizeof(context->interface_name)) >=
            sizeof(context->interface_name)) {
        errno = EINVAL;
        return -1;
    }
    memset(context, 0, sizeof(*context));
    (void)snprintf(context->interface_name,
                   sizeof(context->interface_name), "%s", interface_name);

    if (getifaddrs(&addresses) != 0)
        return -1;
    for (item = addresses; item; item = item->ifa_next) {
        if (!item->ifa_name || strcmp(item->ifa_name, interface_name) != 0 ||
            !item->ifa_addr || item->ifa_addr->sa_family != AF_INET ||
            !item->ifa_netmask)
            continue;
        address = ((struct sockaddr_in *)item->ifa_addr)->sin_addr;
        mask = ((struct sockaddr_in *)item->ifa_netmask)->sin_addr;
        if (ipv4_mask_prefix(mask.s_addr, &prefix) != 0)
            continue;
        network.s_addr = address.s_addr & mask.s_addr;
        if (!inet_ntop(AF_INET, &address, context->ipv4_address,
                       sizeof(context->ipv4_address)) ||
            !inet_ntop(AF_INET, &network, context->ipv4_network,
                       sizeof(context->ipv4_network))) {
            freeifaddrs(addresses);
            return -1;
        }
        context->ipv4_prefix = prefix;
        found = 1;
        break;
    }
    freeifaddrs(addresses);
    if (!found) {
        errno = EADDRNOTAVAIL;
        return -1;
    }
#ifdef __FreeBSD__
    read_wireless_context(interface_name, context);
#endif
    return 0;
}
