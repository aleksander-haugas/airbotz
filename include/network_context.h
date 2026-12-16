#ifndef AIRBOTZ_NETWORK_CONTEXT_H
#define AIRBOTZ_NETWORK_CONTEXT_H

#include <stddef.h>
#include <stdint.h>

#define AIRBOTZ_NETWORK_SSID_MAX 33
#define AIRBOTZ_NETWORK_PREFIX_MAX 32

struct airbotz_network_context {
    char interface_name[16];
    char ipv4_address[16];
    char ipv4_network[16];
    unsigned ipv4_prefix;
    char ssid[AIRBOTZ_NETWORK_SSID_MAX];
    char bssid[18];
    int wireless_context_available;
};

/* Read-only interface context. Returns 0 for a valid IPv4 interface context,
 * -1 when the interface/address cannot be inspected. Wireless metadata is
 * optional and remains empty when the interface is not an associated WLAN. */
int airbotz_network_context_read(const char *interface_name,
                                 struct airbotz_network_context *context);

/* Pure IPv4 subnet membership helper, useful to consumers and tests. */
int airbotz_ipv4_in_subnet(const char *address, const char *network,
                           unsigned prefix);

#endif
