#include "network_ipv6_udp_scan.h"

#include <limits.h>
#include <stddef.h>
#include <string.h>

#define IPV6_UDP_SCAN_STATE_MAX 512U
#define IPV6_UDP_SCAN_PORT_MAX 64U
#define IPV6_UDP_SCAN_INTERFACE_MAX 16U

struct ipv6_udp_scan_state {
    int used;
    char interface_name[IPV6_UDP_SCAN_INTERFACE_MAX];
    uint8_t source[16], destination[16], source_mac[6];
    uint16_t ports[IPV6_UDP_SCAN_PORT_MAX];
    unsigned port_count, packets;
    int alerted;
    struct timespec last_seen;
};

static struct ipv6_udp_scan_state states[IPV6_UDP_SCAN_STATE_MAX];
static struct network_ipv6_udp_scan_stats telemetry;

int
network_ipv6_udp_scan_is_mdns_multicast(const uint8_t destination[16],
    uint16_t destination_port)
{
    static const uint8_t mdns_group[16] = {
        0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfb
    };

    return destination && destination_port == 5353 &&
        memcmp(destination, mdns_group, sizeof(mdns_group)) == 0;
}

static int
earlier(const struct timespec *a, const struct timespec *b)
{
    return a->tv_sec < b->tv_sec ||
        (a->tv_sec == b->tv_sec && a->tv_nsec < b->tv_nsec);
}

void
network_ipv6_udp_scan_reset(void)
{
    memset(states, 0, sizeof(states));
    memset(&telemetry, 0, sizeof(telemetry));
}

void
network_ipv6_udp_scan_get_stats(struct network_ipv6_udp_scan_stats *stats,
    const struct timespec *now, unsigned window_seconds)
{
    size_t i;

    if (!stats || !now || window_seconds == 0)
        return;
    *stats = telemetry;
    stats->active_campaigns = 0;
    for (i = 0; i < IPV6_UDP_SCAN_STATE_MAX; i++) {
        struct ipv6_udp_scan_state *entry = &states[i];

        if (entry->used && now->tv_sec >= entry->last_seen.tv_sec &&
            now->tv_sec - entry->last_seen.tv_sec > (time_t)window_seconds) {
            memset(entry, 0, sizeof(*entry));
            if (telemetry.campaigns_expired < UINT64_MAX)
                telemetry.campaigns_expired++;
        }
        if (entry->used)
            stats->active_campaigns++;
    }
    stats->campaigns_expired = telemetry.campaigns_expired;
}

int
network_ipv6_udp_scan_observe(const char *interface_name,
    const struct net_ipv6_udp_observation *observation,
    const struct timespec *now, unsigned window_seconds,
    unsigned unique_port_threshold,
    struct network_ipv6_udp_scan_result *result)
{
    struct ipv6_udp_scan_state *entry = NULL, *free_entry = NULL;
    struct ipv6_udp_scan_state *oldest_entry = NULL;
    size_t i;
    unsigned j;
    size_t interface_length;

    if (!interface_name || !observation || !now || !result ||
        (interface_length = strlen(interface_name)) == 0 ||
        interface_length >= IPV6_UDP_SCAN_INTERFACE_MAX ||
        observation->source_port == 0 || observation->destination_port == 0 ||
        observation->source[0] == 0xff || observation->destination[0] == 0xff ||
        (observation->ethernet_source[0] & 1U) != 0 ||
        !(observation->ethernet_source[0] | observation->ethernet_source[1] |
          observation->ethernet_source[2] | observation->ethernet_source[3] |
          observation->ethernet_source[4] | observation->ethernet_source[5]) ||
        window_seconds == 0 || unique_port_threshold == 0 ||
        unique_port_threshold > IPV6_UDP_SCAN_PORT_MAX)
        return -1;

    if (telemetry.observations < UINT64_MAX)
        telemetry.observations++;

    for (i = 0; i < IPV6_UDP_SCAN_STATE_MAX; i++) {
        struct ipv6_udp_scan_state *candidate = &states[i];
        if (candidate->used &&
            now->tv_sec >= candidate->last_seen.tv_sec &&
            now->tv_sec - candidate->last_seen.tv_sec > (time_t)window_seconds) {
            memset(candidate, 0, sizeof(*candidate));
            if (telemetry.campaigns_expired < UINT64_MAX)
                telemetry.campaigns_expired++;
        }
        if (!entry && candidate->used &&
            strcmp(candidate->interface_name, interface_name) == 0 &&
            memcmp(candidate->source, observation->source, 16) == 0 &&
            memcmp(candidate->destination, observation->destination, 16) == 0) {
            entry = candidate;
            /*
             * Continue the pass to expire stale campaigns, but a match means
             * neither a free slot nor an eviction candidate is needed.
             */
            free_entry = NULL;
            oldest_entry = NULL;
        }
        if (!entry && !candidate->used) {
            if (!free_entry) {
                free_entry = candidate;
                /*
                 * A free slot takes precedence over eviction, so finding one
                 * makes oldest-entry tracking unnecessary for this pass.
                 */
                oldest_entry = NULL;
            }
        } else if (!entry && !free_entry && (!oldest_entry ||
            earlier(&candidate->last_seen, &oldest_entry->last_seen))) {
            oldest_entry = candidate;
        }
    }

    if (!entry) {
        entry = free_entry ? free_entry : oldest_entry;
        if (!entry)
            return 0;
        if (entry->used && telemetry.capacity_evictions < UINT64_MAX)
            telemetry.capacity_evictions++;
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        memcpy(entry->interface_name, interface_name, interface_length + 1);
        memcpy(entry->source, observation->source, 16);
        memcpy(entry->destination, observation->destination, 16);
        memcpy(entry->source_mac, observation->ethernet_source, 6);
        if (telemetry.campaigns_started < UINT64_MAX)
            telemetry.campaigns_started++;
    }

    /* Never merge a campaign across a layer-2 identity change. */
    if (memcmp(entry->source_mac, observation->ethernet_source, 6) != 0) {
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        memcpy(entry->interface_name, interface_name, interface_length + 1);
        memcpy(entry->source, observation->source, 16);
        memcpy(entry->destination, observation->destination, 16);
        memcpy(entry->source_mac, observation->ethernet_source, 6);
        if (telemetry.mac_resets < UINT64_MAX)
            telemetry.mac_resets++;
        if (telemetry.campaigns_started < UINT64_MAX)
            telemetry.campaigns_started++;
    }

    entry->last_seen = *now;
    /*
     * Once the threshold alert has fired, only activity time is relevant:
     * packet totals and unique ports are no longer used for this campaign.
     * Keep refreshing last_seen, but skip the per-packet port-table scan.
     */
    if (entry->alerted)
        return 0;
    if (entry->packets < UINT_MAX)
        entry->packets++;
    for (j = 0; j < entry->port_count; j++)
        if (entry->ports[j] == observation->destination_port)
            break;
    if (j == entry->port_count &&
        entry->port_count < IPV6_UDP_SCAN_PORT_MAX)
        entry->ports[entry->port_count++] = observation->destination_port;

    if (entry->port_count < unique_port_threshold)
        return 0;

    memcpy(result->source, entry->source, 16);
    memcpy(result->destination, entry->destination, 16);
    memcpy(result->source_mac, entry->source_mac, 6);
    result->unique_ports = entry->port_count;
    result->packets = entry->packets;
    entry->alerted = 1;
    if (telemetry.threshold_alerts < UINT64_MAX)
        telemetry.threshold_alerts++;
    return 1;
}
