#include "network_ipv6_udp_scan.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static struct net_ipv6_udp_observation
observation(unsigned port, unsigned mac_last, unsigned source_last,
    unsigned destination_last)
{
    struct net_ipv6_udp_observation o;
    memset(&o, 0, sizeof(o));
    o.source[0] = 0x20; o.source[1] = 0x01; o.source[15] = (uint8_t)source_last;
    o.destination[0] = 0x20; o.destination[1] = 0x01;
    o.destination[15] = (uint8_t)destination_last;
    o.source_port = 40000;
    o.destination_port = (uint16_t)port;
    o.ethernet_source[0] = 0x02;
    o.ethernet_source[5] = (uint8_t)mac_last;
    return o;
}

static int
observe(const char *iface, struct net_ipv6_udp_observation *o,
    long seconds, unsigned threshold,
    struct network_ipv6_udp_scan_result *result)
{
    struct timespec now = { seconds, 0 };
    return network_ipv6_udp_scan_observe(iface, o, &now, 30, threshold, result);
}

static void
test_mdns_multicast_classification(void)
{
    static const uint8_t mdns_group[16] = {
        0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfb
    };
    static const uint8_t all_nodes_group[16] = {
        0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    };
    static const uint8_t unicast[16] = {
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    };

    assert(network_ipv6_udp_scan_is_mdns_multicast(mdns_group, 5353) == 1);
    assert(network_ipv6_udp_scan_is_mdns_multicast(mdns_group, 5354) == 0);
    assert(network_ipv6_udp_scan_is_mdns_multicast(all_nodes_group, 5353) == 0);
    assert(network_ipv6_udp_scan_is_mdns_multicast(unicast, 5353) == 0);
    assert(network_ipv6_udp_scan_is_mdns_multicast(NULL, 5353) == 0);
}

static void
test_threshold_and_duplicate_ports(void)
{
    struct network_ipv6_udp_scan_result result;
    struct net_ipv6_udp_observation o;
    network_ipv6_udp_scan_reset();
    o = observation(53, 1, 1, 2);
    assert(observe("em0", &o, 1, 3, &result) == 0);
    assert(observe("em0", &o, 2, 3, &result) == 0);
    o = observation(123, 1, 1, 2);
    assert(observe("em0", &o, 3, 3, &result) == 0);
    o = observation(443, 1, 1, 2);
    assert(observe("em0", &o, 4, 3, &result) == 1);
    assert(result.unique_ports == 3 && result.packets == 4);
    assert(result.source[15] == 1 && result.destination[15] == 2);
    assert(result.source_mac[5] == 1);
    assert(observe("em0", &o, 5, 3, &result) == 0);
    o = observation(8080, 1, 1, 2);
    assert(observe("em0", &o, 20, 3, &result) == 0);
    {
        struct network_ipv6_udp_scan_stats stats;
        struct timespec now = { 20, 0 };
        network_ipv6_udp_scan_get_stats(&stats, &now, 30);
        assert(stats.observations == 6);
        assert(stats.campaigns_started == 1);
        assert(stats.threshold_alerts == 1);
        assert(stats.active_campaigns == 1);
        now.tv_sec = 51;
        network_ipv6_udp_scan_get_stats(&stats, &now, 30);
        assert(stats.campaigns_expired == 1);
        assert(stats.active_campaigns == 0);
    }
}

static void
test_isolation_by_destination_and_interface(void)
{
    struct network_ipv6_udp_scan_result result;
    struct net_ipv6_udp_observation o;
    network_ipv6_udp_scan_reset();
    o = observation(53, 1, 1, 2);
    assert(observe("em0", &o, 1, 2, &result) == 0);
    o = observation(123, 1, 1, 3);
    assert(observe("em0", &o, 2, 2, &result) == 0);
    o = observation(443, 1, 1, 2);
    assert(observe("em1", &o, 3, 2, &result) == 0);
    o = observation(443, 1, 1, 2);
    assert(observe("em0", &o, 4, 2, &result) == 1);
}

static void
test_mac_change_resets_campaign(void)
{
    struct network_ipv6_udp_scan_result result;
    struct net_ipv6_udp_observation o;
    network_ipv6_udp_scan_reset();
    o = observation(53, 1, 1, 2);
    assert(observe("em0", &o, 1, 2, &result) == 0);
    o = observation(123, 2, 1, 2);
    assert(observe("em0", &o, 2, 2, &result) == 0);
    assert(observe("em0", &o, 3, 2, &result) == 0);
    o = observation(443, 2, 1, 2);
    assert(observe("em0", &o, 4, 2, &result) == 1);
    assert(result.source_mac[5] == 2 && result.unique_ports == 2);
    {
        struct network_ipv6_udp_scan_stats stats;
        struct timespec now = { 4, 0 };
        network_ipv6_udp_scan_get_stats(&stats, &now, 30);
        assert(stats.campaigns_started == 2);
        assert(stats.mac_resets == 1);
        assert(stats.threshold_alerts == 1);
    }
}

static void
test_capacity_eviction_telemetry(void)
{
    struct network_ipv6_udp_scan_result result;
    struct network_ipv6_udp_scan_stats stats;
    struct net_ipv6_udp_observation o;
    struct timespec now = { 1, 0 };
    unsigned i;

    network_ipv6_udp_scan_reset();
    for (i = 0; i < 513; i++) {
        o = observation(53, 1, i / 256, i % 256);
        assert(network_ipv6_udp_scan_observe("em0", &o, &now, 30, 3,
                                             &result) == 0);
    }
    network_ipv6_udp_scan_get_stats(&stats, &now, 30);
    assert(stats.observations == 513);
    assert(stats.campaigns_started == 513);
    assert(stats.capacity_evictions == 1);
    assert(stats.active_campaigns == 512);

    /*
     * With equal timestamps, the first slot is the deterministic oldest.
     * Its key must have been evicted by the 513th campaign, so observing it
     * again starts a new campaign instead of reusing stale state.
     */
    o = observation(53, 1, 0, 0);
    assert(network_ipv6_udp_scan_observe("em0", &o, &now, 30, 3,
                                         &result) == 0);
    network_ipv6_udp_scan_get_stats(&stats, &now, 30);
    assert(stats.observations == 514);
    assert(stats.campaigns_started == 514);
    assert(stats.capacity_evictions == 2);
    assert(stats.active_campaigns == 512);
}

static void
test_expiry_and_input_validation(void)
{
    struct network_ipv6_udp_scan_result result;
    struct net_ipv6_udp_observation o;
    struct timespec now = { 1, 0 };
    network_ipv6_udp_scan_reset();
    o = observation(53, 1, 1, 2);
    assert(observe("em0", &o, 1, 2, &result) == 0);
    o = observation(123, 1, 1, 2);
    assert(observe("em0", &o, 32, 2, &result) == 0);
    o = observation(443, 1, 1, 2);
    assert(observe("em0", &o, 33, 2, &result) == 1);
    o.destination_port = 0;
    assert(network_ipv6_udp_scan_observe("em0", &o, &now, 30, 2, &result) == -1);
    o = observation(53, 0, 1, 2);
    memset(o.ethernet_source, 0, sizeof(o.ethernet_source));
    assert(observe("em0", &o, 34, 2, &result) == -1);
}

int
main(void)
{
    test_mdns_multicast_classification();
    test_threshold_and_duplicate_ports();
    test_isolation_by_destination_and_interface();
    test_mac_change_resets_campaign();
    test_capacity_eviction_telemetry();
    test_expiry_and_input_validation();
    puts("PASS: IPv6 UDP vertical scan correlation, thresholds, deduplication, isolation, expiry, MAC reset, capacity telemetry and mDNS multicast classification");
    return 0;
}
