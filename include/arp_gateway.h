#ifndef AIRBOTZ_ARP_GATEWAY_H
#define AIRBOTZ_ARP_GATEWAY_H

#include <stdint.h>

int arp_gateway_init(void);
void arp_gateway_poll(void);
void arp_gateway_observe_claim(const char *interface_name,
    const uint8_t ipv4[4], const uint8_t mac[6]);
int arp_gateway_confirm_baseline(const char *ipv4, const char *mac);
int arp_gateway_reset_baseline(const char *ipv4, const char *mac);
const char *arp_gateway_state(void);
const char *arp_gateway_ip(void);
const char *arp_gateway_mac(void);
uint64_t arp_gateway_changes(void);
uint64_t arp_gateway_mismatch_findings(void);
void arp_gateway_shutdown(void);

#endif
