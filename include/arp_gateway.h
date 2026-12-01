#ifndef AIRBOTZ_ARP_GATEWAY_H
#define AIRBOTZ_ARP_GATEWAY_H

#include <stdint.h>

int arp_gateway_init(void);
void arp_gateway_poll(void);
const char *arp_gateway_state(void);
const char *arp_gateway_ip(void);
const char *arp_gateway_mac(void);
uint64_t arp_gateway_changes(void);
void arp_gateway_shutdown(void);

#endif
