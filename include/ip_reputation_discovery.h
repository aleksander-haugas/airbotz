#ifndef AIRBOTZ_IP_REPUTATION_DISCOVERY_H
#define AIRBOTZ_IP_REPUTATION_DISCOVERY_H

#include <stddef.h>

/*
 * Parse a sockstat-style remote endpoint (IPv4:port or [IPv6]:port).
 * Return 0 and a canonical public IP, 1 for a valid but non-public endpoint,
 * and -1 for malformed input.
 */
int ip_rep_discovery_parse_endpoint(const char *endpoint, char *ip,
                                    size_t ip_size);

#define IP_REP_DISCOVERY_IP_LEN 46

/*
 * Parse bounded sockstat -46 output into unique public remote IP addresses.
 * Returns 0 on success and -1 for malformed arguments or capacity overflow.
 */
int ip_rep_discovery_parse_sockstat(const char *output,
    char (*ips)[IP_REP_DISCOVERY_IP_LEN], size_t capacity, size_t *count);

#endif
