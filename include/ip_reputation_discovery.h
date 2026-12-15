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

#endif
