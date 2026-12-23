#ifndef AIRBOTZ_PSBL_CLIENT_H
#define AIRBOTZ_PSBL_CLIENT_H

enum psbl_result {
    PSBL_LISTED = 0,
    PSBL_NOT_LISTED,
    PSBL_DNS_ERROR,
    PSBL_INVALID_IP,
    PSBL_UNSUPPORTED_IP
};

/* Builds a PSBL DNSBL A-query name for a public IPv4 address. */
int psbl_build_query(const char *address, char *query,
                     unsigned long query_size);

/* Performs a bounded, read-only DNS A lookup, including DNSBL health tests. */
enum psbl_result psbl_check(const char *address);

#endif
