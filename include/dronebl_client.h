#ifndef AIRBOTZ_DRONEBL_CLIENT_H
#define AIRBOTZ_DRONEBL_CLIENT_H

enum dronebl_result {
    DRONEBL_LISTED = 0,
    DRONEBL_NOT_LISTED,
    DRONEBL_DNS_ERROR,
    DRONEBL_INVALID_IP,
    DRONEBL_UNSUPPORTED_IP
};

/* Builds a DroneBL DNSBL A-query name for a public IPv4 address. */
int dronebl_build_query(const char *address, char *query,
                        unsigned long query_size);

/* Resolver failures remain inconclusive except authoritative no-listing. */
enum dronebl_result dronebl_classify_resolver_error(int resolver_error);

/* Accept only documented DroneBL A-record return codes. */
enum dronebl_result dronebl_classify_a_record(const char *address,
                                               char *listing_code,
                                               unsigned long code_size);

/* Performs a bounded, read-only DNS A lookup. */
enum dronebl_result dronebl_check(const char *address, char *listing_code,
                                  unsigned long code_size);

#endif
