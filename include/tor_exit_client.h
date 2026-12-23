#ifndef AIRBOTZ_TOR_EXIT_CLIENT_H
#define AIRBOTZ_TOR_EXIT_CLIENT_H

enum tor_exit_result {
    TOR_EXIT_LISTED = 0,
    TOR_EXIT_NOT_LISTED,
    TOR_EXIT_DNS_ERROR,
    TOR_EXIT_INVALID_IP,
    TOR_EXIT_UNSUPPORTED_IP
};

/* Builds a TorDNSEL DNS query for a public IPv4 address. */
int tor_exit_build_query(const char *address, char *query,
    unsigned long query_size);

/* Classifies the documented TorDNSEL A response. */
enum tor_exit_result tor_exit_classify_a_record(const char *address);

/* Performs a bounded, read-only DNS A lookup against TorDNSEL. */
enum tor_exit_result tor_exit_check(const char *address);

#endif
