#ifndef AIRBOTZ_SPAMCOP_CLIENT_H
#define AIRBOTZ_SPAMCOP_CLIENT_H

enum spamcop_result {
    SPAMCOP_LISTED = 0,
    SPAMCOP_NOT_LISTED,
    SPAMCOP_DNS_ERROR,
    SPAMCOP_INVALID_IP,
    SPAMCOP_UNSUPPORTED_IP
};

/* Builds the SpamCop SCBL A-query name for a public IPv4 address. */
int spamcop_build_query(const char *address, char *query, unsigned long query_size);

/* Maps resolver errors without treating transient failures as clean results. */
enum spamcop_result spamcop_classify_resolver_error(int resolver_error);

/* Only the documented SCBL response is accepted as a listing. */
enum spamcop_result spamcop_classify_a_record(const char *address);

/* Performs a bounded DNS A lookup. This is read-only and never blocks an address. */
enum spamcop_result spamcop_check(const char *address, char *listing_code,
                                  unsigned long code_size);

#endif
