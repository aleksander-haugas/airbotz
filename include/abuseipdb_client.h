#ifndef AIRBOTZ_ABUSEIPDB_CLIENT_H
#define AIRBOTZ_ABUSEIPDB_CLIENT_H

#include <stddef.h>

#define ABUSEIPDB_RESPONSE_MAX 65536

enum abuseipdb_result {
    ABUSEIPDB_OK = 0,
    ABUSEIPDB_HTTP_ERROR = 1,
    ABUSEIPDB_TRANSPORT_ERROR = 2,
    ABUSEIPDB_INVALID_INPUT = 3,
    ABUSEIPDB_RESPONSE_TOO_LARGE = 4
};

struct abuseipdb_response {
    long http_status;
    char body[ABUSEIPDB_RESPONSE_MAX + 1];
    size_t body_length;
};

/* Returns 0 only for a public IPv4 or IPv6 address. */
int abuseipdb_public_ip_valid(const char *address);

/* Performs one bounded HTTPS check. The API key is sent only in the Key header. */
enum abuseipdb_result abuseipdb_check(const char *api_key, const char *address,
                                      long max_age_days,
                                      struct abuseipdb_response *response);

#endif
