#ifndef AIRBOTZ_SPAMHAUS_DQS_CLIENT_H
#define AIRBOTZ_SPAMHAUS_DQS_CLIENT_H

#include <stddef.h>

#define SPAMHAUS_DQS_KEY_LENGTH 26U
#define SPAMHAUS_DQS_MAX_CODES 16U

enum spamhaus_dqs_result {
    SPAMHAUS_DQS_LISTED = 0,
    SPAMHAUS_DQS_NOT_LISTED,
    SPAMHAUS_DQS_DNS_ERROR,
    SPAMHAUS_DQS_PROVIDER_ERROR,
    SPAMHAUS_DQS_INVALID_KEY,
    SPAMHAUS_DQS_INVALID_IP
};

struct spamhaus_dqs_response {
    size_t code_count;
    char codes[SPAMHAUS_DQS_MAX_CODES][16];
};

/* DQS query keys are 26-character DNS labels. */
int spamhaus_dqs_key_valid(const char *key);

/* Builds a ZEN A-query name for a public IPv4 or IPv6 address. */
int spamhaus_dqs_build_query(const char *key, const char *address,
                             char *query, size_t query_size);

/* Resolves the authenticated ZEN DQS query and classifies all A records. */
enum spamhaus_dqs_result spamhaus_dqs_check(
    const char *key, const char *address,
    struct spamhaus_dqs_response *response);

#endif
