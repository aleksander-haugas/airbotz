#define _POSIX_C_SOURCE 200809L
#include "spamhaus_dqs_client.h"
#include "abuseipdb_client.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>

int
spamhaus_dqs_key_valid(const char *key)
{
    size_t i;
    if (!key || strlen(key) != SPAMHAUS_DQS_KEY_LENGTH)
        return 0;
    for (i = 0; i < SPAMHAUS_DQS_KEY_LENGTH; i++) {
        unsigned char c = (unsigned char)key[i];
        if (!isalnum(c))
            return 0;
    }
    return 1;
}

int
spamhaus_dqs_build_query(const char *key, const char *address,
                         char *query, size_t query_size)
{
    struct in_addr v4;
    struct in6_addr v6;
    char reversed[INET6_ADDRSTRLEN * 4U];
    size_t used = 0, i;
    int n;

    if (!query || query_size == 0 || !spamhaus_dqs_key_valid(key) ||
        !abuseipdb_public_ip_valid(address))
        return -1;

    if (inet_pton(AF_INET, address, &v4) == 1) {
        uint32_t host = ntohl(v4.s_addr);
        n = snprintf(reversed, sizeof(reversed), "%u.%u.%u.%u",
            (unsigned)(host & 0xffU),
            (unsigned)((host >> 8) & 0xffU),
            (unsigned)((host >> 16) & 0xffU),
            (unsigned)((host >> 24) & 0xffU));
        if (n < 0 || (size_t)n >= sizeof(reversed))
            return -1;
        used = (size_t)n;
    } else if (inet_pton(AF_INET6, address, &v6) == 1) {
        static const char hex[] = "0123456789abcdef";
        for (i = 16U; i > 0; i--) {
            unsigned char byte = v6.s6_addr[i - 1U];
            if (used + 4U >= sizeof(reversed))
                return -1;
            reversed[used++] = hex[byte & 0x0fU];
            reversed[used++] = '.';
            reversed[used++] = hex[(byte >> 4) & 0x0fU];
            if (i != 1U)
                reversed[used++] = '.';
        }
        reversed[used] = '\0';
    } else {
        return -1;
    }

    n = snprintf(query, query_size, "%s.%s.zen.dq.spamhaus.net.",
                 reversed, key);
    return n < 0 || (size_t)n >= query_size ? -1 : 0;
}

enum spamhaus_dqs_result
spamhaus_dqs_check(const char *key, const char *address,
                   struct spamhaus_dqs_response *response)
{
    struct addrinfo hints, *answers = NULL, *it;
    char query[256];
    int rc, saw_provider_error = 0, saw_unexpected = 0;

    if (!response)
        return SPAMHAUS_DQS_DNS_ERROR;
    memset(response, 0, sizeof(*response));
    if (!spamhaus_dqs_key_valid(key))
        return SPAMHAUS_DQS_INVALID_KEY;
    if (!abuseipdb_public_ip_valid(address))
        return SPAMHAUS_DQS_INVALID_IP;
    if (spamhaus_dqs_build_query(key, address, query, sizeof(query)) != 0)
        return SPAMHAUS_DQS_INVALID_IP;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    rc = getaddrinfo(query, NULL, &hints, &answers);
    if (rc != 0) {
#ifdef EAI_NONAME
        if (rc == EAI_NONAME)
            return SPAMHAUS_DQS_NOT_LISTED;
#endif
#ifdef EAI_NODATA
        if (rc == EAI_NODATA)
            return SPAMHAUS_DQS_NOT_LISTED;
#endif
        return SPAMHAUS_DQS_DNS_ERROR;
    }

    for (it = answers; it; it = it->ai_next) {
        const struct sockaddr_in *sin;
        uint32_t host;
        char code[16];
        size_t i;
        int duplicate = 0;

        if (it->ai_family != AF_INET ||
            it->ai_addrlen < (socklen_t)sizeof(struct sockaddr_in)) {
            saw_unexpected = 1;
            continue;
        }
        sin = (const struct sockaddr_in *)it->ai_addr;
        host = ntohl(sin->sin_addr.s_addr);
        if ((host >> 24) != 127U) {
            saw_unexpected = 1;
            continue;
        }
        if ((host & 0xffffff00U) == 0x7fffff00U) {
            saw_provider_error = 1;
            continue;
        }
        if ((host & 0xffff0000U) != 0x7f000000U) {
            saw_unexpected = 1;
            continue;
        }
        if (!inet_ntop(AF_INET, &sin->sin_addr, code, sizeof(code))) {
            saw_unexpected = 1;
            continue;
        }
        for (i = 0; i < response->code_count; i++) {
            if (strcmp(response->codes[i], code) == 0) {
                duplicate = 1;
                break;
            }
        }
        if (!duplicate && response->code_count < SPAMHAUS_DQS_MAX_CODES) {
            snprintf(response->codes[response->code_count],
                     sizeof(response->codes[0]), "%s", code);
            response->code_count++;
        }
    }
    freeaddrinfo(answers);

    if (saw_provider_error || saw_unexpected)
        return SPAMHAUS_DQS_PROVIDER_ERROR;
    return response->code_count > 0 ? SPAMHAUS_DQS_LISTED :
                                      SPAMHAUS_DQS_NOT_LISTED;
}
