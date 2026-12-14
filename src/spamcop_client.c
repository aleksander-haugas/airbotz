#define _POSIX_C_SOURCE 200809L
#include "spamcop_client.h"
#include "abuseipdb_client.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

int
spamcop_build_query(const char *address, char *query, unsigned long query_size)
{
    struct in_addr ipv4;
    unsigned long host;
    int n;

    if (!address || !query || query_size == 0)
        return -1;
    if (!abuseipdb_public_ip_valid(address))
        return -1;
    if (inet_pton(AF_INET, address, &ipv4) != 1)
        return -1;

    host = (unsigned long)ntohl(ipv4.s_addr);
    n = snprintf(query, (size_t)query_size, "%lu.%lu.%lu.%lu.bl.spamcop.net.",
        host & 0xffUL, (host >> 8) & 0xffUL,
        (host >> 16) & 0xffUL, (host >> 24) & 0xffUL);
    return n < 0 || (unsigned long)n >= query_size ? -1 : 0;
}

enum spamcop_result
spamcop_check(const char *address, char *listing_code, unsigned long code_size)
{
    struct addrinfo hints, *answers = NULL, *it;
    char query[128];
    int rc, listed = 0, unexpected = 0;

    if (listing_code && code_size)
        listing_code[0] = '\0';
    if (!abuseipdb_public_ip_valid(address))
        return SPAMCOP_INVALID_IP;
    if (inet_pton(AF_INET, address, &(struct in_addr){0}) != 1)
        return SPAMCOP_UNSUPPORTED_IP;
    if (spamcop_build_query(address, query, sizeof(query)) != 0)
        return SPAMCOP_INVALID_IP;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    rc = getaddrinfo(query, NULL, &hints, &answers);
    if (rc != 0) {
#ifdef EAI_NONAME
        if (rc == EAI_NONAME)
            return SPAMCOP_NOT_LISTED;
#endif
#ifdef EAI_NODATA
        if (rc == EAI_NODATA)
            return SPAMCOP_NOT_LISTED;
#endif
        return SPAMCOP_DNS_ERROR;
    }

    for (it = answers; it; it = it->ai_next) {
        const struct sockaddr_in *sin;
        char value[INET_ADDRSTRLEN];
        if (it->ai_family != AF_INET ||
            it->ai_addrlen < (socklen_t)sizeof(struct sockaddr_in)) {
            unexpected = 1;
            continue;
        }
        sin = (const struct sockaddr_in *)it->ai_addr;
        if (sin->sin_addr.s_addr == htonl(0x7f000002U)) {
            listed = 1;
            if (listing_code && code_size)
                (void)snprintf(listing_code, (size_t)code_size, "127.0.0.2");
        } else if (!inet_ntop(AF_INET, &sin->sin_addr, value, sizeof(value)) ||
                   (ntohl(sin->sin_addr.s_addr) >> 24) != 127U) {
            unexpected = 1;
        }
    }
    freeaddrinfo(answers);
    if (unexpected)
        return SPAMCOP_DNS_ERROR;
    return listed ? SPAMCOP_LISTED : SPAMCOP_NOT_LISTED;
}
