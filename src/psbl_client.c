#define _POSIX_C_SOURCE 200809L
#include "psbl_client.h"
#include "abuseipdb_client.h"

#include <sys/types.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* FreeBSD hides these legacy BSD typedefs in strict POSIX mode. */
typedef unsigned char u_char;
typedef unsigned short u_short;
typedef unsigned int u_int;
typedef unsigned long u_long;

#include <arpa/nameser.h>
#include <resolv.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define PSBL_ZONE "psbl.surriel.com."

int
psbl_build_query(const char *address, char *query, unsigned long query_size)
{
    struct in_addr ipv4;
    unsigned long host;
    int n;

    if (!address || !query || query_size == 0 ||
        !abuseipdb_public_ip_valid(address) ||
        inet_pton(AF_INET, address, &ipv4) != 1)
        return -1;

    host = (unsigned long)ntohl(ipv4.s_addr);
    n = snprintf(query, (size_t)query_size,
        "%lu.%lu.%lu.%lu.%s",
        host & 0xffUL, (host >> 8) & 0xffUL,
        (host >> 16) & 0xffUL, (host >> 24) & 0xffUL, PSBL_ZONE);
    return n < 0 || (unsigned long)n >= query_size ? -1 : 0;
}

static int
psbl_dns_name_equal(const char *left, const char *right)
{
    size_t left_len, right_len;

    if (!left || !right)
        return 0;
    left_len = strlen(left);
    right_len = strlen(right);
    if (left_len > 0 && left[left_len - 1] == '.')
        left_len--;
    if (right_len > 0 && right[right_len - 1] == '.')
        right_len--;
    return left_len == right_len &&
        strncasecmp(left, right, left_len) == 0;
}

/* Return 1 for the exact PSBL positive code, 0 for an empty answer,
 * and -1 for resolver/protocol anomalies. */
static int
psbl_query_name(struct __res_state *state, const char *query)
{
    ns_msg message;
    ns_rr record;
    unsigned char answer[2048];
    struct in_addr returned;
    char returned_text[INET_ADDRSTRLEN];
    int length, count, i, found = 0;

    length = res_nquery(state, query, ns_c_in, ns_t_a,
        answer, (int)sizeof(answer));
    if (length < 0) {
        if (state->res_h_errno == HOST_NOT_FOUND ||
            state->res_h_errno == NO_DATA)
            return 0;
        return -1;
    }
    if (length > (int)sizeof(answer) ||
        ns_initparse(answer, length, &message) < 0 ||
        ns_msg_getflag(message, ns_f_qr) != 1 ||
        ns_msg_getflag(message, ns_f_opcode) != ns_o_query ||
        ns_msg_getflag(message, ns_f_tc) != 0 ||
        ns_msg_getflag(message, ns_f_rcode) != ns_r_noerror ||
        ns_msg_count(message, ns_s_qd) != 1 ||
        ns_parserr(&message, ns_s_qd, 0, &record) < 0 ||
        ns_rr_type(record) != ns_t_a ||
        ns_rr_class(record) != ns_c_in ||
        !psbl_dns_name_equal(ns_rr_name(record), query))
        return -1;

    count = ns_msg_count(message, ns_s_an);
    for (i = 0; i < count; i++) {
        if (ns_parserr(&message, ns_s_an, i, &record) < 0 ||
            ns_rr_type(record) != ns_t_a ||
            ns_rr_class(record) != ns_c_in ||
            !psbl_dns_name_equal(ns_rr_name(record), query) ||
            ns_rr_rdlen(record) != sizeof(returned))
            return -1;
        memcpy(&returned.s_addr, ns_rr_rdata(record), sizeof(returned.s_addr));
        if (!inet_ntop(AF_INET, &returned, returned_text,
            sizeof(returned_text)))
            return -1;
        /* PSBL documents the standard 127.0.0.2 positive response.
         * Any other answer is not silently treated as a listing. */
        if (strcmp(returned_text, "127.0.0.2") != 0)
            return -1;
        found = 1;
    }
    return found;
}

static int
psbl_health_check(struct __res_state *state)
{
    char positive[128], negative[128];
    int n;

    /* RFC 6471 operational probes: 127.0.0.2 must be listed and
     * 127.0.0.1 must not be listed. Build these separately because the
     * public lookup path intentionally rejects loopback addresses. */
    n = snprintf(positive, sizeof(positive), "2.0.0.127.%s", PSBL_ZONE);
    if (n < 0 || (size_t)n >= sizeof(positive))
        return -1;
    n = snprintf(negative, sizeof(negative), "1.0.0.127.%s", PSBL_ZONE);
    if (n < 0 || (size_t)n >= sizeof(negative))
        return -1;
    if (psbl_query_name(state, positive) != 1)
        return -1;
    if (psbl_query_name(state, negative) != 0)
        return -1;
    return 0;
}

enum psbl_result
psbl_check(const char *address)
{
    struct __res_state state;
    char query[128];
    int result;

    if (!abuseipdb_public_ip_valid(address))
        return PSBL_INVALID_IP;
    if (inet_pton(AF_INET, address, &(struct in_addr){0}) != 1)
        return PSBL_UNSUPPORTED_IP;
    if (psbl_build_query(address, query, sizeof(query)) != 0)
        return PSBL_INVALID_IP;

    memset(&state, 0, sizeof(state));
    if (res_ninit(&state) != 0)
        return PSBL_DNS_ERROR;
    state.retrans = 2;
    state.retry = 1;

    /* Fail closed if the resolver intercepts DNS or the DNSBL is unhealthy. */
    if (psbl_health_check(&state) != 0) {
        res_ndestroy(&state);
        return PSBL_DNS_ERROR;
    }
    result = psbl_query_name(&state, query);
    res_ndestroy(&state);
    if (result == 1)
        return PSBL_LISTED;
    if (result == 0)
        return PSBL_NOT_LISTED;
    return PSBL_DNS_ERROR;
}
