#define _POSIX_C_SOURCE 200809L
#include "dronebl_client.h"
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

int
dronebl_build_query(const char *address, char *query,
                    unsigned long query_size)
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
        "%lu.%lu.%lu.%lu.dnsbl.dronebl.org.",
        host & 0xffUL, (host >> 8) & 0xffUL,
        (host >> 16) & 0xffUL, (host >> 24) & 0xffUL);
    return n < 0 || (unsigned long)n >= query_size ? -1 : 0;
}

enum dronebl_result
dronebl_classify_resolver_error(int resolver_error)
{
    if (resolver_error == HOST_NOT_FOUND || resolver_error == NO_DATA)
        return DRONEBL_NOT_LISTED;
    return DRONEBL_DNS_ERROR;
}

enum dronebl_result
dronebl_classify_a_record(const char *address, char *listing_code,
                          unsigned long code_size)
{
    struct in_addr parsed;
    unsigned long host;
    unsigned int code;

    if (listing_code && code_size)
        listing_code[0] = '\0';
    if (!address || inet_pton(AF_INET, address, &parsed) != 1)
        return DRONEBL_DNS_ERROR;

    host = (unsigned long)ntohl(parsed.s_addr);
    if ((host >> 24) != 127U || ((host >> 16) & 0xffUL) != 0 ||
        ((host >> 8) & 0xffUL) != 0)
        return DRONEBL_DNS_ERROR;

    code = (unsigned int)(host & 0xffUL);
    /*
     * These are the documented DroneBL categories. Code 255 is explicitly
     * "unknown" and is not promoted to a positive reputation finding.
     */
    if (!(code == 2U || code == 3U ||
          (code >= 5U && code <= 18U)))
        return DRONEBL_DNS_ERROR;

    if (listing_code && code_size)
        (void)snprintf(listing_code, (size_t)code_size, "127.0.0.%u", code);
    return DRONEBL_LISTED;
}

enum dronebl_result
dronebl_check(const char *address, char *listing_code,
              unsigned long code_size)
{
    struct __res_state resolver_state;
    ns_msg message;
    ns_rr record;
    struct in_addr listed_address;
    unsigned char answer[4096];
    char query[128];
    char record_address[INET_ADDRSTRLEN];
    int answer_length, answer_count, i;
    int listed = 0, unexpected = 0;

    if (listing_code && code_size)
        listing_code[0] = '\0';
    if (!abuseipdb_public_ip_valid(address))
        return DRONEBL_INVALID_IP;
    if (inet_pton(AF_INET, address, &(struct in_addr){0}) != 1)
        return DRONEBL_UNSUPPORTED_IP;
    if (dronebl_build_query(address, query, sizeof(query)) != 0)
        return DRONEBL_INVALID_IP;

    memset(&resolver_state, 0, sizeof(resolver_state));
    if (res_ninit(&resolver_state) != 0)
        return DRONEBL_DNS_ERROR;

    resolver_state.retrans = 2;
    resolver_state.retry = 1;
    answer_length = res_nquery(&resolver_state, query, ns_c_in, ns_t_a,
        answer, (int)sizeof(answer));
    if (answer_length < 0) {
        enum dronebl_result result =
            dronebl_classify_resolver_error(resolver_state.res_h_errno);
        res_ndestroy(&resolver_state);
        return result;
    }

    if (answer_length > (int)sizeof(answer) ||
        ns_initparse(answer, answer_length, &message) < 0) {
        res_ndestroy(&resolver_state);
        return DRONEBL_DNS_ERROR;
    }

    if (ns_msg_getflag(message, ns_f_qr) != 1 ||
        ns_msg_getflag(message, ns_f_opcode) != ns_o_query ||
        ns_msg_getflag(message, ns_f_tc) != 0 ||
        ns_msg_getflag(message, ns_f_rcode) != ns_r_noerror ||
        ns_msg_count(message, ns_s_qd) != 1) {
        res_ndestroy(&resolver_state);
        return DRONEBL_DNS_ERROR;
    }
    if (ns_parserr(&message, ns_s_qd, 0, &record) < 0 ||
        ns_rr_type(record) != ns_t_a ||
        ns_rr_class(record) != ns_c_in ||
        strcasecmp(ns_rr_name(record), query) != 0) {
        res_ndestroy(&resolver_state);
        return DRONEBL_DNS_ERROR;
    }

    answer_count = ns_msg_count(message, ns_s_an);
    for (i = 0; i < answer_count; i++) {
        enum dronebl_result record_result;

        if (ns_parserr(&message, ns_s_an, i, &record) < 0) {
            unexpected = 1;
            break;
        }
        if (ns_rr_type(record) != ns_t_a ||
            ns_rr_class(record) != ns_c_in ||
            strcasecmp(ns_rr_name(record), query) != 0 ||
            ns_rr_rdlen(record) != sizeof(listed_address)) {
            unexpected = 1;
            continue;
        }
        memcpy(&listed_address.s_addr, ns_rr_rdata(record),
            sizeof(listed_address.s_addr));
        if (!inet_ntop(AF_INET, &listed_address, record_address,
            sizeof(record_address))) {
            unexpected = 1;
            continue;
        }
        record_result = dronebl_classify_a_record(record_address,
            listing_code, code_size);
        if (record_result == DRONEBL_LISTED)
            listed = 1;
        else
            unexpected = 1;
    }

    res_ndestroy(&resolver_state);
    if (unexpected)
        return DRONEBL_DNS_ERROR;
    return listed ? DRONEBL_LISTED : DRONEBL_NOT_LISTED;
}
