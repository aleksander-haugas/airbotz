#define _POSIX_C_SOURCE 200809L
#include "tor_exit_client.h"
#include "abuseipdb_client.h"

#include <sys/types.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* FreeBSD exposes these resolver typedefs outside strict POSIX mode. */
typedef unsigned char u_char;
typedef unsigned short u_short;
typedef unsigned int u_int;
typedef unsigned long u_long;

#include <arpa/nameser.h>
#include <resolv.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define TOR_DNSEL_ZONE "dnsel.torproject.org."

int
tor_exit_build_query(const char *address, char *query,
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
        "%lu.%lu.%lu.%lu.%s",
        host & 0xffUL, (host >> 8) & 0xffUL,
        (host >> 16) & 0xffUL, (host >> 24) & 0xffUL,
        TOR_DNSEL_ZONE);
    return n < 0 || (unsigned long)n >= query_size ? -1 : 0;
}

enum tor_exit_result
tor_exit_classify_a_record(const char *address)
{
    if (!address)
        return TOR_EXIT_DNS_ERROR;
    if (strcmp(address, "127.0.0.2") == 0)
        return TOR_EXIT_LISTED;
    return TOR_EXIT_DNS_ERROR;
}

static int
tor_dns_name_equal(const char *left, const char *right)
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

enum tor_exit_result
tor_exit_check(const char *address)
{
    struct __res_state state;
    ns_msg message;
    ns_rr record;
    struct in_addr returned;
    char query[128], returned_text[INET_ADDRSTRLEN];
    unsigned char answer[2048];
    int length, count, i, found = 0;
    enum tor_exit_result result = TOR_EXIT_DNS_ERROR;

    if (!abuseipdb_public_ip_valid(address))
        return TOR_EXIT_INVALID_IP;
    if (inet_pton(AF_INET, address, &(struct in_addr){0}) != 1)
        return TOR_EXIT_UNSUPPORTED_IP;
    if (tor_exit_build_query(address, query, sizeof(query)) != 0)
        return TOR_EXIT_INVALID_IP;

    memset(&state, 0, sizeof(state));
    if (res_ninit(&state) != 0)
        return TOR_EXIT_DNS_ERROR;
    state.retrans = 2;
    state.retry = 1;

    length = res_nquery(&state, query, ns_c_in, ns_t_a,
        answer, (int)sizeof(answer));
    if (length < 0) {
        if (state.res_h_errno == HOST_NOT_FOUND ||
            state.res_h_errno == NO_DATA)
            result = TOR_EXIT_NOT_LISTED;
        res_ndestroy(&state);
        return result;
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
        !tor_dns_name_equal(ns_rr_name(record), query))
        goto done;

    count = ns_msg_count(message, ns_s_an);
    for (i = 0; i < count; i++) {
        if (ns_parserr(&message, ns_s_an, i, &record) < 0 ||
            ns_rr_type(record) != ns_t_a ||
            ns_rr_class(record) != ns_c_in ||
            !tor_dns_name_equal(ns_rr_name(record), query) ||
            ns_rr_rdlen(record) != sizeof(returned))
            goto done;
        memcpy(&returned.s_addr, ns_rr_rdata(record),
            sizeof(returned.s_addr));
        if (!inet_ntop(AF_INET, &returned, returned_text,
            sizeof(returned_text)))
            goto done;
        if (tor_exit_classify_a_record(returned_text) != TOR_EXIT_LISTED)
            goto done;
        found = 1;
    }
    result = found ? TOR_EXIT_LISTED : TOR_EXIT_DNS_ERROR;

done:
    res_ndestroy(&state);
    return result;
}
