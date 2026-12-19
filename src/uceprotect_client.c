#define _POSIX_C_SOURCE 200809L
#include "uceprotect_client.h"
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
uceprotect_build_query(const char *address, unsigned int level,
    char *query, unsigned long query_size)
{
    struct in_addr ipv4;
    unsigned long host;
    int n;

    if (!address || !query || query_size == 0 ||
        level < 1U || level > 3U ||
        !abuseipdb_public_ip_valid(address) ||
        inet_pton(AF_INET, address, &ipv4) != 1)
        return -1;

    host = (unsigned long)ntohl(ipv4.s_addr);
    n = snprintf(query, (size_t)query_size,
        "%lu.%lu.%lu.%lu.dnsbl-%u.uceprotect.net.",
        host & 0xffUL, (host >> 8) & 0xffUL,
        (host >> 16) & 0xffUL, (host >> 24) & 0xffUL, level);
    return n < 0 || (unsigned long)n >= query_size ? -1 : 0;
}

enum uceprotect_level_status
uceprotect_classify_a_record(const char *address)
{
    struct in_addr parsed;

    if (!address || inet_pton(AF_INET, address, &parsed) != 1)
        return UCEPROTECT_DNS_ERROR;
    if (strcmp(address, "127.0.0.2") == 0)
        return UCEPROTECT_LISTED;
    /* Do not infer semantics for undocumented response codes. */
    return UCEPROTECT_DNS_ERROR;
}

enum uceprotect_level_status
uceprotect_classify_resolver_error(int resolver_error)
{
    if (resolver_error == HOST_NOT_FOUND || resolver_error == NO_DATA)
        return UCEPROTECT_NOT_LISTED;
    return UCEPROTECT_DNS_ERROR;
}

static int
dns_name_equal(const char *left, const char *right)
{
    size_t left_len, right_len;

    if (!left || !right)
        return 0;
    left_len = strlen(left);
    right_len = strlen(right);
    if (left_len && left[left_len - 1] == '.')
        left_len--;
    if (right_len && right[right_len - 1] == '.')
        right_len--;
    return left_len == right_len &&
        strncasecmp(left, right, left_len) == 0;
}

static enum uceprotect_level_status
query_level(struct __res_state *state, const char *query)
{
    ns_msg message;
    ns_rr record;
    unsigned char answer[2048];
    struct in_addr returned;
    char returned_text[INET_ADDRSTRLEN];
    int length, count, i;
    int found = 0;

    length = res_nquery(state, query, ns_c_in, ns_t_a,
        answer, (int)sizeof(answer));
    if (length < 0)
        return uceprotect_classify_resolver_error(state->res_h_errno);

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
        !dns_name_equal(ns_rr_name(record), query))
        return UCEPROTECT_DNS_ERROR;

    count = ns_msg_count(message, ns_s_an);
    for (i = 0; i < count; i++) {
        if (ns_parserr(&message, ns_s_an, i, &record) < 0 ||
            ns_rr_type(record) != ns_t_a ||
            ns_rr_class(record) != ns_c_in ||
            !dns_name_equal(ns_rr_name(record), query) ||
            ns_rr_rdlen(record) != sizeof(returned))
            return UCEPROTECT_DNS_ERROR;
        memcpy(&returned.s_addr, ns_rr_rdata(record), sizeof(returned.s_addr));
        if (!inet_ntop(AF_INET, &returned, returned_text,
            sizeof(returned_text)))
            return UCEPROTECT_DNS_ERROR;
        if (uceprotect_classify_a_record(returned_text) != UCEPROTECT_LISTED)
            return UCEPROTECT_DNS_ERROR;
        found = 1;
    }
    return found ? UCEPROTECT_LISTED : UCEPROTECT_NOT_LISTED;
}

int
uceprotect_check(const char *address, struct uceprotect_result *result)
{
    struct __res_state state;
    char query[128];
    enum uceprotect_level_status *levels[3];
    unsigned int level;
    int valid;

    if (!result)
        return -1;
    result->level1 = UCEPROTECT_DNS_ERROR;
    result->level2 = UCEPROTECT_DNS_ERROR;
    result->level3 = UCEPROTECT_DNS_ERROR;

    if (!abuseipdb_public_ip_valid(address) ||
        inet_pton(AF_INET, address, &(struct in_addr){0}) != 1)
        return -1;

    levels[0] = &result->level1;
    levels[1] = &result->level2;
    levels[2] = &result->level3;

    memset(&state, 0, sizeof(state));
    if (res_ninit(&state) != 0)
        return -1;
    state.retrans = 2;
    state.retry = 1;

    valid = 0;
    for (level = 1; level <= 3; level++) {
        if (uceprotect_build_query(address, level, query, sizeof(query)) != 0)
            continue;
        *levels[level - 1] = query_level(&state, query);
        valid++;
    }
    res_ndestroy(&state);
    return valid == 3 ? 0 : -1;
}
