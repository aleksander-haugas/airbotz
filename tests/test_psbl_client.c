#define _POSIX_C_SOURCE 200809L
#include "psbl_client.h"

#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <netdb.h>\n#include <arpa/inet.h>
typedef unsigned char u_char;
typedef unsigned short u_short;
typedef unsigned int u_int;
typedef unsigned long u_long;
#include <arpa/nameser.h>
#include <resolv.h>

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\n", message); \
        return 1; \
    } \
} while (0)

static const char *
psbl_result_name(enum psbl_result result)
{
    switch (result) {
    case PSBL_LISTED: return "LISTED";
    case PSBL_NOT_LISTED: return "NOT_LISTED";
    case PSBL_DNS_ERROR: return "DNS_ERROR";
    case PSBL_INVALID_IP: return "INVALID_IP";
    case PSBL_UNSUPPORTED_IP: return "UNSUPPORTED_IP";
    default: return "UNKNOWN";
    }
}

static void
trace_query(struct __res_state *state, const char *name)
{
    unsigned char answer[2048];
    ns_msg message;
    int length;

    length = res_nquery(state, name, ns_c_in, ns_t_a,
        answer, (int)sizeof(answer));
    if (length < 0) {
        printf("TRACE name=%s length=%d res_h_errno=%d\n",
            name, length, state->res_h_errno);
        return;
    }
    if (ns_initparse(answer, length, &message) < 0) {
        printf("TRACE name=%s length=%d parse=ERROR\n", name, length);
        return;
    }
    printf("TRACE name=%s length=%d rcode=%d qr=%d opcode=%d tc=%d qd=%d answers=%d\n",
        name, length, ns_msg_getflag(message, ns_f_rcode),
        ns_msg_getflag(message, ns_f_qr),
        ns_msg_getflag(message, ns_f_opcode),
        ns_msg_getflag(message, ns_f_tc),
        ns_msg_count(message, ns_s_qd),
        ns_msg_count(message, ns_s_an));
    if (ns_msg_count(message, ns_s_qd) > 0 &&
        ns_parserr(&message, ns_s_qd, 0, &(ns_rr){0}) == 0) {
        ns_rr question;
        if (ns_parserr(&message, ns_s_qd, 0, &question) == 0)
            printf("TRACE_QUESTION name=%s type=%d class=%d\\n",
                ns_rr_name(question), ns_rr_type(question),
                ns_rr_class(question));
    }
    for (int i = 0; i < ns_msg_count(message, ns_s_an); i++) {
        ns_rr record;
        char address[INET_ADDRSTRLEN] = "?";
        struct in_addr ipv4;
        if (ns_parserr(&message, ns_s_an, i, &record) == 0) {
            if (ns_rr_type(record) == ns_t_a &&
                ns_rr_rdlen(record) == sizeof(ipv4)) {
                memcpy(&ipv4.s_addr, ns_rr_rdata(record), sizeof(ipv4.s_addr));
                (void)inet_ntop(AF_INET, &ipv4, address, sizeof(address));
            }
            printf("TRACE_ANSWER name=%s type=%d class=%d rdlen=%u address=%s\\n",
                ns_rr_name(record), ns_rr_type(record), ns_rr_class(record),
                (unsigned)ns_rr_rdlen(record), address);
        }
    }
}

int
main(int argc, char **argv)
{
    char query[128];

    if (argc == 3 && strcmp(argv[1], "--live") == 0) {
        enum psbl_result result = psbl_check(argv[2]);
        printf("PSBL_RESULT=%s\n", psbl_result_name(result));
        return result == PSBL_LISTED || result == PSBL_NOT_LISTED ? 0 : 2;
    }
    if (argc == 3 && strcmp(argv[1], "--trace") == 0) {
        struct __res_state state;
        char target[128];
        if (psbl_build_query(argv[2], target, sizeof(target)) != 0)
            return 2;
        memset(&state, 0, sizeof(state));
        if (res_ninit(&state) != 0) {
            puts("TRACE resolver_init=ERROR");
            return 2;
        }
        state.retrans = 2;
        state.retry = 1;
        trace_query(&state, "2.0.0.127.psbl.surriel.com.");
        trace_query(&state, "1.0.0.127.psbl.surriel.com.");
        trace_query(&state, target);
        res_ndestroy(&state);
        printf("PSBL_RESULT=%s\n", psbl_result_name(psbl_check(argv[2])));
        return 0;
    }
    if (argc != 1) {
        fprintf(stderr, "Usage: %s [--live PUBLIC_IPV4 | --trace PUBLIC_IPV4]\n", argv[0]);
        return 2;
    }

    CHECK(psbl_build_query("8.8.4.4", query, sizeof(query)) == 0,
        "build public IPv4 query");
    CHECK(strcmp(query, "4.4.8.8.psbl.surriel.com.") == 0,
        "reverse IPv4 octets and append PSBL zone");
    CHECK(psbl_build_query("192.168.1.1", query, sizeof(query)) == -1,
        "reject private IPv4");
    CHECK(psbl_build_query("2001:4860:4860::8888", query,
        sizeof(query)) == -1, "reject unsupported IPv6");
    CHECK(psbl_build_query("8.8.8.8", query, 4) == -1,
        "reject undersized query buffer");

    puts("PASS: PSBL query construction and public IPv4 validation");
    return 0;
}
