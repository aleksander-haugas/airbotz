#include "ip_reputation_discovery.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>


static void
test_sockstat_parser(void)
{
    const char output[] =
        "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\n"
        "root sshd 100 4 tcp4 192.0.2.10:22 8.8.8.8:443\n"
        "root app 101 5 tcp4 192.0.2.10:22 8.8.8.8:443\n"
        "root app 102 6 tcp4 192.0.2.10:22 192.168.1.1:80\n"
        "root app 103 7 tcp6 [2001:db8::1]:22 [2001:4860:4860::8888]:443\n"
        "root app 104 8 tcp6 [2001:db8::1]:22 [2001:4860:4860::8844]:443\n"
        "?? ?? ?? ?? tcp4 10.26.48.78:41677 163.237.247.16:80\n";
    char ips[4][IP_REP_DISCOVERY_IP_LEN];
    size_t count = 0;

    assert(ip_rep_discovery_parse_sockstat(output, ips, 4, &count) == 0);
    assert(count == 4);
    assert(strcmp(ips[0], "8.8.8.8") == 0);
    assert(strcmp(ips[1], "2001:4860:4860::8888") == 0);
    assert(strcmp(ips[2], "2001:4860:4860::8844") == 0);
    assert(strcmp(ips[3], "163.237.247.16") == 0);
}


static void
test_sockstat_rejects_incomplete_batches(void)
{
    const char truncated[] =
        "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\n"
        "root app 100 4 tcp4 192.0.2.10:22 8.8.8.8:443\n"
        "root app 101 5 tcp4 192.0.2.10:22";
    const char invalid_pid[] =
        "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\n"
        "root app -1 4 tcp4 192.0.2.10:22 8.8.8.8:443\n";
    const char invalid_endpoint[] =
        "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\n"
        "root app 100 4 tcp4 192.0.2.10:22 not-an-ip:443\n";
    const char valid[] =
        "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\n"
        "root app 100 4 tcp4 192.0.2.10:22 8.8.8.8:443\n"
        "root app 101 5 tcp4 192.0.2.10:22 1.1.1.1:443\n";
    char ips[2][IP_REP_DISCOVERY_IP_LEN];
    size_t count = 99;

    assert(ip_rep_discovery_parse_sockstat(truncated, ips, 2, &count) == -1);
    assert(count == 0);
    count = 99;
    assert(ip_rep_discovery_parse_sockstat(invalid_pid, ips, 2, &count) == -1);
    assert(count == 0);
    count = 99;
    assert(ip_rep_discovery_parse_sockstat(invalid_endpoint, ips, 2,
        &count) == -1);
    assert(count == 0);
    count = 99;
    assert(ip_rep_discovery_parse_sockstat(valid, ips, 1, &count) == -1);
    assert(count == 0);
}

int
main(void)
{
    test_sockstat_parser();
    test_sockstat_rejects_incomplete_batches();
    char ip[64];

    assert(ip_rep_discovery_parse_endpoint("8.8.8.8:443", ip,
        sizeof(ip)) == 0);
    assert(strcmp(ip, "8.8.8.8") == 0);
    assert(ip_rep_discovery_parse_endpoint("[2001:4860:4860::8888]:53",
        ip, sizeof(ip)) == 0);
    assert(strcmp(ip, "2001:4860:4860::8888") == 0);

    assert(ip_rep_discovery_parse_endpoint("192.168.1.1:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("10.0.0.1:22", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("100.64.0.1:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("192.0.2.10:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("198.51.100.10:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("192.2.0.2:443", ip,
        sizeof(ip)) == 0);
    assert(strcmp(ip, "192.2.0.2") == 0);
    assert(ip_rep_discovery_parse_endpoint("198.51.99.1:443", ip,
        sizeof(ip)) == 0);
    assert(strcmp(ip, "198.51.99.1") == 0);
    assert(ip_rep_discovery_parse_endpoint("[fe80::1]:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("[fd00::1]:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("[2001:db8::1]:443", ip,
        sizeof(ip)) == 1);
    assert(ip_rep_discovery_parse_endpoint("*:*", ip, sizeof(ip)) == -1);
    assert(ip_rep_discovery_parse_endpoint("8.8.8.8", ip,
        sizeof(ip)) == -1);
    assert(ip_rep_discovery_parse_endpoint("8.8.8.8:0", ip,
        sizeof(ip)) == -1);
    assert(ip_rep_discovery_parse_endpoint("8.8.8.8:65536", ip,
        sizeof(ip)) == -1);
    assert(ip_rep_discovery_parse_endpoint("[2001:4860::1%em0]:443",
        ip, sizeof(ip)) == -1);
    assert(ip_rep_discovery_parse_endpoint("not-an-ip:443", ip,
        sizeof(ip)) == -1);

    puts("PASS: public remote endpoint parsing, IPv4/IPv6 normalization and private/reserved exclusion");
    return 0;
}
