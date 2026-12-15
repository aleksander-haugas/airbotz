#include "ip_reputation_discovery.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdint.h>
#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>
#include <stdlib.h>
#include <string.h>

static int
valid_public_ipv4(const unsigned char address[4])
{
    unsigned a = address[0], b = address[1], c = address[2];

    if (a == 0 || a == 10 || a == 127 || a >= 224 ||
        (a == 100 && b >= 64 && b <= 127) ||
        (a == 169 && b == 254) ||
        (a == 172 && b >= 16 && b <= 31) ||
        (a == 192 && ((b == 0 && (c == 0 || c == 2)) || b == 168)) ||
        (a == 192 && b == 88 && c == 99) ||
        (a == 198 && ((b == 18 || b == 19) ||
                      (b == 51 && c == 100))) ||
        (a == 203 && b == 0 && c == 113))
        return 0;
    return 1;
}

static int
valid_public_ipv6(const unsigned char address[16])
{
    /* Only global-unicast 2000::/3 is eligible for external reputation. */
    if ((address[0] & 0xe0U) != 0x20U)
        return 0;
    /* Documentation, benchmarking and deprecated ORCHID ranges. */
    if (address[0] == 0x20 && address[1] == 0x01 &&
        ((address[2] == 0x0d && address[3] == 0xb8) ||
         (address[2] == 0x00 && address[3] == 0x02) ||
         (address[2] == 0x00 && (address[3] & 0xf0U) == 0x10U)))
        return 0;
    return 1;
}

int
ip_rep_discovery_parse_endpoint(const char *endpoint, char *ip,
                                size_t ip_size)
{
    char address[INET6_ADDRSTRLEN + 1U];
    const char *port_text;
    size_t address_length, i;
    char *end = NULL;
    unsigned long port;
    unsigned char binary[16];
    int family;

    if (!endpoint || !ip || ip_size == 0)
        return -1;
    ip[0] = '\0';
    if (endpoint[0] == '[') {
        const char *close = strchr(endpoint + 1, ']');
        if (!close || close[1] != ':')
            return -1;
        address_length = (size_t)(close - endpoint - 1);
        if (address_length == 0 || address_length >= sizeof(address))
            return -1;
        memcpy(address, endpoint + 1, address_length);
        address[address_length] = '\0';
        port_text = close + 2;
        family = AF_INET6;
    } else {
        const char *colon = strrchr(endpoint, ':');
        if (!colon || colon == endpoint)
            return -1;
        address_length = (size_t)(colon - endpoint);
        if (address_length >= sizeof(address))
            return -1;
        memcpy(address, endpoint, address_length);
        address[address_length] = '\0';
        port_text = colon + 1;
        family = AF_INET;
    }
    if (!*port_text)
        return -1;
    for (i = 0; port_text[i]; i++) {
        if (!isdigit((unsigned char)port_text[i]))
            return -1;
    }
    port = strtoul(port_text, &end, 10);
    if (!end || *end || port == 0 || port > 65535UL)
        return -1;

    if (inet_pton(family, address, binary) != 1)
        return -1;
    if ((family == AF_INET && !valid_public_ipv4(binary)) ||
        (family == AF_INET6 && !valid_public_ipv6(binary)))
        return 1;
    if (!inet_ntop(family, binary, ip, (socklen_t)ip_size)) {
        ip[0] = '\0';
        return -1;
    }
    return 0;
}


int
ip_rep_discovery_parse_sockstat(const char *output,
    char (*ips)[IP_REP_DISCOVERY_IP_LEN], size_t capacity, size_t *count)
{
    char *copy, *line, *save_line = NULL;
    size_t used = 0;

    if (!output || (!ips && capacity != 0) || !count || capacity == 0)
        return -1;
    *count = 0;
    if (strlen(output) > 65535U)
        return -1;
    copy = malloc(strlen(output) + 1U);
    if (!copy)
        return -1;
    memcpy(copy, output, strlen(output) + 1U);

    line = strtok_r(copy, "\n", &save_line);
    while (line) {
        char *tokens[8], *save_token = NULL, *token;
        size_t fields = 0, i;
        char *pid_end = NULL;
        unsigned long pid;
        size_t pid_digit;
        char address[IP_REP_DISCOVERY_IP_LEN];

        token = strtok_r(line, " \t", &save_token);
        while (token && fields < sizeof(tokens) / sizeof(tokens[0])) {
            tokens[fields++] = token;
            token = strtok_r(NULL, " \t", &save_token);
        }
        if (fields == 0U) {
            line = strtok_r(NULL, "\n", &save_line);
            continue;
        }
        if (strcmp(tokens[0], "USER") == 0) {
            if (fields != 7U) {
                free(copy);
                return -1;
            }
            line = strtok_r(NULL, "\n", &save_line);
            continue;
        }
        if (fields != 7U) {
            free(copy);
            return -1;
        }
        {
            unsigned long pid;
            size_t pid_digit;
            for (pid_digit = 0; tokens[2][pid_digit]; pid_digit++) {
                if (!isdigit((unsigned char)tokens[2][pid_digit])) {
                    free(copy);
                    return -1;
                }
            }
            errno = 0;
            pid = strtoul(tokens[2], &pid_end, 10);
            if (errno == ERANGE || !pid_end || *pid_end != '\0' ||
                pid_end == tokens[2] || pid == 0) {
                free(copy);
                return -1;
            }
        }
        if (strcmp(tokens[6], "*:*") != 0) {
            int endpoint_rc = ip_rep_discovery_parse_endpoint(tokens[6],
                address, sizeof(address));
            if (endpoint_rc < 0) {
                free(copy);
                return -1;
            }
            if (endpoint_rc == 0) {
                for (i = 0; i < used; i++)
                    if (strcmp(ips[i], address) == 0)
                        break;
                if (i == used) {
                    if (used == capacity) {
                        free(copy);
                        *count = 0;
                        return -1;
                    }
                    (void)snprintf(ips[used], IP_REP_DISCOVERY_IP_LEN,
                        "%s", address);
                    used++;
                }
            }
        }
        line = strtok_r(NULL, "\n", &save_line);
    }
    free(copy);
    *count = used;
    return 0;
}
