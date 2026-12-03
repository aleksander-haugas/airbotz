#include "core.h"
#include "ipc.h"
#include "config.h"
#include "resource_limits.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <errno.h>
#include <time.h>

enum audit_exit_code {
    AUDIT_EXIT_OK = 0,
    AUDIT_EXIT_USAGE = 2,
    AUDIT_EXIT_WARNING = 10,
    AUDIT_EXIT_FINDING = 11,
    AUDIT_EXIT_EXECUTION_ERROR = 12
};

static int
audit_report_exit_code(const char *response)
{
    const char *cursor;
    int warning = 0, finding = 0;

    if (!response || strncmp(response, "OK", 2) != 0) {
        if (response &&
            (strstr(response, "unsupported audit category") != NULL ||
             strstr(response, "no audit checks match selection") != NULL))
            return AUDIT_EXIT_USAGE;
        return AUDIT_EXIT_EXECUTION_ERROR;
    }
    cursor = response;
    while ((cursor = strstr(cursor, "status=")) != NULL) {
        char status[32];
        size_t length = 0;

        cursor += 7;
        while (cursor[length] != '\0' && cursor[length] != ' ' &&
               cursor[length] != '\n' && length + 1 < sizeof(status))
            length++;
        memcpy(status, cursor, length);
        status[length] = '\0';
        cursor += length;

        if (strcmp(status, "ERROR") == 0)
            return AUDIT_EXIT_EXECUTION_ERROR;
        if (strcmp(status, "FAIL") == 0 || strcmp(status, "error") == 0)
            finding = 1;
        else if (strcmp(status, "WARN") == 0 ||
                 strcmp(status, "warning") == 0 ||
                 strcmp(status, "degraded") == 0)
            warning = 1;
    }
    if (finding)
        return AUDIT_EXIT_FINDING;
    if (warning)
        return AUDIT_EXIT_WARNING;
    return AUDIT_EXIT_OK;
}

static int
run_client(int argc, char **argv, const char *config_path)
{
    char request[256], response[IPC_RESPONSE_SIZE];
    struct ab_config cfg;
    int n, first = 1;

    /*
     * STATUS is a read-only IPC query. Keep it available even when an
     * unrelated configuration option is invalid; use the standard socket
     * path in that case. When the config parses, honor its configured socket.
     */
    if (config_load(config_path, &cfg) != 0) {
        int readonly_query =
            (argc == 2 && (strcmp(argv[1], "status") == 0 ||
                            strcmp(argv[1], "audit") == 0)) ||
            (argc == 4 && strcmp(argv[1], "audit") == 0 &&
             (strcmp(argv[2], "--category") == 0 ||
              strcmp(argv[2], "--check") == 0)) ||
            (argc == 3 && strcmp(argv[1], "audit") == 0 &&
             strcmp(argv[2], "cancel") == 0) ||
            (argc == 3 && strcmp(argv[1], "ip") == 0 &&
             strcmp(argv[2], "list") == 0) ||
            ((argc == 4 || argc == 5) && strcmp(argv[1], "arp") == 0 &&
             strcmp(argv[2], "devices") == 0 &&
             strcmp(argv[3], "list") == 0) ||
            (argc >= 4 && argc <= 8 && strcmp(argv[1], "arp") == 0 &&
             strcmp(argv[2], "devices") == 0 &&
             strcmp(argv[3], "list-filtered") == 0) ||
            (argc == 5 && strcmp(argv[1], "arp") == 0 &&
             strcmp(argv[2], "devices") == 0 &&
             (strcmp(argv[3], "show") == 0 || strcmp(argv[3], "risk") == 0)) ||
            (argc == 4 && strcmp(argv[1], "arp") == 0 &&
             strcmp(argv[2], "trusted") == 0 &&
             strcmp(argv[3], "list") == 0) ||
            (argc >= 4 && argc <= 8 && strcmp(argv[1], "ipv6") == 0 &&
             strcmp(argv[2], "devices") == 0 &&
             strcmp(argv[3], "list-filtered") == 0) ||
            (argc == 5 && strcmp(argv[1], "ipv6") == 0 &&
             strcmp(argv[2], "routers") == 0 &&
             strcmp(argv[3], "trusted") == 0 &&
             strcmp(argv[4], "list") == 0);
        if (!readonly_query) {
            fprintf(stderr, "Cannot read AirBotz configuration: %s\n", config_path);
            return 1;
        }
        snprintf(cfg.socket_path, sizeof(cfg.socket_path), "/var/run/airbotz.sock");
    }
    if (argc > 1 && strcmp(argv[1], "-c") == 0)
        first = 3;
    argc -= first - 1;
    argv += first - 1;

    if (argc == 2 && strcmp(argv[1], "status") == 0) {
        snprintf(request, sizeof(request), "STATUS");
    } else if (argc == 2 && strcmp(argv[1], "audit") == 0) {
        snprintf(request, sizeof(request), "AUDIT");
    } else if (argc == 4 && strcmp(argv[1], "audit") == 0 &&
               strcmp(argv[2], "--category") == 0) {
        n = snprintf(request, sizeof(request), "AUDIT CATEGORY %s", argv[3]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 4 && strcmp(argv[1], "audit") == 0 &&
               strcmp(argv[2], "--check") == 0) {
        n = snprintf(request, sizeof(request), "AUDIT CHECK %s", argv[3]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 3 && strcmp(argv[1], "audit") == 0 &&
               strcmp(argv[2], "cancel") == 0) {
        snprintf(request, sizeof(request), "AUDIT CANCEL");
    } else if (argc == 3 && strcmp(argv[1], "ip") == 0 &&
               strcmp(argv[2], "list") == 0) {
        snprintf(request, sizeof(request), "LIST");
    } else if (argc == 5 && strcmp(argv[1], "ip") == 0 &&
               strcmp(argv[2], "add") == 0 &&
               strcmp(argv[4], "permanent") == 0) {
        n = snprintf(request, sizeof(request), "ADD_PERM %s permanent", argv[3]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 6 && strcmp(argv[1], "ip") == 0 &&
               strcmp(argv[2], "add") == 0 &&
               strcmp(argv[4], "temporary") == 0) {
        n = snprintf(request, sizeof(request), "ADD_TEMP %s temporary %s",
                     argv[3], argv[5]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 5 && strcmp(argv[1], "ip") == 0 &&
               strcmp(argv[2], "remove") == 0 &&
               strcmp(argv[4], "permanent") == 0) {
        n = snprintf(request, sizeof(request), "DEL_PERM %s permanent", argv[3]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 5 && strcmp(argv[1], "ip") == 0 &&
               strcmp(argv[2], "remove") == 0 &&
               strcmp(argv[4], "temporary") == 0) {
        n = snprintf(request, sizeof(request), "DEL_TEMP %s temporary", argv[3]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 4 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "list") == 0) {
        snprintf(request, sizeof(request), "ARP_DEVICES_LIST 0");
    } else if (argc == 5 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "list") == 0) {
        char *end = NULL;
        unsigned long offset;
        errno = 0;
        offset = strtoul(argv[4], &end, 10);
        if (errno != 0 || !end || *end != '\0' || argv[4][0] == '-' ||
            offset > 512) {
            fprintf(stderr, "Invalid inventory offset (0-512)\n");
            return 2;
        }
        n = snprintf(request, sizeof(request), "ARP_DEVICES_LIST %lu", offset);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc >= 4 && argc <= 8 &&
               strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "list-filtered") == 0) {
        char *end = NULL;
        unsigned long offset = 0;
        const char *interface_name = argc >= 5 ? argv[4] : "-";
        const char *mac = argc >= 6 ? argv[5] : "-";
        const char *order = argc >= 7 ? argv[6] : "recent";
        if (argc >= 5) {
            errno = 0;
            offset = strtoul(argv[4], &end, 10);
            if (errno == 0 && end && *end == '\0' && argv[4][0] != '-') {
                interface_name = argc >= 6 ? argv[5] : "-";
                mac = argc >= 7 ? argv[6] : "-";
                order = argc >= 8 ? argv[7] : "recent";
            } else {
                offset = 0;
                interface_name = argv[4];
                mac = argc >= 6 ? argv[5] : "-";
                order = argc >= 7 ? argv[6] : "recent";
            }
        }
        if (offset > 512 || strlen(interface_name) >= 32 ||
            (strcmp(mac, "-") != 0 && strlen(mac) != 17) ||
            (strcmp(order, "recent") != 0 && strcmp(order, "oldest") != 0)) {
            fprintf(stderr, "Invalid inventory filter; use offset, interface, MAC and recent|oldest\n");
            return 2;
        }
        n = snprintf(request, sizeof(request), "ARP_DEVICES_FILTER %lu %s %s %s",
                     offset, interface_name, mac, order);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 5 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "show") == 0) {
        n = snprintf(request, sizeof(request), "ARP_DEVICES_SHOW %s", argv[4]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 5 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "risk") == 0) {
        n = snprintf(request, sizeof(request), "ARP_DEVICES_RISK %s", argv[4]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 4 && strcmp(argv[1], "ipv6") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "list") == 0) {
        snprintf(request, sizeof(request), "IPV6_DEVICES_LIST 0");
    } else if (argc == 5 && strcmp(argv[1], "ipv6") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "list") == 0) {
        char *end = NULL;
        unsigned long offset;
        errno = 0;
        offset = strtoul(argv[4], &end, 10);
        if (errno != 0 || !end || *end != '\0' || argv[4][0] == '-' ||
            offset > 512) {
            fprintf(stderr, "Invalid IPv6 inventory offset (0-512)\n");
            return 2;
        }
        n = snprintf(request, sizeof(request), "IPV6_DEVICES_LIST %lu", offset);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc >= 4 && argc <= 8 &&
               strcmp(argv[1], "ipv6") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "list-filtered") == 0) {
        char *end = NULL;
        unsigned long offset = 0;
        const char *interface_name = "-";
        const char *mac = "-";
        const char *order = "recent";
        if (argc >= 5) {
            errno = 0;
            offset = strtoul(argv[4], &end, 10);
            if (errno == 0 && end && *end == '\0' && argv[4][0] != '-') {
                interface_name = argc >= 6 ? argv[5] : "-";
                mac = argc >= 7 ? argv[6] : "-";
                order = argc >= 8 ? argv[7] : "recent";
            } else {
                offset = 0;
                interface_name = argv[4];
                mac = argc >= 6 ? argv[5] : "-";
                order = argc >= 7 ? argv[6] : "recent";
            }
        }
        if (offset > 512 || strlen(interface_name) >= 32 ||
            (strcmp(mac, "-") != 0 && strlen(mac) != 17) ||
            (strcmp(order, "recent") != 0 && strcmp(order, "oldest") != 0)) {
            fprintf(stderr, "Invalid IPv6 inventory filter; use offset, interface, MAC and recent|oldest\n");
            return 2;
        }
        n = snprintf(request, sizeof(request), "IPV6_DEVICES_FILTER %lu %s %s %s",
                     offset, interface_name, mac, order);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 5 && strcmp(argv[1], "ipv6") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "show") == 0) {
        n = snprintf(request, sizeof(request), "IPV6_DEVICES_SHOW %s", argv[4]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 5 && strcmp(argv[1], "ipv6") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "risk") == 0) {
        n = snprintf(request, sizeof(request), "IPV6_DEVICES_RISK %s", argv[4]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 4 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "labels") == 0) {
        snprintf(request, sizeof(request), "ARP_DEVICE_LABEL_LIST");
    } else if (argc == 9 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "label") == 0 &&
               strcmp(argv[4], "set") == 0) {
        n = snprintf(request, sizeof(request), "ARP_DEVICE_LABEL_SET %s %s %s %s",
                     argv[5], argv[6], argv[7], argv[8]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 8 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "label") == 0 &&
               strcmp(argv[4], "remove") == 0) {
        n = snprintf(request, sizeof(request), "ARP_DEVICE_LABEL_REMOVE %s %s %s",
                     argv[5], argv[6], argv[7]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 4 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "trusted") == 0 &&
               strcmp(argv[3], "list") == 0) {
        snprintf(request, sizeof(request), "ARP_TRUSTED_LIST");
    } else if (argc == 6 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "trusted") == 0 &&
               strcmp(argv[3], "add") == 0) {
        n = snprintf(request, sizeof(request), "ARP_TRUSTED_ADD %s %s",
                     argv[4], argv[5]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 5 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "trusted") == 0 &&
               strcmp(argv[3], "remove") == 0) {
        n = snprintf(request, sizeof(request), "ARP_TRUSTED_REMOVE %s", argv[4]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 5 && strcmp(argv[1], "ipv6") == 0 &&
               strcmp(argv[2], "routers") == 0 &&
               strcmp(argv[3], "trusted") == 0 &&
               strcmp(argv[4], "list") == 0) {
        snprintf(request, sizeof(request), "IPV6_TRUSTED_LIST");
    } else if (argc == 7 && strcmp(argv[1], "ipv6") == 0 &&
               strcmp(argv[2], "routers") == 0 &&
               strcmp(argv[3], "trusted") == 0 &&
               strcmp(argv[4], "add") == 0) {
        n = snprintf(request, sizeof(request), "IPV6_TRUSTED_ADD %s %s",
                     argv[5], argv[6]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 6 && strcmp(argv[1], "ipv6") == 0 &&
               strcmp(argv[2], "routers") == 0 &&
               strcmp(argv[3], "trusted") == 0 &&
               strcmp(argv[4], "remove") == 0) {
        n = snprintf(request, sizeof(request), "IPV6_TRUSTED_REMOVE %s", argv[5]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 6 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "gateway") == 0 &&
               strcmp(argv[3], "confirm") == 0) {
        n = snprintf(request, sizeof(request),
                     "ARP_GATEWAY_CONFIRM %s %s", argv[4], argv[5]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 6 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "gateway") == 0 &&
               strcmp(argv[3], "reset") == 0) {
        n = snprintf(request, sizeof(request),
                     "ARP_GATEWAY_RESET %s %s", argv[4], argv[5]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else {
        fprintf(stderr,
            "Usage:\n"
            "  %s [-c config]\n"
            "  %s status\n"
            "  %s audit\n"
            "  %s audit --category <name>\n"
            "  %s audit --check <check-id>\n"
            "  %s audit cancel\n"
            "  %s ip list\n"
            "  %s ip add <address> permanent\n"
            "  %s ip add <address> temporary <seconds>\n"
            "  %s ip remove <address> permanent|temporary\n"
            "  %s arp devices list [offset]\n"
            "  %s arp devices list-filtered [offset] [interface|-] [mac|-] [recent|oldest]\n"
            "  %s arp devices show <ipv4>\n"
            "  %s arp devices risk <ipv4>\n"
            "  %s ipv6 devices list [offset]\n"
            "  %s ipv6 devices list-filtered [offset] [interface|-] [mac|-] [recent|oldest]\n"
            "  %s ipv6 devices show <ipv6>\n"
            "  %s ipv6 devices risk <ipv6>\n"
            "  %s arp devices labels\n"
            "  %s arp devices label set <interface> <ipv4> <mac> <label>\n"
            "  %s arp devices label remove <interface> <ipv4> <mac>\n"
            "  %s arp trusted list\n"
            "  %s arp trusted add <ipv4> <mac>\n"
            "  %s arp trusted remove <ipv4>\n"
            "  %s ipv6 routers trusted list\n"
            "  %s ipv6 routers trusted add <link-local-ipv6> <mac>\n"
            "  %s ipv6 routers trusted remove <link-local-ipv6>\n"
            "  %s arp gateway confirm <ipv4> <mac>\n"
            "  %s arp gateway reset <ipv4> <mac>\n",
argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0],
            argv[0], argv[0], argv[0], argv[0], argv[0],
            argv[0], argv[0], argv[0], argv[0], argv[0],
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 2;
    }

    {
        int audit_request = strncmp(request, "AUDIT", 5) == 0;
        unsigned poll_count = 0;

        if (ipc_client_request(cfg.socket_path, request,
                               response, sizeof(response)) != 0) {
            fprintf(stderr, "AirBotz daemon unavailable or control socket inaccessible\n");
            return audit_request ? AUDIT_EXIT_EXECUTION_ERROR : 1;
        }
        while (audit_request && strncmp(response, "RUNNING", 7) == 0) {
            struct timespec pause = { 0, 100000000L };
            if (poll_count++ >= 200) {
                fprintf(stderr, "Audit worker exceeded the 20-second client wait limit\n");
                return AUDIT_EXIT_EXECUTION_ERROR;
            }
            (void)nanosleep(&pause, NULL);
            if (ipc_client_request(cfg.socket_path, "AUDIT STATUS",
                                   response, sizeof(response)) != 0) {
                fprintf(stderr, "Lost contact with AirBotz while waiting for audit\n");
                return AUDIT_EXIT_EXECUTION_ERROR;
            }
        }
        fputs(response, stdout);
        if (audit_request)
            return audit_report_exit_code(response);
        return strncmp(response, "OK", 2) == 0 ? 0 : 1;
    }
}

int
main(int argc, char **argv)
{
    const char *config = "/usr/local/etc/airbotz/airbotz.conf";
    if (argc > 1 && argv[1][0] != '-')
        return run_client(argc, argv, config);
    if (argc >= 4 && strcmp(argv[1], "-c") == 0)
        return run_client(argc, argv, argv[2]);
    if (argc == 3 && strcmp(argv[1], "-c") == 0) config = argv[2];
    else if (argc != 1) {
        fprintf(stderr, "Usage: %s [-c config]\n", argv[0]);
        return 2;
    }
    if (resource_limits_apply() != 0)
        return 1;
    if (core_init(config) != 0) {
        fprintf(stderr, "AirBotz initialization failed\n");
        return 1;
    }
    core_run();
    core_shutdown();
    return 0;
}
