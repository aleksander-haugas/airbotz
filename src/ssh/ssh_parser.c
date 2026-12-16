#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string.h>
#include <ctype.h>
#include <limits.h>

static int is_ip_address(const char *start, size_t length,
                         char *out, size_t cap) {
    char candidate[INET6_ADDRSTRLEN];
    unsigned char address[sizeof(struct in6_addr)];

    if (length == 0 || length >= sizeof(candidate) || length >= cap)
        return 0;

    memcpy(candidate, start, length);
    candidate[length] = '\0';

    if (inet_pton(AF_INET, candidate, address) != 1 &&
        inet_pton(AF_INET6, candidate, address) != 1)
        return 0;

    memcpy(out, candidate, length + 1);
    return 1;
}

int ssh_extract_address(const char *line, char *out, size_t cap) {
    const char *search;
    const char *markers[] = { " from ", " by " };
    size_t i;

    if (!line || !out || cap < 2)
        return 0;

    for (i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        search = line;
        while ((search = strstr(search, markers[i])) != NULL) {
            const char *token;
            const char *marker = search;

            /*
             * Advance from the marker's start, not from its end. In
             * particular, a marker at the end of the string must not move
             * the next strstr() search pointer beyond the terminating NUL.
             */
            search = marker + 1;
            token = marker + strlen(markers[i]);

            /*
             * OpenSSH messages vary: "from ::1", "by invalid user
             * name ::1", or "by authenticating user name ::1".
             * Scan the remaining fields and accept only a valid IP token.
             */
            while (*token) {
                const char *end;

                while (*token && isspace((unsigned char)*token))
                    token++;
                if (!*token)
                    break;

                end = token;
                while (*end && !isspace((unsigned char)*end) && *end != ',')
                    end++;

                if (is_ip_address(token, (size_t)(end - token), out, cap))
                    return 1;

                token = end;
                if (*token == ',')
                    token++;
            }
        }
    }

    return 0;
}

const char *ssh_classify(const char *line) {
    if (!line) return "unknown";
    if (strstr(line, "Failed password") || strstr(line, "Invalid user") ||
        strstr(line, "authentication failure")) return "auth_failure";
    if (strstr(line, "Accepted password") || strstr(line, "Accepted publickey") ||
        strstr(line, "Accepted keyboard-interactive")) return "auth_success";
    if (strstr(line, "Connection closed") || strstr(line, "Disconnected from"))
        return "connection_closed";
    return "other";
}

#include "ssh_parser.h"
#include <stdio.h>
#include <stdlib.h>

static void
copy_span(char *dst, size_t cap, const char *src, size_t len)
{
    if (cap == 0)
        return;
    if (len >= cap)
        len = cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static int
next_field(const char **cursor, const char **start, size_t *length)
{
    const char *p = *cursor;
    while (*p && isspace((unsigned char)*p))
        p++;
    if (!*p)
        return 0;
    *start = p;
    while (*p && !isspace((unsigned char)*p))
        p++;
    *length = (size_t)(p - *start);
    *cursor = p;
    return 1;
}

static int
parse_port(const char *p, unsigned int *port)
{
    unsigned long value = 0;
    if (!p || !*p)
        return 0;
    while (*p) {
        if (!isdigit((unsigned char)*p))
            return 0;
        {
            unsigned long digit = (unsigned long)(*p - '0');
            if (value > (65535UL - digit) / 10UL)
                return 0;
            value = value * 10UL + digit;
        }
        p++;
    }
    if (value == 0)
        return 0;
    *port = (unsigned int)value;
    return 1;
}

static void
extract_user_and_address(struct ssh_event *event, const char *text,
                         const char *separator)
{
    const char *split = strstr(text, separator);
    const char *user = text;
    const char *end;
    const char *ip;
    size_t user_len;

    if (!split)
        return;
    user_len = (size_t)(split - user);
    while (user_len && isspace((unsigned char)user[user_len - 1]))
        user_len--;
    if (user_len >= 13 && memcmp(user, "invalid user ", 13) == 0) {
        event->invalid_user = 1;
        user += 13;
        user_len -= 13;
    }
    /*
     * OpenSSH usernames are single tokens. Do not turn malformed multi-token
     * text into an identity that could be used by detection correlation.
     */
    {
        size_t i;
        /*
         * Preserve the historical literal "invalid user" fallback when
         * OpenSSH omitted the username entirely. All other multi-token
         * identities are rejected.
         */
        if (!(user_len == sizeof("invalid user") - 1 &&
              memcmp(user, "invalid user", sizeof("invalid user") - 1) == 0)) {
            for (i = 0; i < user_len; i++) {
                if (isspace((unsigned char)user[i])) {
                    user_len = 0;
                    break;
                }
            }
        }
    }
    if (user_len && user_len < sizeof(event->username)) {
        copy_span(event->username, sizeof(event->username), user, user_len);
        event->has_username = 1;
    }

    ip = split + strlen(separator);
    while (*ip && isspace((unsigned char)*ip))
        ip++;
    end = ip;
    while (*end && !isspace((unsigned char)*end) && *end != ',')
        end++;
    if (is_ip_address(ip, (size_t)(end - ip),
                      event->address, sizeof(event->address)))
        event->has_address = 1;

    if (strncmp(end, " port ", 6) == 0) {
        const char *port_start = end + 6;
        char portbuf[6];
        const char *port_end = port_start;
        size_t port_length;
        while (*port_end && isdigit((unsigned char)*port_end))
            port_end++;
        port_length = (size_t)(port_end - port_start);

        /*
         * OpenSSH emits a decimal TCP/UDP port token. Do not let copy_span()
         * truncate an oversized token into a different, apparently valid
         * port, and require a token boundary before accepting the value.
         */
        if (port_length > 0 && port_length < sizeof(portbuf) &&
            (*port_end == '\0' || isspace((unsigned char)*port_end))) {
            copy_span(portbuf, sizeof(portbuf), port_start, port_length);
            if (parse_port(portbuf, &event->port))
                event->has_port = 1;
        }
    }
}

static int
classify_transport(struct ssh_event *event, const char *body)
{
    /* Preserve protocol direction/lifecycle events even if peer text mentions
     * a transport-like phrase such as "Connection reset". */
    if (strncmp(body, "Received disconnect from ", 25) == 0 ||
        strncmp(body, "Disconnecting:", 14) == 0 ||
        strncmp(body, "Connection closed", 17) == 0 ||
        strncmp(body, "Disconnected from",
                   sizeof("Disconnected from") - 1) == 0)
        return 0;

    if (strncmp(body, "Read from socket failed:", 24) == 0) {
        event->transport_operation = SSH_TRANSPORT_OP_READ;
    } else if (strncmp(body, "Write failed:", 13) == 0) {
        event->transport_operation = SSH_TRANSPORT_OP_WRITE;
    } else if (strncmp(body, "banner exchange:", 16) == 0) {
        event->transport_operation = SSH_TRANSPORT_OP_IDENTIFICATION;
    } else if (strncmp(body, "kex_exchange_identification",
                       sizeof("kex_exchange_identification") - 1) == 0) {
        event->transport_operation = SSH_TRANSPORT_OP_KEY_EXCHANGE;
    } else if (strncmp(body, "Unable to negotiate",
                       sizeof("Unable to negotiate") - 1) == 0 ||
               strncmp(body, "no matching ",
                       sizeof("no matching ") - 1) == 0) {
        event->transport_operation = SSH_TRANSPORT_OP_NEGOTIATION;
    }

    /*
     * Only interpret a cause when the message is anchored by a recognized
     * transport operation, or when the cause itself is the whole message
     * prefix. Incidental words in unrelated diagnostics must not promote
     * them into transport events.
     */
    if (event->transport_operation == SSH_TRANSPORT_OP_UNKNOWN &&
        strncmp(body, "Connection reset",
                sizeof("Connection reset") - 1) != 0 &&
        strncmp(body, "Connection timed out",
                sizeof("Connection timed out") - 1) != 0 &&
        strncmp(body, "Operation timed out",
                sizeof("Operation timed out") - 1) != 0 &&
        strncmp(body, "Broken pipe", sizeof("Broken pipe") - 1) != 0 &&
        strncmp(body, "End of file", sizeof("End of file") - 1) != 0 &&
        strncmp(body, "unexpected EOF", sizeof("unexpected EOF") - 1) != 0)
        return 0;

    if (strstr(body, "Connection reset by peer") != NULL ||
        strncmp(body, "Connection reset", sizeof("Connection reset") - 1) == 0) {
        event->transport_cause = SSH_TRANSPORT_CAUSE_CONNECTION_RESET;
    } else if (strstr(body, "Connection timed out") != NULL ||
               strstr(body, "Operation timed out") != NULL) {
        event->transport_cause = SSH_TRANSPORT_CAUSE_TIMEOUT;
    } else if (strstr(body, "Broken pipe") != NULL) {
        event->transport_cause = SSH_TRANSPORT_CAUSE_BROKEN_PIPE;
    } else if (strstr(body, "End of file") != NULL ||
               strstr(body, "unexpected EOF") != NULL) {
        event->transport_cause = SSH_TRANSPORT_CAUSE_EOF;
    }

    if (event->transport_operation != SSH_TRANSPORT_OP_UNKNOWN ||
        event->transport_cause != SSH_TRANSPORT_CAUSE_UNKNOWN) {
        event->type = SSH_EVENT_TRANSPORT_ERROR;
        return 1;
    }
    return 0;
}

/*
 * Decode syslogd's compressed duplicate form:
 * "message repeated N times: [ <original message>]".
 * N is the number of additional copies, not a new independent attempt.
 */
static int
unwrap_repetition_summary(const char *message, char *original,
                          size_t original_cap, unsigned int *count)
{
    static const char prefix[] = "message repeated ";
    static const char middle[] = " times: [";
    const char *p, *body, *end;
    unsigned int value = 0;
    size_t body_len;

    if (!message || !original || !count ||
        strncmp(message, prefix, sizeof(prefix) - 1) != 0)
        return 0;

    p = message + sizeof(prefix) - 1;
    if (!isdigit((unsigned char)*p))
        return 0;

    while (isdigit((unsigned char)*p)) {
        unsigned int digit = (unsigned int)(*p - '0');
        if (value > (~0U - digit) / 10U)
            return 0;
        value = value * 10U + digit;
        p++;
    }
    if (value == 0 || strncmp(p, middle, sizeof(middle) - 1) != 0)
        return 0;

    body = p + sizeof(middle) - 1;
    end = message + strlen(message);
    if (end <= body || end[-1] != ']')
        return 0;
    end--;

    while (body < end && isspace((unsigned char)*body))
        body++;
    while (end > body && isspace((unsigned char)end[-1]))
        end--;
    body_len = (size_t)(end - body);
    if (body_len == 0 || body_len >= original_cap)
        return 0;

    copy_span(original, original_cap, body, body_len);
    *count = value;
    return 1;
}

static int
extract_endpoint(struct ssh_event *event, const char *text,
                 int allow_terminal_period)
{
    const char *p = text, *end;
    char portbuf[6];
    while (*p && isspace((unsigned char)*p)) p++;
    end = p;
    while (*end && !isspace((unsigned char)*end)) end++;
    /*
     * Do not trim punctuation from the address token. The endpoint grammar
     * supplies a bare IP literal; accepting a dotted suffix here would turn
     * malformed input such as "203.0.113.8." into a valid source address.
     */
    if (is_ip_address(p, (size_t)(end - p), event->address,
                      sizeof(event->address))) event->has_address = 1;
    while (*end && isspace((unsigned char)*end)) end++;
    if (strncmp(end, "port ", 5) == 0) {
        const char *start = end + 5, *finish = start;
        size_t length;
        while (isdigit((unsigned char)*finish)) finish++;
        length = (size_t)(finish - start);
        if (length > 0 && length < sizeof(portbuf) &&
            (*finish == '\0' || isspace((unsigned char)*finish) ||
             (allow_terminal_period && *finish == '.' &&
              (finish[1] == '\0' || isspace((unsigned char)finish[1]))))) {
            copy_span(portbuf, sizeof(portbuf), start, length);
            if (parse_port(portbuf, &event->port)) event->has_port = 1;
        }
    }
    return event->has_address;
}

static int
parse_packet_length(const char *body, unsigned int *value)
{
    static const char prefix[] = "Bad packet length ";
    const char *p;
    unsigned long n = 0;
    if (strncmp(body, prefix, sizeof(prefix) - 1) != 0) return 0;
    p = body + sizeof(prefix) - 1;
    if (!isdigit((unsigned char)*p)) return 0;
    while (isdigit((unsigned char)*p)) {
        unsigned int digit = (unsigned int)(*p - '0');
        if (n > (4294967295UL - digit) / 10UL) return 0;
        n = n * 10UL + digit;
        p++;
    }
    /*
     * OpenSSH terminates this decimal field with a period, optionally
     * followed by whitespace (for example, ". [preauth]"). Require the
     * complete punctuation token so a suffix such as ".junk" is not
     * silently accepted as a valid packet length.
     */
    if (n == 0 ||
        !(*p == '\0' || isspace((unsigned char)*p) ||
          (*p == '.' && (p[1] == '\0' ||
                         isspace((unsigned char)p[1])))))
        return 0;
    *value = (unsigned int)n;
    return 1;
}

static int
parse_auth_progress(struct ssh_event *event, const char *body)
{
    const char *method;
    const char *method_end;
    const char *identity;
    size_t method_len;

    if (strncmp(body, "Partial ", 8) == 0) {
        event->type = SSH_EVENT_PARTIAL_AUTH;
        event->auth_result = SSH_AUTH_RESULT_PARTIAL;
        method = body + 8;
    } else if (strncmp(body, "Postponed ", 10) == 0) {
        event->type = SSH_EVENT_POSTPONED_AUTH;
        event->auth_result = SSH_AUTH_RESULT_POSTPONED;
        method = body + 10;
    } else {
        return 0;
    }

    method_end = strstr(method, " for ");
    if (!method_end)
        return 1;
    method_len = (size_t)(method_end - method);
    if (method_len == sizeof("password") - 1 &&
        memcmp(method, "password", method_len) == 0)
        event->auth_method = SSH_AUTH_METHOD_PASSWORD;
    else if (method_len == sizeof("publickey") - 1 &&
             memcmp(method, "publickey", method_len) == 0)
        event->auth_method = SSH_AUTH_METHOD_PUBLICKEY;
    else if ((method_len == sizeof("keyboard-interactive") - 1 &&
              memcmp(method, "keyboard-interactive", method_len) == 0) ||
             (method_len == sizeof("keyboard-interactive/pam") - 1 &&
              memcmp(method, "keyboard-interactive/pam", method_len) == 0))
        event->auth_method = SSH_AUTH_METHOD_KEYBOARD_INTERACTIVE;
    else if (method_len == sizeof("gssapi-with-mic") - 1 &&
             memcmp(method, "gssapi-with-mic", method_len) == 0)
        event->auth_method = SSH_AUTH_METHOD_GSSAPI;
    else if (method_len == sizeof("hostbased") - 1 &&
             memcmp(method, "hostbased", method_len) == 0)
        event->auth_method = SSH_AUTH_METHOD_HOSTBASED;
    else if (method_len == sizeof("none") - 1 &&
             memcmp(method, "none", method_len) == 0)
        event->auth_method = SSH_AUTH_METHOD_NONE;
    else
        return 1;

    identity = method_end + sizeof(" for ") - 1;
    extract_user_and_address(event, identity, " from ");
    return 1;
}

static int
parse_maxstartups_drop(struct ssh_event *event, const char *body)
{
    static const char prefix[] = "drop connection #";
    static const char remote_marker[] = " from [";
    static const char local_marker[] = " on [";
    const char *p, *start, *remote, *remote_end;
    const char *local, *local_end, *port_start, *port_end;
    char local_address[SSH_EVENT_IP_MAX];
    unsigned int remote_port, local_port;
    int per_source = 0;

    if (strncmp(body, prefix, sizeof(prefix) - 1) != 0)
        return 0;
    p = body + sizeof(prefix) - 1;
    start = p;
    while (isdigit((unsigned char)*p))
        p++;
    if (p == start || strncmp(p, remote_marker,
                              sizeof(remote_marker) - 1) != 0)
        return 0;

    remote = p + sizeof(remote_marker) - 1;
    remote_end = strchr(remote, ']');
    if (!remote_end || strncmp(remote_end, "]:", 2) != 0)
        return 0;
    port_start = remote_end + 2;
    port_end = port_start;
    while (isdigit((unsigned char)*port_end))
        port_end++;
    if (port_end == port_start ||
        !(*port_end == ' ' &&
          strncmp(port_end, local_marker, sizeof(local_marker) - 1) == 0))
        return 0;
    {
        char port_text[6];
        size_t n = (size_t)(port_end - port_start);
        if (n >= sizeof(port_text))
            return 0;
        copy_span(port_text, sizeof(port_text), port_start, n);
        if (!parse_port(port_text, &remote_port))
            return 0;
    }
    local = port_end + sizeof(local_marker) - 1;
    local_end = strchr(local, ']');
    if (!local_end || strncmp(local_end, "]:", 2) != 0)
        return 0;
    if (!is_ip_address(local, (size_t)(local_end - local),
                       local_address, sizeof(local_address)))
        return 0;
    port_start = local_end + 2;
    port_end = port_start;
    while (isdigit((unsigned char)*port_end))
        port_end++;
    if (port_end == port_start)
        return 0;
    {
        static const char *const per_source_reasons[] = {
            " penalty: failed authentication",
            " penalty: attempted authentication by invalid user",
            " penalty: connections without attempting authentication",
            " penalty: connection prohibited by RefuseConnection",
            " penalty: exceeded LoginGraceTime",
            " penalty: caused crash"
        };
        size_t i;
        for (i = 0; i < sizeof(per_source_reasons) /
                        sizeof(per_source_reasons[0]); i++) {
            if (strcmp(port_end, per_source_reasons[i]) == 0) {
                per_source = 1;
                break;
            }
        }
        if (!per_source &&
            strcmp(port_end, " past MaxStartups") != 0 &&
            strcmp(port_end, " Maxstartups") != 0)
            return 0;
    }
    {
        char port_text[6];
        size_t n = (size_t)(port_end - port_start);
        if (n >= sizeof(port_text))
            return 0;
        copy_span(port_text, sizeof(port_text), port_start, n);
        if (!parse_port(port_text, &local_port))
            return 0;
    }
    if (!is_ip_address(remote, (size_t)(remote_end - remote),
                       event->address, sizeof(event->address)))
        return 0;

    event->type = per_source ? SSH_EVENT_PERSOURCE_PENALTY_DROP :
                               SSH_EVENT_MAXSTARTUPS_DROP;
    event->has_address = 1;
    event->port = remote_port;
    event->has_port = 1;
    return 1;
}

static int
has_maxstartups_drop_count_suffix(const char *text)
{
    static const char suffix[] = " connections dropped";
    const char *p = text;
    if (!p || !isdigit((unsigned char)*p))
        return 0;
    while (isdigit((unsigned char)*p))
        p++;
    return strcmp(p, suffix) == 0;
}

static int
parse_cidr_token(const char *start, size_t length, int expect_ipv6)
{
    char address[SSH_EVENT_IP_MAX];
    char prefix_text[4];
    const char *slash = memchr(start, '/', length);
    size_t address_length, prefix_length;
    unsigned int prefix = 0;
    size_t i;
    int is_ipv6;

    if (!slash || slash == start)
        return 0;
    address_length = (size_t)(slash - start);
    prefix_length = length - address_length - 1;
    if (prefix_length == 0 || prefix_length >= sizeof(prefix_text) ||
        !is_ip_address(start, address_length, address, sizeof(address)))
        return 0;
    is_ipv6 = strchr(address, ':') != NULL;
    if (is_ipv6 != expect_ipv6)
        return 0;
    for (i = 0; i < prefix_length; i++) {
        unsigned int digit;
        if (!isdigit((unsigned char)slash[1 + i]))
            return 0;
        digit = (unsigned int)(slash[1 + i] - '0');
        if (prefix > (128U - digit) / 10U)
            return 0;
        prefix = prefix * 10U + digit;
    }
    return prefix <= (is_ipv6 ? 128U : 32U);
}

static int
parse_per_source_penalty_reason(const char *reason)
{
    static const char *const reasons[] = {
        "failed authentication",
        "attempted authentication by invalid user",
        "connections without attempting authentication",
        "connection prohibited by RefuseConnection",
        "exceeded LoginGraceTime",
        "caused crash"
    };
    size_t i;

    for (i = 0; i < sizeof(reasons) / sizeof(reasons[0]); i++) {
        if (strcmp(reason, reasons[i]) == 0)
            return 1;
    }
    return 0;
}

static int
parse_per_source_penalty_duration(const char *text)
{
    static const char suffix[] = " seconds for penalty: ";
    const char *p = text;
    unsigned long value = 0;

    if (!isdigit((unsigned char)*p))
        return 0;
    while (isdigit((unsigned char)*p)) {
        unsigned int digit = (unsigned int)(*p - '0');
        if (value > (UINT_MAX - digit) / 10UL)
            return 0;
        value = value * 10UL + digit;
        p++;
    }
    if (value == 0 || strncmp(p, suffix, sizeof(suffix) - 1) != 0)
        return 0;
    return parse_per_source_penalty_reason(p + sizeof(suffix) - 1);
}

/*
 * Parse the source-defined srclimit_penalise diagnostics. These describe
 * daemon-side policy state, not a new authentication attempt. The CIDR and
 * family are validated but deliberately not copied into the event identity.
 */
static int
parse_per_source_penalty_state(struct ssh_event *event, const char *body)
{
    static const char prefix[] = "srclimit_penalise: ";
    static const char deferred[] = " deferred penalty of ";
    static const char active[] = " active penalty of ";
    static const char activating[] = ": activating ";
    static const char penalty_of[] = " penalty of ";
    static const char ipv4[] = "ipv4";
    static const char ipv6[] = "ipv6";
    static const char new_ipv4[] = "ipv4: new ";
    static const char new_ipv6[] = "ipv6: new ";
    const char *p, *cidr, *cidr_end;
    int family_ipv6, activated;

    if (strncmp(body, prefix, sizeof(prefix) - 1) != 0)
        return 0;
    p = body + sizeof(prefix) - 1;

    if (strncmp(p, new_ipv4, sizeof(new_ipv4) - 1) == 0) {
        family_ipv6 = 0;
        p += sizeof(new_ipv4) - 1;
        cidr = p;
        while (*p && !isspace((unsigned char)*p))
            p++;
        cidr_end = p;
        if (!parse_cidr_token(cidr, (size_t)(cidr_end - cidr), 0))
            return 0;
        if (strncmp(p, deferred, sizeof(deferred) - 1) == 0) {
            activated = 0;
            p += sizeof(deferred) - 1;
        } else if (strncmp(p, active, sizeof(active) - 1) == 0) {
            activated = 1;
            p += sizeof(active) - 1;
        } else {
            return 0;
        }
    } else if (strncmp(p, new_ipv6, sizeof(new_ipv6) - 1) == 0) {
        family_ipv6 = 1;
        p += sizeof(new_ipv6) - 1;
        cidr = p;
        while (*p && !isspace((unsigned char)*p))
            p++;
        cidr_end = p;
        if (!parse_cidr_token(cidr, (size_t)(cidr_end - cidr), 1))
            return 0;
        if (strncmp(p, deferred, sizeof(deferred) - 1) == 0) {
            activated = 0;
            p += sizeof(deferred) - 1;
        } else if (strncmp(p, active, sizeof(active) - 1) == 0) {
            activated = 1;
            p += sizeof(active) - 1;
        } else {
            return 0;
        }
    } else {
        cidr = p;
        p = strstr(cidr, activating);
        if (!p)
            return 0;
        cidr_end = p;
        p += sizeof(activating) - 1;
        if (strncmp(p, ipv4, sizeof(ipv4) - 1) == 0 &&
            strncmp(p + sizeof(ipv4) - 1, penalty_of,
                    sizeof(penalty_of) - 1) == 0) {
            family_ipv6 = 0;
            p += sizeof(ipv4) - 1 + sizeof(penalty_of) - 1;
        } else if (strncmp(p, ipv6, sizeof(ipv6) - 1) == 0 &&
                   strncmp(p + sizeof(ipv6) - 1, penalty_of,
                           sizeof(penalty_of) - 1) == 0) {
            family_ipv6 = 1;
            p += sizeof(ipv6) - 1 + sizeof(penalty_of) - 1;
        } else {
            return 0;
        }
        if (!parse_cidr_token(cidr, (size_t)(cidr_end - cidr),
                              family_ipv6))
            return 0;
        activated = 1;
    }

    if (!parse_per_source_penalty_duration(p))
        return 0;
    event->type = activated ? SSH_EVENT_PERSOURCE_PENALTY_ACTIVATED :
                               SSH_EVENT_PERSOURCE_PENALTY_DEFERRED;
    return 1;
}

static int
is_pam_failure_summary(const char *body)
{
    static const char prefix[] = "PAM ";
    static const char suffix[] = " more authentication failures;";
    const char *count;

    if (strncmp(body, prefix, sizeof(prefix) - 1) != 0)
        return 0;
    count = body + sizeof(prefix) - 1;
    if (!isdigit((unsigned char)*count))
        return 0;
    while (isdigit((unsigned char)*count))
        count++;
    return strncmp(count, suffix, sizeof(suffix) - 1) == 0;
}

static const char *
find_pam_rhost_value(const char *message)
{
    static const char field[] = "rhost=";
    const char *p = message;

    while ((p = strstr(p, field)) != NULL) {
        if (p == message || isspace((unsigned char)p[-1]) || p[-1] == ';')
            return p + sizeof(field) - 1;
        p++;
    }
    return NULL;
}

static void
classify_message(struct ssh_event *event, const char *message)
{
    const char *p;
    const char *body = message;

    if (strstr(message, "[preauth]") != NULL)
        event->auth_phase = SSH_AUTH_PHASE_PREAUTH;

    if (strncmp(body, "error:", 6) == 0 &&
        isspace((unsigned char)body[6])) {
        event->severity = SSH_LOG_SEVERITY_ERROR;
        body += 6;
        while (*body && isspace((unsigned char)*body))
            body++;
    } else if (strncmp(body, "fatal:", 6) == 0 &&
               isspace((unsigned char)body[6])) {
        event->severity = SSH_LOG_SEVERITY_FATAL;
        body += 6;
        while (*body && isspace((unsigned char)*body))
            body++;
    }

    if (classify_transport(event, body))
        return;

    if (parse_per_source_penalty_state(event, body))
        return;

    if (parse_auth_progress(event, body))
        return;

    if (strncmp(body, "PerSourcePenalties logging rate-limited: additional ",
                sizeof("PerSourcePenalties logging rate-limited: additional ") - 1) == 0) {
        const char *count = body +
            sizeof("PerSourcePenalties logging rate-limited: additional ") - 1;
        if (has_maxstartups_drop_count_suffix(count)) {
            event->type = SSH_EVENT_PERSOURCE_PENALTY_SUMMARY;
            return;
        }
    }

    if (strcmp(body, "beginning MaxStartups throttling") == 0) {
        event->type = SSH_EVENT_MAXSTARTUPS_THROTTLING;
        return;
    }
    if (strncmp(body, "in MaxStartups throttling for ",
                sizeof("in MaxStartups throttling for ") - 1) == 0) {
        const char *count = strrchr(body, ',');
        if (count &&
            count > body + sizeof("in MaxStartups throttling for ") - 1 &&
            !isspace((unsigned char)count[-1]) && count[1] == ' ' &&
            has_maxstartups_drop_count_suffix(count + 2))
            event->type = SSH_EVENT_MAXSTARTUPS_THROTTLING;
        return;
    }
    if (strncmp(body, "exited MaxStartups throttling after ",
                sizeof("exited MaxStartups throttling after ") - 1) == 0) {
        const char *count = strrchr(body, ',');
        if (count &&
            count > body + sizeof("exited MaxStartups throttling after ") - 1 &&
            !isspace((unsigned char)count[-1]) && count[1] == ' ' &&
            has_maxstartups_drop_count_suffix(count + 2))
            event->type = SSH_EVENT_MAXSTARTUPS_RECOVERED;
        return;
    }
    if (parse_maxstartups_drop(event, body))
        return;

    if (strncmp(body, "Bad remote protocol version identification: ",
                sizeof("Bad remote protocol version identification: ") - 1) == 0) {
        const char *quoted = body +
            sizeof("Bad remote protocol version identification: ") - 1;
        const char *close;
        event->type = SSH_EVENT_BAD_PROTOCOL_VERSION;
        if (*quoted != '\'') { event->type = SSH_EVENT_UNKNOWN; return; }
        close = strrchr(quoted + 1, '\'');
        if (!close || close[1] != '\0') {
            event->type = SSH_EVENT_UNKNOWN;
            return;
        }
        {
            size_t n = (size_t)(close - (quoted + 1));
            if (n < sizeof(event->protocol_identification)) {
                copy_span(event->protocol_identification,
                          sizeof(event->protocol_identification), quoted + 1, n);
                event->has_protocol_identification = 1;
            }
        }
        return;
    }
    if (strncmp(body, "Bad protocol version identification ",
                sizeof("Bad protocol version identification ") - 1) == 0) {
        const char *quoted = body + sizeof("Bad protocol version identification ") - 1;
        const char *close;
        event->type = SSH_EVENT_BAD_PROTOCOL_VERSION;
        if (*quoted != '\'') { event->type = SSH_EVENT_UNKNOWN; return; }
        close = strrchr(quoted + 1, '\'');
        if (!close) { event->type = SSH_EVENT_UNKNOWN; return; }
        {
            size_t n = (size_t)(close - (quoted + 1));
            if (n < sizeof(event->protocol_identification)) {
                copy_span(event->protocol_identification,
                          sizeof(event->protocol_identification), quoted + 1, n);
                event->has_protocol_identification = 1;
            }
        }
        if (strncmp(close + 1, " from ", 6) == 0)
            (void)extract_endpoint(event, close + 7, 0);
        return;
    }
    if (strncmp(body, "Bad packet length ", 18) == 0) {
        if (parse_packet_length(body, &event->packet_length)) {
            event->type = SSH_EVENT_BAD_PACKET_LENGTH;
            event->has_packet_length = 1;
        }
        return;
    }
    if (strcmp(body, "Corrupted MAC on input. [preauth]") == 0 ||
        strcmp(body, "Corrupted MAC on input.") == 0) {
        event->type = SSH_EVENT_CORRUPTED_MAC;
        return;
    }
    if (strncmp(body, "Server listening on ",
                sizeof("Server listening on ") - 1) == 0) {
        event->type = SSH_EVENT_SERVER_LISTENING;
        (void)extract_endpoint(event, body + sizeof("Server listening on ") - 1, 1);
        return;
    }
    if (strcmp(body, "syslogin_perform_logout: logout() returned an error") == 0) {
        event->type = SSH_EVENT_SYSLOGIN_LOGOUT_ERROR;
        return;
    }

    if (strncmp(body, "Failed password for ", 20) == 0) {
        event->type = SSH_EVENT_FAILED_PASSWORD;
        event->auth_result = SSH_AUTH_RESULT_FAILED;
        event->auth_method = SSH_AUTH_METHOD_PASSWORD;
        extract_user_and_address(event, body + 20, " from ");
    } else if (strncmp(body, "Failed publickey for ",
                       sizeof("Failed publickey for ") - 1) == 0) {
        event->type = SSH_EVENT_FAILED_PUBLICKEY;
        event->auth_result = SSH_AUTH_RESULT_FAILED;
        event->auth_method = SSH_AUTH_METHOD_PUBLICKEY;
        extract_user_and_address(event,
            body + sizeof("Failed publickey for ") - 1, " from ");
    } else if (strncmp(body, "Failed keyboard-interactive/pam for ",
                       sizeof("Failed keyboard-interactive/pam for ") - 1) == 0) {
        event->type = SSH_EVENT_FAILED_KEYBOARD_INTERACTIVE;
        event->auth_result = SSH_AUTH_RESULT_FAILED;
        event->auth_method = SSH_AUTH_METHOD_KEYBOARD_INTERACTIVE;
        extract_user_and_address(event,
            body + sizeof("Failed keyboard-interactive/pam for ") - 1, " from ");
    } else if (strncmp(body, "Failed gssapi-with-mic for ",
                       sizeof("Failed gssapi-with-mic for ") - 1) == 0) {
        event->type = SSH_EVENT_FAILED_GSSAPI;
        event->auth_result = SSH_AUTH_RESULT_FAILED;
        event->auth_method = SSH_AUTH_METHOD_GSSAPI;
        extract_user_and_address(event,
            body + sizeof("Failed gssapi-with-mic for ") - 1, " from ");
    } else if (strncmp(body, "Failed hostbased for ",
                       sizeof("Failed hostbased for ") - 1) == 0) {
        event->type = SSH_EVENT_FAILED_HOSTBASED;
        event->auth_result = SSH_AUTH_RESULT_FAILED;
        event->auth_method = SSH_AUTH_METHOD_HOSTBASED;
        extract_user_and_address(event,
            body + sizeof("Failed hostbased for ") - 1, " from ");
    } else if (strncmp(body, "Failed none for ", 16) == 0) {
        event->type = SSH_EVENT_FAILED_NONE;
        event->auth_result = SSH_AUTH_RESULT_FAILED;
        event->auth_method = SSH_AUTH_METHOD_NONE;
        extract_user_and_address(event, body + 16, " from ");
    } else if (strncmp(body, "Accepted password for ", 22) == 0) {
        event->type = SSH_EVENT_ACCEPTED_PASSWORD;
        event->auth_result = SSH_AUTH_RESULT_ACCEPTED;
        event->auth_method = SSH_AUTH_METHOD_PASSWORD;
        extract_user_and_address(event, body + 22, " from ");
    } else if (strncmp(body, "Accepted publickey for ", 23) == 0) {
        event->type = SSH_EVENT_ACCEPTED_PUBLICKEY;
        event->auth_result = SSH_AUTH_RESULT_ACCEPTED;
        event->auth_method = SSH_AUTH_METHOD_PUBLICKEY;
        extract_user_and_address(event, body + 23, " from ");
    } else if (strncmp(body, "Accepted keyboard-interactive for ",
                       sizeof("Accepted keyboard-interactive for ") - 1) == 0 ||
               strncmp(body, "Accepted keyboard-interactive/pam for ",
                       sizeof("Accepted keyboard-interactive/pam for ") - 1) == 0) {
        const size_t prefix_len =
            strncmp(body, "Accepted keyboard-interactive/pam for ",
                    sizeof("Accepted keyboard-interactive/pam for ") - 1) == 0
                ? sizeof("Accepted keyboard-interactive/pam for ") - 1
                : sizeof("Accepted keyboard-interactive for ") - 1;
        event->type = SSH_EVENT_ACCEPTED_KEYBOARD_INTERACTIVE;
        event->auth_result = SSH_AUTH_RESULT_ACCEPTED;
        event->auth_method = SSH_AUTH_METHOD_KEYBOARD_INTERACTIVE;
        extract_user_and_address(event, body + prefix_len, " from ");
    } else if (strncmp(body, "Accepted hostbased for ",
                       sizeof("Accepted hostbased for ") - 1) == 0) {
        event->type = SSH_EVENT_ACCEPTED_HOSTBASED;
        event->auth_result = SSH_AUTH_RESULT_ACCEPTED;
        event->auth_method = SSH_AUTH_METHOD_HOSTBASED;
        extract_user_and_address(event,
            body + sizeof("Accepted hostbased for ") - 1, " from ");
    } else if (strncmp(body, "Accepted gssapi-with-mic for ",
                       sizeof("Accepted gssapi-with-mic for ") - 1) == 0) {
        event->type = SSH_EVENT_ACCEPTED_GSSAPI;
        event->auth_result = SSH_AUTH_RESULT_ACCEPTED;
        event->auth_method = SSH_AUTH_METHOD_GSSAPI;
        extract_user_and_address(event,
            body + sizeof("Accepted gssapi-with-mic for ") - 1, " from ");
    } else if (strncmp(body, "Invalid user ", 13) == 0) {
        event->type = SSH_EVENT_INVALID_USER;
        event->invalid_user = 1;
        extract_user_and_address(event, body + 13, " from ");
    } else if (strncmp(body, "input_userauth_request: invalid user ", 37) == 0) {
        const char *username = body + 37;
        const char *username_end = username;
        const char *suffix;
        event->type = SSH_EVENT_INVALID_USER;
        event->invalid_user = 1;
        while (*username_end && !isspace((unsigned char)*username_end))
            username_end++;
        suffix = username_end;
        while (*suffix && isspace((unsigned char)*suffix))
            suffix++;
        /*
         * The username is one token. After it, accept only the optional
         * OpenSSH [preauth] marker; malformed extra identity tokens must not
         * be truncated into a different username.
         */
        if (username_end > username &&
            (size_t)(username_end - username) < sizeof(event->username) &&
            (*suffix == '\0' ||
             strcmp(suffix, "[preauth]") == 0)) {
            copy_span(event->username, sizeof(event->username), username,
                      (size_t)(username_end - username));
            event->has_username = 1;
        }
    } else if (strncmp(body, "Disconnecting:", 14) == 0) {
        event->type = SSH_EVENT_SERVER_DISCONNECT;
    } else if (strncmp(body, "Received disconnect from ", 25) == 0) {
        const char *address_end;
        const char *cursor;
        const char *port_start;
        const char *port_end;
        const char *code_start;
        const char *code_end;
        const char *reason_start;
        const char *reason_end;
        char port_buffer[8];
        unsigned int reason_code = 0;
        int invalid_port = 0;

        event->type = SSH_EVENT_RECEIVED_DISCONNECT;
        p = body + 25;
        address_end = p;
        while (*address_end &&
               !isspace((unsigned char)*address_end) &&
               !(address_end[0] == ':' && address_end[1] == ' '))
            address_end++;
        if (is_ip_address(p, (size_t)(address_end - p),
                          event->address, sizeof(event->address)))
            event->has_address = 1;

        cursor = address_end;
        while (*cursor && isspace((unsigned char)*cursor))
            cursor++;
        if (strncmp(cursor, "port ", 5) == 0) {
            port_start = cursor + 5;
            port_end = port_start;
            invalid_port = 1;
            while (*port_end && isdigit((unsigned char)*port_end))
                port_end++;
            if (port_end > port_start &&
                (size_t)(port_end - port_start) < sizeof(port_buffer) &&
                (*port_end == '\0' || isspace((unsigned char)*port_end) ||
                 (port_end[0] == ':' && port_end[1] == ' '))) {
                copy_span(port_buffer, sizeof(port_buffer), port_start,
                          (size_t)(port_end - port_start));
                if (parse_port(port_buffer, &event->port)) {
                    event->has_port = 1;
                    invalid_port = 0;
                }
            }
            cursor = port_end;
            while (*cursor && isspace((unsigned char)*cursor))
                cursor++;
        }

        /*
         * The reason-code suffix belongs to the same endpoint grammar.
         * Do not salvage it when an explicitly supplied source port is
         * malformed, out of range, or too large to validate completely.
         */
        if (!invalid_port && cursor[0] == ':' && cursor[1] == ' ') {
            code_start = cursor + 2;
            code_end = code_start;
            while (*code_end && isdigit((unsigned char)*code_end))
                code_end++;
            if (code_end > code_start && code_end[0] == ':' &&
                code_end[1] == ' ') {
                const char *digit;
                int valid_code = 1;
                for (digit = code_start; digit < code_end; digit++) {
                    unsigned int value = (unsigned int)(*digit - '0');
                    if (reason_code > (255U - value) / 10U) {
                        valid_code = 0;
                        break;
                    }
                    reason_code = reason_code * 10U + value;
                }
                if (valid_code) {
                    event->disconnect_reason_code = reason_code;
                    event->has_disconnect_reason_code = 1;
                    reason_start = code_end + 2;
                    reason_end = strstr(reason_start, " [preauth]");
                    /*
                     * OpenSSH places [preauth] only at the end of this
                     * diagnostic. Do not silently discard arbitrary text
                     * after the marker and expose a truncated reason.
                     */
                    if (reason_end &&
                        strcmp(reason_end, " [preauth]") != 0) {
                        reason_end = NULL;
                    } else if (!reason_end) {
                        reason_end = reason_start + strlen(reason_start);
                    }
                    if (reason_end) {
                        while (reason_end > reason_start &&
                               isspace((unsigned char)reason_end[-1]))
                            reason_end--;
                        if (reason_end > reason_start &&
                            (size_t)(reason_end - reason_start) <
                                sizeof(event->disconnect_reason)) {
                            copy_span(event->disconnect_reason,
                                      sizeof(event->disconnect_reason),
                                      reason_start,
                                      (size_t)(reason_end - reason_start));
                            event->has_disconnect_reason_text = 1;
                        }
                    } else {
                        /* The reason suffix is malformed; retain endpoint
                         * classification but expose no reason code/text. */
                        event->has_disconnect_reason_code = 0;
                    }
                }
            }
        }
    } else if (strncmp(body, "Access denied for user ",
                       sizeof("Access denied for user ") - 1) == 0) {
        const char *username = body + sizeof("Access denied for user ") - 1;
        const char *end = username;
        static const char suffix[] = " by PAM account configuration";
        event->type = SSH_EVENT_PAM_ACCOUNT_DENIED;
        while (*end && !isspace((unsigned char)*end))
            end++;
        if (end > username && (size_t)(end - username) <
            sizeof(event->username) &&
            (strcmp(end, suffix) == 0 ||
             (strncmp(end, suffix, sizeof(suffix) - 1) == 0 &&
              strcmp(end + sizeof(suffix) - 1, " [preauth]") == 0))) {
            copy_span(event->username, sizeof(event->username), username,
                      (size_t)(end - username));
            event->has_username = 1;
        }
    } else if (strncmp(body, "PAM: pam_open_session():",
                       sizeof("PAM: pam_open_session():") - 1) == 0 ||
               strncmp(body, "PAM: pam_setcred():",
                       sizeof("PAM: pam_setcred():") - 1) == 0) {
        event->type = SSH_EVENT_PAM_SESSION_ERROR;
    } else if (strncmp(body, "pam_unix(sshd:auth): check pass;",
                       sizeof("pam_unix(sshd:auth): check pass;") - 1) == 0) {
        event->type = SSH_EVENT_PAM_CHECK_PASS;
    } else if (is_pam_failure_summary(body)) {
        event->type = SSH_EVENT_PAM_FAILURE_SUMMARY;
    } else if (strncmp(body, "PAM service(sshd) ignoring max retries;", 39) == 0) {
        event->type = SSH_EVENT_PAM_MAX_RETRIES;
    } else if (strncmp(body, "pam_unix(sshd:auth): authentication failure;",
                       sizeof("pam_unix(sshd:auth): authentication failure;") - 1) == 0) {
        event->type = SSH_EVENT_PAM_AUTH_FAILURE;
        p = find_pam_rhost_value(body);
        if (p &&
            is_ip_address(p, strcspn(p, " \t;"),
                          event->address, sizeof(event->address)))
            event->has_address = 1;
    } else if (strncmp(body, "reverse mapping checking getaddrinfo for ",
                       sizeof("reverse mapping checking getaddrinfo for ") - 1) == 0) {
        static const char source_suffix[] = " failed.";
        static const char legacy_suffix[] =
            " failed - POSSIBLE BREAK-IN ATTEMPT!";
        const char *hostname = body +
            sizeof("reverse mapping checking getaddrinfo for ") - 1;
        const char *open_bracket = strchr(hostname, '[');
        const char *close_bracket =
            open_bracket ? strchr(open_bracket + 1, ']') : NULL;
        const char *scan;
        int valid_hostname = open_bracket != NULL &&
            open_bracket - hostname >= 2 && open_bracket[-1] == ' ';
        for (scan = hostname;
             valid_hostname && scan < open_bracket - 1; scan++) {
            if (isspace((unsigned char)*scan))
                valid_hostname = 0;
        }
        if (valid_hostname && close_bracket &&
            (strcmp(close_bracket + 1, source_suffix) == 0 ||
             strcmp(close_bracket + 1, legacy_suffix) == 0) &&
            is_ip_address(open_bracket + 1,
                          (size_t)(close_bracket - open_bracket - 1),
                          event->address, sizeof(event->address))) {
            event->type = SSH_EVENT_REVERSE_DNS_WARNING;
            event->has_address = 1;
        }
    } else if (strncmp(body, "Address ", 8) == 0) {
        static const char suffix[] =
            "but this does not map back to the address - POSSIBLE BREAK-IN ATTEMPT!";
        const char *address = body + 8;
        const char *address_end = address;
        while (*address_end && !isspace((unsigned char)*address_end))
            address_end++;
        if (strncmp(address_end, " maps to ", 9) == 0) {
            const char *mapping = address_end + 9;
            const char *suffix_pos = strstr(mapping, ", ");
            const char *mapping_scan;
            int valid_mapping = suffix_pos != NULL && suffix_pos > mapping;

            /*
             * The mapped hostname is one non-empty token before the exact
             * warning suffix. Reject malformed empty/whitespace/comma forms
             * rather than classifying them as a genuine reverse-DNS warning.
             */
            for (mapping_scan = mapping;
                 valid_mapping && mapping_scan < suffix_pos;
                 mapping_scan++) {
                if (isspace((unsigned char)*mapping_scan) ||
                    *mapping_scan == ',')
                    valid_mapping = 0;
            }

            if (valid_mapping && strcmp(suffix_pos + 2, suffix) == 0 &&
                is_ip_address(address, (size_t)(address_end - address),
                              event->address, sizeof(event->address))) {
                event->type = SSH_EVENT_REVERSE_DNS_WARNING;
                event->has_address = 1;
            }
        }
    } else if (strncmp(body, "Did not receive identification string from ", 43) == 0) {
        const char *address_start = body + 43;
        const char *address_end = address_start;
        event->type = SSH_EVENT_IDENTIFICATION_MISSING;
        while (*address_end && !isspace((unsigned char)*address_end))
            address_end++;
        if (is_ip_address(address_start,
                          (size_t)(address_end - address_start),
                          event->address, sizeof(event->address)))
            event->has_address = 1;
    } else if (strncmp(body, "Connection closed", 17) == 0 ||
               strncmp(body, "Disconnected from",
                       sizeof("Disconnected from") - 1) == 0) {
        event->type = SSH_EVENT_CONNECTION_CLOSED;
        if (ssh_extract_address(body, event->address,
                                sizeof(event->address)))
            event->has_address = 1;
    } else if (strncmp(body,
                       "pam_unix(sshd:session): session opened for user ",
                       sizeof("pam_unix(sshd:session): session opened for user ") - 1) == 0 ||
               strncmp(body,
                       "pam_unix(sshd:session): session closed for user ",
                       sizeof("pam_unix(sshd:session): session closed for user ") - 1) == 0) {
        static const char session_prefix[] = "pam_unix(sshd:session): ";
        const char *session = body + sizeof(session_prefix) - 1;
        const char *u = session + 24;
        const char *e = u;
        const char *suffix;
        int valid_suffix = 0;
        event->type = strncmp(session, "session opened for user ", 24) == 0 ?
            SSH_EVENT_SESSION_OPENED : SSH_EVENT_SESSION_CLOSED;
        while (*e && !isspace((unsigned char)*e))
            e++;
        suffix = e;
        while (*suffix && isspace((unsigned char)*suffix))
            suffix++;
        if (*suffix == '\0') {
            valid_suffix = 1;
        } else if (strncmp(suffix, "by (uid=", 8) == 0) {
            const char *uid = suffix + 8;
            const char *uid_end = uid;
            while (isdigit((unsigned char)*uid_end))
                uid_end++;
            valid_suffix = uid_end > uid && uid_end[0] == ')' &&
                uid_end[1] == '\0';
        }
        /*
         * PAM session messages carry one username, optionally followed by
         * the exact "by (uid=N)" attribution. Do not truncate malformed
         * multi-token text into a different session identity.
         */
        if (valid_suffix && e > u &&
            (size_t)(e - u) < sizeof(event->username)) {
            copy_span(event->username, sizeof(event->username), u,
                      (size_t)(e - u));
            event->has_username = 1;
        }
    } else if (event->severity == SSH_LOG_SEVERITY_FATAL) {
        event->type = SSH_EVENT_SSHD_FATAL;
    } else if (event->severity == SSH_LOG_SEVERITY_ERROR) {
        event->type = SSH_EVENT_SSHD_ERROR;
    }
}

static int
parse_decimal_range(const char *text, size_t length,
                    unsigned int minimum, unsigned int maximum,
                    unsigned int *value)
{
    size_t i;
    unsigned int result = 0;

    if (!text || length == 0 || !value)
        return 0;
    for (i = 0; i < length; i++) {
        unsigned int digit;
        if (!isdigit((unsigned char)text[i]))
            return 0;
        digit = (unsigned int)(text[i] - '0');
        if (digit > maximum || result > (maximum - digit) / 10U)
            return 0;
        result = result * 10U + digit;
    }
    if (result < minimum || result > maximum)
        return 0;
    *value = result;
    return 1;
}

static int
valid_month(const char *month)
{
    static const char *const months[] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    size_t i;

    for (i = 0; i < sizeof(months) / sizeof(months[0]); i++) {
        if (memcmp(month, months[i], 3) == 0)
            return 1;
    }
    return 0;
}

static unsigned int
month_max_day(const char *month)
{
    if (memcmp(month, "Feb", 3) == 0)
        return 29U;
    if (memcmp(month, "Apr", 3) == 0 ||
        memcmp(month, "Jun", 3) == 0 ||
        memcmp(month, "Sep", 3) == 0 ||
        memcmp(month, "Nov", 3) == 0)
        return 30U;
    return 31U;
}

static int
is_sshd_process_candidate(const char *field, size_t length)
{
    return length >= 4 && memcmp(field, "sshd", 4) == 0;
}

static int
valid_process_field(const char *field, size_t length,
                    char *pid_out, size_t pid_cap,
                    enum ssh_process_kind *process_kind)
{
    size_t prefix_len;
    size_t pid_len;
    unsigned int pid_value;

    if (length > 5 && memcmp(field, "sshd[", 5) == 0) {
        prefix_len = 5;
        *process_kind = SSH_PROCESS_SSHD;
    } else if (length > 13 &&
               memcmp(field, "sshd-session[", 13) == 0) {
        prefix_len = 13;
        *process_kind = SSH_PROCESS_SSHD_SESSION;
    } else if (length > 10 &&
               memcmp(field, "sshd-auth[", 10) == 0) {
        prefix_len = 10;
        *process_kind = SSH_PROCESS_SSHD_AUTH;
    } else {
        return 0;
    }

    if (field[length - 1] != ':')
        return 0;
    if (length < prefix_len + 3 ||
        field[length - 2] != ']')
        return 0;

    pid_len = length - prefix_len - 2;
    if (pid_len == 0 || pid_len >= pid_cap ||
        !parse_decimal_range(field + prefix_len, pid_len,
                             1U, 2147483647U, &pid_value))
        return 0;

    copy_span(pid_out, pid_cap, field + prefix_len, pid_len);
    return 1;
}

static int
ssh_parse_record_cstr(const char *line, struct ssh_event *event)
{
    const char *cursor, *field, *month_start;
    const char *day_start, *time_start, *hostname_start = NULL;
    const char *process_start, *message_start, *end, *record_end, *scan;
    size_t length, day_len, time_len, hostname_len = 0, process_len;
    char parsed_pid[SSH_EVENT_PID_MAX];
    enum ssh_process_kind parsed_process_kind = SSH_PROCESS_UNKNOWN;
    size_t message_len;
    unsigned int day, hour, minute, second;
    char timestamp[SSH_EVENT_TIME_MAX];
    char message[SSH_EVENT_MESSAGE_MAX];
    char normalized_message[SSH_EVENT_MESSAGE_MAX];
    unsigned int repetition_count = 0;

    if (!line || !event)
        return -1;
    memset(event, 0, sizeof(*event));
    event->type = SSH_EVENT_UNKNOWN;

    /*
     * Permit one optional LF, CRLF, or CR record terminator, but reject
     * embedded line breaks anywhere in the syslog envelope or message.
     * Otherwise next_field() could silently parse across record boundaries.
     */
    record_end = line + strlen(line);
    if (record_end > line && record_end[-1] == '\n') {
        record_end--;
        if (record_end > line && record_end[-1] == '\r')
            record_end--;
    } else if (record_end > line && record_end[-1] == '\r') {
        record_end--;
    }
    for (scan = line; scan < record_end; scan++) {
        if (*scan == '\r' || *scan == '\n')
            return -1;
    }

    cursor = line;
    if (!next_field(&cursor, &field, &length) || length != 3 ||
        !valid_month(field))
        return -1;
    month_start = field;

    if (!next_field(&cursor, &day_start, &day_len) ||
        !next_field(&cursor, &time_start, &time_len) ||
        !next_field(&cursor, &field, &length))
        return -1;

    if (day_len > 2 ||
        !parse_decimal_range(day_start, day_len, 1U,
                             month_max_day(month_start), &day) ||
        time_len != 8 || time_start[2] != ':' || time_start[5] != ':' ||
        !parse_decimal_range(time_start, 2, 0U, 23U, &hour) ||
        !parse_decimal_range(time_start + 3, 2, 0U, 59U, &minute) ||
        !parse_decimal_range(time_start + 6, 2, 0U, 59U, &second))
        return -1;

    if (snprintf(timestamp, sizeof(timestamp), "%.*s %.*s %.*s",
                 3, month_start, (int)day_len, day_start,
                 (int)time_len, time_start) < 0)
        return -1;
    copy_span(event->timestamp, sizeof(event->timestamp),
              timestamp, strlen(timestamp));
    event->has_timestamp = 1;

    /*
     * auth.log also contains sudo, PackageKit, newsyslog and other services.
     * Accept both hostname-less sshd records and hostname-prefixed records,
     * but distinguish a valid non-sshd syslog envelope (ignored) from a
     * malformed token that claims to be an sshd process (rejected).
     */
    process_start = field;
    process_len = length;
    if (!is_sshd_process_candidate(process_start, process_len)) {
        hostname_start = field;
        hostname_len = length;
        if (hostname_len == 0 || hostname_len >= sizeof(event->hostname))
            return -1;
        if (!next_field(&cursor, &process_start, &process_len) ||
            !is_sshd_process_candidate(process_start, process_len))
            return 1;
    }
    if (!valid_process_field(process_start, process_len,
                             parsed_pid, sizeof(parsed_pid),
                             &parsed_process_kind))
        return -1;
    if (hostname_start) {
        copy_span(event->hostname, sizeof(event->hostname),
                  hostname_start, hostname_len);
    }
    copy_span(event->pid, sizeof(event->pid), parsed_pid, strlen(parsed_pid));
    event->process_kind = parsed_process_kind;
    event->has_pid = 1;

    message_start = cursor;
    while (*message_start && isspace((unsigned char)*message_start))
        message_start++;
    end = message_start + strlen(message_start);
    while (end > message_start &&
           (end[-1] == '\r' || end[-1] == '\n'))
        end--;
    message_len = (size_t)(end - message_start);

    if (message_len == 0 || message_len >= sizeof(message))
        return -1;
    {
        const char *scan;
        for (scan = message_start; scan < end; scan++) {
            if (*scan == '\r' || *scan == '\n')
                return -1;
        }
    }

    copy_span(message, sizeof(message), message_start, message_len);
    if (unwrap_repetition_summary(message, normalized_message,
                                  sizeof(normalized_message),
                                  &repetition_count)) {
        event->is_repetition_summary = 1;
        event->repetition_count = repetition_count;
        copy_span(event->message, sizeof(event->message),
                  normalized_message, strlen(normalized_message));
        classify_message(event, normalized_message);
    } else {
        copy_span(event->message, sizeof(event->message), message, message_len);
        classify_message(event, message);
    }
    return 0;
}


#define SSH_PARSE_RECORD_MAX 4096U

int
ssh_parse_record_n(const void *data, size_t length, struct ssh_event *event)
{
    char *record;
    int result;

    if (!event)
        return -1;
    memset(event, 0, sizeof(*event));
    event->type = SSH_EVENT_UNKNOWN;

    if (!data || length == 0 || length > SSH_PARSE_RECORD_MAX ||
        memchr(data, '\0', length) != NULL)
        return -1;

    record = malloc(length + 1);
    if (!record)
        return -1;
    memcpy(record, data, length);
    record[length] = '\0';

    result = ssh_parse_record_cstr(record, event);
    free(record);
    return result;
}

int
ssh_parse_record(const char *line, struct ssh_event *event)
{
    if (!line || !event)
        return -1;
    return ssh_parse_record_cstr(line, event);
}
