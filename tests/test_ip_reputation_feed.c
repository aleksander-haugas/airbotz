#include "ip_reputation_feed.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\n", message); \
        return 1; \
    } \
} while (0)

static int
prefix_is(const struct ip_rep_feed_prefix *prefix, int family,
    const char *address, unsigned prefix_length)
{
    unsigned char expected[16];

    memset(expected, 0, sizeof(expected));
    if (inet_pton(family, address, expected) != 1)
        return 0;
    return prefix->family == family &&
        prefix->prefix_length == prefix_length &&
        memcmp(prefix->address, expected, family == AF_INET ? 4U : 16U) == 0;
}

int
main(void)
{
    struct ip_rep_feed_prefix prefixes[8];
    size_t count = 99;
    const char feed[] =
        "# feed header\n"
        "  192.0.2.129/24  # normalized network\n"
        "192.0.2.0/24\n"
        "198.51.100.7\r\n"
        "2001:db8:abcd:12::1234/64\n"
        "2001:db8:abcd:12::/64\n"
        "2001:4860:4860::8888\n"
        "\n";

    CHECK(ip_rep_feed_parse(feed, sizeof(feed) - 1U, prefixes, 8,
        &count) == 0, "parse mixed IPv4 and IPv6 feed");
    CHECK(count == 4, "normalize and deduplicate prefixes");
    CHECK(prefix_is(&prefixes[0], AF_INET, "192.0.2.0", 24),
        "IPv4 CIDR host bits normalized");
    CHECK(prefix_is(&prefixes[1], AF_INET, "198.51.100.7", 32),
        "IPv4 address becomes host prefix");
    CHECK(prefix_is(&prefixes[2], AF_INET6, "2001:db8:abcd:12::", 64),
        "IPv6 CIDR host bits normalized");
    CHECK(prefix_is(&prefixes[3], AF_INET6, "2001:4860:4860::8888", 128),
        "IPv6 address becomes host prefix");

    {
        const char *invalid[] = {
            "example.com\n",
            "https://example.com/feed\n",
            "192.0.2.1/33\n",
            "2001:db8::1/129\n",
            "192.0.2.1/-1\n",
            "192.0.2.1/24/8\n",
            "192.0.2.1garbage\n",
            "192.0.2.1#inline-comment-without-space\n",
            "192.0.2.1\0garbage"
        };
        size_t i;

        for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            size_t length = strlen(invalid[i]);

            if (i == sizeof(invalid) / sizeof(invalid[0]) - 1U)
                length = sizeof("192.0.2.1\0garbage") - 1U;
            count = 99;
            CHECK(ip_rep_feed_parse(invalid[i], length, prefixes, 8,
                &count) == -1, "reject malformed feed record");
            CHECK(count == 0, "failed parse publishes no prefix count");
        }
    }

    {
        char long_line[IP_REP_FEED_MAX_LINE + 2U];

        memset(long_line, '1', sizeof(long_line));
        long_line[sizeof(long_line) - 1U] = '\n';
        count = 99;
        CHECK(ip_rep_feed_parse(long_line, sizeof(long_line), prefixes, 8,
            &count) == -1, "reject overlong line");
        CHECK(count == 0, "overlong line leaves count empty");
    }

    count = 99;
    CHECK(ip_rep_feed_parse("192.0.2.1\n", sizeof("192.0.2.1\n") - 1U,
        prefixes, 0, &count) == -1, "reject insufficient output capacity");
    CHECK(count == 0, "capacity failure leaves count empty");

    count = 99;
    CHECK(ip_rep_feed_parse(NULL, 1, prefixes, 8, &count) == -1,
        "reject null input with nonzero length");
    CHECK(count == 0, "null input leaves count empty");
    CHECK(ip_rep_feed_parse(NULL, 0, NULL, 0, &count) == 0 && count == 0,
        "allow empty snapshot for caller-level policy");

    puts("PASS: bounded IPv4/IPv6 feed parsing, CIDR normalization, deduplication and rejection");
    return 0;
}
