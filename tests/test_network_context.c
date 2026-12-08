#include "network_context.h"

#include <assert.h>
#include <stdio.h>

int
main(void)
{
    struct airbotz_network_context context;

    assert(airbotz_ipv4_in_subnet("10.26.48.64", "10.26.48.0", 23));
    assert(airbotz_ipv4_in_subnet("10.26.49.255", "10.26.48.0", 23));
    assert(!airbotz_ipv4_in_subnet("10.26.50.1", "10.26.48.0", 23));
    assert(!airbotz_ipv4_in_subnet("10.26.47.255", "10.26.48.0", 23));
    assert(airbotz_ipv4_in_subnet("192.0.2.1", "192.0.2.1", 32));
    assert(airbotz_ipv4_in_subnet("203.0.113.9", "0.0.0.0", 0));
    assert(!airbotz_ipv4_in_subnet("not-an-ip", "10.0.0.0", 8));
    assert(!airbotz_ipv4_in_subnet("10.0.0.1", "10.0.0.0", 33));

    assert(airbotz_network_context_read(NULL, &context) == -1);
    assert(airbotz_network_context_read("wlan0", NULL) == -1);

    puts("PASS: IPv4 subnet membership, including non-/24 boundaries");
    return 0;
}
