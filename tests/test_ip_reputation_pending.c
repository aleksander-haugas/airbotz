#include "ip_reputation_pending.h"

#include <assert.h>
#include <stdio.h>

int
main(void)
{
    struct ip_rep_pending pending;
    size_t i;
    char address[STORAGE_IP_LEN];

    ip_rep_pending_init(&pending);
    assert(ip_rep_pending_count(&pending) == 0);
    assert(ip_rep_pending_add(&pending, "spamcop_scbl", "8.8.8.8") == 0);
    assert(ip_rep_pending_add(&pending, "spamcop_scbl", "8.8.8.8") == 1);
    assert(ip_rep_pending_add(&pending, "abuseipdb", "8.8.8.8") == 0);
    assert(ip_rep_pending_add(&pending, "spamcop_scbl", "1.1.1.1") == 0);
    assert(ip_rep_pending_count(&pending) == 3);
    assert(ip_rep_pending_contains(&pending, "spamcop_scbl", "8.8.8.8"));
    assert(!ip_rep_pending_contains(&pending, "abuseipdb", "1.1.1.1"));
    assert(ip_rep_pending_remove(&pending, "spamcop_scbl", "8.8.8.8") == 0);
    assert(ip_rep_pending_remove(&pending, "spamcop_scbl", "8.8.8.8") == 1);
    assert(ip_rep_pending_contains(&pending, "abuseipdb", "8.8.8.8"));
    assert(ip_rep_pending_count(&pending) == 2);

    assert(ip_rep_pending_add(&pending, "unknown", "9.9.9.9") == -1);
    assert(ip_rep_pending_add(&pending, "spamcop_scbl", "192.168.1.1") == -1);
    assert(ip_rep_pending_add(&pending, "spamcop_scbl", "not-an-ip") == -1);
    assert(ip_rep_pending_add(&pending, "spamcop_scbl", "") == -1);

    ip_rep_pending_init(&pending);
    for (i = 0; i < IP_REP_PENDING_MAX; i++) {
        (void)snprintf(address, sizeof(address), "8.%u.%u.%u",
            (unsigned)(i / 250U), (unsigned)(i % 250U), 1U);
        assert(ip_rep_pending_add(&pending, "spamcop_scbl", address) == 0);
    }
    assert(ip_rep_pending_count(&pending) == IP_REP_PENDING_MAX);
    assert(ip_rep_pending_add(&pending, "spamcop_scbl", "9.9.9.9") == -1);
    assert(ip_rep_pending_remove(&pending, "spamcop_scbl", "8.0.0.1") == 0);
    assert(ip_rep_pending_add(&pending, "spamcop_scbl", "9.9.9.9") == 0);
    assert(ip_rep_pending_count(&pending) == IP_REP_PENDING_MAX);

    puts("PASS: IP reputation pending tracker deduplication, provider isolation and bounded capacity");
    return 0;
}
