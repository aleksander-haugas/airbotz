#include "ip_reputation_feed_cycle_state.h"
#include <stdio.h>
#include <string.h>
#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); return 1; } } while (0)
int main(void)
{
    struct ip_rep_feed_cycle_persisted_state in[2], out[2], bad[2];
    char data[IP_REP_FEED_CYCLE_STATE_MAX_BYTES], altered[IP_REP_FEED_CYCLE_STATE_MAX_BYTES];
    size_t length = 0, count = 0;
    memset(in, 0, sizeof(in));
    strcpy(in[0].source_id, "ipsum_daily");
    in[0].state.last_result = IP_REP_FEED_CYCLE_RETRY;
    in[0].state.consecutive_failures = 2;
    in[0].state.retry_after = 1300;
    in[0].state.last_attempt_at = 1000;
    in[0].state.last_success_at = 900;
    strcpy(in[1].source_id, "malicious_feed");
    in[1].state.last_result = IP_REP_FEED_CYCLE_SUCCESS;
    in[1].state.last_attempt_at = 1200;
    in[1].state.last_success_at = 1200;
    CHECK(ip_rep_feed_cycle_state_encode(in, 2, data, sizeof(data), &length) == 0, "encode");
    CHECK(ip_rep_feed_cycle_state_decode(data, length, out, 2, &count) == 0, "decode");
    CHECK(count == 2 && !strcmp(out[0].source_id, in[0].source_id) &&
        out[0].state.retry_after == 1300 && out[0].state.consecutive_failures == 2,
        "retry state round trip");
    CHECK(!strcmp(out[1].source_id, in[1].source_id) &&
        out[1].state.last_success_at == 1200, "success state round trip");
    CHECK(ip_rep_feed_cycle_state_decode(data, length - 1, out, 2, &count) != 0 &&
        count == 0, "truncated record rejected");
    memcpy(altered, data, length);
    altered[0] = 'X';
    CHECK(ip_rep_feed_cycle_state_decode(altered, length, out, 2, &count) != 0,
        "unknown version rejected");
    memcpy(altered, data, length);
    {
        char *p = strstr(altered, "malicious_feed");
        CHECK(p != NULL, "second record exists");
        memcpy(p, "ipsum_daily", strlen("ipsum_daily"));
    }
    CHECK(ip_rep_feed_cycle_state_decode(altered, length, out, 2, &count) != 0,
        "duplicate source IDs rejected");
    memcpy(bad, in, sizeof(in));
    strcpy(bad[1].source_id, "bad/id");
    CHECK(ip_rep_feed_cycle_state_encode(bad, 2, data, sizeof(data), &length) != 0,
        "unsafe source ID rejected");
    memcpy(bad, in, sizeof(in));
    bad[0].state.retry_after = 1000;
    CHECK(ip_rep_feed_cycle_state_encode(bad, 2, data, sizeof(data), &length) != 0,
        "inconsistent retry timestamps rejected");
    CHECK(ip_rep_feed_cycle_state_encode(in, 2, data, 8, &length) != 0,
        "small output buffer rejected");
    puts("PASS: feed cycle state codec round-trip, versioning, bounds and malformed-state rejection");
    return 0;
}
