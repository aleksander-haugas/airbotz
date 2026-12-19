#include "ip_reputation.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s\n", message); \
        return 1; \
    } \
} while (0)

int
main(void)
{
    const struct ip_rep_source *source;
    struct ip_rep_observation observations[] = {
        { "spamcop_scbl", IP_REP_STATUS_LISTED, 100, 1000 },
        { "abuseipdb", IP_REP_STATUS_NOT_LISTED, 100, 5000 }
    };
    struct ip_rep_summary summary;

    CHECK(ip_rep_source_count() == 7, "catalogue contains implemented sources");
    source = ip_rep_source_find("spamcop_scbl");
    CHECK(source != NULL, "find SpamCop by stable ID");
    CHECK(source->kind == IP_REP_SOURCE_DNSBL, "SpamCop source kind");
    source = ip_rep_source_find("dronebl");
    CHECK(source != NULL, "find DroneBL by stable ID");
    CHECK(source->kind == IP_REP_SOURCE_DNSBL &&
          source->category == IP_REP_CATEGORY_MALICIOUS,
        "DroneBL is an independent malicious DNSBL source");
    CHECK(strcmp(source->independence_group, "dronebl") == 0,
        "DroneBL has its own independence group");
    source = ip_rep_source_find("psbl");
    CHECK(source != NULL, "find PSBL by stable ID");
    CHECK(source->kind == IP_REP_SOURCE_DNSBL &&
          source->category == IP_REP_CATEGORY_MALICIOUS,
        "PSBL is an independent malicious DNSBL source");
    CHECK(strcmp(source->independence_group, "psbl") == 0,
        "PSBL has its own independence group");
    source = ip_rep_source_find("uceprotect_l1");
    CHECK(source != NULL && source->kind == IP_REP_SOURCE_DNSBL,
        "find UCEPROTECT level 1");
    CHECK(strcmp(source->independence_group, "uceprotect") == 0,
        "UCEPROTECT level 1 shares one provider group");
    source = ip_rep_source_find("uceprotect_l2");
    CHECK(source != NULL && strcmp(source->independence_group, "uceprotect") == 0,
        "find UCEPROTECT level 2 in same provider group");
    source = ip_rep_source_find("uceprotect_l3");
    CHECK(source != NULL && strcmp(source->independence_group, "uceprotect") == 0,
        "find UCEPROTECT level 3 in same provider group");
    CHECK(ip_rep_source_find("unknown") == NULL, "unknown source is not invented");
    CHECK(ip_rep_source_at(IP_REPUTATION_SOURCE_MAX) == NULL,
        "out-of-range catalogue access");

    CHECK(ip_rep_aggregate(IP_REP_CATEGORY_MALICIOUS, observations, 2,
        200, &summary) == 0, "aggregate malicious observations");
    CHECK(summary.listed_sources == 1, "listed source numerator");
    CHECK(summary.evaluated_sources == 1, "only matching category denominator");
    CHECK(summary.error_sources == 0, "no errors in fresh sample");

    {
        struct ip_rep_observation uce_levels[] = {
            { "uceprotect_l1", IP_REP_STATUS_NOT_LISTED, 100, 1000 },
            { "uceprotect_l2", IP_REP_STATUS_NOT_LISTED, 101, 1000 },
            { "uceprotect_l3", IP_REP_STATUS_LISTED, 102, 1000 }
        };
        CHECK(ip_rep_aggregate(IP_REP_CATEGORY_MALICIOUS, uce_levels, 3,
            200, &summary) == 0, "aggregate UCEPROTECT levels");
        CHECK(summary.listed_sources == 0 && summary.evaluated_sources == 1,
            "UCEPROTECT L1 alone determines direct-IP reputation");
        CHECK(summary.scope_listed_sources == 1,
            "positive L3 is preserved as one broader-scope finding");
    }

    observations[0].status = IP_REP_STATUS_ERROR;
    CHECK(ip_rep_aggregate(IP_REP_CATEGORY_MALICIOUS, observations, 2,
        200, &summary) == 0, "aggregate provider error");
    CHECK(summary.listed_sources == 0, "provider error is never a listing");
    CHECK(summary.evaluated_sources == 0, "provider error is not a clean result");
    CHECK(summary.error_sources == 1, "provider error remains visible");

    observations[0].status = IP_REP_STATUS_LISTED;
    observations[0].fresh_until = 150;
    CHECK(ip_rep_aggregate(IP_REP_CATEGORY_MALICIOUS, observations, 2,
        200, &summary) == 0, "aggregate expired observation");
    CHECK(summary.stale_sources == 1, "expired result is stale, not clean");
    CHECK(summary.evaluated_sources == 0, "stale result excluded from denominator");

    {
        struct ip_rep_observation duplicates[] = {
            { "spamcop_scbl", IP_REP_STATUS_ERROR, 150, 0 },
            { "spamcop_scbl", IP_REP_STATUS_LISTED, 200, 1000 },
            { "spamcop_scbl", IP_REP_STATUS_NOT_LISTED, 180, 1000 }
        };

        CHECK(ip_rep_aggregate(IP_REP_CATEGORY_MALICIOUS, duplicates, 3,
            250, &summary) == 0, "aggregate repeated source observations");
        CHECK(summary.listed_sources == 1,
            "newest successful observation wins over older error and clean result");
        CHECK(summary.evaluated_sources == 1,
            "repeated records from one source count once");
        CHECK(summary.error_sources == 0,
            "superseded error does not hide newer successful observation");
    }

    {
        struct ip_rep_observation future[] = {
            { "spamcop_scbl", IP_REP_STATUS_LISTED, 200, 1000 },
            { "spamcop_scbl", IP_REP_STATUS_NOT_LISTED, 300, 1000 }
        };

        CHECK(ip_rep_aggregate(IP_REP_CATEGORY_MALICIOUS, future, 2,
            250, &summary) == 0, "aggregate valid and future-dated observations");
        CHECK(summary.listed_sources == 1 &&
              summary.evaluated_sources == 1,
            "future-dated observation cannot suppress the latest valid result");
    }

    {
        struct ip_rep_observation invalid_time[] = {
            { "spamcop_scbl", IP_REP_STATUS_ERROR, 300, 0 },
            { "spamcop_scbl", IP_REP_STATUS_STALE, 0, 0 }
        };

        CHECK(ip_rep_aggregate(IP_REP_CATEGORY_MALICIOUS, invalid_time, 2,
            250, &summary) == 0, "aggregate invalid-timestamp observations");
        CHECK(summary.error_sources == 0 && summary.stale_sources == 0 &&
              summary.evaluated_sources == 0,
            "future or missing timestamps never contribute to aggregate counters");
    }

    observations[0].fresh_until = 1000;
    CHECK(ip_rep_aggregate(IP_REP_CATEGORY_MALICIOUS, observations, 2,
        200, NULL) == -1, "reject null summary");
    CHECK(ip_rep_aggregate(IP_REP_CATEGORY_MALICIOUS, NULL, 1,
        200, &summary) == -1, "reject null observations");

    puts("PASS: IP reputation source catalogue and multi-source aggregation");
    return 0;
}
