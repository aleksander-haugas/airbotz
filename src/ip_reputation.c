#include "ip_reputation.h"

#include <string.h>

static const struct ip_rep_source sources[] = {
    {
        "spamcop_scbl", "SpamCop SCBL", "Cisco Talos / SpamCop",
        "Direct DNSBL query: bl.spamcop.net",
        IP_REP_SOURCE_DNSBL, IP_REP_CATEGORY_MALICIOUS,
        "spamcop_scbl", 900, 1
    },
    {
        "dronebl", "DroneBL", "DroneBL",
        "Direct DNSBL query: dnsbl.dronebl.org",
        IP_REP_SOURCE_DNSBL, IP_REP_CATEGORY_MALICIOUS,
        "dronebl", 900, 1
    },
    {
        "psbl", "PSBL", "Passive Spam Block List",
        "Direct DNSBL query: psbl.surriel.com",
        IP_REP_SOURCE_DNSBL, IP_REP_CATEGORY_MALICIOUS,
        "psbl", 900, 1
    },
    {
        "uceprotect_l1", "UCEPROTECT Level 1", "UCEPROTECT",
        "Direct DNSBL query: dnsbl-1.uceprotect.net (individual IPv4)",
        IP_REP_SOURCE_DNSBL, IP_REP_CATEGORY_MALICIOUS,
        "uceprotect", 21600, 1
    },
    {
        "uceprotect_l2", "UCEPROTECT Level 2", "UCEPROTECT",
        "Direct DNSBL query: dnsbl-2.uceprotect.net (network allocation)",
        IP_REP_SOURCE_DNSBL, IP_REP_CATEGORY_MALICIOUS,
        "uceprotect", 21600, 1
    },
    {
        "uceprotect_l3", "UCEPROTECT Level 3", "UCEPROTECT",
        "Direct DNSBL query: dnsbl-3.uceprotect.net (ASN scope)",
        IP_REP_SOURCE_DNSBL, IP_REP_CATEGORY_MALICIOUS,
        "uceprotect", 21600, 1
    },
    {
        "abuseipdb", "AbuseIPDB", "AbuseIPDB",
        "Direct AbuseIPDB HTTPS API",
        IP_REP_SOURCE_HTTP_API, IP_REP_CATEGORY_REPUTATION,
        "abuseipdb", 2592000, 1
    }
};

size_t
ip_rep_source_count(void)
{
    return sizeof(sources) / sizeof(sources[0]);
}

const struct ip_rep_source *
ip_rep_source_at(size_t index)
{
    if (index >= ip_rep_source_count())
        return NULL;
    return &sources[index];
}

const struct ip_rep_source *
ip_rep_source_find(const char *source_id)
{
    size_t i;

    if (!source_id || source_id[0] == '\0')
        return NULL;
    for (i = 0; i < ip_rep_source_count(); i++) {
        if (strcmp(sources[i].id, source_id) == 0)
            return &sources[i];
    }
    return NULL;
}

int
ip_rep_aggregate(enum ip_rep_category category,
    const struct ip_rep_observation *observations, size_t observation_count,
    time_t now, struct ip_rep_summary *summary)
{
    const char *counted_groups[IP_REPUTATION_SOURCE_MAX];
    size_t counted_count = 0;
    size_t i;

    if (!summary || (observation_count > 0 && !observations) ||
        observation_count > IP_REPUTATION_SOURCE_MAX ||
        category < IP_REP_CATEGORY_MALICIOUS ||
        category > IP_REP_CATEGORY_POLICY)
        return -1;

    memset(summary, 0, sizeof(*summary));
    memset(counted_groups, 0, sizeof(counted_groups));

    /*
     * UCEPROTECT L2 and L3 describe network/ASN scope, not an individual
     * address. Preserve a positive result as scope evidence, but do not
     * include it in the direct-IP listed/evaluated ratio. The provider still
     * contributes at most one direct-IP vote through L1.
     */
    for (i = 0; i < observation_count; i++) {
        const struct ip_rep_observation *observation = &observations[i];
        if (!observation->source_id ||
            (strcmp(observation->source_id, "uceprotect_l2") != 0 &&
             strcmp(observation->source_id, "uceprotect_l3") != 0))
            continue;
        if (observation->checked_at <= 0 || observation->checked_at > now ||
            (observation->fresh_until > 0 && observation->fresh_until <= now))
            continue;
        if (observation->status == IP_REP_STATUS_LISTED) {
            summary->scope_listed_sources = 1;
            break;
        }
    }

    for (i = 0; i < observation_count; i++) {
        const struct ip_rep_observation *observation = &observations[i];
        const struct ip_rep_source *source;
        size_t j;
        int superseded = 0;
        int already_counted = 0;

        source = ip_rep_source_find(observation->source_id);
        if (!source || !source->enabled || source->category != category)
            continue;
        /* L2/L3 remain visible in per-source drill-down, not as IP votes. */
        if (strcmp(source->id, "uceprotect_l2") == 0 ||
            strcmp(source->id, "uceprotect_l3") == 0)
            continue;

        /*
         * An input may contain repeated observations or multiple logical
         * sources sharing provenance. Select the newest observation in the
         * independence group before counting it. Equal timestamps retain
         * the first entry, making aggregation deterministic.
         */
        for (j = 0; j < observation_count; j++) {
            const struct ip_rep_source *other_source;

            if (j == i)
                continue;
            other_source = ip_rep_source_find(observations[j].source_id);
            if (!other_source || !other_source->enabled ||
                other_source->category != category ||
                strcmp(other_source->id, "uceprotect_l2") == 0 ||
                strcmp(other_source->id, "uceprotect_l3") == 0 ||
                strcmp(other_source->independence_group,
                       source->independence_group) != 0)
                continue;
            /*
             * Ignore invalid timestamps when choosing the latest result:
             * a future-dated record must not suppress a valid observation.
             */
            if (observations[j].checked_at <= 0 ||
                observations[j].checked_at > now)
                continue;
            if (observations[j].checked_at > observation->checked_at ||
                (observations[j].checked_at == observation->checked_at &&
                 j < i)) {
                superseded = 1;
                break;
            }
        }
        if (superseded)
            continue;

        /* Invalid/future timestamps must not contribute even to diagnostics. */
        if (observation->checked_at <= 0 || observation->checked_at > now)
            continue;

        for (j = 0; j < counted_count; j++) {
            if (strcmp(counted_groups[j], source->independence_group) == 0) {
                already_counted = 1;
                break;
            }
        }
        if (already_counted)
            continue;
        counted_groups[counted_count++] = source->independence_group;

        if (observation->status == IP_REP_STATUS_ERROR) {
            summary->error_sources++;
            continue;
        }
        if (observation->status == IP_REP_STATUS_UNSUPPORTED) {
            summary->unsupported_sources++;
            continue;
        }
        if (observation->status == IP_REP_STATUS_STALE ||
            (observation->fresh_until > 0 &&
             observation->fresh_until <= now)) {
            summary->stale_sources++;
            continue;
        }
        if (observation->status == IP_REP_STATUS_LISTED ||
            observation->status == IP_REP_STATUS_NOT_LISTED) {
            if (observation->checked_at <= 0 ||
                observation->checked_at > now)
                continue;
            summary->evaluated_sources++;
            if (observation->status == IP_REP_STATUS_LISTED)
                summary->listed_sources++;
        }
    }
    return 0;
}
