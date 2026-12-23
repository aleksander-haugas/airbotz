#include "ip_reputation_feed_catalog.h"

#include <string.h>

static const struct ip_rep_feed_candidate candidates[] = {
    {
        "stamparm_ipsum", "stamparm/ipsum",
        "https://github.com/stamparm/ipsum/",
        "unreviewed", 1U, IP_REP_FEED_CANDIDATE_COMMUNITY, 0, 0
    },
    {
        "bitwire_ipblocklist", "bitwire-it/ipblocklist",
        "https://github.com/bitwire-it/ipblocklist/",
        "unreviewed", 1U, IP_REP_FEED_CANDIDATE_COMMUNITY, 0, 0
    },
    {
        "iamshab_malicious_ips", "iamshab/Malicious-IPs-Feed",
        "https://github.com/iamshab/Malicious-IPs-Feed/",
        "unreviewed", 1U, IP_REP_FEED_CANDIDATE_COMMUNITY, 0, 0
    },
    {
        "criminalip_c2_daily", "criminalip/C2-Daily-Feed",
        "https://github.com/criminalip/C2-Daily-Feed/",
        "unreviewed", 1U, IP_REP_FEED_CANDIDATE_COMMUNITY, 0, 0
    },
    {
        "ipwhois_enrichment", "ipwhois.net",
        "https://ipwhois.net/",
        "unreviewed", 1U, IP_REP_FEED_CANDIDATE_ENRICHMENT, 0, 0
    },
    {
        "ip_db_enrichment", "ip-db.com",
        "https://ip-db.com/",
        "unreviewed", 1U, IP_REP_FEED_CANDIDATE_ENRICHMENT, 0, 0
    },
    {
        "dnsbl_directory", "DNSBL.info directory",
        "https://www.dnsbl.info/dnsbl-list.php",
        "unreviewed", 1U, IP_REP_FEED_CANDIDATE_DNSBL_DIRECTORY, 0, 0
    },
    {
        "uceprotect", "UCEPROTECT",
        "https://www.uceprotect.net/",
        "unreviewed", 1U, IP_REP_FEED_CANDIDATE_DNSBL_OPERATOR, 0, 0
    },
    {
        "psbl", "PSBL",
        "https://www.psbl.org/",
        "unreviewed", 1U, IP_REP_FEED_CANDIDATE_DNSBL_OPERATOR, 0, 0
    },
    {
        "dronebl", "DroneBL",
        "https://www.dronebl.org/",
        "unreviewed", 1U, IP_REP_FEED_CANDIDATE_DNSBL_OPERATOR, 0, 0
    },
    {
        "spamhaus_manual", "Spamhaus manual IP reputation check",
        "https://check.spamhaus.org/results/",
        "unreviewed", 1U, IP_REP_FEED_CANDIDATE_MANUAL_REFERENCE, 0, 0
    }
};

size_t
ip_rep_feed_catalog_count(void)
{
    return sizeof(candidates) / sizeof(candidates[0]);
}

const struct ip_rep_feed_candidate *
ip_rep_feed_catalog_get(size_t index)
{
    if (index >= ip_rep_feed_catalog_count())
        return NULL;
    return &candidates[index];
}

const struct ip_rep_feed_candidate *
ip_rep_feed_catalog_find(const char *source_id)
{
    size_t i;

    if (!source_id || source_id[0] == '\0')
        return NULL;
    for (i = 0; i < ip_rep_feed_catalog_count(); i++) {
        if (strcmp(candidates[i].source_id, source_id) == 0)
            return &candidates[i];
    }
    return NULL;
}

static int
bounded_nonempty(const char *value, size_t capacity)
{
    size_t length;

    if (!value)
        return 0;
    length = strnlen(value, capacity);
    return length > 0 && length < capacity;
}

int
ip_rep_feed_catalog_valid(void)
{
    size_t i, j;

    for (i = 0; i < ip_rep_feed_catalog_count(); i++) {
        const struct ip_rep_feed_candidate *entry = &candidates[i];

        if (!bounded_nonempty(entry->source_id, sizeof(entry->source_id)) ||
            !bounded_nonempty(entry->name, sizeof(entry->name)) ||
            !bounded_nonempty(entry->reference_url,
                sizeof(entry->reference_url)) ||
            !bounded_nonempty(entry->independence_group,
                sizeof(entry->independence_group)) ||
            entry->approval_contract_revision == 0 ||
            strncmp(entry->reference_url, "https://", 8) != 0 ||
            entry->kind < IP_REP_FEED_CANDIDATE_COMMUNITY ||
            entry->kind > IP_REP_FEED_CANDIDATE_MANUAL_REFERENCE ||
            entry->download_enabled != 0 ||
            entry->reputation_enabled != 0)
            return 0;

        for (j = i + 1; j < ip_rep_feed_catalog_count(); j++) {
            if (strcmp(entry->source_id, candidates[j].source_id) == 0)
                return 0;
        }
    }
    return 1;
}
