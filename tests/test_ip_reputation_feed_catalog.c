#include "ip_reputation_feed_catalog.h"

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
    size_t i;
    const struct ip_rep_feed_candidate *entry;

    CHECK(ip_rep_feed_catalog_valid(), "built-in catalogue validation");
    CHECK(ip_rep_feed_catalog_count() == 11U, "candidate count");
    CHECK(ip_rep_feed_catalog_get(ip_rep_feed_catalog_count()) == NULL,
        "out-of-range lookup");
    CHECK(ip_rep_feed_catalog_find(NULL) == NULL, "NULL ID lookup");
    CHECK(ip_rep_feed_catalog_find("") == NULL, "empty ID lookup");
    CHECK(ip_rep_feed_catalog_find("not_a_provider") == NULL,
        "unknown ID lookup");

    entry = ip_rep_feed_catalog_find("stamparm_ipsum");
    CHECK(entry != NULL, "known candidate lookup");
    CHECK(strcmp(entry->name, "stamparm/ipsum") == 0,
        "candidate name");
    CHECK(entry->kind == IP_REP_FEED_CANDIDATE_COMMUNITY,
        "community candidate classification");

    entry = ip_rep_feed_catalog_find("dnsbl_directory");
    CHECK(entry != NULL &&
        entry->kind == IP_REP_FEED_CANDIDATE_DNSBL_DIRECTORY,
        "directory is not classified as an operator");

    entry = ip_rep_feed_catalog_find("ipwhois_enrichment");
    CHECK(entry != NULL &&
        entry->kind == IP_REP_FEED_CANDIDATE_ENRICHMENT,
        "enrichment classification");

    for (i = 0; i < ip_rep_feed_catalog_count(); i++) {
        entry = ip_rep_feed_catalog_get(i);
        CHECK(entry != NULL, "catalogue indexed lookup");
        CHECK(entry->download_enabled == 0,
            "candidate download remains disabled");
        CHECK(entry->reputation_enabled == 0,
            "candidate reputation remains disabled");
        CHECK(entry->approval_contract_revision == 1U,
            "candidate has explicit approval contract revision");
        CHECK(strncmp(entry->reference_url, "https://", 8) == 0,
            "candidate reference uses HTTPS");
    }

    puts("PASS: candidate feed catalogue lookup, classification, uniqueness and inert defaults");
    return 0;
}
