#include "core.h"
#include "ipc.h"
#include "config.h"
#include "resource_limits.h"
#include "integrity_baseline.h"
#include "integrity_profile.h"
#include "integrity_compare.h"
#include "integrity_db.h"
#include "logger.h"
#include "path_security.h"
#include "vulnerability_inventory.h"
#include "provider_secrets.h"


#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/wait.h>
#include <poll.h>
#include <signal.h>

#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <errno.h>
#include <time.h>
#include <limits.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <termios.h>

#if defined(__FreeBSD__)
static int
publish_vulnerability_report(const char *storage_dir, const char *data,
    size_t length)
{
    enum { REPORT_LIMIT = 4 * 1024 * 1024 };
    struct stat directory_st, file_st;
    char temporary[96] = {0};
    int dirfd = -1, fd = -1, rc = -1;
    size_t offset = 0;

    if (!storage_dir || !data || length == 0 || length > REPORT_LIMIT ||
        strncmp(data, "vulnerability_correlation=local ", 32) != 0)
        return -1;
    dirfd = path_open_file(storage_dir, O_RDONLY | O_DIRECTORY, 0);
    if (dirfd < 0 || fstat(dirfd, &directory_st) != 0 ||
        !S_ISDIR(directory_st.st_mode) || directory_st.st_uid != 0 ||
        (directory_st.st_mode & 0077) != 0)
        goto out;
    if (snprintf(temporary, sizeof(temporary),
            "vulnerability-report.db.tmp.%ld", (long)getpid()) >=
        (int)sizeof(temporary))
        goto out;
    fd = openat(dirfd, temporary,
        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        goto out;
    while (offset < length) {
        ssize_t written = write(fd, data + offset, length - offset);
        if (written > 0)
            offset += (size_t)written;
        else if (written < 0 && errno == EINTR)
            continue;
        else
            goto out;
    }
    if (fsync(fd) != 0 || fstat(fd, &file_st) != 0 ||
        !S_ISREG(file_st.st_mode) || file_st.st_uid != 0 ||
        (file_st.st_mode & 0077) != 0)
        goto out;
    if (close(fd) != 0) {
        fd = -1;
        goto out;
    }
    fd = -1;
    if (renameat(dirfd, temporary, dirfd, "vulnerability-report.db") != 0 ||
        fsync(dirfd) != 0)
        goto out;
    rc = 0;
out:
    if (fd >= 0)
        close(fd);
    if (dirfd >= 0) {
        if (rc != 0 && temporary[0] != '\0')
            (void)unlinkat(dirfd, temporary, 0);
        close(dirfd);
    }
    return rc;
}
#endif

#if defined(__FreeBSD__)
static int
read_vulnerability_file(const char *path, size_t limit, int require_private,
    char **data_out, size_t *length_out)
{
    int fd = -1, rc = -1;
    struct stat st;
    char *data = NULL;
    size_t used = 0;
    if (!path || !data_out || !length_out)
        return -1;
    *data_out = NULL;
    *length_out = 0;
    fd = path_open_file(path, O_RDONLY, 0);
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != 0 || (st.st_mode & 0022) != 0 ||
        (require_private && (st.st_mode & 0077) != 0) ||
        st.st_size <= 0 || (uintmax_t)st.st_size > limit)
        goto out;
    data = malloc((size_t)st.st_size + 1U);
    if (!data)
        goto out;
    while (used < (size_t)st.st_size) {
        ssize_t n = read(fd, data + used, (size_t)st.st_size - used);
        if (n > 0) used += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else goto out;
    }
    data[used] = '\0';
    *data_out = data;
    *length_out = used;
    data = NULL;
    rc = 0;
out:
    free(data);
    if (fd >= 0) close(fd);
    return rc;
}

static const char *
vulnerability_priority_label(int kev, int epss,
    const struct vulnerability_epss_record *record)
{
    char *end = NULL;
    double score;

    if (kev == 1)
        return "known_exploited";
    if (kev < 0 && epss != 1)
        return "unknown";
    if (epss == 0)
        return "not_scored";
    if (epss < 0 || !record)
        return "unknown";
    errno = 0;
    score = strtod(record->score, &end);
    if (errno != 0 || end == record->score || !end || *end != '\0' ||
        score < 0.0 || score > 1.0)
        return "unknown";
    if (score >= 0.10)
        return "elevated";
    if (score >= 0.01)
        return "moderate";
    return "lower";
}

struct vulnerability_stream_context {
    const struct vulnerability_package *packages;
    size_t package_count;
    struct vulnerability_correlation_match *matches;
    size_t match_capacity;
    struct vulnerability_correlation_match *temporary_matches;
    struct vulnerability_correlation_summary summary;
    size_t parse_issue_records;
    size_t parse_missing_vid;
    size_t parse_package;
    size_t parse_range;
    size_t parse_cve;
    size_t parse_capacity;
    char parse_issue_samples[2048];
};

static int
vulnerability_stream_match_equal(
    const struct vulnerability_correlation_match *a,
    const struct vulnerability_correlation_match *b)
{
    return strcmp(a->cve, b->cve) == 0 &&
        strcmp(a->vid, b->vid) == 0 &&
        strcmp(a->package_name, b->package_name) == 0 &&
        strcmp(a->package_version, b->package_version) == 0 &&
        strcmp(a->range, b->range) == 0;
}

static int
vulnerability_stream_advisory(
    const struct vulnerability_vuxml_advisory *advisory, void *opaque)
{
    struct vulnerability_stream_context *ctx = opaque;
    struct vulnerability_correlation_summary part;
    size_t i, j;
    unsigned flags = advisory->parse_flags;

    if (vulnerability_inventory_correlate(ctx->packages, ctx->package_count,
            advisory, 1, vulnerability_pkg_version_compare, NULL,
            ctx->temporary_matches, ctx->match_capacity, &part) != 0)
        return -1;

    if (flags) {
        size_t used = strlen(ctx->parse_issue_samples);
        ctx->parse_issue_records++;
        if (flags & VUXML_PARSE_MISSING_VID) ctx->parse_missing_vid++;
        if (flags & VUXML_PARSE_PACKAGE) ctx->parse_package++;
        if (flags & VUXML_PARSE_RANGE) ctx->parse_range++;
        if (flags & VUXML_PARSE_CVE) ctx->parse_cve++;
        if (flags & VUXML_PARSE_CAPACITY) ctx->parse_capacity++;
        if (used < sizeof(ctx->parse_issue_samples) - 1U)
            (void)snprintf(ctx->parse_issue_samples + used,
                sizeof(ctx->parse_issue_samples) - used, "%s%s:0x%x",
                used ? "," : "", advisory->vid[0] ? advisory->vid : "no-vid",
                flags);
    }
    ctx->summary.affected_package_advisories += part.affected_package_advisories;
    ctx->summary.out_of_range_package_advisories += part.out_of_range_package_advisories;
    ctx->summary.unknown_package_advisories += part.unknown_package_advisories;
    ctx->summary.input_incomplete |= part.input_incomplete;
    ctx->summary.output_truncated |= part.output_truncated;

    for (i = 0; i < part.matches_stored; i++) {
        for (j = 0; j < ctx->summary.matches_stored; j++)
            if (vulnerability_stream_match_equal(&ctx->matches[j],
                    &ctx->temporary_matches[i]))
                break;
        if (j < ctx->summary.matches_stored)
            continue;
        if (ctx->summary.matches_stored < ctx->match_capacity)
            ctx->matches[ctx->summary.matches_stored++] = ctx->temporary_matches[i];
        else
            ctx->summary.output_truncated = 1;
    }
    return 0;
}

static int
run_vulnerability_correlate(const char *config_path)
{
    enum { INVENTORY_LIMIT = 8 * 1024 * 1024,
           VUXML_LIMIT = 16 * 1024 * 1024,
           PACKAGE_LIMIT = 32768, MATCH_LIMIT = 4096 };
    struct ab_config cfg;
    struct vulnerability_package *packages = NULL;
    struct vulnerability_correlation_match *matches = NULL;
    struct vulnerability_correlation_match *temporary_matches = NULL;
    struct vulnerability_stream_context stream_context;
    char inventory_path[PATH_MAX];
    char *inventory_data = NULL, *vuxml_data = NULL, *kev_data = NULL;
    char *epss_data = NULL, *report_data = NULL;
    FILE *report_stream = NULL;
    size_t report_len = 0;
    size_t inventory_len = 0, vuxml_len = 0, kev_len = 0, epss_len = 0;
    size_t inventory_count = 0, advisory_count = 0, i, header_len;
    size_t kev_match_records = 0, epss_match_records = 0;
    size_t priority_known_exploited = 0, priority_elevated = 0;
    size_t priority_moderate = 0, priority_lower = 0;
    size_t priority_not_scored = 0, priority_unknown = 0;
    size_t unique_cves = 0, unique_packages = 0, unique_package_cves = 0;
    int incomplete = 0, advisory_incomplete = 0;
    int kev_catalog_available = 0, epss_catalog_available = 0, rc = 12;
    char *newline, *save = NULL, *field, *end;
    unsigned long long declared_count;

    if (getuid() != 0 || geteuid() != 0) {
        fprintf(stderr, "Vulnerability correlation requires real and effective UID 0. Use: sudo airbotz vulnerability correlate\n");
        return 12;
    }
    if (config_load(config_path, &cfg) != 0) {
        fprintf(stderr, "Cannot read AirBotz configuration: %s\n", config_path);
        return 12;
    }
    if (snprintf(inventory_path, sizeof(inventory_path),
            "%s/package-inventory.db", cfg.storage_dir) >=
        (int)sizeof(inventory_path)) {
        fprintf(stderr, "Package inventory path is too long\n");
        return 12;
    }
    if (read_vulnerability_file(inventory_path, INVENTORY_LIMIT, 1,
            &inventory_data, &inventory_len) != 0) {
        fprintf(stderr, "Cannot read a trusted package inventory. Run: sudo airbotz vulnerability inventory\n");
        goto out;
    }
    newline = memchr(inventory_data, '\n', inventory_len);
    if (!newline) {
        fprintf(stderr, "Package inventory header is malformed\n");
        goto out;
    }
    header_len = (size_t)(newline - inventory_data);
    inventory_data[header_len] = '\0';
    field = strtok_r(inventory_data, "|", &save);
    if (!field || strcmp(field, "AIRBOTZ_PACKAGE_INVENTORY") != 0 ||
        !(field = strtok_r(NULL, "|", &save)) || strcmp(field, "1") != 0 ||
        !(field = strtok_r(NULL, "|", &save)) || !*field ||
        !(field = strtok_r(NULL, "|", &save))) {
        fprintf(stderr, "Unsupported package inventory header\n");
        goto out;
    }
    errno = 0;
    declared_count = strtoull(field, &end, 10);
    if (errno || !*field || *end || declared_count == 0 ||
        declared_count > PACKAGE_LIMIT ||
        !(field = strtok_r(NULL, "|", &save)) || strcmp(field, "complete") != 0 ||
        strtok_r(NULL, "|", &save) != NULL) {
        fprintf(stderr, "Package inventory count/state is invalid or incomplete\n");
        goto out;
    }
    packages = calloc(PACKAGE_LIMIT, sizeof(*packages));
    matches = calloc(MATCH_LIMIT, sizeof(*matches));
    temporary_matches = calloc(MATCH_LIMIT, sizeof(*temporary_matches));
    if (!packages || !matches || !temporary_matches) {
        fprintf(stderr, "Cannot allocate bounded vulnerability correlation buffers\n");
        goto out;
    }
    inventory_count = vulnerability_inventory_parse_pkg_query(
        newline + 1, inventory_len - header_len - 1, packages,
        PACKAGE_LIMIT, &incomplete);
    if (incomplete || inventory_count != (size_t)declared_count) {
        fprintf(stderr, "Package inventory records do not match its complete header\n");
        goto out;
    }
    if (read_vulnerability_file("/var/db/pkg/vuln.xml", VUXML_LIMIT, 0,
            &vuxml_data, &vuxml_len) != 0) {
        fprintf(stderr, "Cannot read trusted local VuXML database: /var/db/pkg/vuln.xml\n");
        goto out;
    }
    memset(&stream_context, 0, sizeof(stream_context));
    stream_context.packages = packages;
    stream_context.package_count = inventory_count;
    stream_context.matches = matches;
    stream_context.match_capacity = MATCH_LIMIT;
    stream_context.temporary_matches = temporary_matches;
    advisory_count = vulnerability_inventory_parse_vuxml_stream(vuxml_data,
        vuxml_len, NULL, vulnerability_stream_advisory, &stream_context,
        &advisory_incomplete);
    stream_context.summary.input_incomplete |= advisory_incomplete;
    if (read_vulnerability_file("/var/db/airbotz/cisa-kev.json",
            16 * 1024 * 1024, 0, &kev_data, &kev_len) == 0 &&
        strstr(kev_data, "\"vulnerabilities\":") &&
        strstr(kev_data, "\"catalogVersion\":"))
        kev_catalog_available = 1;
    if (read_vulnerability_file("/var/db/airbotz/epss.csv",
            128 * 1024 * 1024, 0, &epss_data, &epss_len) == 0 &&
        vulnerability_inventory_epss_catalog_valid(epss_data, epss_len))
        epss_catalog_available = 1;
    if (advisory_count == 0 || advisory_incomplete) {
        fprintf(stderr, "Local VuXML parsing is empty or incomplete; refusing a clean result (advisories=%zu)\n",
            advisory_count);
        if (advisory_count == 0)
            goto out;
    }
    for (i = 0; i < stream_context.summary.matches_stored; i++) {
        int kev = kev_catalog_available ? vulnerability_inventory_cisa_kev_contains(
            kev_data, kev_len, matches[i].cve) : -1;
        struct vulnerability_epss_record epss_record;
        int epss = epss_catalog_available ? vulnerability_inventory_epss_lookup(
            epss_data, epss_len, matches[i].cve, &epss_record) : -1;
        const char *priority = vulnerability_priority_label(
            kev, epss, epss == 1 ? &epss_record : NULL);
        if (kev == 1) kev_match_records++;
        if (epss == 1) epss_match_records++;
        if (strcmp(priority, "known_exploited") == 0) priority_known_exploited++;
        else if (strcmp(priority, "elevated") == 0) priority_elevated++;
        else if (strcmp(priority, "moderate") == 0) priority_moderate++;
        else if (strcmp(priority, "lower") == 0) priority_lower++;
        else if (strcmp(priority, "not_scored") == 0) priority_not_scored++;
        else priority_unknown++;
    }
    /*
     * Count distinct CVEs, package/version identities and package-CVE pairs.
     * The detailed match list intentionally retains VuXML advisory/range
     * provenance; these counters prevent that provenance from being mistaken
     * for unique vulnerabilities or packages.
     */
    for (i = 0; i < stream_context.summary.matches_stored; i++) {
        size_t j;
        int seen_cve = 0, seen_package = 0, seen_package_cve = 0;
        const struct vulnerability_correlation_match *m = &matches[i];
        for (j = 0; j < i; j++) {
            if (strcmp(matches[j].cve, m->cve) == 0)
                seen_cve = 1;
            if (strcmp(matches[j].package_name, m->package_name) == 0 &&
                strcmp(matches[j].package_version, m->package_version) == 0)
                seen_package = 1;
            if (strcmp(matches[j].cve, m->cve) == 0 &&
                strcmp(matches[j].package_name, m->package_name) == 0 &&
                strcmp(matches[j].package_version, m->package_version) == 0)
                seen_package_cve = 1;
        }
        if (!seen_cve) unique_cves++;
        if (!seen_package) unique_packages++;
        if (!seen_package_cve) unique_package_cves++;
    }
    report_stream = open_memstream(&report_data, &report_len);
    if (!report_stream) {
        fprintf(stderr, "Cannot allocate vulnerability report stream\n");
        goto out;
    }
    fprintf(report_stream, "vulnerability_correlation=local generated_at=%lld inventory_packages=%zu vuxml_advisories=%zu affected=%zu out_of_range=%zu unknown=%zu matches=%zu unique_cves=%zu unique_packages=%zu unique_package_cves=%zu kev_catalog=%s kev_match_records=%zu epss_catalog=%s epss_match_records=%zu priority_known_exploited=%zu priority_elevated=%zu priority_moderate=%zu priority_lower=%zu priority_not_scored=%zu priority_unknown=%zu output_truncated=%d input_incomplete=%d parse_issue_records=%zu parse_missing_vid=%zu parse_package=%zu parse_range=%zu parse_cve=%zu parse_capacity=%zu parse_issue_samples=%s\n",
        (long long)time(NULL), inventory_count, advisory_count, stream_context.summary.affected_package_advisories,
        stream_context.summary.out_of_range_package_advisories,
        stream_context.summary.unknown_package_advisories, stream_context.summary.matches_stored,        unique_cves, unique_packages, unique_package_cves,        kev_catalog_available ? "available" : "unavailable", kev_match_records,        epss_catalog_available ? "available" : "unavailable", epss_match_records,
        priority_known_exploited, priority_elevated, priority_moderate,
        priority_lower, priority_not_scored, priority_unknown,
        stream_context.summary.output_truncated, stream_context.summary.input_incomplete,
        stream_context.parse_issue_records, stream_context.parse_missing_vid,
        stream_context.parse_package, stream_context.parse_range,
        stream_context.parse_cve, stream_context.parse_capacity,
        stream_context.parse_issue_samples);
    for (i = 0; i < stream_context.summary.matches_stored; i++) {
        const struct vulnerability_correlation_match *m = &matches[i];
        struct vulnerability_epss_record epss_record;
        int kev = kev_catalog_available ? vulnerability_inventory_cisa_kev_contains(
            kev_data, kev_len, m->cve) : -1;
        int epss = epss_catalog_available ? vulnerability_inventory_epss_lookup(
            epss_data, epss_len, m->cve, &epss_record) : -1;
        fprintf(report_stream, "AFFECTED cve=%s vuxml=%s package=%s version=%s origin=%s range=%s kev=%s epss=%s epss_percentile=%s epss_date=%s priority=%s topic=%s description=%s\n",
            m->cve, m->vid, m->package_name, m->package_version,
            m->origin, m->range[0] ? m->range : "unbounded",
            kev == 1 ? "listed" : kev == 0 ? "not_listed" : "unknown",
            epss == 1 ? epss_record.score : epss == 0 ? "not_scored" : "unknown",
            epss == 1 ? epss_record.percentile : "unknown",
            epss == 1 ? epss_record.date : "unknown",
            vulnerability_priority_label(kev, epss,
                epss == 1 ? &epss_record : NULL), m->topic, m->description);
    }
    /*
     * Emit one compact summary per installed package/version. CVEs are
     * deduplicated within each package even when several VuXML records refer
     * to the same CVE.
     */
    for (i = 0; i < stream_context.summary.matches_stored; i++) {
        const struct vulnerability_correlation_match *m = &matches[i];
        size_t j, k, package_cves = 0, package_kev = 0, package_epss = 0;
        int seen_package = 0, top_rank = -1;
        double max_epss = -1.0, top_score = -1.0;
        char max_epss_text[32] = "unknown";
        char top_cve[64] = "none", top_vid[64] = "none";
        char top_range[512] = "unknown", top_priority[32] = "unknown";
        char top_kev[16] = "unknown", top_epss[32] = "unknown";
        for (j = 0; j < i; j++)
            if (strcmp(matches[j].package_name, m->package_name) == 0 &&
                strcmp(matches[j].package_version, m->package_version) == 0) {
                seen_package = 1;
                break;
            }
        if (seen_package)
            continue;
        for (j = i; j < stream_context.summary.matches_stored; j++) {
            const struct vulnerability_correlation_match *candidate = &matches[j];
            struct vulnerability_epss_record package_epss_record;
            int duplicate_cve = 0, package_kev_state, package_epss_state;
            const char *candidate_priority;
            int candidate_rank;
            double candidate_score = -1.0;
            if (strcmp(candidate->package_name, m->package_name) != 0 ||
                strcmp(candidate->package_version, m->package_version) != 0)
                continue;
            for (k = i; k < j; k++)
                if (strcmp(matches[k].package_name, m->package_name) == 0 &&
                    strcmp(matches[k].package_version, m->package_version) == 0 &&
                    strcmp(matches[k].cve, candidate->cve) == 0) {
                    duplicate_cve = 1;
                    break;
                }
            if (duplicate_cve)
                continue;
            package_cves++;
            package_kev_state = kev_catalog_available ?
                vulnerability_inventory_cisa_kev_contains(kev_data, kev_len,
                    candidate->cve) : -1;
            package_epss_state = epss_catalog_available ?
                vulnerability_inventory_epss_lookup(epss_data, epss_len,
                    candidate->cve, &package_epss_record) : -1;
            if (package_kev_state == 1)
                package_kev++;
            if (package_epss_state == 1) {
                char *score_end = NULL;
                errno = 0;
                candidate_score = strtod(package_epss_record.score, &score_end);
                if (errno == 0 && score_end && *score_end == '\0' &&
                    candidate_score >= 0.0 && candidate_score <= 1.0) {
                    package_epss++;
                    if (candidate_score > max_epss) {
                        max_epss = candidate_score;
                        (void)snprintf(max_epss_text, sizeof(max_epss_text), "%s",
                            package_epss_record.score);
                    }
                } else {
                    candidate_score = -1.0;
                }
            }
            candidate_priority = vulnerability_priority_label(
                package_kev_state, package_epss_state,
                package_epss_state == 1 ? &package_epss_record : NULL);
            if (strcmp(candidate_priority, "known_exploited") == 0)
                candidate_rank = 5;
            else if (strcmp(candidate_priority, "elevated") == 0)
                candidate_rank = 4;
            else if (strcmp(candidate_priority, "moderate") == 0)
                candidate_rank = 3;
            else if (strcmp(candidate_priority, "lower") == 0)
                candidate_rank = 2;
            else if (strcmp(candidate_priority, "not_scored") == 0)
                candidate_rank = 1;
            else
                candidate_rank = 0;
            if (candidate_rank > top_rank ||
                (candidate_rank == top_rank && candidate_score > top_score)) {
                top_rank = candidate_rank;
                top_score = candidate_score;
                (void)snprintf(top_cve, sizeof(top_cve), "%s", candidate->cve);
                (void)snprintf(top_vid, sizeof(top_vid), "%s", candidate->vid);
                (void)snprintf(top_range, sizeof(top_range), "%s",
                    candidate->range[0] ? candidate->range : "unbounded");
                (void)snprintf(top_priority, sizeof(top_priority), "%s",
                    candidate_priority);
                (void)snprintf(top_kev, sizeof(top_kev), "%s",
                    package_kev_state == 1 ? "listed" :
                    package_kev_state == 0 ? "not_listed" : "unknown");
                (void)snprintf(top_epss, sizeof(top_epss), "%s",
                    package_epss_state == 1 ? package_epss_record.score :
                    package_epss_state == 0 ? "not_scored" : "unknown");
            }
        }
        fprintf(report_stream, "PACKAGE_SUMMARY package=%s version=%s affected_cves=%zu kev_cves=%zu epss_scored_cves=%zu max_epss=%s top_cve=%s top_priority=%s top_kev=%s top_epss=%s top_vuxml=%s top_range=%s\n",
            m->package_name, m->package_version, package_cves, package_kev,
            package_epss, max_epss_text, top_cve, top_priority, top_kev,
            top_epss, top_vid, top_range);
    }
    if (fclose(report_stream) != 0) {
        report_stream = NULL;
        fprintf(stderr, "Cannot finalize vulnerability report\n");
        goto out;
    }
    report_stream = NULL;
    if (!stream_context.summary.input_incomplete &&
        !stream_context.summary.output_truncated &&
        stream_context.summary.unknown_package_advisories == 0 &&
        publish_vulnerability_report(cfg.storage_dir, report_data, report_len) != 0)
        fprintf(stderr, "Warning: vulnerability report was not published; GUI data may remain stale\n");
    if (report_data && report_len > 0)
        (void)fwrite(report_data, 1, report_len, stdout);
    if (stream_context.summary.affected_package_advisories)
        rc = 10;
    else if (stream_context.summary.input_incomplete || stream_context.summary.output_truncated ||
             stream_context.summary.unknown_package_advisories)
        rc = 12;
    else
        rc = 0;
out:
    if (report_stream)
        (void)fclose(report_stream);
    free(report_data);
    free(temporary_matches);
    free(matches);
    free(packages);
    free(epss_data);
    free(kev_data);
    free(vuxml_data);
    free(inventory_data);
    return rc;
}
#else
static int
run_vulnerability_correlate(const char *config_path)
{
    (void)config_path;
    fprintf(stderr, "Vulnerability correlation is supported only on FreeBSD.\n");
    return 12;
}
#endif

#if defined(__FreeBSD__)
static int
run_cisa_kev_refresh(void)
{
    static const char *url =
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    const char *directory = "/var/db/airbotz";
    char temporary[PATH_MAX] = {0}, final_path[PATH_MAX] = {0};
    int dirfd = -1, fd = -1, executable = -1, status = 0, rc = 12;
    pid_t child;
    struct stat dst, fst;
    char *const argv[] = {
        (char *)"fetch", (char *)"-q", (char *)"-T", (char *)"30",
        (char *)"-o",
        temporary, (char *)url, NULL
    };
    char *const envp[] = {
        (char *)"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
        (char *)"LC_ALL=C", NULL
    };

    if (geteuid() != 0) {
        fprintf(stderr, "Refreshing CISA KEV requires root. Use: sudo airbotz audit refresh-kev\n");
        return 12;
    }
    dirfd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0 || fstat(dirfd, &dst) != 0 || !S_ISDIR(dst.st_mode) ||
        dst.st_uid != 0 || (dst.st_mode & 0022) != 0) {
        fprintf(stderr, "CISA KEV storage directory is unavailable or unsafe: %s\n", directory);
        goto out;
    }
    if (snprintf(temporary, sizeof(temporary), "%s/cisa-kev.json.tmp.XXXXXX",
                 directory) >= (int)sizeof(temporary) ||
        snprintf(final_path, sizeof(final_path), "%s/cisa-kev.json",
                 directory) >= (int)sizeof(final_path))
        goto out;
    fd = mkstemp(temporary);
    if (fd < 0 || fchmod(fd, 0600) != 0) goto out;
    close(fd); fd = -1;
    if (unlink(temporary) != 0) goto out;
    executable = path_open_file("/usr/bin/fetch", O_RDONLY, 0);
    if (executable < 0 || fstat(executable, &fst) != 0 ||
        !S_ISREG(fst.st_mode) || fst.st_uid != 0 ||
        (fst.st_mode & 0022) != 0 || (fst.st_mode & 0111) == 0) {
        fprintf(stderr, "Cannot validate /usr/bin/fetch; refusing CISA download\n");
        goto out;
    }
    child = fork();
    if (child < 0) goto out;
    if (child == 0) {
        fexecve(executable, argv, envp);
        _exit(127);
    }
    while (waitpid(child, &status, 0) < 0)
        if (errno != EINTR) goto out;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "CISA KEV download failed\n");
        goto out;
    }
    fd = open(temporary, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 || fchmod(fd, 0600) != 0 || fsync(fd) != 0 ||
        fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
        fst.st_uid != 0 || (fst.st_mode & 0077) != 0 ||
        fst.st_size < 128 || fst.st_size > 16 * 1024 * 1024) {
        fprintf(stderr, "Downloaded CISA KEV file failed metadata/size validation\n");
        goto out;
    }
    {
        char header[4096];
        ssize_t n = read(fd, header, sizeof(header) - 1);
        if (n <= 0) goto out;
        header[n] = '\0';
        if (!strstr(header, "\"vulnerabilities\"") ||
            !strstr(header, "\"catalogVersion\"")) {
            fprintf(stderr, "Downloaded file does not look like the CISA KEV catalog\n");
            goto out;
        }
    }
    close(fd); fd = -1;
    if (renameat(AT_FDCWD, temporary, AT_FDCWD, final_path) != 0 ||
        fsync(dirfd) != 0) {
        fprintf(stderr, "Cannot atomically publish CISA KEV catalog\n");
        goto out;
    }
    printf("CISA KEV catalog refreshed: %s (%lld bytes)\n",
           final_path, (long long)fst.st_size);
    rc = 0;
out:
    if (fd >= 0) close(fd);
    if (executable >= 0) close(executable);
    if (rc != 0 && temporary[0]) unlink(temporary);
    if (dirfd >= 0) close(dirfd);
    return rc;
}

static int
run_epss_refresh(void)
{
    const char *directory = "/var/db/airbotz";
    char url[256] = {0}, date[16] = {0};
    char compressed[PATH_MAX] = {0}, temporary[PATH_MAX] = {0};
    char final_path[PATH_MAX] = {0};
    char *csv = NULL;
    size_t csv_len = 0;
    int dirfd = -1, compressed_fd = -1, output_fd = -1;
    int fetch_fd = -1, gzip_fd = -1, status = 0, rc = 12;
    pid_t child = -1;
    struct stat dst, fst;
    struct tm utc_date;
    time_t wall_clock;
    struct timespec start, now, pause = {0, 100000000L};
    char *const fetch_argv[] = {
        (char *)"fetch", (char *)"-4", (char *)"-q", (char *)"-T", (char *)"120",
        (char *)"-o", compressed, url, NULL
    };
    char *const gzip_argv[] = {
        (char *)"gzip", (char *)"-dc", compressed, NULL
    };
    char *const envp[] = {
        (char *)"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
        (char *)"LC_ALL=C", NULL
    };

    wall_clock = time(NULL);
    if (wall_clock == (time_t)-1 || !gmtime_r(&wall_clock, &utc_date) ||
        strftime(date, sizeof(date), "%Y-%m-%d", &utc_date) == 0 ||
        snprintf(url, sizeof(url),
            "https://epss.empiricalsecurity.com/epss_scores-%s.csv.gz",
            date) >= (int)sizeof(url)) {
        fprintf(stderr, "Cannot determine the UTC date for the EPSS catalog URL\n");
        goto out;
    }
    if (getuid() != 0 || geteuid() != 0) {
        fprintf(stderr, "EPSS refresh requires real and effective UID 0. Use: sudo airbotz vulnerability refresh-epss\n");
        return 12;
    }
    dirfd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0 || fstat(dirfd, &dst) != 0 || !S_ISDIR(dst.st_mode) ||
        dst.st_uid != 0 || (dst.st_mode & 0022) != 0) {
        fprintf(stderr, "EPSS storage directory is unavailable or unsafe: %s\n", directory);
        goto out;
    }
    if (snprintf(compressed, sizeof(compressed),
            "%s/epss-download.tmp.XXXXXX", directory) >= (int)sizeof(compressed) ||
        snprintf(temporary, sizeof(temporary),
            "%s/epss-catalog.tmp.XXXXXX", directory) >= (int)sizeof(temporary) ||
        snprintf(final_path, sizeof(final_path), "%s/epss.csv",
            directory) >= (int)sizeof(final_path))
        goto out;
    compressed_fd = mkstemp(compressed);
    output_fd = mkstemp(temporary);
    if (compressed_fd < 0 || output_fd < 0 ||
        fchmod(compressed_fd, 0600) != 0 || fchmod(output_fd, 0600) != 0)
        goto out;
    close(compressed_fd); compressed_fd = -1;
    fetch_fd = path_open_file("/usr/bin/fetch", O_RDONLY, 0);
    if (fetch_fd < 0 || fstat(fetch_fd, &fst) != 0 ||
        !S_ISREG(fst.st_mode) || fst.st_uid != 0 ||
        (fst.st_mode & 0022) != 0 || (fst.st_mode & 0111) == 0) {
        fprintf(stderr, "Cannot validate /usr/bin/fetch; refusing EPSS download\n");
        goto out;
    }
    child = fork();
    if (child < 0) goto out;
    if (child == 0) {
        struct rlimit file_limit;
        file_limit.rlim_cur = 64U * 1024U * 1024U;
        file_limit.rlim_max = 64U * 1024U * 1024U;
        if (setrlimit(RLIMIT_FSIZE, &file_limit) != 0)
            _exit(126);
        fexecve(fetch_fd, fetch_argv, envp);
        _exit(127);
    }
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) goto out;
    for (;;) {
        pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child) { child = -1; break; }
        if (waited < 0 && errno != EINTR) goto out;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) goto out;
        if (now.tv_sec - start.tv_sec >= 180) {
            (void)kill(child, SIGKILL);
            (void)waitpid(child, &status, 0);
            child = -1;
            fprintf(stderr, "EPSS download exceeded 180 seconds\n");
            goto out;
        }
        (void)nanosleep(&pause, NULL);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "EPSS bulk catalog download failed\n");
        goto out;
    }
    compressed_fd = open(compressed, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (compressed_fd < 0 || fstat(compressed_fd, &fst) != 0 ||
        !S_ISREG(fst.st_mode) || fst.st_uid != 0 ||
        (fst.st_mode & 0077) != 0 || fst.st_size < 32 ||
        fst.st_size > 64 * 1024 * 1024) {
        fprintf(stderr, "Downloaded EPSS archive failed size/permission validation\n");
        goto out;
    }
    close(compressed_fd); compressed_fd = -1;
    gzip_fd = path_open_file("/usr/bin/gzip", O_RDONLY, 0);
    if (gzip_fd < 0 || fstat(gzip_fd, &fst) != 0 ||
        !S_ISREG(fst.st_mode) || fst.st_uid != 0 ||
        (fst.st_mode & 0022) != 0 || (fst.st_mode & 0111) == 0) {
        fprintf(stderr, "Cannot validate /usr/bin/gzip; refusing EPSS decompression\n");
        goto out;
    }
    child = fork();
    if (child < 0) goto out;
    if (child == 0) {
        struct rlimit file_limit;
        file_limit.rlim_cur = 128U * 1024U * 1024U;
        file_limit.rlim_max = 128U * 1024U * 1024U;
        if (setrlimit(RLIMIT_FSIZE, &file_limit) != 0)
            _exit(126);
        (void)dup2(output_fd, STDOUT_FILENO);
        fexecve(gzip_fd, gzip_argv, envp);
        _exit(127);
    }
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) goto out;
    for (;;) {
        pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child) { child = -1; break; }
        if (waited < 0 && errno != EINTR) goto out;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) goto out;
        if (now.tv_sec - start.tv_sec >= 180) {
            (void)kill(child, SIGKILL);
            (void)waitpid(child, &status, 0);
            child = -1;
            fprintf(stderr, "EPSS decompression exceeded 180 seconds\n");
            goto out;
        }
        (void)nanosleep(&pause, NULL);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        fsync(output_fd) != 0 || fstat(output_fd, &fst) != 0 ||
        !S_ISREG(fst.st_mode) || fst.st_uid != 0 ||
        (fst.st_mode & 0077) != 0 || fst.st_size < 64 ||
        fst.st_size > 128 * 1024 * 1024) {
        fprintf(stderr, "EPSS decompressed catalog failed size/permission validation\n");
        goto out;
    }
    close(output_fd); output_fd = -1;
    if (read_vulnerability_file(temporary, 128 * 1024 * 1024, 1,
            &csv, &csv_len) != 0 ||
        !vulnerability_inventory_epss_catalog_valid(csv, csv_len)) {
        fprintf(stderr, "Downloaded EPSS CSV failed complete catalog validation\n");
        goto out;
    }
    free(csv); csv = NULL;
    if (renameat(AT_FDCWD, temporary, AT_FDCWD, final_path) != 0 ||
        fsync(dirfd) != 0) {
        fprintf(stderr, "Cannot atomically publish EPSS catalog\n");
        goto out;
    }
    printf("EPSS catalog refreshed: %s (%lld bytes)\n",
        final_path, (long long)fst.st_size);
    rc = 0;
out:
    if (child > 0) {
        (void)kill(child, SIGKILL);
        (void)waitpid(child, NULL, 0);
    }
    free(csv);
    if (compressed_fd >= 0) close(compressed_fd);
    if (output_fd >= 0) close(output_fd);
    if (fetch_fd >= 0) close(fetch_fd);
    if (gzip_fd >= 0) close(gzip_fd);
    if (rc != 0) {
        if (compressed[0]) unlink(compressed);
        if (temporary[0]) unlink(temporary);
    } else if (compressed[0]) {
        unlink(compressed);
    }
    if (dirfd >= 0) close(dirfd);
    return rc;
}

#else
static int
run_cisa_kev_refresh(void)
{
    fprintf(stderr, "CISA KEV refresh is supported only on FreeBSD.\n");
    return 12;
}
static int
run_epss_refresh(void)
{
    fprintf(stderr, "EPSS refresh is supported only on FreeBSD.\n");
    return 12;
}
#endif

#if defined(__FreeBSD__)
/*
 * Build a local, read-only package inventory. This is intentionally a
 * standalone Vulnerability Intelligence operation, not a host audit check.
 * pkg query reads the installed package database and does not contact repos.
 */
static int
run_vulnerability_inventory(const char *config_path)
{
    enum { OUTPUT_LIMIT = 8 * 1024 * 1024, PACKAGE_LIMIT = 32768 };
    static char *const argv[] = {
        (char *)"pkg", (char *)"query", (char *)"-a",
        (char *)"%n|%v|%o", NULL
    };
    static char *const envp[] = {
        (char *)"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
        (char *)"LC_ALL=C", NULL
    };
    struct ab_config cfg;
    struct stat dst, est, fst;
    struct vulnerability_package *packages = NULL;
    char *output = NULL;
    char temporary[96] = {0};
    size_t used = 0, count, i;
    int incomplete = 0, dirfd = -1, executable = -1;
    int pipefd[2] = {-1, -1}, status = 0, eof = 0, done = 0;
    int output_fd = -1, rc = 12;
    pid_t child = -1;
    struct timespec started, now;

    if (getuid() != 0 || geteuid() != 0) {
        fprintf(stderr, "Package inventory requires real and effective UID 0. Use: sudo airbotz vulnerability inventory\n");
        return 12;
    }
    if (config_load(config_path, &cfg) != 0) {
        fprintf(stderr, "Cannot read AirBotz configuration: %s\n", config_path);
        return 12;
    }
    dirfd = path_open_file(cfg.storage_dir, O_RDONLY | O_DIRECTORY, 0);
    if (dirfd < 0 || fstat(dirfd, &dst) != 0 ||
        !S_ISDIR(dst.st_mode) || dst.st_uid != 0 ||
        (dst.st_mode & 0077) != 0) {
        fprintf(stderr, "Vulnerability inventory directory is unavailable or not root-only: %s\n",
                cfg.storage_dir);
        goto out;
    }
    executable = path_open_file("/usr/local/sbin/pkg", O_RDONLY, 0);
    if (executable < 0 || fstat(executable, &est) != 0 ||
        !S_ISREG(est.st_mode) || est.st_uid != 0 ||
        (est.st_mode & 0022) != 0 || (est.st_mode & 0111) == 0) {
        fprintf(stderr, "Cannot validate /usr/local/sbin/pkg; refusing package query\n");
        goto out;
    }
    output = malloc(OUTPUT_LIMIT + 1U);
    packages = calloc(PACKAGE_LIMIT, sizeof(*packages));
    if (!output || !packages) {
        fprintf(stderr, "Cannot allocate bounded package inventory buffers\n");
        goto out;
    }
    if (pipe(pipefd) != 0 ||
        fcntl(pipefd[0], F_SETFL, fcntl(pipefd[0], F_GETFL, 0) | O_NONBLOCK) < 0 ||
        clock_gettime(CLOCK_MONOTONIC, &started) != 0)
        goto out;
    child = fork();
    if (child < 0)
        goto out;
    if (child == 0) {
        (void)dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[0]);
        close(pipefd[1]);
        fexecve(executable, argv, envp);
        _exit(127);
    }
    close(pipefd[1]);
    pipefd[1] = -1;
    while (!eof || !done) {
        struct pollfd pfd;
        pid_t waited;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
            goto terminate;
        if ((now.tv_sec - started.tv_sec) * 1000LL +
            (now.tv_nsec - started.tv_nsec) / 1000000LL >= 60000)
            goto terminate;
        pfd.fd = pipefd[0];
        pfd.events = POLLIN | POLLHUP;
        pfd.revents = 0;
        if (poll(&pfd, 1, 100) < 0 && errno != EINTR)
            goto terminate;
        if (pfd.revents) {
            for (;;) {
                ssize_t n;
                if (used == OUTPUT_LIMIT)
                    goto terminate;
                n = read(pipefd[0], output + used, OUTPUT_LIMIT - used);
                if (n > 0) {
                    used += (size_t)n;
                } else if (n == 0) {
                    eof = 1;
                    break;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK ||
                           errno == EINTR) {
                    break;
                } else {
                    goto terminate;
                }
            }
        }
        waited = waitpid(child, &status, WNOHANG);
        if (waited == child)
            done = 1;
        else if (waited < 0 && errno != EINTR)
            goto terminate;
    }
    close(pipefd[0]);
    pipefd[0] = -1;
    child = -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "pkg query failed (status=%d); previous inventory preserved\n",
                status);
        goto out;
    }
    count = vulnerability_inventory_parse_pkg_query(output, used,
        packages, PACKAGE_LIMIT, &incomplete);
    if (incomplete || count == 0) {
        fprintf(stderr,
            "Package inventory incomplete or empty (records=%zu, incomplete=%d); previous inventory preserved\n",
            count, incomplete);
        goto out;
    }
    if (snprintf(temporary, sizeof(temporary),
                 "package-inventory.db.tmp.%ld", (long)getpid()) >=
        (int)sizeof(temporary))
        goto out;
    output_fd = openat(dirfd, temporary,
        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (output_fd < 0)
        goto out;
    {
        char header[160];
        int n = snprintf(header, sizeof(header),
            "AIRBOTZ_PACKAGE_INVENTORY|1|%lld|%zu|complete\n",
            (long long)time(NULL), count);
        size_t off = 0;
        if (n < 0 || (size_t)n >= sizeof(header))
            goto out;
        while (off < (size_t)n) {
            ssize_t w = write(output_fd, header + off, (size_t)n - off);
            if (w > 0) off += (size_t)w;
            else if (w < 0 && errno == EINTR) continue;
            else goto out;
        }
    }
    for (i = 0; i < count; i++) {
        char line[VULNERABILITY_PACKAGE_NAME_SIZE +
                  VULNERABILITY_PACKAGE_VERSION_SIZE +
                  VULNERABILITY_PACKAGE_ORIGIN_SIZE + 4];
        int n = snprintf(line, sizeof(line), "%s|%s|%s\n",
            packages[i].name, packages[i].version, packages[i].origin);
        size_t off = 0;
        if (n < 0 || (size_t)n >= sizeof(line))
            goto out;
        while (off < (size_t)n) {
            ssize_t w = write(output_fd, line + off, (size_t)n - off);
            if (w > 0) off += (size_t)w;
            else if (w < 0 && errno == EINTR) continue;
            else goto out;
        }
    }
    if (fsync(output_fd) != 0 || fstat(output_fd, &fst) != 0 ||
        !S_ISREG(fst.st_mode) || fst.st_uid != 0 ||
        (fst.st_mode & 0077) != 0)
        goto out;
    if (close(output_fd) != 0) {
        output_fd = -1;
        goto out;
    }
    output_fd = -1;
    if (renameat(dirfd, temporary, dirfd, "package-inventory.db") != 0)
        goto out;
    if (fsync(dirfd) != 0) {
        fprintf(stderr, "Package inventory was renamed, but directory durability could not be confirmed\n");
        goto out;
    }
    printf("package_inventory=complete packages=%zu source=local_pkg_query path=%s/package-inventory.db\n",
           count, cfg.storage_dir);
    rc = 0;
    goto out;

terminate:
    if (child > 0) {
        (void)kill(child, SIGKILL);
        while (waitpid(child, &status, 0) < 0 && errno == EINTR)
            ;
        child = -1;
    }
    fprintf(stderr, "pkg query timed out, exceeded 8 MiB, or failed during capture; previous inventory preserved\n");
out:
    if (child > 0) {
        (void)kill(child, SIGKILL);
        while (waitpid(child, &status, 0) < 0 && errno == EINTR)
            ;
    }
    if (output_fd >= 0)
        close(output_fd);
    if (dirfd >= 0 && temporary[0])
        (void)unlinkat(dirfd, temporary, 0);
    if (pipefd[0] >= 0) close(pipefd[0]);
    if (pipefd[1] >= 0) close(pipefd[1]);
    if (executable >= 0) close(executable);
    if (dirfd >= 0) close(dirfd);
    free(packages);
    free(output);
    return rc;
}
#else
static int
run_vulnerability_inventory(const char *config_path)
{
    (void)config_path;
    fprintf(stderr, "Package inventory is supported only on FreeBSD.\n");
    return 12;
}
#endif

#if defined(__FreeBSD__)
static int
run_pkg_audit_refresh(void)
{
    int executable;
    pid_t child;
    int status = 0;
    struct stat st;
    if (geteuid() != 0) {
        fprintf(stderr, "Refreshing the vulnerability database requires root. Use: sudo airbotz audit refresh-vulnerabilities\n");
        return 12;
    }
    executable = path_open_file("/usr/local/sbin/pkg", O_RDONLY, 0);
    if (executable < 0 || fstat(executable, &st) != 0 ||
        !S_ISREG(st.st_mode) || st.st_uid != 0 ||
        (st.st_mode & 0022) != 0 || (st.st_mode & 0111) == 0) {
        if (executable >= 0) close(executable);
        fprintf(stderr, "Cannot validate pkg executable; refusing refresh\n");
        return 12;
    }
    child = fork();
    if (child < 0) { close(executable); return 12; }
    if (child == 0) {
        char *const argv[] = {(char *)"pkg", (char *)"audit", (char *)"-F", NULL};
        char *const envp[] = {
            (char *)"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
            (char *)"LC_ALL=C", NULL
        };
        fexecve(executable, argv, envp);
        _exit(127);
    }
    close(executable);
    while (waitpid(child, &status, 0) < 0)
        if (errno != EINTR) return 12;
    if (!WIFEXITED(status)) return 12;
    return WEXITSTATUS(status) == 0 ? 0 : 10;
}
#else
static int
run_pkg_audit_refresh(void)
{
    fprintf(stderr, "Vulnerability database refresh is supported only on FreeBSD.\n");
    return 12;
}
#endif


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
write_audit_report_file(int dirfd, const char *name, const char *data,
    size_t length)
{
    char temporary[128];
    struct stat st;
    size_t offset = 0;
    int fd = -1, rc = -1;

    if (snprintf(temporary, sizeof(temporary), ".%s.tmp.%ld", name,
            (long)getpid()) >= (int)sizeof(temporary))
        return -1;
    fd = openat(dirfd, temporary,
        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -1;
    while (offset < length) {
        ssize_t written = write(fd, data + offset, length - offset);
        if (written > 0)
            offset += (size_t)written;
        else if (written < 0 && errno == EINTR)
            continue;
        else
            goto out;
    }
    if (fsync(fd) != 0 || fstat(fd, &st) != 0 ||
        !S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0077) != 0)
        goto out;
    if (close(fd) != 0) {
        fd = -1;
        goto out;
    }
    fd = -1;
    if (renameat(dirfd, temporary, dirfd, name) != 0 || fsync(dirfd) != 0)
        goto out;
    rc = 0;
out:
    if (fd >= 0)
        close(fd);
    if (rc != 0)
        (void)unlinkat(dirfd, temporary, 0);
    return rc;
}

static int
persist_audit_report(const char *storage_dir, const char *report,
    size_t report_length, time_t started_at, time_t completed_at)
{
    char filename[96], header[192], *complete = NULL;
    struct tm tm_utc, started_tm;
    char started_text[32], completed_text[32];
    struct stat st;
    size_t header_length, total_length;
    int storage_fd = -1, reports_fd = -1, rc = -1, n;

    if (!storage_dir || !report || report_length == 0 ||
        report_length >= IPC_RESPONSE_SIZE || geteuid() != 0 ||
        strncmp(report, "OK", 2) != 0 ||
        !gmtime_r(&completed_at, &tm_utc) ||
        !gmtime_r(&started_at, &started_tm) ||
        strftime(started_text, sizeof(started_text),
            "%Y-%m-%dT%H:%M:%SZ", &started_tm) == 0 ||
        strftime(completed_text, sizeof(completed_text),
            "%Y-%m-%dT%H:%M:%SZ", &tm_utc) == 0)
        return -1;
    n = snprintf(filename, sizeof(filename),
        "audit-%04d%02d%02d-%02d%02d%02d-%ld.log",
        tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
        tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec, (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(filename))
        return -1;
    n = snprintf(header, sizeof(header),
        "airbotz_audit_report=1\nstarted_at=%s\ncompleted_at=%s\n"
        "report_bytes=%zu\n\n",
        started_text, completed_text, report_length);
    if (n < 0 || (size_t)n >= sizeof(header))
        return -1;
    header_length = (size_t)n;
    if (report_length > SIZE_MAX - header_length)
        return -1;
    total_length = header_length + report_length;
    complete = malloc(total_length);
    if (!complete)
        return -1;
    memcpy(complete, header, header_length);
    memcpy(complete + header_length, report, report_length);

    storage_fd = path_open_file(storage_dir, O_RDONLY | O_DIRECTORY, 0);
    if (storage_fd < 0 || fstat(storage_fd, &st) != 0 ||
        !S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0077) != 0)
        goto out;
    if (mkdirat(storage_fd, "audit-reports", 0700) != 0 && errno != EEXIST)
        goto out;
    reports_fd = openat(storage_fd, "audit-reports",
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (reports_fd < 0 || fstat(reports_fd, &st) != 0 ||
        !S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0077) != 0)
        goto out;
    if (write_audit_report_file(reports_fd, filename, complete,
            total_length) != 0)
        goto out;
    if (write_audit_report_file(reports_fd, "audit-latest.log", complete,
            total_length) != 0)
        goto out;
    rc = 0;
out:
    if (reports_fd >= 0)
        close(reports_fd);
    if (storage_fd >= 0)
        close(storage_fd);
    free(complete);
    return rc;
}

static int
persist_integrity_verify_report(int dirfd,
    const struct integrity_baseline_result *result,
    const struct integrity_change *changes, size_t change_count)
{
    enum { REPORT_LIMIT = 65536, DISPLAY_LIMIT = 100, PATH_DISPLAY_LIMIT = 256 };
    char *data = NULL;
    size_t used = 0, i, shown = 0, total_changes, display_count;
    int n, rc = -1;
    time_t now = time(NULL);

    if (dirfd < 0 || !result || (change_count && !changes))
        return -1;
    data = calloc(1, REPORT_LIMIT);
    if (!data)
        return -1;
    total_changes = result->changes.added + result->changes.removed +
        result->changes.modified;
    display_count = total_changes < DISPLAY_LIMIT ?
        total_changes : DISPLAY_LIMIT;
    n = snprintf(data, REPORT_LIMIT,
        "integrity_report=1 timestamp=%lld entries=%zu unchanged=%zu added=%zu removed=%zu modified=%zu missing_optional_roots=%zu bytes_hashed=%llu integrity_count=%zu\n",
        (long long)now, result->scan.entries, result->changes.unchanged,
        result->changes.added, result->changes.removed,
        result->changes.modified, result->missing_optional_roots,
        (unsigned long long)result->scan.bytes_hashed, display_count);
    if (n < 0 || (size_t)n >= REPORT_LIMIT)
        goto out;
    used = (size_t)n;
    for (i = 0; i < change_count && shown < DISPLAY_LIMIT; i++) {
        const char *kind;
        const unsigned char *p;
        size_t path_length, path_bytes;
        if (changes[i].type == INTEGRITY_CHANGE_UNCHANGED)
            continue;
        kind = changes[i].type == INTEGRITY_CHANGE_ADDED ? "added" :
            changes[i].type == INTEGRITY_CHANGE_REMOVED ? "removed" : "modified";
        n = snprintf(data + used, REPORT_LIMIT - used, "change=%s path_hex=",
            kind);
        if (n < 0 || (size_t)n >= REPORT_LIMIT - used)
            goto out;
        used += (size_t)n;
        path_length = strnlen(changes[i].path, sizeof(changes[i].path));
        path_bytes = path_length > PATH_DISPLAY_LIMIT ?
            PATH_DISPLAY_LIMIT : path_length;
        for (p = (const unsigned char *)changes[i].path;
             (size_t)(p - (const unsigned char *)changes[i].path) < path_bytes;
             p++) {
            n = snprintf(data + used, REPORT_LIMIT - used, "%02x", *p);
            if (n != 2 || (size_t)n >= REPORT_LIMIT - used)
                goto out;
            used += 2;
        }
        if (used + 1 >= REPORT_LIMIT)
            goto out;
        data[used++] = '\n';
        data[used] = '\0';
        shown++;
    }
    if (write_audit_report_file(dirfd, "integrity-verify.db", data, used) != 0)
        goto out;
    rc = 0;
out:
    free(data);
    return rc;
}

static int
run_integrity_cli(int argc, char **argv, const char *config_path)
{
    struct ab_config cfg;
    struct stat st;
    struct integrity_baseline_result result;
    struct integrity_change *changes = NULL;
    const struct integrity_root_candidate *candidates;
    size_t candidate_count = 0, change_count = 0;
    int dirfd = -1, logger_ok = 0, rc = -1, exit_code = 1;
    const char *operation;

    if (strcmp(argv[1], "integrity") != 0 ||
        !((argc == 3 && (strcmp(argv[2], "init") == 0 ||
                         strcmp(argv[2], "verify") == 0)) ||
          (argc == 4 && strcmp(argv[2], "update") == 0 &&
           strcmp(argv[3], "--confirm") == 0))) {
        fprintf(stderr, "Usage: %s [-c config] integrity init|verify|update [--confirm for update]\n",
                argv[0]);
        return 2;
    }
    operation = argv[2];
    if (getuid() != 0 || geteuid() != 0) {
        fprintf(stderr, "Integrity baseline operations require real and effective UID 0\n");
        return 1;
    }
    if (config_load(config_path, &cfg) != 0) {
        fprintf(stderr, "Cannot read AirBotz configuration: %s\n", config_path);
        return 1;
    }
    dirfd = path_open_file(cfg.storage_dir, O_RDONLY | O_DIRECTORY, 0);
    if (dirfd < 0 || fstat(dirfd, &st) != 0 ||
        !S_ISDIR(st.st_mode) || st.st_uid != 0 ||
        (st.st_mode & 0077) != 0) {
        fprintf(stderr, "Integrity state directory is unavailable or not root-only: %s\n",
                cfg.storage_dir);
        goto out;
    }
    candidates = integrity_profile_default_candidates(&candidate_count);
    if (!candidates || candidate_count == 0)
        goto out;

    /*
     * Mutations require a durable request record before touching the baseline.
     * A successful open/fflush alone is not sufficient for this security event.
     */
    if (logger_init(cfg.log_file) == 0)
        logger_ok = 1;
    if (strcmp(operation, "verify") != 0 && !logger_ok) {
        fprintf(stderr, "Cannot open AirBotz audit log; refusing baseline mutation\n");
        goto out;
    }
    if (strcmp(operation, "init") == 0) {
        if (logger_log_sync("INFO",
            "INTEGRITY_BASELINE_INIT requested uid=%lu policy_version=%u",
            (unsigned long)getuid(), INTEGRITY_BASELINE_POLICY_VERSION) != 0) {
            perror("Cannot durably record baseline init request");
            goto out;
        }
        rc = integrity_baseline_init_at(dirfd, INTEGRITY_BASELINE_DEFAULT_NAME,
            0, candidates, candidate_count, INTEGRITY_BASELINE_POLICY_VERSION,
            &result);
    } else if (strcmp(operation, "update") == 0) {
        if (logger_log_sync("WARN",
            "INTEGRITY_BASELINE_UPDATE requested uid=%lu policy_version=%u",
            (unsigned long)getuid(), INTEGRITY_BASELINE_POLICY_VERSION) != 0) {
            perror("Cannot durably record baseline update request");
            goto out;
        }
        rc = integrity_baseline_update_at(dirfd, INTEGRITY_BASELINE_DEFAULT_NAME,
            0, candidates, candidate_count, INTEGRITY_BASELINE_POLICY_VERSION,
            &result);
    } else {
        rc = integrity_baseline_verify_at(dirfd, INTEGRITY_BASELINE_DEFAULT_NAME,
            0, candidates, candidate_count, INTEGRITY_BASELINE_POLICY_VERSION,
            &changes, &change_count, &result);
    }
    if (rc != 0) {
        int saved = errno;
        if (logger_ok) {
            if (strcmp(operation, "verify") == 0)
                logger_log("ERROR", "INTEGRITY_BASELINE_%s failed errno=%d",
                           operation, saved);
            else
                (void)logger_log_sync("ERROR",
                    "INTEGRITY_BASELINE_%s failed errno=%d", operation, saved);
        }
        errno = saved;
        perror("AirBotz integrity operation");
        goto out;
    }
    if (strcmp(operation, "verify") == 0) {
        if (persist_integrity_verify_report(dirfd, &result, changes,
                change_count) != 0)
            fprintf(stderr, "Warning: verification succeeded but its GUI report could not be saved\n");
        printf("integrity=verified entries=%zu unchanged=%zu added=%zu removed=%zu modified=%zu missing_optional_roots=%zu bytes_hashed=%llu\n",
            result.scan.entries, result.changes.unchanged, result.changes.added,
            result.changes.removed, result.changes.modified,
            result.missing_optional_roots,
            (unsigned long long)result.scan.bytes_hashed);
        {
            size_t i, shown = 0;
            size_t total_changes = result.changes.added +
                result.changes.removed + result.changes.modified;
            for (i = 0; i < change_count; i++) {
                const char *kind;
                if (changes[i].type == INTEGRITY_CHANGE_UNCHANGED)
                    continue;
                if (shown == 100)
                    break;
                kind = changes[i].type == INTEGRITY_CHANGE_ADDED ? "added" :
                       changes[i].type == INTEGRITY_CHANGE_REMOVED ? "removed" :
                       "modified";
                printf("change=%s path=%s\n", kind, changes[i].path);
                shown++;
            }
            if (total_changes > shown)
                printf("changes_truncated=%zu\n", total_changes - shown);
        }
        if (logger_ok)
            logger_log((result.changes.added || result.changes.removed ||
                        result.changes.modified) ? "WARN" : "INFO",
                "INTEGRITY_BASELINE_VERIFY entries=%zu unchanged=%zu added=%zu removed=%zu modified=%zu",
                result.scan.entries, result.changes.unchanged,
                result.changes.added, result.changes.removed,
                result.changes.modified);
        exit_code = (result.changes.added || result.changes.removed ||
                     result.changes.modified) ? 10 : 0;
    } else {
        printf("integrity=%s entries=%zu regular_files=%llu directories=%llu symlinks=%llu other=%llu bytes_hashed=%llu missing_optional_roots=%zu\n",
            operation, result.scan.entries,
            (unsigned long long)result.scan.regular_files,
            (unsigned long long)result.scan.directories,
            (unsigned long long)result.scan.symlinks,
            (unsigned long long)result.scan.other_objects,
            (unsigned long long)result.scan.bytes_hashed,
            result.missing_optional_roots);
        if (logger_log_sync("INFO",
            "INTEGRITY_BASELINE_%s completed entries=%zu bytes_hashed=%llu",
            operation, result.scan.entries,
            (unsigned long long)result.scan.bytes_hashed) != 0) {
            perror("Baseline changed, but completion audit record was not durable");
            exit_code = 1;        } else {
            exit_code = 0;
        }
    }
out:
    integrity_changes_free(changes);
    if (dirfd >= 0)
        close(dirfd);
    if (logger_ok)
        logger_close();
    return exit_code;
}

static int
inventory_hex_value(unsigned char ch)
{
    if (ch >= '0' && ch <= '9') return (int)(ch - '0');
    if (ch >= 'a' && ch <= 'f') return (int)(ch - 'a') + 10;
    if (ch >= 'A' && ch <= 'F') return (int)(ch - 'A') + 10;
    return -1;
}

static int
inventory_mac_valid(const char *value)
{
    unsigned char mac[6];
    size_t i;

    if (!value || strlen(value) != 17)
        return 0;
    for (i = 0; i < 6; i++) {
        int high, low;

        if (i && value[i * 3 - 1] != ':')
            return 0;
        high = inventory_hex_value((unsigned char)value[i * 3]);
        low = inventory_hex_value((unsigned char)value[i * 3 + 1]);
        if (high < 0 || low < 0)
            return 0;
        mac[i] = (unsigned char)((high << 4) | low);
    }
    return !(mac[0] & 1U) &&
        (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0;
}

static int
inventory_interface_valid(const char *value)
{
    const unsigned char *p = (const unsigned char *)value;

    if (!value || !*value || strlen(value) >= 32)
        return 0;
    if (strcmp(value, "-") == 0)
        return 1;
    for (; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') ||
              (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') ||
              *p == '_' || *p == '-' || *p == '.'))
            return 0;
    }
    return 1;
}

/* Return 1 for a decimal offset, 0 for a nonnumeric interface token,
 * and -1 when a decimal token overflows unsigned long. */
static int
inventory_offset_parse(const char *value, unsigned long *offset)
{
    const unsigned char *p = (const unsigned char *)value;
    char *end = NULL;
    unsigned long parsed;

    if (!value || !*value || !offset)
        return 0;
    for (; *p; p++)
        if (*p < '0' || *p > '9')
            return 0;
    errno = 0;
    parsed = strtoul(value, &end, 10);
    if (errno == ERANGE || !end || *end != '\0')
        return -1;
    *offset = parsed;
    return 1;
}

static int
inventory_ipv4_valid(const char *value)
{
    struct in_addr address;
    char canonical[INET_ADDRSTRLEN];

    return value && inet_pton(AF_INET, value, &address) == 1 &&
        inet_ntop(AF_INET, &address, canonical, sizeof(canonical)) &&
        strcmp(value, canonical) == 0;
}

static int
inventory_ipv6_valid(const char *value)
{
    struct in6_addr address;
    char canonical[INET6_ADDRSTRLEN];

    return value && inet_pton(AF_INET6, value, &address) == 1 &&
        inet_ntop(AF_INET6, &address, canonical, sizeof(canonical)) &&
        strcmp(value, canonical) == 0;
}

static int run_provider_credentials_cli(int argc, char **argv);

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
            (argc == 2 && strcmp(argv[1], "status") == 0) ||
            (argc == 3 && strcmp(argv[1], "ip") == 0 &&
             strcmp(argv[2], "list") == 0) ||
            ((argc == 4 || argc == 5) && strcmp(argv[1], "arp") == 0 &&
             strcmp(argv[2], "devices") == 0 &&
             strcmp(argv[3], "list") == 0) ||
            ((argc == 4 || argc == 5) && strcmp(argv[1], "ipv6") == 0 &&
             strcmp(argv[2], "devices") == 0 &&
             strcmp(argv[3], "list") == 0) ||
            (argc >= 4 && argc <= 8 && strcmp(argv[1], "arp") == 0 &&
             strcmp(argv[2], "devices") == 0 &&
             strcmp(argv[3], "list-filtered") == 0) ||
            (argc >= 5 && argc <= 6 && strcmp(argv[1], "arp") == 0 &&
             strcmp(argv[2], "devices") == 0 &&
             (strcmp(argv[3], "show") == 0 || strcmp(argv[3], "show-mac") == 0 || strcmp(argv[3], "risk") == 0)) ||
            (argc == 5 && strcmp(argv[1], "ipv6") == 0 &&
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

    if (argc >= 2 && strcmp(argv[1], "provider") == 0)
        return run_provider_credentials_cli(argc, argv);
    if (argc == 3 && strcmp(argv[1], "vulnerability") == 0 &&
        strcmp(argv[2], "inventory") == 0) {
        return run_vulnerability_inventory(config_path);
    } else if (argc == 3 && strcmp(argv[1], "audit") == 0 &&
        strcmp(argv[2], "refresh-vulnerabilities") == 0) {
        return run_pkg_audit_refresh();
    } else if (argc == 3 && strcmp(argv[1], "audit") == 0 &&
               strcmp(argv[2], "refresh-kev") == 0) {
        return run_cisa_kev_refresh();
    } else if (argc == 3 && strcmp(argv[1], "vulnerability") == 0 &&
               strcmp(argv[2], "refresh-epss") == 0) {
        return run_epss_refresh();
    } else if (argc == 2 && strcmp(argv[1], "status") == 0) {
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
        snprintf(request, sizeof(request), "AUDIT CANCEL");    } else if (argc == 3 && strcmp(argv[1], "ip") == 0 &&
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
        snprintf(request, sizeof(request), "ARP_DEVICES_GROUPED 0");
    } else if (argc == 5 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "list") == 0) {
        unsigned long offset = 0;
        if (inventory_offset_parse(argv[4], &offset) != 1 || offset > 512) {
            fprintf(stderr, "Invalid inventory offset (0-512)\n");
            return 2;
        }
        n = snprintf(request, sizeof(request), "ARP_DEVICES_GROUPED %lu", offset);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc >= 4 && argc <= 8 &&
               strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "list-filtered") == 0) {
        unsigned long offset = 0;
        const char *interface_name = argc >= 5 ? argv[4] : "-";
        const char *mac = argc >= 6 ? argv[5] : "-";
        const char *order = argc >= 7 ? argv[6] : "recent";
        if (argc >= 5) {
            int offset_kind = inventory_offset_parse(argv[4], &offset);
            if (offset_kind < 0 || (offset_kind == 1 && offset > 512)) {
                fprintf(stderr, "Invalid inventory filter offset (0-512)\n");
                return 2;
            }
            if (offset_kind == 1) {
                interface_name = argc >= 6 ? argv[5] : "-";
                mac = argc >= 7 ? argv[6] : "-";
                order = argc >= 8 ? argv[7] : "recent";
            } else {
                if (argv[4][0] == '-') {
                    fprintf(stderr, "Invalid inventory filter offset (0-512)\n");
                    return 2;
                }
                offset = 0;
                interface_name = argv[4];
                mac = argc >= 6 ? argv[5] : "-";
                order = argc >= 7 ? argv[6] : "recent";
            }
        }
        if (offset > 512 || !inventory_interface_valid(interface_name) ||
            (strcmp(mac, "-") != 0 && !inventory_mac_valid(mac)) ||
            (strcmp(order, "recent") != 0 && strcmp(order, "oldest") != 0)) {
            fprintf(stderr, "Invalid inventory filter; use offset, interface, MAC and recent|oldest\n");
            return 2;
        }
        n = snprintf(request, sizeof(request), "ARP_DEVICES_FILTER %lu %s %s %s",
                     offset, interface_name, mac, order);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if ((argc == 5 || argc == 6) && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "show-mac") == 0) {
        unsigned long offset = 0;
        if (!inventory_mac_valid(argv[4])) {
            fprintf(stderr, "Invalid MAC address\n");
            return 2;
        }
        if (argc == 6) {
            if (inventory_offset_parse(argv[5], &offset) != 1 || offset > 512) {
                fprintf(stderr, "Invalid MAC history offset (0-512)\n");
                return 2;
            }
        }
        n = snprintf(request, sizeof(request), "ARP_DEVICES_SHOW_MAC %s %lu", argv[4], offset);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 5 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "show") == 0) {
        if (!inventory_ipv4_valid(argv[4])) {
            fprintf(stderr, "Invalid canonical IPv4 address\n");
            return 2;
        }
        n = snprintf(request, sizeof(request), "ARP_DEVICES_SHOW %s", argv[4]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 5 && strcmp(argv[1], "arp") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "risk") == 0) {
        if (!inventory_ipv4_valid(argv[4])) {
            fprintf(stderr, "Invalid canonical IPv4 address\n");
            return 2;
        }
        n = snprintf(request, sizeof(request), "ARP_DEVICES_RISK %s", argv[4]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 4 && strcmp(argv[1], "ipv6") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "list") == 0) {
        snprintf(request, sizeof(request), "IPV6_DEVICES_LIST 0");
    } else if (argc == 5 && strcmp(argv[1], "ipv6") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "list") == 0) {
        unsigned long offset = 0;
        if (inventory_offset_parse(argv[4], &offset) != 1 || offset > 512) {
            fprintf(stderr, "Invalid IPv6 inventory offset (0-512)\n");
            return 2;
        }
        n = snprintf(request, sizeof(request), "IPV6_DEVICES_LIST %lu", offset);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc >= 4 && argc <= 8 &&
               strcmp(argv[1], "ipv6") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "list-filtered") == 0) {
        unsigned long offset = 0;
        const char *interface_name = "-";
        const char *mac = "-";
        const char *order = "recent";
        if (argc >= 5) {
            int offset_kind = inventory_offset_parse(argv[4], &offset);
            if (offset_kind < 0 || (offset_kind == 1 && offset > 512)) {
                fprintf(stderr, "Invalid IPv6 inventory filter offset (0-512)\n");
                return 2;
            }
            if (offset_kind == 1) {
                interface_name = argc >= 6 ? argv[5] : "-";
                mac = argc >= 7 ? argv[6] : "-";
                order = argc >= 8 ? argv[7] : "recent";
            } else {
                if (argv[4][0] == '-') {
                    fprintf(stderr, "Invalid IPv6 inventory filter offset (0-512)\n");
                    return 2;
                }
                offset = 0;
                interface_name = argv[4];
                mac = argc >= 6 ? argv[5] : "-";
                order = argc >= 7 ? argv[6] : "recent";
            }
        }
        if (offset > 512 || !inventory_interface_valid(interface_name) ||
            (strcmp(mac, "-") != 0 && !inventory_mac_valid(mac)) ||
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
        if (!inventory_ipv6_valid(argv[4])) {
            fprintf(stderr, "Invalid canonical IPv6 address\n");
            return 2;
        }
        n = snprintf(request, sizeof(request), "IPV6_DEVICES_SHOW %s", argv[4]);
        if (n < 0 || (size_t)n >= sizeof(request)) return 2;
    } else if (argc == 5 && strcmp(argv[1], "ipv6") == 0 &&
               strcmp(argv[2], "devices") == 0 &&
               strcmp(argv[3], "risk") == 0) {
        if (!inventory_ipv6_valid(argv[4])) {
            fprintf(stderr, "Invalid canonical IPv6 address\n");
            return 2;
        }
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
               strcmp(argv[2], "routers") == 0 &&               strcmp(argv[3], "trusted") == 0 &&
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
            "  %s audit refresh-vulnerabilities  (explicit pkg audit -F database update)\n"
            "  %s vulnerability inventory  (local, read-only pkg query snapshot)\n"
            "  %s vulnerability correlate  (local package/VuXML correlation)\n"
            "  %s audit cancel\n"
            "  %s ip list\n"
            "  %s ip add <address> permanent\n"
            "  %s ip add <address> temporary <seconds>\n"
            "  %s ip remove <address> permanent|temporary\n"
            "  %s arp devices list [offset]\n"
            "  %s arp devices list-filtered [offset] [interface|-] [mac|-] [recent|oldest]\n"
            "  %s arp devices show <ipv4>\n"
            "  %s arp devices show-mac <mac> [offset]\n"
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
argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0],
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0],
            argv[0], argv[0], argv[0], argv[0], argv[0],
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 2;
    }

    {
        int audit_request = strncmp(request, "AUDIT", 5) == 0;
        unsigned poll_count = 0;
        time_t audit_started_at = audit_request ? time(NULL) : 0;

        if (ipc_client_request(cfg.socket_path, request,
                               response, sizeof(response)) != 0) {
            fprintf(stderr, "AirBotz daemon unavailable or control socket inaccessible\n");
            return audit_request ? AUDIT_EXIT_EXECUTION_ERROR : 1;
        }
        while (audit_request && strncmp(response, "RUNNING", 7) == 0) {
            struct timespec pause = { 0, 100000000L };
            if (poll_count++ >= 1200) {
                fprintf(stderr, "Audit worker exceeded the 120-second client wait limit\n");
                return AUDIT_EXIT_EXECUTION_ERROR;
            }
            (void)nanosleep(&pause, NULL);
            if (ipc_client_request(cfg.socket_path, "AUDIT STATUS",
                                   response, sizeof(response)) != 0) {
                fprintf(stderr, "Lost contact with AirBotz while waiting for audit\n");
                return AUDIT_EXIT_EXECUTION_ERROR;
            }
        }
        if (audit_request && strncmp(response, "OK", 2) == 0 &&
            persist_audit_report(cfg.storage_dir, response, strlen(response),
                audit_started_at, time(NULL)) != 0)
            fprintf(stderr, "Warning: audit completed but its persistent report could not be saved safely\\n");
        fputs(response, stdout);
        if (audit_request)
            return audit_report_exit_code(response);
        return strncmp(response, "OK", 2) == 0 ? 0 : 1;
    }
}


#define AIRBOTZ_PROVIDER_SECRETS_PATH "/usr/local/etc/airbotz/provider-secrets.conf"

static void
provider_secret_wipe(char *value, size_t length)
{
    volatile char *p = (volatile char *)value;
    while (length--)
        *p++ = '\0';
}

static int
provider_secret_prompt(const char *label, char *buffer, size_t capacity)
{
    struct termios original, hidden;
    size_t used = 0;
    int tty = STDIN_FILENO, rc = -1;
    unsigned char ch;

    if (!buffer || capacity < 2 || !isatty(tty) ||
        tcgetattr(tty, &original) != 0) {
        fprintf(stderr, "Credential input requires an interactive terminal.\n");
        return -1;
    }
    hidden = original;
    hidden.c_lflag &= (tcflag_t)~ECHO;
    fprintf(stderr, "%s: ", label);
    fflush(stderr);
    if (tcsetattr(tty, TCSAFLUSH, &hidden) != 0)
        return -1;
    for (;;) {
        ssize_t count = read(tty, &ch, 1);
        if (count < 0 && errno == EINTR)
            continue;
        if (count != 1)
            break;
        if (ch == '\n' || ch == '\r') {
            rc = 0;
            break;
        }
        if (ch == 0x7f || ch == 0x08) {
            if (used > 0)
                used--;
            continue;
        }
        if (ch < 0x21 || ch > 0x7e || used + 1 >= capacity) {
            rc = -1;
            break;
        }
        buffer[used++] = (char)ch;
    }
    if (tcsetattr(tty, TCSAFLUSH, &original) != 0)
        rc = -1;
    fputc('\n', stderr);
    if (rc == 0)
        buffer[used] = '\0';
    else
        provider_secret_wipe(buffer, capacity);
    return rc;
}

static int
run_provider_credentials_cli(int argc, char **argv)
{
    struct provider_secrets secrets;
    char first[PROVIDER_SECRET_MAX + 1] = {0};
    char second[PROVIDER_SECRET_MAX + 1] = {0};
    const char *provider;
    char *destination;
    int loaded, saved, rc = 1;

    if (getuid() != 0 || geteuid() != 0) {
        fprintf(stderr, "Provider credential management requires root. Use sudo.\n");
        return 1;
    }
    if (argc < 4 || strcmp(argv[1], "provider") != 0 ||
        strcmp(argv[2], "credentials") != 0) {
        fprintf(stderr, "Usage: airbotz provider credentials status|set|clear [abuseipdb|spamhaus-dqs]\n");
        return 2;
    }
    loaded = provider_secrets_load(AIRBOTZ_PROVIDER_SECRETS_PATH, &secrets);
    if (loaded < 0) {
        fprintf(stderr, "Credential store is missing trust requirements or is invalid; no changes made.\n");
        return 1;
    }
    if (strcmp(argv[3], "status") == 0 && argc == 4) {
        printf("AbuseIPDB: %s\n", secrets.abuseipdb[0] ? "configured" : "not configured");
        printf("Spamhaus DQS: %s\n", secrets.spamhaus_dqs[0] ? "configured" : "not configured");
        rc = 0;
        goto out;
    }
    if (argc != 5 ||
        (strcmp(argv[4], "abuseipdb") != 0 &&
         strcmp(argv[4], "spamhaus-dqs") != 0)) {
        fprintf(stderr, "Select abuseipdb or spamhaus-dqs.\n");
        rc = 2;
        goto out;
    }
    provider = argv[4];
    destination = strcmp(provider, "abuseipdb") == 0 ?
        secrets.abuseipdb : secrets.spamhaus_dqs;

    if (strcmp(argv[3], "clear") == 0) {
        saved = provider_secrets_clear(AIRBOTZ_PROVIDER_SECRETS_PATH,
            &secrets, strcmp(provider, "spamhaus-dqs") == 0 ?
            "spamhaus" : "abuseipdb");
        if (saved == 0) {
            printf("%s credential cleared.\n", provider);
            rc = 0;
        } else if (saved == -2) {
            fprintf(stderr, "Credential file replaced, but directory durability could not be confirmed.\n");
        } else {
            fprintf(stderr, "Could not safely update credential store.\n");
        }
        goto out;
    }
    if (strcmp(argv[3], "set") != 0) {
        fprintf(stderr, "Expected status, set or clear.\n");
        rc = 2;
        goto out;
    }
    if (provider_secret_prompt("API key", first, sizeof(first)) != 0 ||
        first[0] == '\0' || !provider_secrets_validate_value(first)) {
        fprintf(stderr, "Invalid or empty API key; no changes made.\n");
        goto out;
    }
    if (provider_secret_prompt("Confirm API key", second, sizeof(second)) != 0 ||
        strcmp(first, second) != 0) {
        fprintf(stderr, "API key confirmation did not match; no changes made.\n");
        goto out;
    }
    snprintf(destination, PROVIDER_SECRET_MAX + 1, "%s", first);
    saved = provider_secrets_save(AIRBOTZ_PROVIDER_SECRETS_PATH, &secrets);
    if (saved == 0) {
        printf("%s credential stored securely.\n", provider);
        rc = 0;
    } else if (saved == -2) {
        fprintf(stderr, "Credential file replaced, but directory durability could not be confirmed.\n");
    } else {
        fprintf(stderr, "Could not safely write credential store.\n");
    }
out:
    provider_secret_wipe(first, sizeof(first));
    provider_secret_wipe(second, sizeof(second));
    provider_secret_wipe((char *)&secrets, sizeof(secrets));
    return rc;
}

static int
parse_audit_worker_fd(const char *text, int *fd)
{
    char *end = NULL;
    long value;

    if (!text || !text[0] || !fd)
        return -1;
    errno = 0;
    value = strtol(text, &end, 10);
    if (errno != 0 || !end || *end != '\0' || value < 3 || value > INT_MAX)
        return -1;
    *fd = (int)value;
    return 0;
}

int
main(int argc, char **argv)
{
    const char *config = "/usr/local/etc/airbotz/airbotz.conf";
    if (argc == 4 && strcmp(argv[1], "--audit-worker") == 0) {
        int request_fd, report_fd;
        if (parse_audit_worker_fd(argv[2], &request_fd) != 0 ||
            parse_audit_worker_fd(argv[3], &report_fd) != 0 ||
            request_fd == report_fd)
            return 2;
        return core_audit_worker_run(request_fd, report_fd);
    }
    core_set_worker_executable_path(argv[0]);
    if (argc == 3 && strcmp(argv[1], "vulnerability") == 0 &&
        strcmp(argv[2], "correlate") == 0)
        return run_vulnerability_correlate(config);
    if (argc == 5 && strcmp(argv[1], "-c") == 0 &&
        strcmp(argv[3], "vulnerability") == 0 &&
        strcmp(argv[4], "correlate") == 0)
        return run_vulnerability_correlate(argv[2]);
    if (argc > 1 && strcmp(argv[1], "integrity") == 0)
        return run_integrity_cli(argc, argv, config);
    if (argc >= 4 && strcmp(argv[1], "-c") == 0 &&
        strcmp(argv[3], "integrity") == 0)
        return run_integrity_cli(argc - 2, argv + 2, argv[2]);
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
