#include "ssh_detection.h"
#include "logger.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define NS_PER_SECOND UINT64_C(1000000000)
#define WARMUP_EVENTS SSH_DETECTION_CAPACITY
#define EVENTS_PER_SAMPLE 2500U
#define SAMPLE_COUNT 5U

enum benchmark_scenario {
    BENCH_MIXED_NORMAL = 0,
    BENCH_SOURCE_BRUTE_FORCE,
    BENCH_SOURCE_SPRAY,
    BENCH_DISTRIBUTED_SPRAY,
    BENCH_INVALID_ENUMERATION,
    BENCH_HIGH_CARDINALITY,
    BENCH_SCENARIO_COUNT
};

struct scenario_info {
    enum benchmark_scenario id;
    const char *name;
};

static const struct scenario_info scenarios[] = {
    {BENCH_MIXED_NORMAL, "mixed_normal_98.98pct_accepted_1pct_pam_0.02pct_failed"},
    {BENCH_SOURCE_BRUTE_FORCE, "source_account_bruteforce"},
    {BENCH_SOURCE_SPRAY, "single_source_password_spray"},
    {BENCH_DISTRIBUTED_SPRAY, "distributed_password_spray"},
    {BENCH_INVALID_ENUMERATION, "invalid_account_enumeration"},
    {BENCH_HIGH_CARDINALITY, "full_ring_unique_source_missing_username"}
};

static uint64_t
monotonic_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * NS_PER_SECOND + (uint64_t)ts.tv_nsec;
}

static void
make_address(char *output, size_t output_size, unsigned int sequence)
{
    unsigned int address = sequence % 131072U;
    unsigned int octet2 = 18U + ((address >> 16) & 1U);
    unsigned int octet3 = (address >> 8) & 255U;
    unsigned int octet4 = address & 255U;

    (void)snprintf(output, output_size, "198.%u.%u.%u",
                   octet2, octet3, octet4);
}

static void
set_identity(struct ssh_event *event, unsigned int source_id,
             unsigned int account_id, unsigned int session_id)
{
    make_address(event->address, sizeof(event->address), source_id);
    event->has_address = 1;
    event->has_username = 1;
    (void)snprintf(event->username, sizeof(event->username),
                   "bench-user-%u", account_id);
    event->has_port = 1;
    event->port = 40000U + (session_id % 20000U);
    event->has_pid = 1;
    (void)snprintf(event->pid, sizeof(event->pid), "%u",
                   1000U + (session_id % 50000U));
}

static void
make_benchmark_event(struct ssh_event *event,
                     enum benchmark_scenario scenario,
                     unsigned int sequence)
{
    unsigned int source_id = sequence;
    unsigned int account_id = sequence;
    unsigned int session_id = sequence;

    memset(event, 0, sizeof(*event));

    switch (scenario) {
    case BENCH_MIXED_NORMAL:
        /*
         * One isolated failure every 5000 records, followed by a success
         * on the same tuple. Other records are mostly accepted auth with
         * a small amount of PAM noise; this stays below detection thresholds.
         */
        if ((sequence % 5000U) == 0U) {
            session_id = sequence;
            event->type = SSH_EVENT_FAILED_PASSWORD;
        } else if ((sequence % 5000U) == 1U) {
            session_id = sequence - 1U;
            event->type = SSH_EVENT_ACCEPTED_PASSWORD;
        } else if ((sequence % 100U) == 2U) {
            session_id = sequence;
            event->type = SSH_EVENT_PAM_AUTH_FAILURE;
        } else {
            session_id = sequence;
            event->type = SSH_EVENT_ACCEPTED_PASSWORD;
        }
        source_id = session_id;
        account_id = session_id;
        set_identity(event, source_id, account_id, session_id);
        break;

    case BENCH_SOURCE_BRUTE_FORCE:
        event->type = SSH_EVENT_FAILED_PASSWORD;
        set_identity(event, 1U, 1U, sequence);
        break;

    case BENCH_SOURCE_SPRAY:
        event->type = SSH_EVENT_FAILED_PASSWORD;
        set_identity(event, 1U, sequence % 8192U, sequence);
        break;

    case BENCH_DISTRIBUTED_SPRAY:
        event->type = SSH_EVENT_FAILED_PASSWORD;
        set_identity(event, sequence % 8192U, (sequence * 3U) % 8192U, sequence);
        break;

    case BENCH_INVALID_ENUMERATION:
        event->type = SSH_EVENT_FAILED_PASSWORD;
        event->invalid_user = 1;
        set_identity(event, 1U, sequence % 8192U, sequence);
        break;

    case BENCH_HIGH_CARDINALITY:
    default:
        event->type = SSH_EVENT_FAILED_PASSWORD;
        set_identity(event, source_id, account_id, session_id);
        /* Exercise high-cardinality source events with no parsed username. */
        event->has_username = 0;
        event->username[0] = '\0';
        break;
    }
}

static void
sort_samples(uint64_t *samples, unsigned int count)
{
    unsigned int i;

    for (i = 1; i < count; ++i) {
        uint64_t value = samples[i];
        unsigned int j = i;

        while (j > 0 && samples[j - 1U] > value) {
            samples[j] = samples[j - 1U];
            --j;
        }
        samples[j] = value;
    }
}

static int
benchmark_stats_match(enum benchmark_scenario scenario,
                      const struct ssh_detection_stats *stats)
{
    unsigned long long expected_failures;
    unsigned long long expected_evictions;
    unsigned long long expected_bruteforce = 0;
    unsigned long long expected_spray = 0;
    unsigned long long expected_distributed_bruteforce = 0;
    unsigned long long expected_distributed_spray = 0;
    unsigned long long expected_invalid_enum = 0;
    unsigned int expected_active;

    switch (scenario) {
    case BENCH_MIXED_NORMAL:
        expected_failures = 4;
        expected_evictions = 0;
        expected_active = 4;
        break;
    case BENCH_SOURCE_BRUTE_FORCE:
        expected_failures = WARMUP_EVENTS +
            SAMPLE_COUNT * EVENTS_PER_SAMPLE;
        expected_evictions = SAMPLE_COUNT * EVENTS_PER_SAMPLE;
        expected_active = SSH_DETECTION_CAPACITY;
        expected_bruteforce = 1;
        break;
    case BENCH_SOURCE_SPRAY:
        expected_failures = WARMUP_EVENTS +
            SAMPLE_COUNT * EVENTS_PER_SAMPLE;
        expected_evictions = SAMPLE_COUNT * EVENTS_PER_SAMPLE;
        expected_active = SSH_DETECTION_CAPACITY;
        expected_spray = 1;
        break;
    case BENCH_DISTRIBUTED_SPRAY:
        expected_failures = WARMUP_EVENTS +
            SAMPLE_COUNT * EVENTS_PER_SAMPLE;
        expected_evictions = SAMPLE_COUNT * EVENTS_PER_SAMPLE;
        expected_active = SSH_DETECTION_CAPACITY;
        expected_distributed_spray = 1;
        break;
    case BENCH_INVALID_ENUMERATION:
        expected_failures = WARMUP_EVENTS +
            SAMPLE_COUNT * EVENTS_PER_SAMPLE;
        expected_evictions = SAMPLE_COUNT * EVENTS_PER_SAMPLE;
        expected_active = SSH_DETECTION_CAPACITY;
        expected_spray = 1;
        expected_invalid_enum = 1;
        break;
    case BENCH_HIGH_CARDINALITY:
        expected_failures = WARMUP_EVENTS +
            SAMPLE_COUNT * EVENTS_PER_SAMPLE;
        expected_evictions = SAMPLE_COUNT * EVENTS_PER_SAMPLE;
        expected_active = SSH_DETECTION_CAPACITY;
        break;
    default:
        return 0;
    }

    return stats->auth_failures_observed == expected_failures &&
        stats->auth_failures_represented == expected_failures &&
        stats->brute_force_findings == expected_bruteforce &&
        stats->password_spray_findings == expected_spray &&
        stats->distributed_brute_force_findings ==
            expected_distributed_bruteforce &&
        stats->distributed_password_spray_findings ==
            expected_distributed_spray &&
        stats->invalid_account_enumeration_findings == expected_invalid_enum &&
        stats->success_after_failure_findings == 0 &&
        stats->active_observations == expected_active &&
        stats->capacity_evictions == expected_evictions;
}

static int
run_scenario(const struct scenario_info *scenario,
             struct ssh_event *events)
{
    uint64_t samples[SAMPLE_COUNT];
    struct ssh_detection_stats stats;
    uint64_t now_ns, sample_time_ns, start, finish;
    uint64_t minimum, maximum, median;
    unsigned int i, j, sequence = 0;
    double events_per_second, spread_percent;

    ssh_detection_reset();
    now_ns = monotonic_ns();
    if (now_ns == 0) {
        fprintf(stderr, "clock_gettime(CLOCK_MONOTONIC) failed\n");
        return -1;
    }

    for (i = 0; i < WARMUP_EVENTS; ++i) {
        make_benchmark_event(&events[0], scenario->id, sequence);
        ssh_detection_process_at(&events[0],
            now_ns + (uint64_t)sequence * 1000000U);
        ++sequence;
    }

    for (i = 0; i < SAMPLE_COUNT; ++i) {
        /*
         * Prepare event structures and synthetic identity strings outside
         * the timed interval. The measured region calls only the detector.
         */
        for (j = 0; j < EVENTS_PER_SAMPLE; ++j) {
            make_benchmark_event(&events[j], scenario->id, sequence);
            ++sequence;
        }
        sample_time_ns = now_ns + (uint64_t)sequence * 1000000U;

        start = monotonic_ns();
        if (start == 0) {
            fprintf(stderr, "clock_gettime start failed\n");
            return -1;
        }

        for (j = 0; j < EVENTS_PER_SAMPLE; ++j) {
            ssh_detection_process_at(&events[j],
                sample_time_ns + (uint64_t)j * 1000000U);
        }

        finish = monotonic_ns();
        if (finish <= start) {
            fprintf(stderr, "invalid monotonic benchmark interval\n");
            return -1;
        }
        samples[i] = (finish - start) / EVENTS_PER_SAMPLE;
    }

    sort_samples(samples, SAMPLE_COUNT);
    minimum = samples[0];
    median = samples[SAMPLE_COUNT / 2U];
    maximum = samples[SAMPLE_COUNT - 1U];
    spread_percent = minimum == 0 ? 0.0 :
        ((double)(maximum - minimum) * 100.0) / (double)minimum;
    ssh_detection_get_stats_at(&stats,
        sample_time_ns + (uint64_t)EVENTS_PER_SAMPLE * 1000000U);
    if (!benchmark_stats_match(scenario->id, &stats)) {
        fprintf(stderr,
            "benchmark scenario %s produced unexpected detector counters "
            "(records=%llu represented=%llu brute_force=%llu "
            "source_spray=%llu distributed_brute_force=%llu "
            "distributed_spray=%llu active=%u evictions=%llu)\n",
            scenario->name, stats.auth_failures_observed,
            stats.auth_failures_represented, stats.brute_force_findings,
            stats.password_spray_findings,
            stats.distributed_brute_force_findings,
            stats.distributed_password_spray_findings,
            stats.active_observations, stats.capacity_evictions);
        return -1;
    }

    printf("scenario=%s\n", scenario->name);
    printf("warmup_events=%u samples=%u events_per_sample=%u total_measured_events=%u active_capacity=%u\n",
           WARMUP_EVENTS, SAMPLE_COUNT, EVENTS_PER_SAMPLE,
           SAMPLE_COUNT * EVENTS_PER_SAMPLE, SSH_DETECTION_CAPACITY);
    for (i = 0; i < SAMPLE_COUNT; ++i) {
        events_per_second = 1000000000.0 / (double)samples[i];
        printf("sample_%u ns_per_event=%llu events_per_second=%.0f\n",
               i + 1U, (unsigned long long)samples[i], events_per_second);
    }
    events_per_second = 1000000000.0 / (double)median;
    printf("median_ns_per_event=%llu median_events_per_second=%.0f\n",
           (unsigned long long)median, events_per_second);
    printf("min_ns_per_event=%llu max_ns_per_event=%llu spread_percent=%.1f\n",
           (unsigned long long)minimum, (unsigned long long)maximum,
           spread_percent);
    printf("findings_source_bruteforce=%llu source_spray=%llu distributed_bruteforce=%llu distributed_spray=%llu invalid_enum=%llu success_after_failures=%llu active=%u evictions=%llu\n",
           stats.brute_force_findings, stats.password_spray_findings,
           stats.distributed_brute_force_findings,
           stats.distributed_password_spray_findings,
           stats.invalid_account_enumeration_findings,
           stats.success_after_failure_findings,
           stats.active_observations, stats.capacity_evictions);
    printf("\n");
    return 0;
}


/*
 * Hold the observation ring near a requested occupancy while running the
 * same source-spray workload. Seed entries occupy the ring initially; an
 * untimed source-spray warm-up replaces all of them before measurement, so
 * every timed sample starts with a representative, steady-state workload.
 * Advancing synthetic time at roughly WINDOW/target keeps the live window
 * bounded instead of turning every tier into a full-ring eviction benchmark.
 */
static int
run_occupancy_tier(unsigned int target_active, struct ssh_event *events)
{
    uint64_t samples[SAMPLE_COUNT];
    uint64_t event_times[EVENTS_PER_SAMPLE];
    struct ssh_event seed, warmup;
    struct ssh_detection_stats stats;
    uint64_t base_ns, interval_ns, start, finish, minimum, maximum, median;
    unsigned int i, j, sequence = 0;
    double events_per_second, spread_percent;

    if (target_active < 2U || target_active > SSH_DETECTION_CAPACITY)
        return -1;

    ssh_detection_reset();
    base_ns = monotonic_ns();
    if (base_ns == 0) {
        fprintf(stderr, "clock_gettime occupancy seed failed\n");
        return -1;
    }
    interval_ns =
        (SSH_DETECTION_WINDOW_SECONDS * NS_PER_SECOND) /
        target_active + 1U;
    base_ns += SSH_DETECTION_WINDOW_SECONDS * NS_PER_SECOND +
        ((uint64_t)target_active + 1U) * interval_ns;

    /*
     * Spread seed timestamps across the preceding window. One old seed
     * expires for each measured event, keeping occupancy stable without
     * capacity eviction, including at the 100% tier.
     */
    for (i = 0; i < target_active; ++i) {
        make_benchmark_event(&seed, BENCH_HIGH_CARDINALITY, i);
        ssh_detection_process_at(&seed,
            base_ns - ((uint64_t)target_active - i) * interval_ns);
    }

    /*
     * Replace the username-less seed observations with the actual measured
     * workload before timing. This also pays the one-time spray finding log
     * cost outside the samples and leaves a full target-sized live workload.
     */
    for (i = 0; i < WARMUP_EVENTS; ++i) {
        make_benchmark_event(&warmup, BENCH_SOURCE_SPRAY, sequence);
        ssh_detection_process_at(&warmup,
            base_ns + (uint64_t)sequence * interval_ns);
        ++sequence;
    }

    for (i = 0; i < SAMPLE_COUNT; ++i) {
        for (j = 0; j < EVENTS_PER_SAMPLE; ++j) {
            make_benchmark_event(&events[j], BENCH_SOURCE_SPRAY, sequence);
            event_times[j] = base_ns +
                (uint64_t)sequence * interval_ns;
            ++sequence;
        }

        start = monotonic_ns();
        if (start == 0) {
            fprintf(stderr, "clock_gettime occupancy start failed\n");
            return -1;
        }
        for (j = 0; j < EVENTS_PER_SAMPLE; ++j)
            ssh_detection_process_at(&events[j], event_times[j]);
        finish = monotonic_ns();
        if (finish <= start) {
            fprintf(stderr, "invalid occupancy benchmark interval\n");
            return -1;
        }
        samples[i] = (finish - start) / EVENTS_PER_SAMPLE;
    }

    sort_samples(samples, SAMPLE_COUNT);
    minimum = samples[0];
    median = samples[SAMPLE_COUNT / 2U];
    maximum = samples[SAMPLE_COUNT - 1U];
    spread_percent = minimum == 0 ? 0.0 :
        ((double)(maximum - minimum) * 100.0) / (double)minimum;

    ssh_detection_get_stats_at(&stats, event_times[EVENTS_PER_SAMPLE - 1U]);
    if (stats.auth_failures_observed !=
            (unsigned long long)target_active + WARMUP_EVENTS +
            SAMPLE_COUNT * EVENTS_PER_SAMPLE ||
        stats.auth_failures_represented != stats.auth_failures_observed ||
        stats.brute_force_findings != 0 ||
        stats.password_spray_findings != 1 ||
        stats.distributed_brute_force_findings != 0 ||
        stats.distributed_password_spray_findings != 0 ||
        stats.invalid_account_enumeration_findings != 0 ||
        stats.success_after_failure_findings != 0 ||
        stats.capacity_evictions != 0 ||
        stats.active_observations < target_active - 1U ||
        stats.active_observations > target_active) {
        fprintf(stderr,
            "occupancy tier %u%% produced unexpected counters "
            "(records=%llu represented=%llu spray=%llu active=%u evictions=%llu)\n",
            target_active * 100U / SSH_DETECTION_CAPACITY,
            stats.auth_failures_observed, stats.auth_failures_represented,
            stats.password_spray_findings, stats.active_observations,
            stats.capacity_evictions);
        return -1;
    }

    printf("occupancy_tier=%u%% target_active=%u window_interval_ns=%llu\n",
           target_active * 100U / SSH_DETECTION_CAPACITY, target_active,
           (unsigned long long)interval_ns);
    printf("warmup_events=%u samples=%u events_per_sample=%u total_measured_events=%u\n",
           WARMUP_EVENTS, SAMPLE_COUNT, EVENTS_PER_SAMPLE,
           SAMPLE_COUNT * EVENTS_PER_SAMPLE);
    for (i = 0; i < SAMPLE_COUNT; ++i) {
        events_per_second = 1000000000.0 / (double)samples[i];
        printf("sample_%u ns_per_event=%llu events_per_second=%.0f\n",
               i + 1U, (unsigned long long)samples[i], events_per_second);
    }
    events_per_second = 1000000000.0 / (double)median;
    printf("median_ns_per_event=%llu median_events_per_second=%.0f\n",
           (unsigned long long)median, events_per_second);
    printf("min_ns_per_event=%llu max_ns_per_event=%llu spread_percent=%.1f\n",
           (unsigned long long)minimum, (unsigned long long)maximum,
           spread_percent);
    printf("findings_source_spray=%llu active=%u evictions=%llu\n\n",
           stats.password_spray_findings, stats.active_observations,
           stats.capacity_evictions);
    return 0;
}

int
main(void)
{
    struct ssh_event *events;
    char log_path[] = "/tmp/airbotz-bench-log.XXXXXX";
    int log_fd;
    unsigned int i;

    events = calloc(EVENTS_PER_SAMPLE, sizeof(*events));
    if (events == NULL) {
        perror("calloc benchmark events");
        return 1;
    }

    /*
     * The production logger intentionally rejects non-regular files such
     * as /dev/null. Use a private regular file so benchmark logging remains
     * outside the timed detector loop and never targets system logs.
     */
    log_fd = mkstemp(log_path);
    if (log_fd < 0) {
        perror("mkstemp benchmark log");
        free(events);
        return 1;
    }
    if (close(log_fd) != 0) {
        perror("close benchmark log");
        (void)unlink(log_path);
        free(events);
        return 1;
    }
    if (logger_init(log_path) != 0) {
        perror("logger_init benchmark log");
        (void)unlink(log_path);
        free(events);
        return 1;
    }

    printf("SSH detection synthetic workload benchmark\n");
    printf("event_building=outside_timed_region logging=private temporary file\n\n");

    for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); ++i) {
        if (run_scenario(&scenarios[i], events) != 0) {
            logger_close();
            (void)unlink(log_path);
            free(events);
            return 1;
        }
    }

    printf("SSH source-spray occupancy tiers (bounded rolling window)\n");
    if (run_occupancy_tier(SSH_DETECTION_CAPACITY / 4U, events) != 0 ||
        run_occupancy_tier(SSH_DETECTION_CAPACITY / 2U, events) != 0 ||
        run_occupancy_tier((SSH_DETECTION_CAPACITY * 3U) / 4U, events) != 0 ||
        run_occupancy_tier(SSH_DETECTION_CAPACITY, events) != 0) {
        logger_close();
        (void)unlink(log_path);
        free(events);
        return 1;
    }

    logger_close();
    (void)unlink(log_path);
    free(events);
    return 0;
}
