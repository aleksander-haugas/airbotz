#include "ssh_detection.h"
#include "logger.h"

#include <string.h>
#include <stdio.h>
#include <time.h>
#include <limits.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define NS_PER_SECOND UINT64_C(1000000000)
#define WINDOW_NS ((uint64_t)SSH_DETECTION_WINDOW_SECONDS * NS_PER_SECOND)

struct auth_observation {
    uint64_t observed_ns;
    unsigned int weight;
    unsigned int invalid_user;
    unsigned int has_port;
    unsigned int port;
    unsigned int success_reported;
    char address[SSH_EVENT_IP_MAX];
    char username[SSH_EVENT_USER_MAX];
    char pid[SSH_EVENT_PID_MAX];
};

static struct auth_observation observations[SSH_DETECTION_CAPACITY];
static unsigned int head;
static unsigned int count;
static uint64_t last_now_ns;
static uint64_t degraded_until_ns;
static struct ssh_detection_stats detection_stats;

static void
increment_saturated(unsigned long long *value)
{
    if (*value != ULLONG_MAX)
        ++*value;
}

static uint64_t
window_start(uint64_t now_ns)
{
    return now_ns > WINDOW_NS ? now_ns - WINDOW_NS : 0;
}

static void
expire_observations(uint64_t now_ns)
{
    uint64_t cutoff = window_start(now_ns);

    while (count != 0) {
        struct auth_observation *oldest = &observations[head];

        if (oldest->observed_ns >= cutoff)
            break;
        memset(oldest, 0, sizeof(*oldest));
        head = (head + 1U) % SSH_DETECTION_CAPACITY;
        --count;
    }

    detection_stats.active_observations = count;
    detection_stats.partial_visibility =
        degraded_until_ns != 0 && now_ns < degraded_until_ns;
    if (!detection_stats.partial_visibility)
        degraded_until_ns = 0;
}

static int
canonicalize_address(const char *input, char *output, size_t output_size)
{
    struct in_addr ipv4;
    struct in6_addr ipv6;

    if (!input || !output || output_size == 0 ||
        memchr(input, '\0', SSH_EVENT_IP_MAX) == NULL || input[0] == '\0')
        return 0;

    if (inet_pton(AF_INET, input, &ipv4) == 1)
        return inet_ntop(AF_INET, &ipv4, output, output_size) != NULL;
    if (inet_pton(AF_INET6, input, &ipv6) == 1)
        return inet_ntop(AF_INET6, &ipv6, output, output_size) != NULL;
    return 0;
}

#define SPRAY_HASH_CAPACITY 8192U

struct spray_bucket {
    uint16_t observation_index;
    unsigned long long weight;
    uint32_t generation;
};

static struct spray_bucket spray_scratch[SPRAY_HASH_CAPACITY];
static uint32_t spray_scratch_generation;

static uint32_t
begin_spray_scratch(void)
{
    if (spray_scratch_generation == UINT32_MAX) {
        memset(spray_scratch, 0, sizeof(spray_scratch));
        spray_scratch_generation = 1;
    } else {
        ++spray_scratch_generation;
    }
    return spray_scratch_generation;
}

static struct spray_bucket *
get_spray_scratch_bucket(unsigned int slot, uint32_t generation)
{
    struct spray_bucket *bucket = &spray_scratch[slot];

    if (bucket->generation != generation) {
        bucket->generation = generation;
        bucket->observation_index = 0;
        bucket->weight = 0;
    }
    return bucket;
}

/*
 * Invalid-account enumeration owns its keys directly. This avoids coupling
 * invalid-account identity to the observation-ring indices used by the other
 * scratch aggregations.
 */
struct invalid_bucket {
    char username[SSH_EVENT_USER_MAX];
    unsigned int weight;
    uint32_t generation;
};

static struct invalid_bucket invalid_scratch[SPRAY_HASH_CAPACITY];
static uint32_t invalid_scratch_generation;

static uint32_t
begin_invalid_scratch(void)
{
    if (invalid_scratch_generation == UINT32_MAX) {
        memset(invalid_scratch, 0, sizeof(invalid_scratch));
        invalid_scratch_generation = 1;
    } else {
        ++invalid_scratch_generation;
    }
    return invalid_scratch_generation;
}

static struct invalid_bucket *
get_invalid_scratch_bucket(unsigned int slot, uint32_t generation)
{
    struct invalid_bucket *bucket = &invalid_scratch[slot];

    if (bucket->generation != generation) {
        bucket->generation = generation;
        bucket->username[0] = '\\0';
        bucket->weight = 0;
    }
    return bucket;
}

struct spray_metrics {
    unsigned long long total_attempts;
    unsigned int distinct_accounts;
    unsigned long long maximum_account_attempts;
    unsigned long long target_account_attempts;
};

static unsigned int
username_hash(const char *username)
{
    unsigned int hash = 2166136261U;

    while (*username) {
        hash ^= (unsigned char)*username++;
        hash *= 16777619U;
    }
    return hash;
}

#define DISTRIBUTED_HASH_CAPACITY 8192U

struct distributed_bucket {
    uint16_t observation_index;
    uint8_t weight;
    uint32_t generation;
};

static struct distributed_bucket distributed_scratch[DISTRIBUTED_HASH_CAPACITY];
static uint32_t distributed_scratch_generation;

static uint32_t
begin_distributed_scratch(void)
{
    if (distributed_scratch_generation == UINT32_MAX) {
        memset(distributed_scratch, 0, sizeof(distributed_scratch));
        distributed_scratch_generation = 1;
    } else {
        ++distributed_scratch_generation;
    }
    return distributed_scratch_generation;
}

static struct distributed_bucket *
get_distributed_scratch_bucket(unsigned int slot, uint32_t generation)
{
    struct distributed_bucket *bucket = &distributed_scratch[slot];

    if (bucket->generation != generation) {
        bucket->generation = generation;
        bucket->observation_index = 0;
        bucket->weight = 0;
    }
    return bucket;
}

struct distributed_metrics {
    unsigned long long total_attempts;
    unsigned int distinct_sources;
    unsigned int maximum_source_attempts;
};

static unsigned int
address_hash(const char *address)
{
    unsigned int hash = 2166136261U;

    while (*address) {
        hash ^= (unsigned char)*address++;
        hash *= 16777619U;
    }
    return hash;
}

struct distributed_spray_metrics {
    unsigned long long total_attempts;
    unsigned int distinct_accounts;
    unsigned int distinct_sources;
    unsigned int maximum_account_attempts;
    unsigned int maximum_source_attempts;
};

struct distributed_spray_bucket {
    uint16_t observation_index;
    uint8_t weight;
    uint32_t generation;
};

static struct distributed_spray_bucket
    distributed_spray_account_scratch[SPRAY_HASH_CAPACITY];
static struct distributed_spray_bucket
    distributed_spray_source_scratch[SPRAY_HASH_CAPACITY];
static uint32_t distributed_spray_account_generation;
static uint32_t distributed_spray_source_generation;

static uint32_t
begin_distributed_spray_scratch(
    struct distributed_spray_bucket *buckets, uint32_t *generation)
{
    if (*generation == UINT32_MAX) {
        memset(buckets, 0, sizeof(*buckets) * SPRAY_HASH_CAPACITY);
        *generation = 1;
    } else {
        ++*generation;
    }
    return *generation;
}

static struct distributed_spray_bucket *
get_distributed_spray_bucket(struct distributed_spray_bucket *buckets,
                             unsigned int slot, uint32_t generation)
{
    struct distributed_spray_bucket *bucket = &buckets[slot];

    if (bucket->generation != generation) {
        bucket->generation = generation;
        bucket->observation_index = 0;
        bucket->weight = 0;
    }
    return bucket;
}

struct ssh_detection_metrics {
    struct spray_metrics source;
    struct spray_metrics invalid_enum;
    struct distributed_metrics distributed;
    struct distributed_spray_metrics distributed_spray;
};

static void
add_saturated(unsigned long long *value, unsigned int amount)
{
    if (ULLONG_MAX - *value < amount)
        *value = ULLONG_MAX;
    else
        *value += amount;
}

/*
 * Calculate every username-dependent detection view in one pass over the
 * observation ring. Each rule retains its own bounded hash aggregation:
 * source/account, invalid accounts at that source, distributed brute force,
 * and distributed spray's account/source dimensions.
 */
static struct ssh_detection_metrics
get_detection_metrics(const char *address, const char *username)
{
    uint32_t source_generation = begin_spray_scratch();
    uint32_t invalid_generation = begin_invalid_scratch();
    uint32_t distributed_generation = begin_distributed_scratch();
    uint32_t spray_account_generation = begin_distributed_spray_scratch(
        distributed_spray_account_scratch,
        &distributed_spray_account_generation);
    uint32_t spray_source_generation = begin_distributed_spray_scratch(
        distributed_spray_source_scratch,
        &distributed_spray_source_generation);
    struct ssh_detection_metrics metrics = {0};
    unsigned int i;

    for (i = 0; i < count; ++i) {
        const struct auth_observation *item =
            &observations[(head + i) % SSH_DETECTION_CAPACITY];
        unsigned int slot, probes;

        if (item->username[0] == '\0')
            continue;

        /* Source/account brute force, source spraying and invalid enumeration. */
        if (strcmp(item->address, address) == 0) {
            struct spray_bucket *bucket = NULL;

            add_saturated(&metrics.source.total_attempts, item->weight);
            slot = username_hash(item->username) &
                (SPRAY_HASH_CAPACITY - 1U);
            for (probes = 0; probes < SPRAY_HASH_CAPACITY; ++probes) {
                bucket = get_spray_scratch_bucket(slot, source_generation);
                if (bucket->observation_index == 0) {
                    bucket->observation_index = (uint16_t)(i + 1U);
                    bucket->weight = item->weight;
                    ++metrics.source.distinct_accounts;
                    break;
                }
                if (strcmp(observations[(head +
                        bucket->observation_index - 1U) %
                        SSH_DETECTION_CAPACITY].username,
                        item->username) == 0) {
                    if (ULLONG_MAX - bucket->weight < item->weight)
                        bucket->weight = ULLONG_MAX;
                    else
                        bucket->weight += item->weight;
                    break;
                }
                slot = (slot + 1U) & (SPRAY_HASH_CAPACITY - 1U);
            }

            if (bucket && bucket->observation_index != 0) {
                if (bucket->weight > metrics.source.maximum_account_attempts)
                    metrics.source.maximum_account_attempts = bucket->weight;
                if (strcmp(item->username, username) == 0)
                    metrics.source.target_account_attempts = bucket->weight;
            }

            if (item->invalid_user) {
                struct invalid_bucket *invalid_bucket = NULL;
                unsigned int invalid_cap =
                    SSH_DETECTION_INVALID_ENUM_PER_ACCOUNT_MAX + 1U;

                add_saturated(&metrics.invalid_enum.total_attempts,
                              item->weight);
                slot = username_hash(item->username) &
                    (SPRAY_HASH_CAPACITY - 1U);
                for (probes = 0; probes < SPRAY_HASH_CAPACITY; ++probes) {
                    invalid_bucket = get_invalid_scratch_bucket(
                        slot, invalid_generation);
                    if (invalid_bucket->username[0] == '\\0') {
                        (void)snprintf(invalid_bucket->username,
                                       sizeof(invalid_bucket->username),
                                       "%s", item->username);
                        invalid_bucket->weight = item->weight > invalid_cap ?
                            invalid_cap : item->weight;
                        ++metrics.invalid_enum.distinct_accounts;
                        break;
                    }
                    if (strcmp(invalid_bucket->username, item->username) == 0) {
                        if (invalid_bucket->weight < invalid_cap) {
                            if (item->weight > invalid_cap -
                                    invalid_bucket->weight)
                                invalid_bucket->weight = invalid_cap;
                            else
                                invalid_bucket->weight += item->weight;
                        }
                        break;
                    }
                    slot = (slot + 1U) & (SPRAY_HASH_CAPACITY - 1U);
                }
                if (invalid_bucket && invalid_bucket->weight >
                        metrics.invalid_enum.maximum_account_attempts)
                    metrics.invalid_enum.maximum_account_attempts =
                        invalid_bucket->weight;
            }
        }

        /* Distributed brute force: one username across multiple sources. */
        if (strcmp(item->username, username) == 0) {
            struct distributed_bucket *bucket;
            unsigned int cap =
                SSH_DETECTION_DISTRIBUTED_PER_SOURCE_MAX + 1U;

            add_saturated(&metrics.distributed.total_attempts, item->weight);
            slot = address_hash(item->address) &
                (DISTRIBUTED_HASH_CAPACITY - 1U);
            for (probes = 0; probes < DISTRIBUTED_HASH_CAPACITY; ++probes) {
                bucket = get_distributed_scratch_bucket(
                    slot, distributed_generation);
                if (bucket->observation_index == 0) {
                    bucket->observation_index = (uint16_t)(i + 1U);
                    bucket->weight = item->weight > cap ?
                        (uint8_t)cap : (uint8_t)item->weight;
                    ++metrics.distributed.distinct_sources;
                    break;
                }
                if (strcmp(observations[(head +
                        bucket->observation_index - 1U) %
                        SSH_DETECTION_CAPACITY].address,
                        item->address) == 0) {
                    if (bucket->weight < cap) {
                        if (item->weight > cap - bucket->weight)
                            bucket->weight = (uint8_t)cap;
                        else
                            bucket->weight += (uint8_t)item->weight;
                    }
                    break;
                }
                slot = (slot + 1U) & (DISTRIBUTED_HASH_CAPACITY - 1U);
            }
            if (bucket && bucket->weight >
                    metrics.distributed.maximum_source_attempts)
                metrics.distributed.maximum_source_attempts = bucket->weight;
        }

        /* Distributed password spray: all usernames and all source addresses. */
        add_saturated(&metrics.distributed_spray.total_attempts, item->weight);

        slot = username_hash(item->username) & (SPRAY_HASH_CAPACITY - 1U);
        {
            struct distributed_spray_bucket *bucket = NULL;
            unsigned int cap =
                SSH_DETECTION_DISTRIBUTED_SPRAY_PER_ACCOUNT_MAX + 1U;

            for (probes = 0; probes < SPRAY_HASH_CAPACITY; ++probes) {
                bucket = get_distributed_spray_bucket(
                    distributed_spray_account_scratch, slot,
                    spray_account_generation);

            if (bucket->observation_index == 0) {
                bucket->observation_index = (uint16_t)(i + 1U);
                bucket->weight = item->weight > cap ?
                    (uint8_t)cap : (uint8_t)item->weight;
                ++metrics.distributed_spray.distinct_accounts;
                break;
            }
            if (strcmp(observations[(head +
                    bucket->observation_index - 1U) %
                    SSH_DETECTION_CAPACITY].username,
                    item->username) == 0) {
                if (bucket->weight < cap) {
                    if (item->weight > cap - bucket->weight)
                        bucket->weight = (uint8_t)cap;
                    else
                        bucket->weight += (uint8_t)item->weight;
                }
                break;
            }
                slot = (slot + 1U) & (SPRAY_HASH_CAPACITY - 1U);
            }
            if (bucket && bucket->weight >
                    metrics.distributed_spray.maximum_account_attempts)
                metrics.distributed_spray.maximum_account_attempts =
                    bucket->weight;
        }

        slot = address_hash(item->address) & (SPRAY_HASH_CAPACITY - 1U);
        {
            struct distributed_spray_bucket *bucket = NULL;
            unsigned int cap =
                SSH_DETECTION_DISTRIBUTED_SPRAY_PER_SOURCE_MAX + 1U;

            for (probes = 0; probes < SPRAY_HASH_CAPACITY; ++probes) {
                bucket = get_distributed_spray_bucket(
                    distributed_spray_source_scratch, slot,
                    spray_source_generation);

            if (bucket->observation_index == 0) {
                bucket->observation_index = (uint16_t)(i + 1U);
                bucket->weight = item->weight > cap ?
                    (uint8_t)cap : (uint8_t)item->weight;
                ++metrics.distributed_spray.distinct_sources;
                break;
            }
            if (strcmp(observations[(head +
                    bucket->observation_index - 1U) %
                    SSH_DETECTION_CAPACITY].address,
                    item->address) == 0) {
                if (bucket->weight < cap) {
                    if (item->weight > cap - bucket->weight)
                        bucket->weight = (uint8_t)cap;
                    else
                        bucket->weight += (uint8_t)item->weight;
                }
                break;
            }
                slot = (slot + 1U) & (SPRAY_HASH_CAPACITY - 1U);
            }
            if (bucket && bucket->weight >
                    metrics.distributed_spray.maximum_source_attempts)
                metrics.distributed_spray.maximum_source_attempts =
                    bucket->weight;
        }
    }

    return metrics;
}

static int
is_invalid_account_enumeration(const struct spray_metrics *metrics)
{
    return metrics->total_attempts >= SSH_DETECTION_INVALID_ENUM_ATTEMPT_THRESHOLD &&
        metrics->distinct_accounts >= SSH_DETECTION_INVALID_ENUM_ACCOUNT_THRESHOLD &&
        metrics->maximum_account_attempts <= SSH_DETECTION_INVALID_ENUM_PER_ACCOUNT_MAX;
}

static int
is_distributed_password_spray(const struct distributed_spray_metrics *metrics)
{
    return metrics->total_attempts >= SSH_DETECTION_DISTRIBUTED_SPRAY_ATTEMPT_THRESHOLD &&
        metrics->distinct_accounts >= SSH_DETECTION_DISTRIBUTED_SPRAY_ACCOUNT_THRESHOLD &&
        metrics->distinct_sources >= SSH_DETECTION_DISTRIBUTED_SPRAY_SOURCE_THRESHOLD &&
        metrics->maximum_account_attempts <= SSH_DETECTION_DISTRIBUTED_SPRAY_PER_ACCOUNT_MAX &&
        metrics->maximum_source_attempts <= SSH_DETECTION_DISTRIBUTED_SPRAY_PER_SOURCE_MAX;
}

static int
is_distributed_brute_force(const struct distributed_metrics *metrics)
{
    return metrics->total_attempts >=
            SSH_DETECTION_DISTRIBUTED_ATTEMPT_THRESHOLD &&
        metrics->distinct_sources >=
            SSH_DETECTION_DISTRIBUTED_SOURCE_THRESHOLD &&
        metrics->maximum_source_attempts <=
            SSH_DETECTION_DISTRIBUTED_PER_SOURCE_MAX;
}

static void
safe_username_label(const char *username, char *output, size_t output_size)
{
    size_t i;

    if (!output || output_size == 0)
        return;
    output[0] = '\0';
    if (!username)
        return;

    for (i = 0; i + 1U < output_size && username[i] != '\0'; ++i) {
        unsigned char ch = (unsigned char)username[i];

        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
            (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
            ch == '.' || ch == '@')
            output[i] = (char)ch;
        else
            output[i] = '_';
    }
    output[i] = '\0';
}

static int
is_password_spray(const struct spray_metrics *metrics)
{
    return metrics->total_attempts >= SSH_DETECTION_SPRAY_ATTEMPT_THRESHOLD &&
        metrics->distinct_accounts >= SSH_DETECTION_SPRAY_ACCOUNT_THRESHOLD &&
        metrics->maximum_account_attempts <=
            SSH_DETECTION_SPRAY_PER_ACCOUNT_MAX;
}

static int
is_accepted_authentication(enum ssh_event_type type)
{
    return type == SSH_EVENT_ACCEPTED_PASSWORD ||
        type == SSH_EVENT_ACCEPTED_PUBLICKEY ||
        type == SSH_EVENT_ACCEPTED_KEYBOARD_INTERACTIVE;
}

static void
process_success_after_failures(const struct ssh_event *event,
                               const char *address)
{
    unsigned long long failures = 0;
    unsigned int i;
    char safe_account[SSH_EVENT_USER_MAX];

    if (!event->has_username || !event->has_port || event->port == 0 ||
        event->port > 65535U || !event->has_pid ||
        event->username[0] == '\0' || event->pid[0] == '\0' ||
        memchr(event->username, '\0', sizeof(event->username)) == NULL ||
        memchr(event->pid, '\0', sizeof(event->pid)) == NULL)
        return;

    for (i = 0; i < count; ++i) {
        unsigned int index = (head + i) % SSH_DETECTION_CAPACITY;
        struct auth_observation *observation = &observations[index];

        if (observation->success_reported || !observation->has_port ||
            observation->port != event->port ||
            strcmp(observation->address, address) != 0 ||
            strcmp(observation->username, event->username) != 0 ||
            strcmp(observation->pid, event->pid) != 0)
            continue;

        if (ULLONG_MAX - failures < observation->weight)
            failures = ULLONG_MAX;
        else
            failures += observation->weight;
        observation->success_reported = 1;
    }

    if (failures < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD)
        return;

    increment_saturated(&detection_stats.success_after_failure_findings);
    safe_username_label(event->username, safe_account, sizeof(safe_account));
    logger_log("SSH_DETECTION",
        "rule=ssh.authentication.success_after_failures address=%s port=%u pid=%s account=%s failures=%llu window_seconds=%u threshold=%u confidence=%s evidence=same_connection_failed_password_then_accepted",
        address, event->port, event->pid, safe_account, failures,
        SSH_DETECTION_WINDOW_SECONDS,
        SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD,
        detection_stats.partial_visibility ? "reduced" : "moderate");
}

void
ssh_detection_process_at(const struct ssh_event *event, uint64_t now_ns)
{
    struct ssh_detection_metrics metrics_before, metrics_after;
    unsigned long long previous, current;
    unsigned int weight;
    unsigned int tail;
    char normalized_address[SSH_EVENT_IP_MAX];
    char normalized_username[SSH_EVENT_USER_MAX];
    char safe_account[SSH_EVENT_USER_MAX];
    struct auth_observation *slot;

    if (!event)
        return;

    /* CLOCK_MONOTONIC cannot go backwards; clamp defensive/test anomalies. */
    if (now_ns < last_now_ns)
        now_ns = last_now_ns;
    last_now_ns = now_ns;
    expire_observations(now_ns);

    /*
     * Count only explicit failed-password records. PAM summaries, invalid-user
     * diagnostics and transport errors may describe the same interaction and
     * are deliberately not counted as independent authentication attempts.
     */
    if (!event->has_address ||
        !canonicalize_address(event->address, normalized_address,
                              sizeof(normalized_address)))
        return;

    if (is_accepted_authentication(event->type)) {
        process_success_after_failures(event, normalized_address);
        return;
    }
    if (event->type != SSH_EVENT_FAILED_PASSWORD)
        return;

    weight = event->is_repetition_summary ? event->repetition_count : 1U;
    if (weight == 0)
        return;

    normalized_username[0] = '\0';
    if (event->has_username && event->username[0] != '\0' &&
        memchr(event->username, '\0', sizeof(event->username)) != NULL)
        (void)snprintf(normalized_username, sizeof(normalized_username),
                       "%s", event->username);

    increment_saturated(&detection_stats.auth_failures_observed);

    if (count == SSH_DETECTION_CAPACITY) {
        memset(&observations[head], 0, sizeof(observations[head]));
        head = (head + 1U) % SSH_DETECTION_CAPACITY;
        --count;
        increment_saturated(&detection_stats.capacity_evictions);
        degraded_until_ns = now_ns > UINT64_MAX - WINDOW_NS ?
            UINT64_MAX : now_ns + WINDOW_NS;
    }

    /*
     * Every current correlation rule requires a parsed username. Keep
     * username-less failures in the bounded ring for capacity telemetry,
     * but avoid scanning the ring for metrics they cannot affect.
     */
    if (normalized_username[0] != '\0') {
        /* One pass computes all rule views for the pre-event state. */
        metrics_before = get_detection_metrics(normalized_address,
                                                normalized_username);
        previous = metrics_before.source.target_account_attempts;
    } else {
        previous = 0;
    }

    tail = (head + count) % SSH_DETECTION_CAPACITY;
    slot = &observations[tail];
    memset(slot, 0, sizeof(*slot));
    slot->observed_ns = now_ns;
    slot->weight = weight;
    slot->invalid_user = event->invalid_user != 0;
    slot->has_port = event->has_port != 0 && event->port > 0 &&
        event->port <= 65535U;
    slot->port = event->port;
    if (event->has_pid && event->pid[0] != '\0' &&
        memchr(event->pid, '\0', sizeof(event->pid)) != NULL)
        (void)snprintf(slot->pid, sizeof(slot->pid), "%s", event->pid);
    (void)snprintf(slot->address, sizeof(slot->address), "%s", normalized_address);
    (void)snprintf(slot->username, sizeof(slot->username), "%s", normalized_username);
    ++count;
    detection_stats.active_observations = count;
    detection_stats.partial_visibility =
        degraded_until_ns != 0 && now_ns < degraded_until_ns;

    /* No detection rule can use an observation without a parsed username. */
    if (normalized_username[0] == '\0')
        return;

    /* One pass computes all rule views for the post-event state. */
    metrics_after = get_detection_metrics(normalized_address,
                                          normalized_username);
    current = metrics_after.source.target_account_attempts;

    if (previous < SSH_DETECTION_BRUTE_FORCE_THRESHOLD &&
        current >= SSH_DETECTION_BRUTE_FORCE_THRESHOLD) {
        increment_saturated(&detection_stats.brute_force_findings);
        safe_username_label(normalized_username, safe_account,
                            sizeof(safe_account));
        logger_log("SSH_DETECTION",
            "rule=ssh.bruteforce.source_account address=%s account=%s failures=%llu window_seconds=%u threshold=%u confidence=%s evidence=failed_password_records",
            normalized_address, safe_account, current,
            SSH_DETECTION_WINDOW_SECONDS, SSH_DETECTION_BRUTE_FORCE_THRESHOLD,
            detection_stats.partial_visibility ? "reduced" : "moderate");
    }

    if (event->invalid_user &&
        !is_invalid_account_enumeration(&metrics_before.invalid_enum) &&
        is_invalid_account_enumeration(&metrics_after.invalid_enum)) {
        increment_saturated(&detection_stats.invalid_account_enumeration_findings);
        logger_log("SSH_DETECTION",
            "rule=ssh.account.enumeration.invalid address=%s failures=%llu distinct_invalid_accounts=%u max_per_account=%llu window_seconds=%u attempt_threshold=%u account_threshold=%u per_account_max=%u confidence=%s evidence=failed_password_invalid_user_records",
            normalized_address, metrics_after.invalid_enum.total_attempts,
            metrics_after.invalid_enum.distinct_accounts,
            metrics_after.invalid_enum.maximum_account_attempts,
            SSH_DETECTION_WINDOW_SECONDS, SSH_DETECTION_INVALID_ENUM_ATTEMPT_THRESHOLD,
            SSH_DETECTION_INVALID_ENUM_ACCOUNT_THRESHOLD,
            SSH_DETECTION_INVALID_ENUM_PER_ACCOUNT_MAX,
            detection_stats.partial_visibility ? "reduced" : "moderate");
    }

    if (!is_distributed_password_spray(&metrics_before.distributed_spray) &&
        is_distributed_password_spray(&metrics_after.distributed_spray)) {
        increment_saturated(&detection_stats.distributed_password_spray_findings);
        logger_log("SSH_DETECTION",
            "rule=ssh.password_spray.distributed failures=%llu distinct_accounts=%u distinct_sources=%u max_per_account=%u max_per_source=%u window_seconds=%u confidence=%s evidence=failed_password_records",
            metrics_after.distributed_spray.total_attempts,
            metrics_after.distributed_spray.distinct_accounts,
            metrics_after.distributed_spray.distinct_sources,
            metrics_after.distributed_spray.maximum_account_attempts,
            metrics_after.distributed_spray.maximum_source_attempts,
            SSH_DETECTION_WINDOW_SECONDS,
            detection_stats.partial_visibility ? "reduced" : "moderate");
    }

    if (!is_password_spray(&metrics_before.source) &&
        is_password_spray(&metrics_after.source)) {
        increment_saturated(&detection_stats.password_spray_findings);
        logger_log("SSH_DETECTION",
            "rule=ssh.password_spray.source address=%s failures=%llu distinct_accounts=%u max_per_account=%llu window_seconds=%u attempt_threshold=%u account_threshold=%u per_account_max=%u confidence=%s evidence=failed_password_records",
            normalized_address, metrics_after.source.total_attempts,
            metrics_after.source.distinct_accounts,
            metrics_after.source.maximum_account_attempts,
            SSH_DETECTION_WINDOW_SECONDS, SSH_DETECTION_SPRAY_ATTEMPT_THRESHOLD,
            SSH_DETECTION_SPRAY_ACCOUNT_THRESHOLD,
            SSH_DETECTION_SPRAY_PER_ACCOUNT_MAX,
            detection_stats.partial_visibility ? "reduced" : "moderate");
    }

    if (!is_distributed_brute_force(&metrics_before.distributed) &&
        is_distributed_brute_force(&metrics_after.distributed)) {
        increment_saturated(
            &detection_stats.distributed_brute_force_findings);
        safe_username_label(normalized_username, safe_account,
                            sizeof(safe_account));
        logger_log("SSH_DETECTION",
            "rule=ssh.bruteforce.distributed account=%s failures=%llu distinct_sources=%u max_per_source=%u window_seconds=%u attempt_threshold=%u source_threshold=%u per_source_max=%u confidence=%s evidence=failed_password_records",
            safe_account, metrics_after.distributed.total_attempts,
            metrics_after.distributed.distinct_sources,
            metrics_after.distributed.maximum_source_attempts,
            SSH_DETECTION_WINDOW_SECONDS,
            SSH_DETECTION_DISTRIBUTED_ATTEMPT_THRESHOLD,
            SSH_DETECTION_DISTRIBUTED_SOURCE_THRESHOLD,
            SSH_DETECTION_DISTRIBUTED_PER_SOURCE_MAX,
            detection_stats.partial_visibility ? "reduced" : "moderate");
    }
}

void
ssh_detection_handle(const struct ssh_event *event)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return;
    ssh_detection_process_at(event,
        (uint64_t)ts.tv_sec * NS_PER_SECOND + (uint64_t)ts.tv_nsec);
}

void
ssh_detection_get_stats_at(struct ssh_detection_stats *stats, uint64_t now_ns)
{
    if (!stats)
        return;
    if (now_ns < last_now_ns)
        now_ns = last_now_ns;
    last_now_ns = now_ns;
    expire_observations(now_ns);
    *stats = detection_stats;
}

void
ssh_detection_get_stats(struct ssh_detection_stats *stats)
{
    struct timespec ts;

    if (!stats)
        return;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        *stats = detection_stats;
        stats->active_observations = count;
        return;
    }
    ssh_detection_get_stats_at(stats,
        (uint64_t)ts.tv_sec * NS_PER_SECOND + (uint64_t)ts.tv_nsec);
}
void
ssh_detection_reset(void)
{
    memset(observations, 0, sizeof(observations));
    memset(&detection_stats, 0, sizeof(detection_stats));
    head = 0;
    count = 0;
    last_now_ns = 0;
    degraded_until_ns = 0;
}
