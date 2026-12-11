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

_Static_assert((SSH_DETECTION_CAPACITY &
    (SSH_DETECTION_CAPACITY - 1U)) == 0,
    "SSH observation capacity must be a power of two");
static struct ssh_detection_config detection_config = { 300U, 300U, 600U, 900U, 1800U, 600U, 300U, 8U, 8U, 5U, 2U, 8U, 5U, 2U, 8U, 5U, 5U, 2U, 4U, 8U, 5U, 2U, 3U };

#undef SSH_DETECTION_BRUTE_FORCE_THRESHOLD
#define SSH_DETECTION_BRUTE_FORCE_THRESHOLD (detection_config.brute_force_threshold)
#undef SSH_DETECTION_SPRAY_ATTEMPT_THRESHOLD
#define SSH_DETECTION_SPRAY_ATTEMPT_THRESHOLD (detection_config.spray_attempt_threshold)
#undef SSH_DETECTION_SPRAY_ACCOUNT_THRESHOLD
#define SSH_DETECTION_SPRAY_ACCOUNT_THRESHOLD (detection_config.spray_account_threshold)
#undef SSH_DETECTION_SPRAY_PER_ACCOUNT_MAX
#define SSH_DETECTION_SPRAY_PER_ACCOUNT_MAX (detection_config.spray_per_account_max)
#undef SSH_DETECTION_DISTRIBUTED_ATTEMPT_THRESHOLD
#define SSH_DETECTION_DISTRIBUTED_ATTEMPT_THRESHOLD (detection_config.distributed_brute_force_attempt_threshold)
#undef SSH_DETECTION_DISTRIBUTED_SOURCE_THRESHOLD
#define SSH_DETECTION_DISTRIBUTED_SOURCE_THRESHOLD (detection_config.distributed_brute_force_source_threshold)
#undef SSH_DETECTION_DISTRIBUTED_PER_SOURCE_MAX
#define SSH_DETECTION_DISTRIBUTED_PER_SOURCE_MAX (detection_config.distributed_brute_force_per_source_max)
#undef SSH_DETECTION_DISTRIBUTED_SPRAY_ATTEMPT_THRESHOLD
#define SSH_DETECTION_DISTRIBUTED_SPRAY_ATTEMPT_THRESHOLD (detection_config.distributed_spray_attempt_threshold)
#undef SSH_DETECTION_DISTRIBUTED_SPRAY_ACCOUNT_THRESHOLD
#define SSH_DETECTION_DISTRIBUTED_SPRAY_ACCOUNT_THRESHOLD (detection_config.distributed_spray_account_threshold)
#undef SSH_DETECTION_DISTRIBUTED_SPRAY_SOURCE_THRESHOLD
#define SSH_DETECTION_DISTRIBUTED_SPRAY_SOURCE_THRESHOLD (detection_config.distributed_spray_source_threshold)
#undef SSH_DETECTION_DISTRIBUTED_SPRAY_PER_ACCOUNT_MAX
#define SSH_DETECTION_DISTRIBUTED_SPRAY_PER_ACCOUNT_MAX (detection_config.distributed_spray_per_account_max)
#undef SSH_DETECTION_DISTRIBUTED_SPRAY_PER_SOURCE_MAX
#define SSH_DETECTION_DISTRIBUTED_SPRAY_PER_SOURCE_MAX (detection_config.distributed_spray_per_source_max)
#undef SSH_DETECTION_INVALID_ENUM_ATTEMPT_THRESHOLD
#define SSH_DETECTION_INVALID_ENUM_ATTEMPT_THRESHOLD (detection_config.invalid_account_attempt_threshold)
#undef SSH_DETECTION_INVALID_ENUM_ACCOUNT_THRESHOLD
#define SSH_DETECTION_INVALID_ENUM_ACCOUNT_THRESHOLD (detection_config.invalid_account_threshold)
#undef SSH_DETECTION_INVALID_ENUM_PER_ACCOUNT_MAX
#define SSH_DETECTION_INVALID_ENUM_PER_ACCOUNT_MAX (detection_config.invalid_account_per_account_max)
#undef SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD
#define SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD (detection_config.success_after_failures_threshold)
#define WINDOW_NS ((uint64_t)max_window_seconds() * NS_PER_SECOND)

static uint64_t metric_cutoff_ns;

static uint64_t
cutoff_for_window(uint64_t now_ns, unsigned seconds)
{
    uint64_t span = (uint64_t)seconds * NS_PER_SECOND;
    return now_ns > span ? now_ns - span : 0;
}

static unsigned
max_window_seconds(void)
{
    unsigned value = detection_config.brute_force_window_seconds;
#define TAKE_MAX(v) do { if ((v) > value) value = (v); } while (0)
    TAKE_MAX(detection_config.spray_window_seconds);
    TAKE_MAX(detection_config.distributed_brute_force_window_seconds);
    TAKE_MAX(detection_config.distributed_spray_window_seconds);
    TAKE_MAX(detection_config.invalid_account_window_seconds);
    TAKE_MAX(detection_config.success_after_failures_window_seconds);
#undef TAKE_MAX
    return value;
}

struct auth_observation {
    uint64_t observed_ns;
    unsigned int weight;
    unsigned int invalid_user;
    unsigned int has_port;
    unsigned int port;
    enum ssh_process_kind process_kind;
    unsigned int success_reported;
    char address[SSH_EVENT_IP_MAX];
    char username[SSH_EVENT_USER_MAX];
    char pid[SSH_EVENT_PID_MAX];
    uint32_t address_hash;
    uint32_t username_hash;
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

static void
add_saturated(unsigned long long *value, unsigned int amount)
{
    if (ULLONG_MAX - *value < amount)
        *value = ULLONG_MAX;
    else
        *value += amount;
}

static uint64_t
window_start(uint64_t now_ns)
{
    return cutoff_for_window(now_ns, max_window_seconds());
}

static void
expire_observations(uint64_t now_ns)
{
    uint64_t cutoff = window_start(now_ns);

    while (count != 0) {
        struct auth_observation *oldest = &observations[head];

        if (oldest->observed_ns >= cutoff)
            break;
        /* The slot is outside the active ring and is fully overwritten on reuse. */
        head = (head + 1U) & (SSH_DETECTION_CAPACITY - 1U);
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

/*
 * Scratch buckets use a zero observation index as the empty marker and
 * bit-masking for open-addressing wraparound. Keep those assumptions
 * enforced at compile time if the ring or hash capacities are changed.
 */
_Static_assert(SSH_DETECTION_CAPACITY <= UINT16_MAX,
    "observation indices must fit in uint16_t");
_Static_assert((SPRAY_HASH_CAPACITY & (SPRAY_HASH_CAPACITY - 1U)) == 0,
    "spray hash capacity must be a power of two");
_Static_assert(SPRAY_HASH_CAPACITY > SSH_DETECTION_CAPACITY,
    "spray hash must have an empty slot at maximum ring occupancy");

struct spray_bucket {
    uint16_t observation_index;
    uint8_t weight;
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

struct spray_metrics {
    unsigned long long total_attempts;
    unsigned int distinct_accounts;
    unsigned long long maximum_account_attempts;
    unsigned long long target_account_attempts;
};

static unsigned int
hash_string(const char *value)
{
    unsigned int hash = 2166136261U;

    while (*value) {
        hash ^= (unsigned char)*value++;
        hash *= 16777619U;
    }
    return hash;
}

static struct spray_metrics
get_spray_metrics(const char *address, const char *target_username)
{
    uint32_t generation = begin_spray_scratch();
    uint32_t address_hash = hash_string(address);
    uint32_t target_hash = target_username != NULL ?
        hash_string(target_username) : 0;
    struct spray_metrics metrics = {0, 0, 0, 0};
    unsigned int i;

    for (i = 0; i < count; ++i) {
        const struct auth_observation *item =
            &observations[(head + i) & (SSH_DETECTION_CAPACITY - 1U)];
        unsigned int slot;
        unsigned int probes;

        if (item->observed_ns < metric_cutoff_ns ||
            item->address_hash != address_hash ||
            strcmp(item->address, address) != 0 ||
            item->username[0] == '\0')
            continue;
        if (ULLONG_MAX - metrics.total_attempts < item->weight)
            metrics.total_attempts = ULLONG_MAX;
        else
            metrics.total_attempts += item->weight;

        if (target_username != NULL &&
            item->username_hash == target_hash &&
            strcmp(item->username, target_username) == 0) {
            if (ULLONG_MAX - metrics.target_account_attempts < item->weight)
                metrics.target_account_attempts = ULLONG_MAX;
            else
                metrics.target_account_attempts += item->weight;
        }

        slot = item->username_hash & (SPRAY_HASH_CAPACITY - 1U);
        for (probes = 0; probes < SPRAY_HASH_CAPACITY; ++probes) {
            struct spray_bucket *bucket = get_spray_scratch_bucket(slot, generation);

            if (bucket->observation_index == 0) {
                bucket->observation_index = (uint16_t)(i + 1U);
                bucket->weight = item->weight >
                    SSH_DETECTION_SPRAY_PER_ACCOUNT_MAX ?
                    SSH_DETECTION_SPRAY_PER_ACCOUNT_MAX + 1U : item->weight;
                ++metrics.distinct_accounts;
                if (bucket->weight > metrics.maximum_account_attempts)
                    metrics.maximum_account_attempts = bucket->weight;
                break;
            }
            const struct auth_observation *existing =
                &observations[(head + bucket->observation_index - 1U) &
                    (SSH_DETECTION_CAPACITY - 1U)];

            if (existing->username_hash == item->username_hash &&
                strcmp(existing->username, item->username) == 0) {
                if (bucket->weight <= SSH_DETECTION_SPRAY_PER_ACCOUNT_MAX) {
                    if (item->weight >
                        SSH_DETECTION_SPRAY_PER_ACCOUNT_MAX - bucket->weight)
                        bucket->weight =
                            SSH_DETECTION_SPRAY_PER_ACCOUNT_MAX + 1U;
                    else
                        bucket->weight += item->weight;
                }
                if (bucket->weight > metrics.maximum_account_attempts)
                    metrics.maximum_account_attempts = bucket->weight;
                break;
            }
            slot = (slot + 1U) & (SPRAY_HASH_CAPACITY - 1U);
        }
    }

    return metrics;
}

#define DISTRIBUTED_HASH_CAPACITY 8192U

_Static_assert((DISTRIBUTED_HASH_CAPACITY &
    (DISTRIBUTED_HASH_CAPACITY - 1U)) == 0,
    "distributed hash capacity must be a power of two");
_Static_assert(DISTRIBUTED_HASH_CAPACITY > SSH_DETECTION_CAPACITY,
    "distributed hash must have an empty slot at maximum ring occupancy");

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




static struct spray_metrics
get_invalid_user_metrics(const char *address,
                        const char *target_username)
{
    uint32_t generation = begin_spray_scratch();
    uint32_t address_hash = hash_string(address);
    uint32_t target_hash = target_username != NULL ?
        hash_string(target_username) : 0;
    struct spray_metrics metrics = {0, 0, 0, 0};
    unsigned int i;

    for (i = 0; i < count; ++i) {
        const struct auth_observation *item =
            &observations[(head + i) & (SSH_DETECTION_CAPACITY - 1U)];
        unsigned int slot, probes;

        if (item->observed_ns < metric_cutoff_ns ||
            !item->invalid_user || item->address_hash != address_hash ||
            strcmp(item->address, address) != 0 ||
            item->username[0] == '\0')
            continue;
        if (ULLONG_MAX - metrics.total_attempts < item->weight)
            metrics.total_attempts = ULLONG_MAX;
        else
            metrics.total_attempts += item->weight;
        if (target_username != NULL &&
            item->username_hash == target_hash &&
            strcmp(item->username, target_username) == 0) {
            if (ULLONG_MAX - metrics.target_account_attempts < item->weight)
                metrics.target_account_attempts = ULLONG_MAX;
            else
                metrics.target_account_attempts += item->weight;
        }

        slot = item->username_hash & (SPRAY_HASH_CAPACITY - 1U);
        for (probes = 0; probes < SPRAY_HASH_CAPACITY; ++probes) {
            struct spray_bucket *bucket = get_spray_scratch_bucket(slot, generation);
            if (bucket->observation_index == 0) {
                bucket->observation_index = (uint16_t)(i + 1U);
                bucket->weight = item->weight > SSH_DETECTION_INVALID_ENUM_PER_ACCOUNT_MAX ?
                    SSH_DETECTION_INVALID_ENUM_PER_ACCOUNT_MAX + 1U : item->weight;
                ++metrics.distinct_accounts;
                if (bucket->weight > metrics.maximum_account_attempts)
                    metrics.maximum_account_attempts = bucket->weight;
                break;
            }
            const struct auth_observation *existing =
                &observations[(head + bucket->observation_index - 1U) &
                    (SSH_DETECTION_CAPACITY - 1U)];

            if (existing->username_hash == item->username_hash &&
                strcmp(existing->username, item->username) == 0) {
                if (bucket->weight <= SSH_DETECTION_INVALID_ENUM_PER_ACCOUNT_MAX) {
                    if (item->weight > SSH_DETECTION_INVALID_ENUM_PER_ACCOUNT_MAX - bucket->weight)
                        bucket->weight = SSH_DETECTION_INVALID_ENUM_PER_ACCOUNT_MAX + 1U;
                    else
                        bucket->weight += item->weight;
                }
                if (bucket->weight > metrics.maximum_account_attempts)
                    metrics.maximum_account_attempts = bucket->weight;
                break;
            }
            slot = (slot + 1U) & (SPRAY_HASH_CAPACITY - 1U);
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

/* The current invalid-user failure is already included in the post-event metrics. */
static int
crossed_invalid_account_enumeration_threshold(
    const struct spray_metrics *metrics, unsigned int weight)
{
    unsigned int previous_accounts;

    if (!is_invalid_account_enumeration(metrics) ||
        metrics->total_attempts < weight ||
        metrics->target_account_attempts < weight)
        return 0;

    previous_accounts = metrics->distinct_accounts;
    if (metrics->target_account_attempts == weight && previous_accounts != 0)
        --previous_accounts;

    return metrics->total_attempts - weight <
            SSH_DETECTION_INVALID_ENUM_ATTEMPT_THRESHOLD ||
        previous_accounts < SSH_DETECTION_INVALID_ENUM_ACCOUNT_THRESHOLD;
}

static struct distributed_metrics
get_distributed_metrics(const char *username)
{
    uint32_t generation = begin_distributed_scratch();
    uint32_t username_hash = hash_string(username);
    struct distributed_metrics metrics = {0, 0, 0};
    unsigned int i;

    for (i = 0; i < count; ++i) {
        const struct auth_observation *item =
            &observations[(head + i) & (SSH_DETECTION_CAPACITY - 1U)];
        unsigned int slot;
        unsigned int probes;

        if (item->observed_ns < metric_cutoff_ns ||
            item->username[0] == '\0' ||
            item->username_hash != username_hash ||
            strcmp(item->username, username) != 0)
            continue;

        if (ULLONG_MAX - metrics.total_attempts < item->weight)
            metrics.total_attempts = ULLONG_MAX;
        else
            metrics.total_attempts += item->weight;

        slot = item->address_hash &
            (DISTRIBUTED_HASH_CAPACITY - 1U);
        for (probes = 0; probes < DISTRIBUTED_HASH_CAPACITY; ++probes) {
            struct distributed_bucket *bucket = get_distributed_scratch_bucket(slot, generation);

            if (bucket->observation_index == 0) {
                bucket->observation_index = (uint16_t)(i + 1U);
                bucket->weight = item->weight >
                    SSH_DETECTION_DISTRIBUTED_PER_SOURCE_MAX ?
                    SSH_DETECTION_DISTRIBUTED_PER_SOURCE_MAX + 1U :
                    item->weight;
                ++metrics.distinct_sources;
                if (bucket->weight > metrics.maximum_source_attempts)
                    metrics.maximum_source_attempts = bucket->weight;
                break;
            }
            const struct auth_observation *existing =
                &observations[(head + bucket->observation_index - 1U) &
                    (SSH_DETECTION_CAPACITY - 1U)];

            if (existing->address_hash == item->address_hash &&
                strcmp(existing->address, item->address) == 0) {
                if (bucket->weight <=
                    SSH_DETECTION_DISTRIBUTED_PER_SOURCE_MAX) {
                    if (item->weight >
                        SSH_DETECTION_DISTRIBUTED_PER_SOURCE_MAX -
                        bucket->weight)
                        bucket->weight =
                            SSH_DETECTION_DISTRIBUTED_PER_SOURCE_MAX + 1U;
                    else
                        bucket->weight += item->weight;
                }
                if (bucket->weight > metrics.maximum_source_attempts)
                    metrics.maximum_source_attempts = bucket->weight;
                break;
            }
            slot = (slot + 1U) & (DISTRIBUTED_HASH_CAPACITY - 1U);
        }
    }

    return metrics;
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

static struct distributed_spray_metrics
get_distributed_spray_metrics(void)
{
    uint32_t account_generation = begin_distributed_spray_scratch(
        distributed_spray_account_scratch,
        &distributed_spray_account_generation);
    uint32_t source_generation = begin_distributed_spray_scratch(
        distributed_spray_source_scratch,
        &distributed_spray_source_generation);
    struct distributed_spray_metrics metrics = {0, 0, 0, 0, 0};
    unsigned int i;

    /*
     * Aggregate both dimensions in one ring traversal. The account and
     * source hash tables remain independent, bounded scratch structures.
     */
    for (i = 0; i < count; ++i) {
        const struct auth_observation *item =
            &observations[(head + i) & (SSH_DETECTION_CAPACITY - 1U)];
        unsigned int slot, probes;

        if (item->observed_ns < metric_cutoff_ns ||
            item->username[0] == '\0')
            continue;
        if (ULLONG_MAX - metrics.total_attempts < item->weight)
            metrics.total_attempts = ULLONG_MAX;
        else
            metrics.total_attempts += item->weight;

        slot = item->username_hash & (SPRAY_HASH_CAPACITY - 1U);
        for (probes = 0; probes < SPRAY_HASH_CAPACITY; ++probes) {
            struct distributed_spray_bucket *bucket =
                get_distributed_spray_bucket(distributed_spray_account_scratch,
                                             slot, account_generation);
            if (bucket->observation_index == 0) {
                bucket->observation_index = (uint16_t)(i + 1U);
                bucket->weight = item->weight >
                    SSH_DETECTION_DISTRIBUTED_SPRAY_PER_ACCOUNT_MAX ?
                    SSH_DETECTION_DISTRIBUTED_SPRAY_PER_ACCOUNT_MAX + 1U :
                    item->weight;
                ++metrics.distinct_accounts;
                if (bucket->weight > metrics.maximum_account_attempts)
                    metrics.maximum_account_attempts = bucket->weight;
                break;
            }
            const struct auth_observation *existing =
                &observations[(head + bucket->observation_index - 1U) &
                    (SSH_DETECTION_CAPACITY - 1U)];

            if (existing->username_hash == item->username_hash &&
                strcmp(existing->username, item->username) == 0) {
                if (bucket->weight <=
                    SSH_DETECTION_DISTRIBUTED_SPRAY_PER_ACCOUNT_MAX) {
                    if (item->weight >
                        SSH_DETECTION_DISTRIBUTED_SPRAY_PER_ACCOUNT_MAX -
                        bucket->weight)
                        bucket->weight =
                            SSH_DETECTION_DISTRIBUTED_SPRAY_PER_ACCOUNT_MAX + 1U;
                    else
                        bucket->weight += item->weight;
                }
                if (bucket->weight > metrics.maximum_account_attempts)
                    metrics.maximum_account_attempts = bucket->weight;
                break;
            }
            slot = (slot + 1U) & (SPRAY_HASH_CAPACITY - 1U);
        }

        slot = item->address_hash & (SPRAY_HASH_CAPACITY - 1U);
        for (probes = 0; probes < SPRAY_HASH_CAPACITY; ++probes) {
            struct distributed_spray_bucket *bucket =
                get_distributed_spray_bucket(distributed_spray_source_scratch,
                                             slot, source_generation);
            if (bucket->observation_index == 0) {
                bucket->observation_index = (uint16_t)(i + 1U);
                bucket->weight = item->weight >
                    SSH_DETECTION_DISTRIBUTED_SPRAY_PER_SOURCE_MAX ?
                    SSH_DETECTION_DISTRIBUTED_SPRAY_PER_SOURCE_MAX + 1U :
                    item->weight;
                ++metrics.distinct_sources;
                if (bucket->weight > metrics.maximum_source_attempts)
                    metrics.maximum_source_attempts = bucket->weight;
                break;
            }
            const struct auth_observation *existing =
                &observations[(head + bucket->observation_index - 1U) &
                    (SSH_DETECTION_CAPACITY - 1U)];

            if (existing->address_hash == item->address_hash &&
                strcmp(existing->address, item->address) == 0) {
                if (bucket->weight <=
                    SSH_DETECTION_DISTRIBUTED_SPRAY_PER_SOURCE_MAX) {
                    if (item->weight >
                        SSH_DETECTION_DISTRIBUTED_SPRAY_PER_SOURCE_MAX -
                        bucket->weight)
                        bucket->weight =
                            SSH_DETECTION_DISTRIBUTED_SPRAY_PER_SOURCE_MAX + 1U;
                    else
                        bucket->weight += item->weight;
                }
                if (bucket->weight > metrics.maximum_source_attempts)
                    metrics.maximum_source_attempts = bucket->weight;
                break;
            }
            slot = (slot + 1U) & (SPRAY_HASH_CAPACITY - 1U);
        }
    }
    return metrics;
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

/*
 * The current failed-password event is already included in metrics. Since
 * observations are only added between expiry/eviction and this calculation,
 * the pre-event state can be derived exactly: subtract its weight and remove
 * its account from the distinct count only when it had no earlier attempts.
 * The maximum-per-account condition is monotonic, so if the post-event
 * maximum is within the cap, the pre-event maximum was also within the cap.
 */
static int
crossed_password_spray_threshold(const struct spray_metrics *metrics,
                                 unsigned int weight)
{
    unsigned int previous_accounts;

    if (!is_password_spray(metrics) || metrics->total_attempts < weight ||
        metrics->target_account_attempts < weight)
        return 0;

    previous_accounts = metrics->distinct_accounts;
    if (metrics->target_account_attempts == weight &&
        previous_accounts != 0)
        --previous_accounts;

    return metrics->total_attempts - weight <
            SSH_DETECTION_SPRAY_ATTEMPT_THRESHOLD ||
        previous_accounts < SSH_DETECTION_SPRAY_ACCOUNT_THRESHOLD;
}

static int
is_valid_process_kind(enum ssh_process_kind kind)
{
    return kind == SSH_PROCESS_SSHD ||
        kind == SSH_PROCESS_SSHD_SESSION ||
        kind == SSH_PROCESS_SSHD_AUTH;
}

static int
is_accepted_authentication(enum ssh_event_type type)
{
    return type == SSH_EVENT_ACCEPTED_PASSWORD ||
        type == SSH_EVENT_ACCEPTED_PUBLICKEY ||
        type == SSH_EVENT_ACCEPTED_KEYBOARD_INTERACTIVE;
}

static int
is_failed_authentication(enum ssh_event_type type)
{
    return type == SSH_EVENT_FAILED_PASSWORD ||
        type == SSH_EVENT_FAILED_NONE ||
        type == SSH_EVENT_FAILED_PUBLICKEY ||
        type == SSH_EVENT_FAILED_KEYBOARD_INTERACTIVE ||
        type == SSH_EVENT_FAILED_GSSAPI ||
        type == SSH_EVENT_FAILED_HOSTBASED;
}

static void
process_success_after_failures(const struct ssh_event *event,
                               const char *address, uint64_t now_ns)
{
    unsigned long long failures = 0;
    uint32_t address_hash = hash_string(address);
    uint32_t username_hash = hash_string(event->username);
    uint64_t cutoff_ns;
    unsigned int i;
    char safe_account[SSH_EVENT_USER_MAX];

    if (!event->has_username || !event->has_port || event->port == 0 ||
        event->port > 65535U || !event->has_pid ||
        !is_valid_process_kind(event->process_kind) ||
        event->username[0] == '\0' || event->pid[0] == '\0' ||
        memchr(event->username, '\0', sizeof(event->username)) == NULL ||
        memchr(event->pid, '\0', sizeof(event->pid)) == NULL)
        return;

    cutoff_ns = cutoff_for_window(now_ns,
        detection_config.success_after_failures_window_seconds);

    for (i = 0; i < count; ++i) {
        unsigned int index = (head + i) & (SSH_DETECTION_CAPACITY - 1U);
        struct auth_observation *observation = &observations[index];

        if (observation->observed_ns < cutoff_ns ||
            observation->success_reported || !observation->has_port ||
            observation->port != event->port ||
            observation->address_hash != address_hash ||
            observation->username_hash != username_hash ||
            strcmp(observation->address, address) != 0 ||
            strcmp(observation->username, event->username) != 0 ||
            strcmp(observation->pid, event->pid) != 0 ||
            observation->process_kind != event->process_kind)
            continue;

        if (ULLONG_MAX - failures < observation->weight)
            failures = ULLONG_MAX;
        else
            failures += observation->weight;
    }

    /*
     * Do not consume matching failures until this Accepted event actually
     * crosses the finding threshold. An earlier below-threshold success must
     * not erase evidence that a later success can complete.
     */
    if (failures < SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD)
        return;

    for (i = 0; i < count; ++i) {
        unsigned int index = (head + i) & (SSH_DETECTION_CAPACITY - 1U);
        struct auth_observation *observation = &observations[index];

        if (observation->observed_ns < cutoff_ns ||
            observation->success_reported || !observation->has_port ||
            observation->port != event->port ||
            observation->address_hash != address_hash ||
            observation->username_hash != username_hash ||
            strcmp(observation->address, address) != 0 ||
            strcmp(observation->username, event->username) != 0 ||
            strcmp(observation->pid, event->pid) != 0 ||
            observation->process_kind != event->process_kind)
            continue;
        observation->success_reported = 1;
    }

    increment_saturated(&detection_stats.success_after_failure_findings);
    safe_username_label(event->username, safe_account, sizeof(safe_account));
    logger_log("SSH_DETECTION",
        "rule=ssh.authentication.success_after_failures address=%s port=%u pid=%s account=%s failures=%llu window_seconds=%u threshold=%u classification=behavioral_indicator visibility=%s evidence=same_connection_failed_authentication_then_accepted",
        address, event->port, event->pid, safe_account, failures,
        detection_config.success_after_failures_window_seconds,
        SSH_DETECTION_SUCCESS_AFTER_FAILURE_THRESHOLD,
        detection_stats.partial_visibility ? "capacity_degraded" : "no_known_capacity_loss");
}

void
ssh_detection_process_at(const struct ssh_event *event, uint64_t now_ns)
{
    unsigned long long previous, current;
    struct spray_metrics spray_after, brute_force_after;
    struct distributed_metrics distributed_before, distributed_after;
    struct distributed_spray_metrics distributed_spray_before, distributed_spray_after;
    struct spray_metrics invalid_enum_after = {0, 0, 0, 0};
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
     * Count only explicit failed authentication outcomes. PAM summaries,
     * postponed/partial outcomes, standalone invalid-user diagnostics and
     * transport errors may describe the same interaction and are not separate
     * authentication attempts.
     */
    if (!event->has_address ||
        !canonicalize_address(event->address, normalized_address,
                              sizeof(normalized_address)))
        return;

    if (is_accepted_authentication(event->type)) {
        process_success_after_failures(event, normalized_address, now_ns);
        return;
    }
    if (event->auth_result != SSH_AUTH_RESULT_FAILED ||
        !is_failed_authentication(event->type))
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
    add_saturated(&detection_stats.auth_failures_represented, weight);

    if (count == SSH_DETECTION_CAPACITY) {
        /* The evicted slot is fully overwritten before it becomes active again. */
        head = (head + 1U) & (SSH_DETECTION_CAPACITY - 1U);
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
        /* Evaluate the pre-event state after any capacity eviction. */
        metric_cutoff_ns = cutoff_for_window(now_ns,
            detection_config.distributed_brute_force_window_seconds);
        distributed_before = get_distributed_metrics(normalized_username);
        metric_cutoff_ns = cutoff_for_window(now_ns,
            detection_config.distributed_spray_window_seconds);
        distributed_spray_before = get_distributed_spray_metrics();
    } else {
        previous = 0;
    }

    tail = (head + count) & (SSH_DETECTION_CAPACITY - 1U);
    slot = &observations[tail];
    /*
     * A free ring slot is zeroed when it expires, is evicted, or during reset.
     * Initialize the fields that can otherwise retain prior values without
     * clearing the complete observation on every insertion.
     */
    slot->observed_ns = now_ns;
    slot->weight = weight;
    slot->invalid_user = event->invalid_user != 0;
    slot->has_port = event->has_port != 0 && event->port > 0 &&
        event->port <= 65535U;
    slot->port = event->port;
    slot->process_kind = event->process_kind;
    slot->success_reported = 0;
    slot->pid[0] = '\0';
    if (event->has_pid && event->pid[0] != '\0' &&
        memchr(event->pid, '\0', sizeof(event->pid)) != NULL)
        (void)snprintf(slot->pid, sizeof(slot->pid), "%s", event->pid);
    (void)snprintf(slot->address, sizeof(slot->address), "%s", normalized_address);
    (void)snprintf(slot->username, sizeof(slot->username), "%s", normalized_username);
    slot->address_hash = hash_string(slot->address);
    slot->username_hash = normalized_username[0] != '\0' ?
        hash_string(slot->username) : 0;
    ++count;
    detection_stats.active_observations = count;
    detection_stats.partial_visibility =
        degraded_until_ns != 0 && now_ns < degraded_until_ns;

    /* No detection rule can use an observation without a parsed username. */
    if (normalized_username[0] == '\0')
        return;

    metric_cutoff_ns = cutoff_for_window(now_ns,
        detection_config.brute_force_window_seconds);
    brute_force_after = get_spray_metrics(normalized_address, normalized_username);
    current = brute_force_after.target_account_attempts;
    previous = current - weight;
    if (previous < SSH_DETECTION_BRUTE_FORCE_THRESHOLD &&
        current >= SSH_DETECTION_BRUTE_FORCE_THRESHOLD) {
        increment_saturated(&detection_stats.brute_force_findings);
        safe_username_label(normalized_username, safe_account,
                            sizeof(safe_account));
        logger_log("SSH_DETECTION",
            "rule=ssh.bruteforce.source_account address=%s account=%s failures=%llu window_seconds=%u threshold=%u classification=behavioral_indicator visibility=%s evidence=failed_authentication_records",
            normalized_address, safe_account, current,
            detection_config.brute_force_window_seconds, SSH_DETECTION_BRUTE_FORCE_THRESHOLD,
            detection_stats.partial_visibility ? "capacity_degraded" : "no_known_capacity_loss");
    }

    if (event->invalid_user) {
        metric_cutoff_ns = cutoff_for_window(now_ns,
            detection_config.invalid_account_window_seconds);
        invalid_enum_after = get_invalid_user_metrics(normalized_address,
                                                       normalized_username);
        if (crossed_invalid_account_enumeration_threshold(&invalid_enum_after,
                                                          weight)) {
            increment_saturated(&detection_stats.invalid_account_enumeration_findings);
            logger_log("SSH_DETECTION",
                "rule=ssh.account.enumeration.invalid address=%s failures=%llu distinct_invalid_accounts=%u max_per_account=%u window_seconds=%u attempt_threshold=%u account_threshold=%u per_account_max=%u classification=behavioral_indicator visibility=%s evidence=failed_authentication_invalid_user_records",
                normalized_address, invalid_enum_after.total_attempts,
                invalid_enum_after.distinct_accounts, invalid_enum_after.maximum_account_attempts,
                detection_config.invalid_account_window_seconds,
                SSH_DETECTION_INVALID_ENUM_ATTEMPT_THRESHOLD,
                SSH_DETECTION_INVALID_ENUM_ACCOUNT_THRESHOLD,
                SSH_DETECTION_INVALID_ENUM_PER_ACCOUNT_MAX,
                detection_stats.partial_visibility ? "capacity_degraded" : "no_known_capacity_loss");
        }
    }

    metric_cutoff_ns = cutoff_for_window(now_ns,
        detection_config.distributed_spray_window_seconds);
    distributed_spray_after = get_distributed_spray_metrics();
    if (!is_distributed_password_spray(&distributed_spray_before) &&
        is_distributed_password_spray(&distributed_spray_after)) {
        increment_saturated(&detection_stats.distributed_password_spray_findings);
        logger_log("SSH_DETECTION",
            "rule=ssh.password_spray.distributed failures=%llu distinct_accounts=%u distinct_sources=%u max_per_account=%u max_per_source=%u window_seconds=%u classification=behavioral_indicator visibility=%s evidence=failed_authentication_records",
            distributed_spray_after.total_attempts, distributed_spray_after.distinct_accounts,
            distributed_spray_after.distinct_sources, distributed_spray_after.maximum_account_attempts,
            distributed_spray_after.maximum_source_attempts, detection_config.distributed_spray_window_seconds,
            detection_stats.partial_visibility ? "capacity_degraded" : "no_known_capacity_loss");
    }

    metric_cutoff_ns = cutoff_for_window(now_ns, detection_config.spray_window_seconds);
    spray_after = get_spray_metrics(normalized_address, normalized_username);
    if (crossed_password_spray_threshold(&spray_after, weight)) {
        increment_saturated(&detection_stats.password_spray_findings);
        logger_log("SSH_DETECTION",
            "rule=ssh.password_spray.source address=%s failures=%llu distinct_accounts=%u max_per_account=%llu window_seconds=%u attempt_threshold=%u account_threshold=%u per_account_max=%u classification=behavioral_indicator visibility=%s evidence=failed_authentication_records",
            normalized_address, spray_after.total_attempts,
            spray_after.distinct_accounts, spray_after.maximum_account_attempts,
            detection_config.spray_window_seconds, SSH_DETECTION_SPRAY_ATTEMPT_THRESHOLD,
            SSH_DETECTION_SPRAY_ACCOUNT_THRESHOLD,
            SSH_DETECTION_SPRAY_PER_ACCOUNT_MAX,
            detection_stats.partial_visibility ? "capacity_degraded" : "no_known_capacity_loss");
    }

    metric_cutoff_ns = cutoff_for_window(now_ns,
        detection_config.distributed_brute_force_window_seconds);
    distributed_after = get_distributed_metrics(normalized_username);
    if (!is_distributed_brute_force(&distributed_before) &&
        is_distributed_brute_force(&distributed_after)) {
        increment_saturated(
            &detection_stats.distributed_brute_force_findings);
        safe_username_label(normalized_username, safe_account,
                            sizeof(safe_account));
        logger_log("SSH_DETECTION",
            "rule=ssh.bruteforce.distributed account=%s failures=%llu distinct_sources=%u max_per_source=%u window_seconds=%u attempt_threshold=%u source_threshold=%u per_source_max=%u classification=behavioral_indicator visibility=%s evidence=failed_authentication_records",
            safe_account, distributed_after.total_attempts,
            distributed_after.distinct_sources,
            distributed_after.maximum_source_attempts,
            detection_config.distributed_brute_force_window_seconds,
            SSH_DETECTION_DISTRIBUTED_ATTEMPT_THRESHOLD,
            SSH_DETECTION_DISTRIBUTED_SOURCE_THRESHOLD,
            SSH_DETECTION_DISTRIBUTED_PER_SOURCE_MAX,
            detection_stats.partial_visibility ? "capacity_degraded" : "no_known_capacity_loss");
    }
}

int
ssh_detection_configure(const struct ssh_detection_config *config)
{
    if (!config || config->window_seconds < 1U || config->window_seconds > 86400U ||
        config->brute_force_window_seconds < 1U || config->brute_force_window_seconds > 86400U ||
        config->spray_window_seconds < 1U || config->spray_window_seconds > 86400U ||
        config->distributed_brute_force_window_seconds < 1U || config->distributed_brute_force_window_seconds > 86400U ||
        config->distributed_spray_window_seconds < 1U || config->distributed_spray_window_seconds > 86400U ||
        config->invalid_account_window_seconds < 1U || config->invalid_account_window_seconds > 86400U ||
        config->success_after_failures_window_seconds < 1U || config->success_after_failures_window_seconds > 86400U ||
        config->brute_force_threshold < 1U || config->brute_force_threshold > 1000U ||
        config->spray_attempt_threshold < 1U || config->spray_attempt_threshold > 1000U ||
        config->spray_account_threshold < 2U || config->spray_account_threshold > 1000U ||
        config->spray_per_account_max < 1U || config->spray_per_account_max > 1000U ||
        config->distributed_brute_force_attempt_threshold < 1U || config->distributed_brute_force_attempt_threshold > 1000U ||
        config->distributed_brute_force_source_threshold < 2U || config->distributed_brute_force_source_threshold > 1000U ||
        config->distributed_brute_force_per_source_max < 1U || config->distributed_brute_force_per_source_max > 1000U ||
        config->distributed_spray_attempt_threshold < 1U || config->distributed_spray_attempt_threshold > 1000U ||
        config->distributed_spray_account_threshold < 2U || config->distributed_spray_account_threshold > 1000U ||
        config->distributed_spray_source_threshold < 2U || config->distributed_spray_source_threshold > 1000U ||
        config->distributed_spray_per_account_max < 1U || config->distributed_spray_per_account_max > 1000U ||
        config->distributed_spray_per_source_max < 1U || config->distributed_spray_per_source_max > 1000U ||
        config->invalid_account_attempt_threshold < 1U || config->invalid_account_attempt_threshold > 1000U ||
        config->invalid_account_threshold < 2U || config->invalid_account_threshold > 1000U ||
        config->invalid_account_per_account_max < 1U || config->invalid_account_per_account_max > 1000U ||
        config->success_after_failures_threshold < 1U || config->success_after_failures_threshold > 1000U)
        return -1;
    detection_config = *config;
    return 0;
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
