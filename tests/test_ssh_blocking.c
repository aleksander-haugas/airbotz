#include "ssh_blocking.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>

static char pf_temp[8][STORAGE_IP_LEN];
static char pf_perm[8][STORAGE_IP_LEN];
static size_t pf_temp_count, pf_perm_count;

static int
add_ip(char list[][STORAGE_IP_LEN], size_t *count, const char *ip)
{
    size_t i;
    for (i = 0; i < *count; i++)
        if (strcmp(list[i], ip) == 0)
            return 0;
    if (*count >= 8)
        return -1;
    (void)snprintf(list[(*count)++], STORAGE_IP_LEN, "%s", ip);
    return 0;
}

static int
delete_ip(char list[][STORAGE_IP_LEN], size_t *count, const char *ip)
{
    size_t i;
    for (i = 0; i < *count; i++)
        if (strcmp(list[i], ip) == 0)
            break;
    if (i == *count)
        return 0;
    memmove(&list[i], &list[i + 1],
            (*count - i - 1) * sizeof(list[0]));
    (*count)--;
    return 0;
}

static int t_add(const char *ip) { return add_ip(pf_temp, &pf_temp_count, ip); }
static int t_del(const char *ip) { return delete_ip(pf_temp, &pf_temp_count, ip); }
static int p_add(const char *ip) { return add_ip(pf_perm, &pf_perm_count, ip); }
static int p_del(const char *ip) { return delete_ip(pf_perm, &pf_perm_count, ip); }

static int
contains(char list[][STORAGE_IP_LEN], size_t count, const char *ip)
{
    size_t i;
    for (i = 0; i < count; i++)
        if (strcmp(list[i], ip) == 0)
            return 1;
    return 0;
}

int
main(void)
{
    char directory[] = "/tmp/airbotz-blocking.XXXXXX";
    struct address_manager manager;
    struct address_manager_ops ops = {t_add, t_del, p_add, p_del};
    struct ssh_event event;
    uint64_t now_ns = UINT64_C(1000000000);
    time_t now = time(NULL);
    unsigned i;

    assert(mkdtemp(directory) != NULL);
    assert(rmdir(directory) == 0);
    assert(storage_init(directory) == 0);
    assert(address_manager_init(&manager, &ops, 1) == 0);
    assert(address_manager_restore(&manager) == 0);

    memset(&event, 0, sizeof(event));
    event.type = SSH_EVENT_FAILED_PASSWORD;
    event.has_address = 1;
    snprintf(event.address, sizeof(event.address), "192.0.2.44");

    {
        const char trusted[][46] = {"192.0.2.44"};
        assert(ssh_blocking_set_exemptions(trusted, 1) == 0);
        for (i = 0; i < 10; i++) {
            assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
                   SSH_BLOCKING_NONE);
            now_ns += UINT64_C(1000000000);
        }
        assert(manager.temporary_count == 0 && manager.permanent_count == 0);
        assert(ssh_blocking_set_exemptions(NULL, 0) == 0);
        now_ns += UINT64_C(1000000000);
    }

    /* Threshold minus one failures do not block; the next creates a temporary ban. */
    for (i = 0; i < SSH_BLOCKING_THRESHOLD - 1; i++) {
        assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
               SSH_BLOCKING_NONE);
        now_ns += UINT64_C(1000000000);
    }
    assert(manager.temporary_count == 0 && manager.permanent_count == 0);
    assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
           SSH_BLOCKING_TEMPORARY);
    assert(manager.temporary_count == 1 && manager.permanent_count == 0);
    assert(manager.temporary[0].expires_at == now + SSH_BLOCKING_TEMP_SECONDS);
    assert(contains(pf_temp, pf_temp_count, event.address));

    /* A second threshold crossing within the retention period promotes it. */
    for (i = 0; i < SSH_BLOCKING_THRESHOLD - 1; i++) {
        now_ns += UINT64_C(1000000000);
        assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
               SSH_BLOCKING_NONE);
    }
    now_ns += UINT64_C(1000000000);
    assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
           SSH_BLOCKING_TEMPORARY);
    assert(manager.permanent_count == 0 && manager.temporary_count == 1);
    assert(manager.temporary[0].expires_at == now + 3600);
    for (i = 0; i < SSH_BLOCKING_THRESHOLD - 1; i++) {
        now_ns += UINT64_C(1000000000);
        assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
               SSH_BLOCKING_NONE);
    }
    now_ns += UINT64_C(1000000000);
    assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
           SSH_BLOCKING_TEMPORARY);
    assert(manager.temporary[0].expires_at == now + 86400);
    for (i = 0; i < SSH_BLOCKING_THRESHOLD - 1; i++) {
        now_ns += UINT64_C(1000000000);
        assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
               SSH_BLOCKING_NONE);
    }
    now_ns += UINT64_C(1000000000);
    assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
           SSH_BLOCKING_PERMANENT);
    assert(manager.permanent_count == 1 && manager.temporary_count == 0);
    assert(contains(pf_perm, pf_perm_count, event.address));
    assert(!contains(pf_temp, pf_temp_count, event.address));

    /* A repetition summary contributes only its additional copies. */
    memset(&event, 0, sizeof(event));
    event.type = SSH_EVENT_FAILED_PASSWORD;
    event.has_address = 1;
    snprintf(event.address, sizeof(event.address), "198.51.100.77");
    now_ns += UINT64_C(1000000000);
    assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
           SSH_BLOCKING_NONE);
    event.is_repetition_summary = 1;
    event.repetition_count = SSH_BLOCKING_THRESHOLD - 2;
    now_ns += UINT64_C(1000000000);
    assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
           SSH_BLOCKING_NONE);
    event.is_repetition_summary = 0;
    event.repetition_count = 0;
    now_ns += UINT64_C(1000000000);
    assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
           SSH_BLOCKING_TEMPORARY);

    /* Other explicit failed authentication methods are also blockable. */
    memset(&event, 0, sizeof(event));
    event.type = SSH_EVENT_FAILED_PUBLICKEY;
    event.has_address = 1;
    snprintf(event.address, sizeof(event.address), "203.0.113.91");
    for (i = 0; i < SSH_BLOCKING_THRESHOLD - 1; i++) {
        now_ns += UINT64_C(1000000000);
        assert(ssh_blocking_process_at(&manager, &event, now_ns, now) == SSH_BLOCKING_NONE);
    }
    now_ns += UINT64_C(1000000000);
    assert(ssh_blocking_process_at(&manager, &event, now_ns, now) == SSH_BLOCKING_TEMPORARY);

    /* Escalation history survives a daemon restart. */
    memset(&event, 0, sizeof(event));
    event.type = SSH_EVENT_FAILED_PASSWORD;
    event.has_address = 1;
    snprintf(event.address, sizeof(event.address), "203.0.113.92");
    for (i = 0; i < SSH_BLOCKING_THRESHOLD; i++) {
        now_ns += UINT64_C(1000000000);
        enum ssh_blocking_action expected =
            i + 1 == SSH_BLOCKING_THRESHOLD ?
            SSH_BLOCKING_TEMPORARY : SSH_BLOCKING_NONE;
        assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
               expected);
    }
    ssh_blocking_reset();
    assert(ssh_blocking_configure(SSH_BLOCKING_THRESHOLD,
        SSH_BLOCKING_WINDOW_SECONDS, SSH_BLOCKING_TEMP_SECONDS,
        3600, 86400, 604800, 4) == 0);
    assert(ssh_blocking_restore(now) == 0);
    for (i = 0; i < SSH_BLOCKING_THRESHOLD; i++) {
        now_ns += UINT64_C(1000000000);
        enum ssh_blocking_action expected =
            i + 1 == SSH_BLOCKING_THRESHOLD ?
            SSH_BLOCKING_TEMPORARY : SSH_BLOCKING_NONE;
        assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
               expected);
    }
    assert(manager.temporary_count == 3);
    {
        size_t j;
        for (j = 0; j < manager.temporary_count; j++)
            if (strcmp(manager.temporary[j].ip, event.address) == 0)
                assert(manager.temporary[j].expires_at == now + 3600);
    }

    /* Permanent entries are never downgraded by subsequent failures. */
    snprintf(event.address, sizeof(event.address), "192.0.2.44");
    for (i = 0; i < 10; i++) {
        now_ns += UINT64_C(1000000000);
        assert(ssh_blocking_process_at(&manager, &event, now_ns, now) ==
               SSH_BLOCKING_NONE);
    }

    ssh_blocking_reset();
    assert(storage_shutdown() == 0);
    {
        char path[512];
        snprintf(path, sizeof(path), "%s/permanent.list", directory);
        assert(unlink(path) == 0);
        snprintf(path, sizeof(path), "%s/temporary.list", directory);
        assert(unlink(path) == 0);
        snprintf(path, sizeof(path), "%s/ssh_blocking.list", directory);
        assert(unlink(path) == 0);
    }
    assert(rmdir(directory) == 0);
    puts("PASS: configurable SSH authentication blocking, temporary ban and repeat escalation");
    return 0;
}
