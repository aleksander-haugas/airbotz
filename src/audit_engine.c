#if defined(__FreeBSD__)
/* login_cap.h exposes BSD typedefs through sys/types.h. */
#define __BSD_VISIBLE 1
#endif
#define _XOPEN_SOURCE 700

#include "audit_engine.h"
#include "vulnerability_inventory.h"
#include "integrity_baseline.h"
#include "integrity_compare.h"
#include "integrity_signature.h"
#include "pf_rules.h"

#include <sys/types.h>
#include <dirent.h>
#include <limits.h>
#include <stdint.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/un.h>
#if defined(__FreeBSD__)
#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/linker.h>
#include <sys/mount.h>
#include <sys/acl.h>
#include <bsm/audit.h>
#include <kvm.h>
#include <fts.h>
#endif
#include <sys/wait.h>
#include <signal.h>
#include <fcntl.h>
#include <poll.h>
#include <glob.h>
#include <ctype.h>
#include "path_security.h"
#include <sys/utsname.h>
#include <pwd.h>
#include <grp.h>
#if defined(__FreeBSD__)
#include <login_cap.h>
#include <sys/resource.h>
#include <ttyent.h>
#endif
#include <time.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>

/*
 * FreeBSD hides these BSD interfaces when _XOPEN_SOURCE is selected.
 * Their documented ABI remains available from libc.
 */
#if defined(__FreeBSD__)
extern char *getusershell(void);
extern void setusershell(void);
extern void endusershell(void);
#endif

#define AUDIT_ACCOUNT_LIMIT 4096

static int bsm_count_auditd_processes(char *output, size_t *count);

static int
check_platform(struct audit_check_result *result)
{
    struct utsname info;

    if (!result)
        return -1;
    if (uname(&info) != 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "platform_identification_failed");
        snprintf(result->source, sizeof(result->source), "uname");
        return -1;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "operating_system_and_architecture_identified");
    snprintf(result->evidence, sizeof(result->evidence),
             "system=%s;release=%s;machine=%s",
             info.sysname, info.release, info.machine);
    snprintf(result->expected, sizeof(result->expected),
             "platform_metadata_available");
    snprintf(result->recommendation, sizeof(result->recommendation), "none");
    snprintf(result->source, sizeof(result->source), "uname");
    snprintf(result->platform, sizeof(result->platform),
             "%s %s %s", info.sysname, info.release, info.machine);
    return 0;
}


/*
 * Record the live kernel securelevel without imposing a universal target.
 * The appropriate value depends on the host's operational role.
 */
static int
check_kernel_securelevel(struct audit_check_result *result)
{
#if defined(__FreeBSD__)
    int securelevel = 0;
    size_t length = sizeof(securelevel);

    if (!result)
        return -1;
    if (sysctlbyname("kern.securelevel", &securelevel, &length,
                     NULL, 0) != 0 || length != sizeof(securelevel)) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "kernel_securelevel_query_failed");
        snprintf(result->source, sizeof(result->source),
                 "sysctlbyname:kern.securelevel");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "verify_kernel_securelevel_sysctl_availability");
        return -1;
    }

    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_securelevel_runtime_value_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "securelevel_value=%d;securelevel_nonnegative=%d;"
             "securelevel_positive=%d",
             securelevel, securelevel >= 0, securelevel > 0);
    snprintf(result->expected, sizeof(result->expected),
             "kernel_securelevel_reviewed_against_host_role_and_operational_requirements");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_securelevel_policy_and_boot_runtime_consistency");
    snprintf(result->source, sizeof(result->source),
             "sysctlbyname:kern.securelevel");
    return 0;
#else
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_securelevel_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source),
             "sysctlbyname:kern.securelevel");
    return 0;
#endif
}


#if defined(__FreeBSD__)
/* Query rc.conf through sysrc; never source shell configuration in-process. */
static int
read_securelevel_boot_config(int *enabled, int *configured)
{
    static char *const argv[] = {
        (char *)"sysrc", (char *)"kern_securelevel_enable",
        (char *)"kern_securelevel", NULL
    };
    static char *const envp[] = {
        (char *)"PATH=/sbin:/bin:/usr/sbin:/usr/bin",
        (char *)"LC_ALL=C", NULL
    };
    char output[1024];
    size_t used = 0;
    int pipefd[2] = {-1, -1}, status = 0, eof = 0, done = 0;
    pid_t child;
    struct timespec start, now;

    if (!enabled || !configured)
        return -1;
    *enabled = -1;
    *configured = 0;
    if (pipe(pipefd) != 0)
        return -1;
    if (fcntl(pipefd[0], F_SETFL,
              fcntl(pipefd[0], F_GETFL, 0) | O_NONBLOCK) < 0)
        goto fail;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
        goto fail;
    child = fork();
    if (child < 0)
        goto fail;
    if (child == 0) {
        (void)dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[0]);
        close(pipefd[1]);
        execve("/usr/sbin/sysrc", argv, envp);
        _exit(127);
    }
    close(pipefd[1]);
    pipefd[1] = -1;
    while (!eof || !done) {
        struct pollfd pfd;
        pid_t waited;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
            goto terminate;
        if ((now.tv_sec - start.tv_sec) * 1000LL +
            (now.tv_nsec - start.tv_nsec) / 1000000LL >= 3000)
            goto terminate;
        pfd.fd = pipefd[0];
        pfd.events = POLLIN | POLLHUP;
        pfd.revents = 0;
        if (poll(&pfd, 1, 100) < 0 && errno != EINTR)
            goto terminate;
        if (pfd.revents) {
            for (;;) {
                ssize_t n;
                if (used + 1 >= sizeof(output))
                    goto terminate;
                n = read(pipefd[0], output + used,
                         sizeof(output) - used - 1);
                if (n > 0) {
                    used += (size_t)n;
                    output[used] = '\0';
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
        else if (waited < 0 && errno != EINTR) {
            if (errno == ECHILD)
                done = 1;
            goto terminate;
        }
    }
    close(pipefd[0]);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return -1;
    {
        char *line = output;
        int seen_enable = 0, seen_level = 0;
        while (*line) {
            char *end = strchr(line, '\n');
            size_t length = end ? (size_t)(end - line) : strlen(line);
            char entry[128];

            if (length >= sizeof(entry))
                return -1;
            memcpy(entry, line, length);
            entry[length] = '\0';

            if (length >= 25 &&
                strncmp(entry, "kern_securelevel_enable: ", 25) == 0) {
                const char *v = entry + 25;
                if (strcmp(v, "YES") == 0 || strcmp(v, "yes") == 0)
                    *enabled = 1;
                else if (strcmp(v, "NO") == 0 || strcmp(v, "no") == 0)
                    *enabled = 0;
                else
                    return -1;
                seen_enable = 1;
            } else if (length >= 18 &&
                       strncmp(entry, "kern_securelevel: ", 18) == 0) {
                char *tail;
                long parsed;
                const char *v = entry + 18;
                if (*v == '\0')
                    return -1;
                errno = 0;
                parsed = strtol(v, &tail, 10);
                if (errno || *tail || parsed < -1 || parsed > 3)
                    return -1;
                *configured = (int)parsed;
                seen_level = 1;
            }
            if (!end)
                break;
            line = end + 1;
        }
        return (seen_enable && seen_level) ? 0 : 1;
    }
terminate:
    if (!done && child > 0) {
        (void)kill(child, SIGKILL);
        while (waitpid(child, &status, 0) < 0 && errno == EINTR)
            ;
    }
fail:
    if (pipefd[0] >= 0)
        close(pipefd[0]);
    if (pipefd[1] >= 0)
        close(pipefd[1]);
    return -1;
}
#endif

static int
check_kernel_securelevel_boot_consistency(struct audit_check_result *result)
{
#if defined(__FreeBSD__)
    int enabled, configured, runtime = 0;
    size_t length = sizeof(runtime);
    int config_rc, mismatch = 0;

    if (!result)
        return -1;
    config_rc = read_securelevel_boot_config(&enabled, &configured);
    if (sysctlbyname("kern.securelevel", &runtime, &length,
                     NULL, 0) != 0 || length != sizeof(runtime)) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "kernel_securelevel_runtime_query_failed");
        snprintf(result->source, sizeof(result->source),
                 "sysrc+/usr/sbin/sysctlbyname");
        return -1;
    }
    if (config_rc < 0) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "kernel_securelevel_boot_configuration_query_failed");
        snprintf(result->evidence, sizeof(result->evidence),
                 "runtime_securelevel=%d;boot_configuration_available=0",
                 runtime);
        snprintf(result->source, sizeof(result->source),
                 "/usr/sbin/sysrc+sysctlbyname");
        return -1;
    }
    if (config_rc == 1) {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "kernel_securelevel_boot_configuration_incomplete");
    } else {
        mismatch = enabled && runtime < configured;
        result->status = mismatch ? AUDIT_STATUS_WARN : AUDIT_STATUS_INFO;
        result->severity = mismatch ? AUDIT_SEVERITY_MEDIUM : AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 mismatch ? "kernel_securelevel_boot_runtime_mismatch" :
                 "kernel_securelevel_boot_runtime_consistency_reviewed");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "boot_enable=%d;boot_securelevel=%d;runtime_securelevel=%d;"
             "boot_configuration_complete=%d;runtime_below_configured=%d",
             enabled, configured, runtime, config_rc == 0, mismatch);
    snprintf(result->expected, sizeof(result->expected),
             "configured_boot_securelevel_enable_and_level_consistent_with_runtime_or_explained");
    snprintf(result->recommendation, sizeof(result->recommendation),
             mismatch ? "review_rc_conf_securelevel_and_boot_application_without_automatic_changes" :
             "review_securelevel_policy_for_host_role_and_pf_operational_requirements");
    snprintf(result->source, sizeof(result->source),
             "/usr/sbin/sysrc+sysctlbyname:kern.securelevel");
    return 0;
#else
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_securelevel_boot_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
#endif
}

#if defined(__FreeBSD__)
static int
check_kernel_security_sysctls(struct audit_check_result *result)
{
    static const char *const names[] = {
        "security.bsd.see_other_uids",
        "security.bsd.see_other_gids",
        "security.bsd.see_jail_proc",
        "security.bsd.unprivileged_proc_debug",
        "security.bsd.unprivileged_read_msgbuf",
        "security.bsd.allow_ptrace"
    };
    static const char *const labels[] = {
        "see_other_uids", "see_other_gids", "see_jail_proc",
        "unprivileged_proc_debug", "unprivileged_read_msgbuf",
        "allow_ptrace"
    };
    /* Six fixed labels fit comfortably; avoid a 64 KiB stack allocation. */
    char evidence[1024];
    size_t i, used = 0, available = 0, unavailable = 0;

    if (!result)
        return -1;
    evidence[0] = '\0';
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int value = 0;
        size_t length = sizeof(value);
        int n;

        errno = 0;
        if (sysctlbyname(names[i], &value, &length, NULL, 0) == 0) {
            if (length != sizeof(value)) {
                result->status = AUDIT_STATUS_ERROR;
                result->severity = AUDIT_SEVERITY_MEDIUM;
                snprintf(result->summary, sizeof(result->summary),
                         "kernel_security_sysctl_unexpected_value_size");
                snprintf(result->source, sizeof(result->source),
                         "sysctlbyname:security.bsd");
                return -1;
            }
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=%d", used ? ";" : "", labels[i], value);
            available++;
        } else if (errno == ENOENT || errno == ENOTSUP) {
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=na", used ? ";" : "", labels[i]);
            unavailable++;
        } else {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_security_sysctl_query_failed");
            snprintf(result->evidence, sizeof(result->evidence),
                     "sysctl=%s;errno=%d", labels[i], errno);
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:security.bsd");
            return -1;
        }
        if (n < 0 || (size_t)n >= sizeof(evidence) - used) {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_security_sysctl_evidence_overflow");
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:security.bsd");
            return -1;
        }
        used += (size_t)n;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_process_security_controls_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "available=%u;unavailable=%u;%s",
             (unsigned int)available, (unsigned int)unavailable, evidence);
    snprintf(result->expected, sizeof(result->expected),
             "review_effective_process_visibility_and_debug_controls_in_host_context");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_values_against_host_role_and_debugging_requirements");
    snprintf(result->source, sizeof(result->source),
             "sysctlbyname:security.bsd");
    return 0;
}
#else
static int
check_kernel_security_sysctls(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_security_sysctl_inventory_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
static int
check_kernel_elf_memory_controls(struct audit_check_result *result)
{
    static const char *const names[] = {
        "kern.elf32.aslr.enable",
        "kern.elf32.aslr.pie_enable",
        "kern.elf32.aslr.stack",
        "kern.elf32.nxstack",
        "kern.elf32.allow_wx",
        "kern.elf64.aslr.enable",
        "kern.elf64.aslr.pie_enable",
        "kern.elf64.aslr.stack",
        "kern.elf64.nxstack",
        "kern.elf64.allow_wx"
    };
    static const char *const labels[] = {
        "elf32_aslr", "elf32_pie", "elf32_stack", "elf32_nx", "elf32_wx",
        "elf64_aslr", "elf64_pie", "elf64_stack", "elf64_nx", "elf64_wx"
    };
    /* Ten fixed labels fit comfortably; avoid a 64 KiB stack allocation. */
    char evidence[1024];
    size_t i, used = 0, available = 0, unavailable = 0;

    if (!result)
        return -1;
    evidence[0] = '\0';
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int value = 0;
        size_t length = sizeof(value);
        int n;

        errno = 0;
        if (sysctlbyname(names[i], &value, &length, NULL, 0) == 0) {
            if (length != sizeof(value)) {
                result->status = AUDIT_STATUS_ERROR;
                result->severity = AUDIT_SEVERITY_MEDIUM;
                snprintf(result->summary, sizeof(result->summary),
                         "kernel_elf_sysctl_unexpected_value_size");
                snprintf(result->source, sizeof(result->source),
                         "sysctlbyname:kern.elf");
                return -1;
            }
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=%d", used ? ";" : "", labels[i], value);
            available++;
        } else if (errno == ENOENT || errno == ENOTSUP) {
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=na", used ? ";" : "", labels[i]);
            unavailable++;
        } else {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_elf_sysctl_query_failed");
            snprintf(result->evidence, sizeof(result->evidence),
                     "sysctl=%s;errno=%d", labels[i], errno);
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:kern.elf");
            return -1;
        }
        if (n < 0 || (size_t)n >= sizeof(evidence) - used) {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_elf_sysctl_evidence_overflow");
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:kern.elf");
            return -1;
        }
        used += (size_t)n;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_elf_memory_protection_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "available=%u;unavailable=%u;%s",
             (unsigned int)available, (unsigned int)unavailable, evidence);
    snprintf(result->expected, sizeof(result->expected),
             "review_aslr_nxstack_and_writable_executable_mapping_controls_by_abi");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_aslr_nxstack_and_wx_policy_for_supported_abis");
    snprintf(result->source, sizeof(result->source),
             "sysctlbyname:kern.elf");
    return 0;
}
#else
static int
check_kernel_elf_memory_controls(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_elf_memory_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
static int
check_kernel_runtime_mitigations(struct audit_check_result *result)
{
    static const char *const names[] = {
        "security.bsd.conservative_signals",
        "vm.pmap.pti",
        "machdep.mitigations.flush_rsb_ctxsw",
        "hw.mds_disable",
        "hw.spec_store_bypass_disable",
        "hw.ibrs_disable",
        "machdep.mitigations.rngds.enable",
        "kern.elf32.aslr.honor_sbrk",
        "kern.elf64.aslr.honor_sbrk"
    };
    static const char *const labels[] = {
        "conservative_signals", "pmap_pti", "flush_rsb_ctxsw",
        "mds_disable", "spec_store_bypass_disable", "ibrs_disable",
        "rngds_enable", "elf32_honor_sbrk", "elf64_honor_sbrk"
    };
    /* Nine fixed labels fit comfortably; avoid a 64 KiB stack allocation. */
    char evidence[1024];
    size_t i, used = 0, available = 0, unavailable = 0;

    if (!result)
        return -1;
    evidence[0] = '\0';
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int value = 0;
        size_t length = sizeof(value);
        int n;

        errno = 0;
        if (sysctlbyname(names[i], &value, &length, NULL, 0) == 0) {
            if (length != sizeof(value)) {
                result->status = AUDIT_STATUS_ERROR;
                result->severity = AUDIT_SEVERITY_MEDIUM;
                snprintf(result->summary, sizeof(result->summary),
                         "kernel_mitigation_sysctl_unexpected_value_size");
                snprintf(result->source, sizeof(result->source),
                         "sysctlbyname:kernel_mitigations");
                return -1;
            }
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=%d", used ? ";" : "", labels[i], value);
            available++;
        } else if (errno == ENOENT || errno == ENOTSUP) {
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=na", used ? ";" : "", labels[i]);
            unavailable++;
        } else {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_mitigation_sysctl_query_failed");
            snprintf(result->evidence, sizeof(result->evidence),
                     "sysctl=%s;errno=%d", labels[i], errno);
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:kernel_mitigations");
            return -1;
        }
        if (n < 0 || (size_t)n >= sizeof(evidence) - used) {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_mitigation_evidence_overflow");
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:kernel_mitigations");
            return -1;
        }
        used += (size_t)n;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_runtime_mitigation_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "available=%u;unavailable=%u;%s",
             (unsigned int)available, (unsigned int)unavailable, evidence);
    snprintf(result->expected, sizeof(result->expected),
             "review_runtime_mitigation_state_against_cpu_capabilities_and_host_role");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_effective_mitigation_controls_and_cpu_support_without_blind_tuning");
    snprintf(result->source, sizeof(result->source),
             "sysctlbyname:kernel_mitigations");
    return 0;
}
#else
static int
check_kernel_runtime_mitigations(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_runtime_mitigation_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
static int
check_kernel_entropy_state(struct audit_check_result *result)
{
    static const char *const names[] = {
        "kern.random.block_seeded_status",
        "kern.random.initial_seeding.read_random_bypassed_before_seeding",
        "kern.random.initial_seeding.arc4random_bypassed_before_seeding",
        "kern.random.nist_healthtest_enabled"
    };
    static const char *const labels[] = {
        "block_seeded_status", "read_random_bypassed_before_seeding",
        "arc4random_bypassed_before_seeding", "nist_healthtest_enabled"
    };
    /* Four fixed labels fit comfortably; avoid a 64 KiB stack allocation. */
    char evidence[1024];
    size_t i, used = 0, available = 0, unavailable = 0;

    if (!result)
        return -1;
    evidence[0] = '\0';
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int value = 0;
        size_t length = sizeof(value);
        int n;

        errno = 0;
        if (sysctlbyname(names[i], &value, &length, NULL, 0) == 0) {
            if (length != sizeof(value)) {
                result->status = AUDIT_STATUS_ERROR;
                result->severity = AUDIT_SEVERITY_MEDIUM;
                snprintf(result->summary, sizeof(result->summary),
                         "kernel_entropy_sysctl_unexpected_value_size");
                snprintf(result->source, sizeof(result->source),
                         "sysctlbyname:kern.random");
                return -1;
            }
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=%d", used ? ";" : "", labels[i], value);
            available++;
        } else if (errno == ENOENT || errno == ENOTSUP) {
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=na", used ? ";" : "", labels[i]);
            unavailable++;
        } else {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_entropy_sysctl_query_failed");
            snprintf(result->evidence, sizeof(result->evidence),
                     "sysctl=%s;errno=%d", labels[i], errno);
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:kern.random");
            return -1;
        }
        if (n < 0 || (size_t)n >= sizeof(evidence) - used) {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_entropy_evidence_overflow");
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:kern.random");
            return -1;
        }
        used += (size_t)n;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_entropy_initialization_and_healthtest_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "available=%u;unavailable=%u;%s",
             (unsigned int)available, (unsigned int)unavailable, evidence);
    snprintf(result->expected, sizeof(result->expected),
             "review_random_device_initialization_and_entropy_healthtest_state_without_changing_kernel_settings");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_entropy_initialization_diagnostics_and_healthtest_policy");
    snprintf(result->source, sizeof(result->source),
             "sysctlbyname:kern.random");
    return 0;
}
#else
static int
check_kernel_entropy_state(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_entropy_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
static int
check_kernel_core_dump_policy(struct audit_check_result *result)
{
    static const char *const names[] = {
        "kern.coredump",
        "kern.sugid_coredump",
        "kern.compress_user_cores",
        "kern.compress_user_cores_level"
    };
    static const char *const labels[] = {
        "coredump_enabled", "sugid_coredump_enabled",
        "user_core_compression", "user_core_compression_level"
    };
    /* Four fixed labels fit comfortably; avoid a 64 KiB stack allocation. */
    char evidence[1024];
    size_t i, used = 0, available = 0, unavailable = 0;

    if (!result)
        return -1;
    evidence[0] = '\0';
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int value = 0;
        size_t length = sizeof(value);
        int n;

        errno = 0;
        if (sysctlbyname(names[i], &value, &length, NULL, 0) == 0) {
            if (length != sizeof(value)) {
                result->status = AUDIT_STATUS_ERROR;
                result->severity = AUDIT_SEVERITY_MEDIUM;
                snprintf(result->summary, sizeof(result->summary),
                         "kernel_core_dump_sysctl_unexpected_value_size");
                snprintf(result->source, sizeof(result->source),
                         "sysctlbyname:kern.core_dump");
                return -1;
            }
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=%d", used ? ";" : "", labels[i], value);
            available++;
        } else if (errno == ENOENT || errno == ENOTSUP) {
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=na", used ? ";" : "", labels[i]);
            unavailable++;
        } else {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_core_dump_sysctl_query_failed");
            snprintf(result->evidence, sizeof(result->evidence),
                     "sysctl=%s;errno=%d", labels[i], errno);
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:kern.core_dump");
            return -1;
        }
        if (n < 0 || (size_t)n >= sizeof(evidence) - used) {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_core_dump_evidence_overflow");
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:kern.core_dump");
            return -1;
        }
        used += (size_t)n;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_core_dump_privacy_policy_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "available=%u;unavailable=%u;%s",
             (unsigned int)available, (unsigned int)unavailable, evidence);
    snprintf(result->expected, sizeof(result->expected),
             "review_core_dump_generation_and_compression_against_debugging_and_sensitive_memory_requirements");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_core_dump_exposure_retention_and_compression_policy");
    snprintf(result->source, sizeof(result->source),
             "sysctlbyname:kern.core_dump");
    return 0;
}
#else
static int
check_kernel_core_dump_policy(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_core_dump_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif

#if defined(__FreeBSD__)
static int
check_kernel_resource_limits(struct audit_check_result *result)
{
    static const char *const names[] = {
        "kern.maxproc", "kern.maxprocperuid",
        "kern.maxfiles", "kern.maxfilesperproc"
    };
    static const char *const labels[] = {
        "max_processes", "max_processes_per_uid",
        "max_open_files", "max_open_files_per_process"
    };
    /* Four fixed labels fit comfortably; avoid a 64 KiB stack allocation. */
    char evidence[1024];
    size_t i, used = 0, available = 0, unavailable = 0;

    if (!result)
        return -1;
    evidence[0] = '\0';
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int value = 0;
        size_t length = sizeof(value);
        int n;

        errno = 0;
        if (sysctlbyname(names[i], &value, &length, NULL, 0) == 0) {
            if (length != sizeof(value) || value < 0) {
                result->status = AUDIT_STATUS_ERROR;
                result->severity = AUDIT_SEVERITY_MEDIUM;
                snprintf(result->summary, sizeof(result->summary),
                         "kernel_resource_limit_sysctl_invalid_value");
                snprintf(result->source, sizeof(result->source),
                         "sysctlbyname:kern.resource_limits");
                return -1;
            }
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=%d", used ? ";" : "", labels[i], value);
            available++;
        } else if (errno == ENOENT || errno == ENOTSUP) {
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=na", used ? ";" : "", labels[i]);
            unavailable++;
        } else {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_resource_limit_sysctl_query_failed");
            snprintf(result->evidence, sizeof(result->evidence),
                     "sysctl=%s;errno=%d", labels[i], errno);
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:kern.resource_limits");
            return -1;
        }
        if (n < 0 || (size_t)n >= sizeof(evidence) - used) {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_resource_limit_evidence_overflow");
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:kern.resource_limits");
            return -1;
        }
        used += (size_t)n;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_process_and_file_limit_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "available=%u;unavailable=%u;%s",
             (unsigned int)available, (unsigned int)unavailable, evidence);
    snprintf(result->expected, sizeof(result->expected),
             "review_kernel_process_and_file_descriptor_limits_against_host_capacity_and_service_requirements");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_process_and_file_limits_for_capacity_and_exhaustion_risk_without_blind_tuning");
    snprintf(result->source, sizeof(result->source),
             "sysctlbyname:kern.resource_limits");
    return 0;
}
#else
static int
check_kernel_resource_limits(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_resource_limit_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif

#if defined(__FreeBSD__)
static int
check_kernel_network_controls(struct audit_check_result *result)
{
    static const char *const names[] = {
        "net.inet.ip.forwarding",
        "net.inet6.ip6.forwarding",
        "net.inet.ip.redirect",
        "net.inet6.ip6.redirect"
    };
    static const char *const labels[] = {
        "ipv4_forwarding", "ipv6_forwarding",
        "ipv4_send_redirects", "ipv6_send_redirects"
    };
    /* Four fixed labels fit comfortably; avoid a 64 KiB stack allocation. */
    char evidence[1024];
    size_t i, used = 0, available = 0, unavailable = 0;

    if (!result)
        return -1;
    evidence[0] = '\0';
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int value = 0;
        size_t length = sizeof(value);
        int n;

        errno = 0;
        if (sysctlbyname(names[i], &value, &length, NULL, 0) == 0) {
            if (length != sizeof(value) || (value != 0 && value != 1)) {
                result->status = AUDIT_STATUS_ERROR;
                result->severity = AUDIT_SEVERITY_MEDIUM;
                snprintf(result->summary, sizeof(result->summary),
                         "kernel_network_control_invalid_value");
                snprintf(result->source, sizeof(result->source),
                         "sysctlbyname:net.inet");
                return -1;
            }
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=%d", used ? ";" : "", labels[i], value);
            available++;
        } else if (errno == ENOENT || errno == ENOTSUP) {
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=na", used ? ";" : "", labels[i]);
            unavailable++;
        } else {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_network_control_sysctl_query_failed");
            snprintf(result->evidence, sizeof(result->evidence),
                     "control=%s;errno=%d", labels[i], errno);
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:net.inet");
            return -1;
        }
        if (n < 0 || (size_t)n >= sizeof(evidence) - used) {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_network_control_evidence_overflow");
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:net.inet");
            return -1;
        }
        used += (size_t)n;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_ip_forwarding_and_redirect_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "available=%u;unavailable=%u;%s",
             (unsigned int)available, (unsigned int)unavailable, evidence);
    snprintf(result->expected, sizeof(result->expected),
             "interpret_ip_forwarding_and_redirect_settings_against_router_role_and_network_design");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_forwarding_and_redirect_behavior_for_ipv4_and_ipv6_without_changing_live_network_policy");
    snprintf(result->source, sizeof(result->source),
             "sysctlbyname:net.inet");
    return 0;
}
#else
static int
check_kernel_network_controls(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_network_control_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif

#if defined(__FreeBSD__)
static int
check_kernel_tcp_udp_controls(struct audit_check_result *result)
{
    static const char *const names[] = {
        "net.inet.tcp.syncookies",
        "net.inet.tcp.syncookies_only",
        "net.inet.tcp.blackhole",
        "net.inet.udp.blackhole"
    };
    static const char *const labels[] = {
        "tcp_syncookies", "tcp_syncookies_only",
        "tcp_blackhole", "udp_blackhole"
    };
    /* Four fixed labels fit comfortably; avoid a 64 KiB stack allocation. */
    char evidence[1024];
    size_t i, used = 0, available = 0, unavailable = 0;

    if (!result)
        return -1;
    evidence[0] = '\0';
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int value = 0;
        size_t length = sizeof(value);
        int n;

        errno = 0;
        if (sysctlbyname(names[i], &value, &length, NULL, 0) == 0) {
            if (length != sizeof(value) || value < 0) {
                result->status = AUDIT_STATUS_ERROR;
                result->severity = AUDIT_SEVERITY_MEDIUM;
                snprintf(result->summary, sizeof(result->summary),
                         "kernel_tcp_udp_control_invalid_value");
                snprintf(result->source, sizeof(result->source),
                         "sysctlbyname:net.inet.tcp_udp");
                return -1;
            }
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=%d", used ? ";" : "", labels[i], value);
            available++;
        } else if (errno == ENOENT || errno == ENOTSUP) {
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=na", used ? ";" : "", labels[i]);
            unavailable++;
        } else {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_tcp_udp_control_sysctl_query_failed");
            snprintf(result->evidence, sizeof(result->evidence),
                     "control=%s;errno=%d", labels[i], errno);
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:net.inet.tcp_udp");
            return -1;
        }
        if (n < 0 || (size_t)n >= sizeof(evidence) - used) {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_tcp_udp_control_evidence_overflow");
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:net.inet.tcp_udp");
            return -1;
        }
        used += (size_t)n;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_tcp_udp_syn_and_blackhole_policy_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "available=%u;unavailable=%u;%s",
             (unsigned int)available, (unsigned int)unavailable, evidence);
    snprintf(result->expected, sizeof(result->expected),
             "review_syn_cookie_and_blackhole_settings_against_exposure_and_network_compatibility");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_tcp_syn_protection_and_refused_packet_behavior_without_blind_tuning");
    snprintf(result->source, sizeof(result->source),
             "sysctlbyname:net.inet.tcp_udp");
    return 0;
}
#else
static int
check_kernel_tcp_udp_controls(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_tcp_udp_control_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
static int
check_remote_tty_root_login_policy(struct audit_check_result *result)
{
    size_t remote = 0, enabled = 0, root_login = 0, errors = 0;
    struct ttyent *entry;

    if (!result)
        return -1;
    errno = 0;
    if (!setttyent()) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "tty_policy_database_open_failed");
        snprintf(result->evidence, sizeof(result->evidence),
                 "errno=%d", errno);
        snprintf(result->source, sizeof(result->source),
                 "getttyent:/etc/ttys");
        return -1;
    }
    for (;;) {
        entry = getttyent();
        if (!entry)
            break;
        if ((entry->ty_status & (TTY_NETWORK | TTY_DIALUP)) == 0)
            continue;
        remote++;
        if ((entry->ty_status & TTY_ON) != 0) {
            enabled++;
            if ((entry->ty_status & TTY_SECURE) != 0)
                root_login++;
        }
    }
    if (errno != 0)
        errors++;
    if (!endttyent())
        errors++;

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "tty_policy_inventory_incomplete");
    } else if (root_login != 0) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "root_login_allowed_on_enabled_remote_terminal");
    } else if (remote == 0) {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "no_network_or_dialup_terminals_configured");
    } else {
        result->status = AUDIT_STATUS_PASS;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "remote_terminal_root_login_not_enabled");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "remote_terminals=%lu;enabled_remote_terminals=%lu;root_login_enabled_remote_terminals=%lu;metadata_errors=%lu",
             (unsigned long)remote, (unsigned long)enabled,
             (unsigned long)root_login, (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "uid_zero_login_is_not_enabled_on_network_or_dialup_terminals");
    snprintf(result->recommendation, sizeof(result->recommendation),
             root_login ? "remove_secure_flag_from_enabled_network_or_dialup_terminals_and_use_controlled_administration" :
             (errors ? "review_ttys_policy_database_access_and_parse_errors" : "none"));
    snprintf(result->source, sizeof(result->source),
             "getttyent:/etc/ttys");
    return errors ? -1 : 0;
}
#else
static int
check_remote_tty_root_login_policy(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "remote_terminal_policy_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
/*
 * Inventory console login state from ttys without exposing terminal names.
 * TTY_SECURE means root login is permitted on that terminal.
 */
static int
check_console_root_login_policy(struct audit_check_result *result)
{
    size_t consoles = 0, enabled = 0, root_login = 0, errors = 0;
    struct ttyent *entry;

    if (!result)
        return -1;
    errno = 0;
    if (!setttyent()) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "console_tty_policy_database_open_failed");
        snprintf(result->evidence, sizeof(result->evidence),
                 "errno=%d", errno);
        snprintf(result->source, sizeof(result->source),
                 "getttyent:/etc/ttys");
        return -1;
    }
    for (;;) {
        entry = getttyent();
        if (!entry)
            break;
        if (strcmp(entry->ty_name, "console") != 0 &&
            strcmp(entry->ty_name, "ttyv0") != 0)
            continue;
        consoles++;
        if ((entry->ty_status & TTY_ON) != 0) {
            enabled++;
            if ((entry->ty_status & TTY_SECURE) != 0)
                root_login++;
        }
    }
    if (errno != 0)
        errors++;
    if (!endttyent())
        errors++;

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "console_tty_policy_inventory_incomplete");
    } else {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "console_root_login_policy_inventory_completed");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "console_entries=%lu;enabled_console_entries=%lu;"
             "root_login_enabled_console_entries=%lu;metadata_errors=%lu",
             (unsigned long)consoles, (unsigned long)enabled,
             (unsigned long)root_login, (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "console_root_login_policy_reviewed_against_physical_access_and_recovery_requirements");
    snprintf(result->recommendation, sizeof(result->recommendation),
             errors ? "review_console_tty_policy_inventory_errors" :
             "review_console_root_login_in_context_of_physical_access_controls");
    snprintf(result->source, sizeof(result->source),
             "getttyent:/etc/ttys");
    return errors ? -1 : 0;
}
#else
static int
check_console_root_login_policy(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "console_root_login_policy_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
static int
check_boot_config_metadata(struct audit_check_result *result)
{
    static const char *const paths[] = {
        "/boot/loader.conf", "/boot/loader.conf.local",
        "/etc/rc.conf", "/etc/rc.conf.local"
    };
    size_t i, checked = 0, missing = 0, unsafe = 0, errors = 0;

    if (!result)
        return -1;
    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        struct stat st;
        int fd = path_open_file(paths[i], O_RDONLY, 0);

        if (fd < 0) {
            if (errno == ENOENT) {
                missing++;
            } else if (errno == EPERM || errno == ELOOP) {
                unsafe++;
            } else {
                errors++;
            }
            continue;
        }
        checked++;
        if (fstat(fd, &st) != 0) {
            errors++;
            close(fd);
            continue;
        }
        close(fd);
        if (!S_ISREG(st.st_mode) || st.st_uid != 0 ||
            (st.st_mode & 0022) != 0)
            unsafe++;
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "boot_config_metadata_inventory_incomplete");
    } else if (unsafe) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),
                 "boot_config_path_or_metadata_risk_detected");
    } else if (checked == 0) {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "no_conventional_boot_config_files_found");
    } else {
        result->status = AUDIT_STATUS_PASS;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "boot_config_file_metadata_trusted");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "files_checked=%lu;missing_candidates=%lu;unsafe_paths_or_files=%lu;metadata_errors=%lu",
             (unsigned long)checked, (unsigned long)missing,
             (unsigned long)unsafe, (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "loader_and_rc_configuration_files_are_root_owned_regular_and_not_group_or_other_writable");
    snprintf(result->recommendation, sizeof(result->recommendation),
             unsafe ? "review_boot_config_file_ownership_permissions_and_paths" :
             (errors ? "review_boot_config_metadata_inventory_errors" : "none"));
    snprintf(result->source, sizeof(result->source),
             "path_open_file+fstat");
    return errors ? -1 : 0;
}
#else
static int
check_boot_config_metadata(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "boot_config_metadata_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
/* Check metadata of persistent kernel sysctl configuration files only. */
static int
check_sysctl_config_metadata(struct audit_check_result *result)
{
    static const char *const paths[] = {
        "/etc/sysctl.conf", "/etc/sysctl.conf.local"
    };
    size_t i, checked = 0, missing = 0, unsafe = 0, errors = 0;

    if (!result)
        return -1;
    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        struct stat st;
        int fd = path_open_file(paths[i], O_RDONLY, 0);

        if (fd < 0) {
            if (errno == ENOENT)
                missing++;
            else if (errno == EPERM || errno == ELOOP)
                unsafe++;
            else
                errors++;
            continue;
        }
        checked++;
        if (fstat(fd, &st) != 0) {
            errors++;
            close(fd);
            continue;
        }
        close(fd);
        if (!S_ISREG(st.st_mode) || st.st_uid != 0 ||
            (st.st_mode & 0022) != 0)
            unsafe++;
    }
    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "sysctl_config_metadata_inventory_incomplete");
    } else if (unsafe) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),
                 "sysctl_config_path_or_metadata_risk_detected");
    } else if (checked == 0) {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "no_conventional_sysctl_config_files_found");
    } else {
        result->status = AUDIT_STATUS_PASS;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "sysctl_config_file_metadata_trusted");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "files_checked=%lu;missing_candidates=%lu;unsafe_paths_or_files=%lu;metadata_errors=%lu",
             (unsigned long)checked, (unsigned long)missing,
             (unsigned long)unsafe, (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "sysctl_configuration_files_are_root_owned_regular_and_not_group_or_other_writable");
    snprintf(result->recommendation, sizeof(result->recommendation),
             unsafe ? "review_sysctl_config_file_ownership_permissions_and_paths" :
             (errors ? "review_sysctl_config_metadata_inventory_errors" : "none"));
    snprintf(result->source, sizeof(result->source), "path_open_file+fstat");
    return errors ? -1 : 0;
}
#else
static int
check_sysctl_config_metadata(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "sysctl_config_metadata_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif
#if defined(__FreeBSD__)
/*
 * Aggregate the live mount table without exposing mount points, device names,
 * source paths or per-user filesystem locations.
 */
static int
check_storage_mount_inventory(struct audit_check_result *result)
{
    struct statfs *mounts = NULL;
    int count, i;
    unsigned long read_only = 0, network = 0, zfs = 0, ufs = 0;
    unsigned long devfs = 0, tmpfs = 0;

    if (!result)
        return -1;
    count = getmntinfo(&mounts, MNT_NOWAIT);
    if (count < 0 || !mounts) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "storage_mount_inventory_failed");
        snprintf(result->source, sizeof(result->source),
                 "getmntinfo:MNT_NOWAIT");
        return -1;
    }
    for (i = 0; i < count; i++) {
        const char *type = mounts[i].f_fstypename;

        if ((mounts[i].f_flags & MNT_RDONLY) != 0)
            read_only++;
        if (strcmp(type, "nfs") == 0 || strcmp(type, "nfs4") == 0 ||
            strcmp(type, "smbfs") == 0)
            network++;
        else if (strcmp(type, "zfs") == 0)
            zfs++;
        else if (strcmp(type, "ufs") == 0)
            ufs++;
        else if (strcmp(type, "devfs") == 0)
            devfs++;
        else if (strcmp(type, "tmpfs") == 0)
            tmpfs++;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "storage_mount_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "mounts_total=%d;mounts_read_only=%lu;network_filesystems=%lu;"
             "zfs_mounts=%lu;ufs_mounts=%lu;devfs_mounts=%lu;tmpfs_mounts=%lu",
             count, read_only, network, zfs, ufs, devfs, tmpfs);
    snprintf(result->expected, sizeof(result->expected),
             "live_mount_table_is_readable_and_filesystem_types_are_inventoried");
    snprintf(result->recommendation, sizeof(result->recommendation), "none");
    snprintf(result->source, sizeof(result->source),
             "getmntinfo:MNT_NOWAIT");
    return 0;
}
/*
 * Summarize mount hardening flags. Counts are descriptive only: the correct
 * policy depends on filesystem purpose and host role, so this check never
 * labels the host insecure merely because a flag is absent.
 */
static int
check_storage_mount_flags(struct audit_check_result *result)
{
    struct statfs *mounts = NULL;
    int count, i;
    unsigned long read_only = 0, noexec = 0, nosuid = 0;
    unsigned long nosymfollow = 0;

    if (!result)
        return -1;
    count = getmntinfo(&mounts, MNT_NOWAIT);
    if (count < 0 || !mounts) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "storage_mount_flag_inventory_failed");
        snprintf(result->source, sizeof(result->source),
                 "getmntinfo:MNT_NOWAIT");
        return -1;
    }
    for (i = 0; i < count; i++) {
        if ((mounts[i].f_flags & MNT_RDONLY) != 0)
            read_only++;
#ifdef MNT_NOEXEC
        if ((mounts[i].f_flags & MNT_NOEXEC) != 0)
            noexec++;
#endif
#ifdef MNT_NOSUID
        if ((mounts[i].f_flags & MNT_NOSUID) != 0)
            nosuid++;
#endif
#ifdef MNT_NOSYMFOLLOW
        if ((mounts[i].f_flags & MNT_NOSYMFOLLOW) != 0)
            nosymfollow++;
#endif
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "storage_mount_flags_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "mounts_total=%d;mounts_read_only=%lu;mounts_noexec=%lu;"
             "mounts_nosuid=%lu;mounts_nosymfollow=%lu",
             count, read_only, noexec, nosuid, nosymfollow);
    snprintf(result->expected, sizeof(result->expected),
             "mount_security_flags_are_inventoried_without_universal_policy_assumptions");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_mount_flags_against_each_filesystem_role");
    snprintf(result->source, sizeof(result->source),
             "getmntinfo:MNT_NOWAIT");
    return 0;
}

/*
 * Inventory whether /tmp, /var and /home have a filesystem identity distinct
 * from /. This is descriptive only: dedicated filesystems are not universally
 * required, and no mount path is emitted in evidence.
 */
static int
check_storage_path_separation(struct audit_check_result *result)
{
    static const char *const targets[] = { "/tmp", "/var", "/home" };
    struct statfs *mounts = NULL;
    fsid_t root_fsid;
    int count, i, root_found = 0;
    unsigned long found[3] = { 0, 0, 0 };
    unsigned long separate[3] = { 0, 0, 0 };

    if (!result)
        return -1;
    count = getmntinfo(&mounts, MNT_NOWAIT);
    if (count < 0 || !mounts) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "storage_path_separation_inventory_failed");
        snprintf(result->source, sizeof(result->source),
                 "getmntinfo:MNT_NOWAIT");
        return -1;
    }
    memset(&root_fsid, 0, sizeof(root_fsid));
    for (i = 0; i < count; i++) {
        if (strcmp(mounts[i].f_mntonname, "/") == 0) {
            root_fsid = mounts[i].f_fsid;
            root_found = 1;
            break;
        }
    }
    if (!root_found) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "storage_root_mount_identity_unavailable");
        snprintf(result->source, sizeof(result->source),
                 "getmntinfo:MNT_NOWAIT");
        return -1;
    }
    for (i = 0; i < count; i++) {
        size_t j;
        for (j = 0; j < sizeof(targets) / sizeof(targets[0]); j++) {
            if (strcmp(mounts[i].f_mntonname, targets[j]) == 0) {
                found[j] = 1;
                if (mounts[i].f_fsid.val[0] != root_fsid.val[0] ||
                    mounts[i].f_fsid.val[1] != root_fsid.val[1])
                    separate[j] = 1;
            }
        }
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "storage_sensitive_path_separation_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "root_mount_found=1;tmp_mounted=%lu;tmp_separate=%lu;"
             "var_mounted=%lu;var_separate=%lu;home_mounted=%lu;home_separate=%lu",
             found[0], separate[0], found[1], separate[1],
             found[2], separate[2]);
    snprintf(result->expected, sizeof(result->expected),
             "separation_of_temporary_variable_and_home_paths_reviewed_for_host_role");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_sensitive_path_filesystem_separation_against_capacity_and_recovery_requirements");
    snprintf(result->source, sizeof(result->source),
             "getmntinfo:MNT_NOWAIT");
    return 0;
}

/*
 * Count filesystems with critically low available blocks or inodes.
 * A 5% threshold is an operational warning heuristic, not a universal
 * security policy. No mount paths or filesystem identifiers are emitted.
 */
static int
check_storage_capacity_pressure(struct audit_check_result *result)
{
    struct statfs *mounts = NULL;
    int count, i;
    unsigned long block_checked = 0, inode_checked = 0;
    unsigned long low_blocks = 0, low_inodes = 0;
    unsigned long block_unavailable = 0, inode_unavailable = 0;

    if (!result)
        return -1;
    count = getmntinfo(&mounts, MNT_NOWAIT);
    if (count < 0 || !mounts) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "storage_capacity_inventory_failed");
        snprintf(result->source, sizeof(result->source),
                 "getmntinfo:MNT_NOWAIT");
        return -1;
    }
    for (i = 0; i < count; i++) {
        if (mounts[i].f_blocks > 0 && mounts[i].f_bavail >= 0) {
            block_checked++;
            if ((long double)mounts[i].f_bavail * 100.0L <
                (long double)mounts[i].f_blocks * 5.0L)
                low_blocks++;
        } else {
            block_unavailable++;
        }
        if (mounts[i].f_files > 0 && mounts[i].f_ffree >= 0) {
            inode_checked++;
            if ((long double)mounts[i].f_ffree * 100.0L <
                (long double)mounts[i].f_files * 5.0L)
                low_inodes++;
        } else {
            inode_unavailable++;
        }
    }
    result->status = (low_blocks || low_inodes) ?
                     AUDIT_STATUS_WARN : AUDIT_STATUS_INFO;
    result->severity = (low_blocks || low_inodes) ?
                       AUDIT_SEVERITY_MEDIUM : AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             (low_blocks || low_inodes) ?
             "storage_capacity_pressure_detected" :
             "storage_capacity_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "mounts_total=%d;block_metrics_checked=%lu;"
             "block_metrics_unavailable=%lu;mounts_below_5pct_available_blocks=%lu;"
             "inode_metrics_checked=%lu;inode_metrics_unavailable=%lu;"
             "mounts_below_5pct_free_inodes=%lu",
             count, block_checked, block_unavailable, low_blocks,
             inode_checked, inode_unavailable, low_inodes);
    snprintf(result->expected, sizeof(result->expected),
             "mounted_filesystems_retain_operational_headroom_for_blocks_and_inodes");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (low_blocks || low_inodes) ?
             "review_low_capacity_filesystems_and_growth_or_retention_requirements" :
             "review_capacity_trends_and_treat_the_5pct_threshold_as_a_heuristic");
    snprintf(result->source, sizeof(result->source),
             "getmntinfo:MNT_NOWAIT");
    return 0;
}

/* Aggregate live swap statistics without exposing device names or paths. */
#if defined(__FreeBSD__)
static int
check_storage_swap_usage(struct audit_check_result *result)
{
    kvm_t *kd;
    struct kvm_swap swap;
    char error_buffer[256];
    int devices, page_size;

    if (!result)
        return -1;
    memset(&swap, 0, sizeof(swap));
    memset(error_buffer, 0, sizeof(error_buffer));
    kd = kvm_openfiles(NULL, NULL, NULL, O_RDONLY, error_buffer);
    if (!kd) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary), "storage_swap_kvm_open_failed");
        snprintf(result->source, sizeof(result->source), "kvm_openfiles+kvm_getswapinfo");
        return -1;
    }
    devices = kvm_getswapinfo(kd, &swap, 1, 0);
    (void)kvm_close(kd);
    if (devices < 0) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary), "storage_swap_usage_query_failed");
        snprintf(result->source, sizeof(result->source), "kvm_getswapinfo");
        return -1;
    }
    page_size = getpagesize();
    if (page_size <= 0 || swap.ksw_used > swap.ksw_total) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary), "storage_swap_usage_values_invalid");
        snprintf(result->source, sizeof(result->source), "kvm_getswapinfo");
        return -1;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary), "storage_swap_usage_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "swap_total_pages=%u;swap_used_pages=%u;swap_available_pages=%u;page_size_bytes=%d;swap_used_percent=%u",
             swap.ksw_total, swap.ksw_used, swap.ksw_total - swap.ksw_used,
             page_size, swap.ksw_total ? (unsigned int)(((uint64_t)swap.ksw_used * 100U) / swap.ksw_total) : 0U);
    snprintf(result->expected, sizeof(result->expected), "swap_capacity_and_current_usage_reviewed_in_host_context");
    snprintf(result->recommendation, sizeof(result->recommendation), "review_swap_usage_trends_and_memory_pressure_before_capacity_changes");
    snprintf(result->source, sizeof(result->source), "kvm_getswapinfo");
    return 0;
}
#else
static int
check_storage_swap_usage(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary), "storage_swap_usage_requires_freebsd");    snprintf(result->source, sizeof(result->source), "platform_guard");    return 0;
}
#endif

#else
static int
check_storage_mount_inventory(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "storage_mount_inventory_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}

static int
check_storage_mount_flags(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "storage_mount_flags_require_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}

static int
check_storage_path_separation(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "storage_path_separation_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}

static int
check_storage_capacity_pressure(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "storage_capacity_inventory_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}

static int
check_storage_swap_usage(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "storage_swap_usage_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif

#if defined(__FreeBSD__)
static int
check_kernel_superuser_policy(struct audit_check_result *result)
{
    int enabled = 0;
    size_t length = sizeof(enabled);

    if (!result)
        return -1;
    errno = 0;
    if (sysctlbyname("security.bsd.suser_enabled", &enabled, &length,
                     NULL, 0) != 0) {
        if (errno == ENOENT || errno == ENOTSUP) {
            result->status = AUDIT_STATUS_INFO;
            result->severity = AUDIT_SEVERITY_INFO;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_superuser_policy_sysctl_unavailable");
            snprintf(result->evidence, sizeof(result->evidence),
                     "suser_enabled=na");
            snprintf(result->expected, sizeof(result->expected),
                     "superuser_privilege_policy_availability_reviewed");
            snprintf(result->recommendation, sizeof(result->recommendation),
                     "confirm_superuser_policy_through_kernel_and_jail_configuration");
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:security.bsd.suser_enabled");
            return 0;
        }
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "kernel_superuser_policy_sysctl_query_failed");
        snprintf(result->evidence, sizeof(result->evidence),
                 "errno=%d", errno);
        snprintf(result->source, sizeof(result->source),
                 "sysctlbyname:security.bsd.suser_enabled");
        return -1;
    }
    if (length != sizeof(enabled) || (enabled != 0 && enabled != 1)) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "kernel_superuser_policy_invalid_value");
        snprintf(result->source, sizeof(result->source),
                 "sysctlbyname:security.bsd.suser_enabled");
        return -1;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_superuser_privilege_policy_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "suser_enabled=%d;uid_zero_has_kernel_superuser_privilege=%d",
             enabled, enabled);
    snprintf(result->expected, sizeof(result->expected),
             "kernel_uid_zero_privilege_semantics_reviewed_against_host_and_jail_requirements");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_superuser_privilege_semantics_before_any_policy_change");
    snprintf(result->source, sizeof(result->source),
             "sysctlbyname:security.bsd.suser_enabled");
    return 0;
}
#else
static int
check_kernel_superuser_policy(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_superuser_policy_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
/*
 * Count loaded KLD files through the native linker API. Names, paths,
 * addresses and sizes are intentionally not exposed in audit evidence.
 */
static int
check_kernel_loaded_modules(struct audit_check_result *result)
{
    int fileid, first_id = 0, first = 1, saved_errno = 0;
    size_t files = 0, dynamic_files = 0;
    unsigned long long module_references = 0;

    if (!result)
        return -1;
    fileid = kldnext(0);
    if (fileid < 0) {
        saved_errno = errno;
        goto failed;
    }
    while (fileid != 0) {
        struct kld_file_stat stat;
        int next_id;

        if (files >= 4096) {
            saved_errno = EOVERFLOW;
            goto failed;
        }
        memset(&stat, 0, sizeof(stat));
        stat.version = sizeof(stat);
        if (kldstat(fileid, &stat) != 0) {
            saved_errno = errno;
            goto failed;
        }
        if (stat.refs < 0) {
            saved_errno = EINVAL;
            goto failed;
        }
        if (first) {
            first_id = fileid;
            first = 0;
        } else {
            dynamic_files++;
        }
        files++;
        module_references += (unsigned long long)stat.refs;

        next_id = kldnext(fileid);
        if (next_id < 0) {
            saved_errno = errno;
            goto failed;
        }
        if (next_id == fileid || (first_id != 0 && next_id == first_id)) {
            saved_errno = ELOOP;
            goto failed;
        }
        fileid = next_id;
    }

    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "loaded_kernel_module_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "loaded_kld_files=%lu;loaded_dynamic_kld_files=%lu;"
             "kld_module_references=%llu",
             (unsigned long)files, (unsigned long)dynamic_files,
             module_references);
    snprintf(result->expected, sizeof(result->expected),
             "loaded_kernel_modules_reviewed_against_host_role_and_required_drivers");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_loaded_kernel_modules_and_their_origin_outside_this_aggregate_inventory");
    snprintf(result->source, sizeof(result->source),
             "kldnext+kldstat");
    return 0;

failed:
    result->status = AUDIT_STATUS_ERROR;
    result->severity = AUDIT_SEVERITY_MEDIUM;
    snprintf(result->summary, sizeof(result->summary),
             "loaded_kernel_module_inventory_failed");
    snprintf(result->evidence, sizeof(result->evidence),
             "loaded_kld_files=%lu;metadata_errors=1;errno=%d",
             (unsigned long)files, saved_errno);
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_kernel_linker_inventory_access_and_runtime_changes");
    snprintf(result->source, sizeof(result->source), "kldnext+kldstat");
    return -1;
}
#else
static int
check_kernel_loaded_modules(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "loaded_kernel_module_inventory_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif

#if defined(__FreeBSD__)
static int
check_kernel_icmp_controls(struct audit_check_result *result)
{
    static const char *const names[] = {
        "net.inet.icmp.bmcastecho",
        "net.inet.icmp.drop_redirect",
        "net.inet.icmp.log_redirect",
        "net.inet.icmp.maskrepl",
        "net.inet.icmp.icmplim",
        "net.inet.icmp.icmplim_jitter"
    };
    static const char *const labels[] = {
        "broadcast_multicast_echo", "drop_redirect",
        "log_redirect", "mask_reply", "icmp_reply_limit",
        "icmp_reply_limit_jitter"
    };
    /* Six fixed labels fit comfortably; avoid a 64 KiB stack allocation. */
    char evidence[1024];
    size_t i, used = 0, available = 0, unavailable = 0;

    if (!result)
        return -1;
    evidence[0] = '\0';
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int value = 0;
        size_t length = sizeof(value);
        int n;

        errno = 0;
        if (sysctlbyname(names[i], &value, &length, NULL, 0) == 0) {
            if (length != sizeof(value) || value < 0 ||
                (i < 4 && value > 1)) {
                result->status = AUDIT_STATUS_ERROR;
                result->severity = AUDIT_SEVERITY_MEDIUM;
                snprintf(result->summary, sizeof(result->summary),
                         "kernel_icmp_control_invalid_value");
                snprintf(result->source, sizeof(result->source),
                         "sysctlbyname:net.inet.icmp");
                return -1;
            }
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=%d", used ? ";" : "", labels[i], value);
            available++;
        } else if (errno == ENOENT || errno == ENOTSUP) {
            n = snprintf(evidence + used, sizeof(evidence) - used,
                         "%s%s=na", used ? ";" : "", labels[i]);
            unavailable++;
        } else {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_icmp_control_sysctl_query_failed");
            snprintf(result->evidence, sizeof(result->evidence),
                     "control=%s;errno=%d", labels[i], errno);
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:net.inet.icmp");
            return -1;
        }
        if (n < 0 || (size_t)n >= sizeof(evidence) - used) {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "kernel_icmp_control_evidence_overflow");
            snprintf(result->source, sizeof(result->source),
                     "sysctlbyname:net.inet.icmp");
            return -1;
        }
        used += (size_t)n;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_icmp_redirect_and_reply_policy_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "available=%u;unavailable=%u;%s",
             (unsigned int)available, (unsigned int)unavailable, evidence);
    snprintf(result->expected, sizeof(result->expected),
             "review_icmp_redirect_echo_and_rate_limit_settings_against_host_role_and_network_policy");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_icmp_redirect_handling_and_reply_exposure_without_blind_tuning");
    snprintf(result->source, sizeof(result->source),
             "sysctlbyname:net.inet.icmp");
    return 0;
}
#else
static int
check_kernel_icmp_controls(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "kernel_icmp_control_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


struct uid_inventory_entry {
    uid_t uid;
    int is_root;
    int is_toor;
};

static int
compare_uids(const void *left, const void *right)
{
    const struct uid_inventory_entry *a = left;
    const struct uid_inventory_entry *b = right;

    return (a->uid > b->uid) - (a->uid < b->uid);
}

static int
check_duplicate_uids(struct audit_check_result *result)
{
    struct uid_inventory_entry entries[AUDIT_ACCOUNT_LIMIT];
    struct passwd *account;
    size_t count = 0, duplicate_groups = 0, duplicate_accounts = 0;
    size_t expected_uid_zero_alias_groups = 0;
    size_t i;

    if (!result)
        return -1;

    setpwent();
    while ((account = getpwent()) != NULL) {
        if (count == AUDIT_ACCOUNT_LIMIT) {
            endpwent();
            result->status = AUDIT_STATUS_ERROR;
            snprintf(result->summary, sizeof(result->summary),
                     "account_inventory_limit_exceeded");
            snprintf(result->evidence, sizeof(result->evidence),
                     "maximum_accounts=%u", (unsigned int)AUDIT_ACCOUNT_LIMIT);
            snprintf(result->expected, sizeof(result->expected),
                     "account_inventory_within_safety_limit");
            snprintf(result->recommendation, sizeof(result->recommendation),
                     "review_local_account_database");
            snprintf(result->source, sizeof(result->source), "getpwent");
            return -1;
        }
        entries[count].uid = account->pw_uid;
        entries[count].is_root = account->pw_name &&
            strcmp(account->pw_name, "root") == 0;
        entries[count].is_toor = account->pw_name &&
            strcmp(account->pw_name, "toor") == 0;
        count++;
    }
    endpwent();

    if (count == 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "account_inventory_unavailable_or_empty");
        snprintf(result->source, sizeof(result->source), "getpwent");
        return -1;
    }

    qsort(entries, count, sizeof(entries[0]), compare_uids);
    for (i = 0; i < count;) {
        size_t end = i + 1, root_entries = entries[i].is_root;
        size_t toor_entries = entries[i].is_toor;

        while (end < count && entries[end].uid == entries[i].uid) {
            root_entries += entries[end].is_root;
            toor_entries += entries[end].is_toor;
            end++;
        }
        if (end - i > 1) {
            if (entries[i].uid == 0 && end - i == 2 &&
                root_entries == 1 && toor_entries == 1) {
                expected_uid_zero_alias_groups++;
            } else {
                duplicate_groups++;
                duplicate_accounts += end - i;
            }
        }
        i = end;
    }

    result->severity = duplicate_groups ? AUDIT_SEVERITY_MEDIUM :
        AUDIT_SEVERITY_LOW;
    result->status = duplicate_groups ? AUDIT_STATUS_WARN : AUDIT_STATUS_PASS;
    snprintf(result->summary, sizeof(result->summary),
             duplicate_groups ? "unexpected_duplicate_account_uids_detected" :
             (expected_uid_zero_alias_groups ?
              "only_known_freebsd_root_toor_uid_alias_detected" :
              "no_duplicate_account_uids_detected"));
    snprintf(result->evidence, sizeof(result->evidence),
             "accounts=%lu;unexpected_duplicate_uid_groups=%lu;"
             "unexpected_duplicate_uid_accounts=%lu;"
             "known_root_toor_uid_zero_alias_groups=%lu",
             (unsigned long)count, (unsigned long)duplicate_groups,
             (unsigned long)duplicate_accounts,
             (unsigned long)expected_uid_zero_alias_groups);
    snprintf(result->expected, sizeof(result->expected),
             "no_unexpected_duplicate_uids;known_freebsd_root_toor_alias_reviewed_separately");
    snprintf(result->recommendation, sizeof(result->recommendation),
             duplicate_groups ? "review_accounts_sharing_unexpected_uids" : "none");
    snprintf(result->source, sizeof(result->source), "getpwent");
    return 0;
}

static int
check_uid_zero_accounts(struct audit_check_result *result)
{
    struct passwd *account, *root;
    char root_home[PATH_MAX];
    size_t count = 0, root_accounts = 0, toor_accounts = 0;
    size_t other_uid_zero = 0;
    int toor_shell_empty = 0, toor_home_matches_root = 0;
    int toor_metadata_checked = 0, unexpected_toor_metadata = 0;

    if (!result)
        return -1;

    root_home[0] = '\0';
    root = getpwnam("root");
    if (root && root->pw_dir)
        snprintf(root_home, sizeof(root_home), "%s", root->pw_dir);

    setpwent();
    while ((account = getpwent()) != NULL) {
        if (++count > AUDIT_ACCOUNT_LIMIT) {
            endpwent();
            result->status = AUDIT_STATUS_ERROR;
            snprintf(result->summary, sizeof(result->summary),
                     "account_inventory_limit_exceeded");
            snprintf(result->evidence, sizeof(result->evidence),
                     "maximum_accounts=%u", (unsigned int)AUDIT_ACCOUNT_LIMIT);
            snprintf(result->expected, sizeof(result->expected),
                     "account_inventory_within_safety_limit");
            snprintf(result->recommendation, sizeof(result->recommendation),
                     "review_local_account_database");
            snprintf(result->source, sizeof(result->source), "getpwent");
            return -1;
        }
        if (account->pw_uid != 0)
            continue;
        if (account->pw_name && strcmp(account->pw_name, "root") == 0) {
            root_accounts++;
        } else if (account->pw_name &&
                   strcmp(account->pw_name, "toor") == 0) {
            toor_accounts++;
            toor_shell_empty = !account->pw_shell ||
                account->pw_shell[0] == '\0';
            toor_home_matches_root = root_home[0] != '\0' &&
                account->pw_dir &&
                strcmp(account->pw_dir, root_home) == 0;
            toor_metadata_checked = 1;
            if (!toor_shell_empty || !toor_home_matches_root)
                unexpected_toor_metadata = 1;
        } else {
            other_uid_zero++;
        }
    }
    endpwent();

    if (count == 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "account_inventory_unavailable_or_empty");
        snprintf(result->source, sizeof(result->source), "getpwent");
        return -1;
    }

    if (other_uid_zero || root_accounts != 1 || toor_accounts > 1) {
        result->severity = AUDIT_SEVERITY_HIGH;
        result->status = AUDIT_STATUS_WARN;
    } else if (unexpected_toor_metadata) {
        result->severity = AUDIT_SEVERITY_MEDIUM;
        result->status = AUDIT_STATUS_WARN;
    } else {
        result->severity = AUDIT_SEVERITY_LOW;
        result->status = AUDIT_STATUS_PASS;
    }

    snprintf(result->summary, sizeof(result->summary),
             other_uid_zero ? "unexpected_uid_zero_accounts_detected" :
             (root_accounts != 1 ? "root_account_inventory_unexpected" :
              (toor_accounts > 1 ? "duplicate_toor_uid_zero_entries" :
               (unexpected_toor_metadata ?
                "freebsd_toor_metadata_requires_review" :
                (toor_accounts == 1 ?
                 "expected_freebsd_root_toor_pair_detected" :
                 "only_root_uid_zero_account_detected")))));
    snprintf(result->evidence, sizeof(result->evidence),
             "accounts=%lu;root_uid_zero_entries=%lu;toor_uid_zero_entries=%lu;"
             "other_uid_zero_entries=%lu;toor_metadata_checked=%d;"
             "toor_shell_empty=%d;toor_home_matches_root=%d",
             (unsigned long)count, (unsigned long)root_accounts,
             (unsigned long)toor_accounts, (unsigned long)other_uid_zero,
             toor_metadata_checked, toor_shell_empty,
             toor_home_matches_root);
    snprintf(result->expected, sizeof(result->expected),
             "one_root_uid_zero_account;optional_freebsd_toor_alias_reviewed_separately");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (other_uid_zero || root_accounts != 1 || toor_accounts > 1) ?
             "review_uid_zero_accounts_and_root_identity" :
             (unexpected_toor_metadata ?
              "review_toor_login_shell_and_home_without_automatic_changes" :
              "none"));
    snprintf(result->source, sizeof(result->source), "getpwent+getpwnam");
    return 0;
}

struct group_snapshot {
    gid_t gid;
    size_t explicit_members;
    int present;
};

static void
snapshot_group(const char *name, struct group_snapshot *snapshot)
{
    struct group *group;
    char **member;

    memset(snapshot, 0, sizeof(*snapshot));
    group = getgrnam(name);
    if (!group)
        return;
    snapshot->present = 1;
    snapshot->gid = group->gr_gid;
    if (group->gr_mem) {
        for (member = group->gr_mem; *member != NULL; member++)
            snapshot->explicit_members++;
    }
}

static int
check_privileged_groups(struct audit_check_result *result)
{
    struct group_snapshot wheel, operator_group;
    struct passwd *account;
    size_t count = 0, wheel_primary = 0, operator_primary = 0;

    if (!result)
        return -1;

    snapshot_group("wheel", &wheel);
    snapshot_group("operator", &operator_group);
    if (!wheel.present && !operator_group.present) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "privileged_group_inventory_unavailable");
        snprintf(result->evidence, sizeof(result->evidence),
                 "wheel_present=0;operator_present=0");
        snprintf(result->source, sizeof(result->source), "getgrnam");
        return -1;
    }

    setpwent();
    while ((account = getpwent()) != NULL) {
        if (++count > AUDIT_ACCOUNT_LIMIT) {
            endpwent();
            result->status = AUDIT_STATUS_ERROR;
            snprintf(result->summary, sizeof(result->summary),
                     "account_inventory_limit_exceeded");
            snprintf(result->evidence, sizeof(result->evidence),
                     "maximum_accounts=%u", (unsigned int)AUDIT_ACCOUNT_LIMIT);
            snprintf(result->expected, sizeof(result->expected),
                     "account_inventory_within_safety_limit");
            snprintf(result->recommendation, sizeof(result->recommendation),
                     "review_local_account_database");
            snprintf(result->source, sizeof(result->source), "getpwent");
            return -1;
        }
        if (wheel.present && account->pw_gid == wheel.gid)
            wheel_primary++;
        if (operator_group.present && account->pw_gid == operator_group.gid)
            operator_primary++;
    }
    endpwent();

    if (count == 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "account_inventory_unavailable_or_empty");
        snprintf(result->source, sizeof(result->source), "getpwent");
        return -1;
    }

    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "privileged_group_membership_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "wheel_present=%d;wheel_explicit_members=%lu;"
             "wheel_primary_gid_accounts=%lu;operator_present=%d;"
             "operator_explicit_members=%lu;operator_primary_gid_accounts=%lu",
             wheel.present, (unsigned long)wheel.explicit_members,
             (unsigned long)wheel_primary, operator_group.present,
             (unsigned long)operator_group.explicit_members,
             (unsigned long)operator_primary);
    snprintf(result->expected, sizeof(result->expected),
             "privileged_group_membership_reviewed_by_administrator");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_wheel_and_operator_memberships_in_system_context");
    snprintf(result->source, sizeof(result->source), "getgrnam+getpwent");
    return 0;
}


static int
shell_is_listed(const char *candidate)
{
    const char *shell;
    int found = 0;

    if (!candidate || candidate[0] == '\0')
        return 0;
    setusershell();
    while ((shell = getusershell()) != NULL) {
        if (strcmp(shell, candidate) == 0) {
            found = 1;
            break;
        }
    }
    endusershell();
    return found;
}

static int
check_interactive_shell_inventory(struct audit_check_result *result)
{
    struct passwd *account;
    size_t count = 0, listed_shell_accounts = 0, unlisted_shell_accounts = 0;

    if (!result)
        return -1;

    setpwent();
    while ((account = getpwent()) != NULL) {
        if (++count > AUDIT_ACCOUNT_LIMIT) {
            endpwent();
            result->status = AUDIT_STATUS_ERROR;
            snprintf(result->summary, sizeof(result->summary),
                     "account_inventory_limit_exceeded");
            snprintf(result->evidence, sizeof(result->evidence),
                     "maximum_accounts=%u", (unsigned int)AUDIT_ACCOUNT_LIMIT);
            snprintf(result->source, sizeof(result->source), "getpwent+getusershell");
            return -1;
        }
        if (shell_is_listed(account->pw_shell))
            listed_shell_accounts++;
        else
            unlisted_shell_accounts++;
    }
    endpwent();

    if (count == 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "account_inventory_unavailable_or_empty");
        snprintf(result->source, sizeof(result->source), "getpwent");
        return -1;
    }

    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "account_shell_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "accounts=%lu;etc_shells_accounts=%lu;other_or_empty_shell_accounts=%lu",
             (unsigned long)count, (unsigned long)listed_shell_accounts,
             (unsigned long)unlisted_shell_accounts);
    snprintf(result->expected, sizeof(result->expected),
             "interactive_shell_assignments_reviewed_in_account_context");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_accounts_assigned_shells_listed_in_etc_shells");
    snprintf(result->source, sizeof(result->source), "getpwent+getusershell");
    return 0;
}

static int
check_root_account_metadata(struct audit_check_result *result)
{
    struct passwd *root;
    int home_configured, shell_listed;

    if (!result)
        return -1;
    root = getpwnam("root");
    if (!root) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "root_account_lookup_failed");
        snprintf(result->source, sizeof(result->source), "getpwnam");
        return -1;
    }
    home_configured = root->pw_dir && root->pw_dir[0] == '/';
    shell_listed = shell_is_listed(root->pw_shell);
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "root_account_metadata_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "uid_zero=%d;home_configured=%d;shell_listed_in_etc_shells=%d",
             root->pw_uid == 0, home_configured, shell_listed);
    snprintf(result->expected, sizeof(result->expected),
             "root_account_metadata_reviewed_in_host_context");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_root_home_and_login_shell_for_host_role");
    snprintf(result->source, sizeof(result->source),
             "getpwnam+getusershell");
    return 0;
}

static int
check_account_expiry_metadata(struct audit_check_result *result)
{
    struct passwd *account;
    time_t now;
    size_t count = 0, password_change_set = 0;
    size_t account_expiry_set = 0, account_expired = 0;

    if (!result)
        return -1;
    now = time(NULL);
    if (now == (time_t)-1) {
        result->status = AUDIT_STATUS_ERROR;        snprintf(result->summary, sizeof(result->summary),
                 "account_expiry_clock_unavailable");
        snprintf(result->source, sizeof(result->source), "time+getpwent");
        return -1;
    }
    setpwent();
    while ((account = getpwent()) != NULL) {
        if (++count > AUDIT_ACCOUNT_LIMIT) {
            endpwent();
            result->status = AUDIT_STATUS_ERROR;
            snprintf(result->summary, sizeof(result->summary),
                     "account_inventory_limit_exceeded");
            snprintf(result->evidence, sizeof(result->evidence),
                     "maximum_accounts=%u", (unsigned int)AUDIT_ACCOUNT_LIMIT);
            snprintf(result->source, sizeof(result->source), "getpwent");
            return -1;
        }
        if (account->pw_change != 0)
            password_change_set++;
        if (account->pw_expire != 0) {
            account_expiry_set++;
            if (account->pw_expire <= now)
                account_expired++;
        }
    }
    endpwent();
    if (count == 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "account_inventory_unavailable_or_empty");
        snprintf(result->source, sizeof(result->source), "getpwent");
        return -1;
    }
    result->status = account_expired ? AUDIT_STATUS_WARN : AUDIT_STATUS_INFO;
    result->severity = account_expired ? AUDIT_SEVERITY_LOW : AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "account_expiry_metadata_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "accounts=%lu;password_change_metadata_set=%lu;"
             "account_expiry_metadata_set=%lu;accounts_past_expiry=%lu",
             (unsigned long)count, (unsigned long)password_change_set,
             (unsigned long)account_expiry_set, (unsigned long)account_expired);
    snprintf(result->expected, sizeof(result->expected),
             "account_expiry_metadata_reviewed_for_host_policy");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_expired_accounts_and_password_change_policy_contextually");
    snprintf(result->source, sizeof(result->source), "getpwent+time");
    return 0;
}

static int
check_login_class_inventory(struct audit_check_result *result)
{
    struct passwd *account;
    size_t count = 0, explicit_class = 0, default_class = 0;

    if (!result)
        return -1;
    setpwent();
    while ((account = getpwent()) != NULL) {
        if (++count > AUDIT_ACCOUNT_LIMIT) {
            endpwent();
            result->status = AUDIT_STATUS_ERROR;
            snprintf(result->summary, sizeof(result->summary),
                     "account_inventory_limit_exceeded");
            snprintf(result->evidence, sizeof(result->evidence),
                     "maximum_accounts=%u", (unsigned int)AUDIT_ACCOUNT_LIMIT);
            snprintf(result->source, sizeof(result->source), "getpwent");
            return -1;
        }
        if (account->pw_class && account->pw_class[0] != '\0')
            explicit_class++;
        else
            default_class++;
    }
    endpwent();
    if (count == 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "account_inventory_unavailable_or_empty");
        snprintf(result->source, sizeof(result->source), "getpwent");
        return -1;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "login_class_assignment_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "accounts=%lu;explicit_login_class=%lu;default_login_class=%lu",
             (unsigned long)count, (unsigned long)explicit_class,
             (unsigned long)default_class);
    snprintf(result->expected, sizeof(result->expected),
             "login_class_assignments_reviewed_against_host_policy");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_login_class_policy_and_limits_in_host_context");
    snprintf(result->source, sizeof(result->source), "getpwent");
    return 0;
}


static int
check_login_class_policy(struct audit_check_result *result)
{
#if defined(__FreeBSD__)
    static const char *const numeric_caps[] = {
        "maxproc", "openfiles", "login-retries", "sessionlimit"
    };
    struct passwd *account;
    size_t count = 0, resolved = 0, lookup_errors = 0;
    size_t default_class = 0, root_class = 0;
    size_t accounts_with_limits = 0, configured_limit_fields = 0;
    size_t i;

    if (!result)
        return -1;
    setpwent();
    while ((account = getpwent()) != NULL) {
        login_cap_t *lc;
        size_t configured = 0;

        if (++count > AUDIT_ACCOUNT_LIMIT) {
            endpwent();
            result->status = AUDIT_STATUS_ERROR;
            snprintf(result->summary, sizeof(result->summary),
                     "account_inventory_limit_exceeded");
            snprintf(result->evidence, sizeof(result->evidence),
                     "maximum_accounts=%u", (unsigned int)AUDIT_ACCOUNT_LIMIT);
            snprintf(result->source, sizeof(result->source),
                     "getpwent+login_getpwclass");
            return -1;
        }
        lc = login_getpwclass(account);
        if (!lc) {
            lookup_errors++;
            continue;
        }
        resolved++;
        if (lc->lc_class && strcmp(lc->lc_class, "default") == 0)
            default_class++;
        if (lc->lc_class && strcmp(lc->lc_class, "root") == 0)
            root_class++;
        for (i = 0; i < sizeof(numeric_caps) / sizeof(numeric_caps[0]); i++) {
            rlim_t value = login_getcapnum(lc, numeric_caps[i],
                                           (rlim_t)-1, (rlim_t)-2);
            if (value == (rlim_t)-2) {
                lookup_errors++;
            } else if (value != (rlim_t)-1) {
                configured++;
                configured_limit_fields++;
            }
        }
        if (configured != 0)
            accounts_with_limits++;
        login_close(lc);
    }
    endpwent();

    if (count == 0 || resolved == 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "login_class_policy_inventory_unavailable");
        snprintf(result->evidence, sizeof(result->evidence),
                 "accounts=%lu;resolved=%lu;lookup_errors=%lu",
                 (unsigned long)count, (unsigned long)resolved,
                 (unsigned long)lookup_errors);
        snprintf(result->source, sizeof(result->source),
                 "getpwent+login_getpwclass");
        return -1;
    }
    result->status = lookup_errors ? AUDIT_STATUS_WARN : AUDIT_STATUS_INFO;
    result->severity = lookup_errors ? AUDIT_SEVERITY_LOW : AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             lookup_errors ? "login_class_policy_partial_lookup_errors" :
             "login_class_policy_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "accounts=%lu;class_records_resolved=%lu;lookup_errors=%lu;"
             "default_class_accounts=%lu;root_class_accounts=%lu;"
             "accounts_with_configured_limits=%lu;configured_limit_fields=%lu",
             (unsigned long)count, (unsigned long)resolved,
             (unsigned long)lookup_errors, (unsigned long)default_class,
             (unsigned long)root_class, (unsigned long)accounts_with_limits,
             (unsigned long)configured_limit_fields);
    snprintf(result->expected, sizeof(result->expected),
             "effective_login_classes_and_resource_limits_reviewed");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_login_conf_limits_against_host_role_and_session_policy");
    snprintf(result->source, sizeof(result->source),
             "getpwent+login_getpwclass+login_getcapnum");
    return 0;
#else
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "login_class_policy_not_supported_on_this_platform");
    snprintf(result->source, sizeof(result->source), "FreeBSD_login_cap");
    return 0;
#endif
}

static int
check_account_password_state(struct audit_check_result *result)
{
#if defined(__FreeBSD__)
    struct passwd *account;
    size_t count = 0, locked = 0, password_disabled = 0;
    size_t empty_password = 0, password_set = 0, unknown = 0;

    if (!result)
        return -1;
    setpwent();
    while ((account = getpwent()) != NULL) {
        const char *field = account->pw_passwd;

        if (++count > AUDIT_ACCOUNT_LIMIT) {
            endpwent();
            result->status = AUDIT_STATUS_ERROR;
            snprintf(result->summary, sizeof(result->summary),
                     "account_inventory_limit_exceeded");
            snprintf(result->evidence, sizeof(result->evidence),
                     "maximum_accounts=%u", (unsigned int)AUDIT_ACCOUNT_LIMIT);
            snprintf(result->source, sizeof(result->source), "getpwent");
            return -1;
        }
        if (!field) {
            unknown++;
        } else if (field[0] == '\0') {
            empty_password++;
        } else if (strncmp(field, "*LOCKED*", 8) == 0) {
            locked++;
        } else if (strcmp(field, "*") == 0) {
            password_disabled++;
        } else {
            /* Never copy, log, hash, or otherwise expose password material. */
            password_set++;
        }
    }
    endpwent();
    if (count == 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "account_password_state_inventory_unavailable");
        snprintf(result->source, sizeof(result->source), "getpwent");
        return -1;
    }
    result->status = (empty_password || unknown) ?
        AUDIT_STATUS_WARN : AUDIT_STATUS_INFO;
    result->severity = empty_password ? AUDIT_SEVERITY_HIGH :
        (unknown ? AUDIT_SEVERITY_LOW : AUDIT_SEVERITY_INFO);
    snprintf(result->summary, sizeof(result->summary),
             empty_password ? "empty_account_password_fields_detected" :
             (unknown ? "account_password_state_partially_unavailable" :
              "account_password_state_inventory_completed"));
    snprintf(result->evidence, sizeof(result->evidence),
             "accounts=%lu;locked_accounts=%lu;password_auth_disabled=%lu;"
             "empty_password_fields=%lu;password_fields_set=%lu;unknown_fields=%lu",
             (unsigned long)count, (unsigned long)locked,
             (unsigned long)password_disabled, (unsigned long)empty_password,
             (unsigned long)password_set, (unsigned long)unknown);
    snprintf(result->expected, sizeof(result->expected),
             "account_lock_and_password_field_states_reviewed");
    snprintf(result->recommendation, sizeof(result->recommendation),
             empty_password ? "review_accounts_with_empty_password_fields" :
             (unknown ? "review_account_password_field_visibility" : "review_locked_and_password_disabled_accounts_in_context"));
    snprintf(result->source, sizeof(result->source), "getpwent.pw_passwd");
    return 0;
#else
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "account_password_state_not_supported_on_this_platform");
    snprintf(result->source, sizeof(result->source), "FreeBSD_master_passwd");
    return 0;
#endif
}

static int
check_login_session_policy(struct audit_check_result *result)
{
#if defined(__FreeBSD__)
    static const char *const time_caps[] = {
        "daytime", "idletime", "monthtime", "sessiontime", "weektime"
    };
    struct passwd *account;
    size_t count = 0, resolved = 0, lookup_errors = 0;
    size_t accounts_with_session_policy = 0, configured_time_fields = 0;
    size_t i;

    if (!result)
        return -1;
    setpwent();
    while ((account = getpwent()) != NULL) {
        login_cap_t *lc;
        size_t configured = 0;

        if (++count > AUDIT_ACCOUNT_LIMIT) {
            endpwent();
            result->status = AUDIT_STATUS_ERROR;
            snprintf(result->summary, sizeof(result->summary),
                     "account_inventory_limit_exceeded");
            snprintf(result->evidence, sizeof(result->evidence),
                     "maximum_accounts=%u", (unsigned int)AUDIT_ACCOUNT_LIMIT);
            snprintf(result->source, sizeof(result->source),
                     "getpwent+login_getpwclass");
            return -1;
        }
        lc = login_getpwclass(account);
        if (!lc) {
            lookup_errors++;
            continue;
        }
        resolved++;
        for (i = 0; i < sizeof(time_caps) / sizeof(time_caps[0]); i++) {
            rlim_t value = login_getcaptime(lc, time_caps[i],
                                            (rlim_t)-1, (rlim_t)-2);
            if (value == (rlim_t)-2) {
                lookup_errors++;
            } else if (value != (rlim_t)-1) {
                configured++;
                configured_time_fields++;
            }
        }
        if (configured != 0)
            accounts_with_session_policy++;
        login_close(lc);
    }
    endpwent();

    if (count == 0 || resolved == 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "login_session_policy_inventory_unavailable");
        snprintf(result->evidence, sizeof(result->evidence),
                 "accounts=%lu;resolved=%lu;lookup_errors=%lu",
                 (unsigned long)count, (unsigned long)resolved,
                 (unsigned long)lookup_errors);
        snprintf(result->source, sizeof(result->source),
                 "getpwent+login_getpwclass+login_getcaptime");
        return -1;
    }
    result->status = lookup_errors ? AUDIT_STATUS_WARN : AUDIT_STATUS_INFO;
    result->severity = lookup_errors ? AUDIT_SEVERITY_LOW : AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             lookup_errors ? "login_session_policy_partial_lookup_errors" :
             "login_session_policy_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "accounts=%lu;class_records_resolved=%lu;lookup_errors=%lu;"
             "accounts_with_session_policy=%lu;configured_time_fields=%lu",
             (unsigned long)count, (unsigned long)resolved,
             (unsigned long)lookup_errors,
             (unsigned long)accounts_with_session_policy,
             (unsigned long)configured_time_fields);
    snprintf(result->expected, sizeof(result->expected),
             "effective_login_session_time_limits_reviewed");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_session_idle_daily_weekly_monthly_limits_for_host_role");
    snprintf(result->source, sizeof(result->source),
             "getpwent+login_getpwclass+login_getcaptime");
    return 0;
#else
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "login_session_policy_not_supported_on_this_platform");
    snprintf(result->source, sizeof(result->source), "FreeBSD_login_cap");
    return 0;
#endif
}



#define AUDIT_SSH_CONFIG_FILE_LIMIT 128U
#define AUDIT_SSH_CONFIG_DEPTH_LIMIT 8U
#define AUDIT_SSH_CONFIG_BYTES_LIMIT (1024U * 1024U)
#define AUDIT_SSH_CONFIG_LINE_LIMIT 4096U

#if defined(__FreeBSD__)
struct ssh_config_audit {
    char visited[AUDIT_SSH_CONFIG_FILE_LIMIT][PATH_MAX];
    size_t files;
    size_t include_patterns;
    size_t unsafe_files;
    size_t read_errors;
    int primary_config_missing;
    size_t bytes;
};

static int
ssh_config_path_seen(const struct ssh_config_audit *audit, const char *path)
{
    size_t i;
    for (i = 0; i < audit->files; i++) {
        if (strcmp(audit->visited[i], path) == 0)
            return 1;
    }
    return 0;
}

static int
ssh_config_audit_file(struct ssh_config_audit *audit, const char *path,
                      unsigned int depth)
{
    int fd;
    FILE *stream;
    struct stat st;
    char *line = NULL;
    size_t capacity = 0;
    ssize_t length;
    int failed = 0;

    if (depth > AUDIT_SSH_CONFIG_DEPTH_LIMIT ||
        audit->files >= AUDIT_SSH_CONFIG_FILE_LIMIT) {
        audit->read_errors++;
        return -1;
    }
    if (ssh_config_path_seen(audit, path))
        return 0;
    fd = path_open_file(path, O_RDONLY, 0);
    if (fd < 0) {
        if (depth == 0 && errno == ENOENT)
            audit->primary_config_missing = 1;
        else
            audit->unsafe_files++;
        return -1;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != 0 || (st.st_mode & 0022) != 0) {
        audit->unsafe_files++;
        close(fd);
        return -1;
    }
    if (st.st_size < 0 ||
        (uintmax_t)st.st_size > AUDIT_SSH_CONFIG_BYTES_LIMIT ||
        audit->bytes + (size_t)st.st_size > AUDIT_SSH_CONFIG_BYTES_LIMIT) {
        audit->read_errors++;
        close(fd);
        return -1;
    }
    if (strlen(path) >= sizeof(audit->visited[0])) {
        audit->read_errors++;
        close(fd);
        return -1;
    }
    snprintf(audit->visited[audit->files],
             sizeof(audit->visited[audit->files]), "%s", path);
    audit->files++;

    stream = fdopen(fd, "r");
    if (!stream) {
        audit->read_errors++;
        close(fd);
        return -1;
    }
    while ((length = getline(&line, &capacity, stream)) >= 0) {
        char *comment, *save = NULL, *directive, *pattern;
        if ((size_t)length > AUDIT_SSH_CONFIG_LINE_LIMIT ||
            audit->bytes + (size_t)length > AUDIT_SSH_CONFIG_BYTES_LIMIT) {
            audit->read_errors++;
            failed = 1;
            break;
        }
        audit->bytes += (size_t)length;
        comment = strchr(line, '#');
        if (comment)
            *comment = '\0';
        directive = strtok_r(line, " \t\r\n", &save);
        if (!directive || strcasecmp(directive, "Include") != 0)
            continue;
        pattern = strtok_r(NULL, " \t\r\n", &save);
        if (!pattern) {
            audit->read_errors++;
            failed = 1;
            continue;
        }
        while (pattern) {
            char absolute_pattern[PATH_MAX];
            glob_t matches;
            int grc;
            size_t i;

            audit->include_patterns++;
            if (strchr(pattern, '"') || strchr(pattern, '\'') ||
                strchr(pattern, '\\')) {
                audit->read_errors++;
                failed = 1;
                break;
            }
            if (pattern[0] == '/') {
                if (snprintf(absolute_pattern, sizeof(absolute_pattern),
                             "%s", pattern) >= (int)sizeof(absolute_pattern)) {
                    audit->read_errors++;
                    failed = 1;
                    break;
                }
            } else {                const char *last_slash = strrchr(path, '/');
                int written;
                if (!last_slash) {
                    audit->read_errors++;
                    failed = 1;
                    break;
                }
                if (last_slash == path)
                    written = snprintf(absolute_pattern,
                                       sizeof(absolute_pattern), "/%s",
                                       pattern);
                else
                    written = snprintf(absolute_pattern,
                                       sizeof(absolute_pattern), "%.*s/%s",
                                       (int)(last_slash - path), path,
                                       pattern);
                if (written < 0 ||
                    (size_t)written >= sizeof(absolute_pattern)) {
                    audit->read_errors++;
                    failed = 1;
                    break;
                }
            }
            memset(&matches, 0, sizeof(matches));
            grc = glob(absolute_pattern, GLOB_NOSORT, NULL, &matches);
            if (grc == GLOB_NOSPACE || grc == GLOB_ABORTED) {
                audit->read_errors++;
                failed = 1;
            } else if (grc == 0) {
                for (i = 0; i < matches.gl_pathc; i++) {
                    if (ssh_config_audit_file(audit, matches.gl_pathv[i],
                                              depth + 1) != 0)
                        failed = 1;
                }
            }
            globfree(&matches);
            pattern = strtok_r(NULL, " \t\r\n", &save);
        }
    }
    if (ferror(stream)) {
        audit->read_errors++;
        failed = 1;
    }
    free(line);
    fclose(stream);
    return failed ? -1 : 0;
}
#endif

static int
check_ssh_config_permissions(struct audit_check_result *result)
{
#if defined(__FreeBSD__)
    struct ssh_config_audit audit;
    int rc;

    if (!result)
        return -1;
    memset(&audit, 0, sizeof(audit));
    rc = ssh_config_audit_file(&audit, "/etc/ssh/sshd_config", 0);
    if (audit.files == 0) {
        result->status = audit.primary_config_missing ? AUDIT_STATUS_SKIP :
            (audit.unsafe_files ? AUDIT_STATUS_WARN : AUDIT_STATUS_ERROR);
        result->severity = result->status == AUDIT_STATUS_WARN ?
            AUDIT_SEVERITY_HIGH : AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 audit.primary_config_missing ?
                 "openssh_default_configuration_not_present" :
                 (audit.unsafe_files ?
                  "openssh_config_path_or_permissions_unsafe" :
                  "openssh_config_file_unavailable"));
        snprintf(result->evidence, sizeof(result->evidence),
                 "files_checked=0;unsafe_paths=%lu;read_errors=%lu",
                 (unsigned long)audit.unsafe_files,
                 (unsigned long)audit.read_errors);
        snprintf(result->source, sizeof(result->source),
                 "path_open_file+fstat");
        return result->status == AUDIT_STATUS_ERROR ? -1 : 0;
    }
    if (audit.unsafe_files != 0) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_config_permissions_or_path_risk_detected");
    } else if (audit.read_errors != 0 || rc != 0) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_config_include_inventory_incomplete");
    } else {
        result->status = AUDIT_STATUS_PASS;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_config_files_have_trusted_permissions");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "files_checked=%lu;include_patterns=%lu;unsafe_files=%lu;"
             "read_errors=%lu;bytes_scanned=%lu",
             (unsigned long)audit.files,
             (unsigned long)audit.include_patterns,
             (unsigned long)audit.unsafe_files,
             (unsigned long)audit.read_errors,
             (unsigned long)audit.bytes);
    snprintf(result->expected, sizeof(result->expected),
             "ssh_config_files_root_owned_and_not_group_or_world_writable");
    snprintf(result->recommendation, sizeof(result->recommendation),
             audit.unsafe_files ? "review_ssh_config_file_ownership_permissions_and_paths" :
             (audit.read_errors ? "review_ssh_config_include_inventory_completeness" : "none"));
    snprintf(result->source, sizeof(result->source),
             "path_open_file+fstat+Include");
    return result->status == AUDIT_STATUS_ERROR ? -1 : 0;
#else
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "openssh_config_permissions_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "path_open_file+fstat");
    return 0;
#endif
}


#define AUDIT_SSHD_OUTPUT_MAX 65536U
#define AUDIT_SSHD_TIMEOUT_MS 5000

#if defined(__FreeBSD__)
static int
read_sshd_effective_config(char *output, size_t output_size)
{
    static char *const envp[] = {
        (char *)"PATH=/sbin:/bin:/usr/sbin:/usr/bin",
        (char *)"LC_ALL=C", NULL
    };
    struct stat config_stat;
    static char *const argv[] = {
        (char *)"sshd", (char *)"-T", (char *)"-f",
        (char *)"/etc/ssh/sshd_config", NULL
    };
    struct timespec start, now;
    int config_fd = -1, pipefd[2] = {-1, -1};
    int flags, status = 0, child_done = 0, eof = 0;
    pid_t child = -1;
    size_t used = 0;

    if (!output || output_size < 2)
        return -1;
    output[0] = '\0';

    config_fd = open("/etc/ssh/sshd_config", O_RDONLY | O_NOFOLLOW);
    if (config_fd < 0)
        return errno == ENOENT ? 1 : -1;
    if (fstat(config_fd, &config_stat) != 0 ||
        !S_ISREG(config_stat.st_mode) || config_stat.st_uid != 0 ||
        (config_stat.st_mode & 0022) != 0) {
        close(config_fd);
        errno = EPERM;
        return -1;
    }
    close(config_fd);
    config_fd = -1;

    if (access("/usr/sbin/sshd", X_OK) != 0)
        return errno == ENOENT ? 1 : -1;
    if (pipe(pipefd) != 0)
        return -1;
    flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags < 0 || fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK) != 0)
        goto fail;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
        goto fail;

    child = fork();
    if (child < 0)
        goto fail;
    if (child == 0) {
        int nullfd;

        if (chdir("/etc/ssh") != 0)
            _exit(126);
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0)
            _exit(126);
        close(pipefd[1]);
        nullfd = open("/dev/null", O_WRONLY);
        if (nullfd >= 0) {
            (void)dup2(nullfd, STDERR_FILENO);
            if (nullfd != STDERR_FILENO)
                close(nullfd);
        }
        execve("/usr/sbin/sshd", argv, envp);
        _exit(127);
    }

    close(pipefd[1]);
    pipefd[1] = -1;
    while (!eof || !child_done) {
        struct pollfd pfd;
        int poll_result;
        pid_t waited;

        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
            goto terminate;
        if ((now.tv_sec - start.tv_sec) * 1000LL +
            (now.tv_nsec - start.tv_nsec) / 1000000LL >=
            AUDIT_SSHD_TIMEOUT_MS)
            goto terminate;

        pfd.fd = pipefd[0];
        pfd.events = POLLIN | POLLHUP;
        pfd.revents = 0;
        poll_result = poll(&pfd, 1, 100);
        if (poll_result < 0 && errno != EINTR)
            goto terminate;
        if (poll_result > 0) {
            for (;;) {
                ssize_t n;
                if (used + 1 >= output_size ||
                    used >= AUDIT_SSHD_OUTPUT_MAX)
                    goto terminate;
                n = read(pipefd[0], output + used,
                         output_size - used - 1);
                if (n > 0) {
                    used += (size_t)n;
                    output[used] = '\0';
                    continue;
                }
                if (n == 0)
                    eof = 1;
                else if (errno != EAGAIN && errno != EWOULDBLOCK &&
                         errno != EINTR)
                    goto terminate;
                break;
            }
        }
        waited = waitpid(child, &status, WNOHANG);
        if (waited == child)
            child_done = 1;
        else if (waited < 0 && errno != EINTR) {
            if (errno == ECHILD)
                child_done = 1;
            goto terminate;
        }
        if (child_done && eof)
            break;
    }
    close(pipefd[0]);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 || used == 0) {
        errno = EINVAL;
        return -1;
    }
    return 0;

terminate:
    /*
     * waitpid(WNOHANG) may already have reaped the child while a
     * descendant or inherited descriptor keeps the output pipe open.
     * Never signal a PID after its child has been reaped: it may have
     * been reused by an unrelated process.
     */
    if (!child_done && child > 0) {
        (void)kill(child, SIGKILL);
        while (waitpid(child, &status, 0) < 0 && errno == EINTR)
            ;
    }
fail:
    if (pipefd[0] >= 0)
        close(pipefd[0]);
    if (pipefd[1] >= 0)
        close(pipefd[1]);
    return -1;
}

static int
sshd_value(const char *output, const char *key,
           char *value, size_t value_size)
{
    const char *line = output;
    size_t key_len = strlen(key);

    while (*line) {
        const char *end = strchr(line, '\n');
        size_t length = end ? (size_t)(end - line) : strlen(line);
        if (length > key_len && strncmp(line, key, key_len) == 0 &&
            line[key_len] == ' ') {
            size_t value_len = length - key_len - 1;
            if (value_len == 0 || value_len >= value_size)
                return -1;
            memcpy(value, line + key_len + 1, value_len);
            value[value_len] = '\0';
            return 0;
        }
        if (!end)
            break;
        line = end + 1;
    }
    return -1;
}
#endif

#if defined(__FreeBSD__)
static int
sshd_access_list_count(const char *list)
{
    const char *p;
    int count = 0;
    if (!list)
        return -1;
    p = list;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        count++;
        while (*p && *p != ' ' && *p != '\t')
            p++;
    }
    return count;
}

static int
sshd_optional_value(const char *output, const char *key,
                    char *value, size_t value_size)
{
    const char *line = output;
    size_t key_len = strlen(key);
    while (*line) {
        const char *end = strchr(line, '\n');
        size_t length = end ? (size_t)(end - line) : strlen(line);
        if (length >= key_len && strncmp(line, key, key_len) == 0 &&
            (length == key_len || line[key_len] == ' ')) {
            size_t value_len = length > key_len ? length - key_len - 1 : 0;
            if (value_len >= value_size)
                return -1;
            if (value_len)
                memcpy(value, line + key_len + 1, value_len);
            value[value_len] = '\0';
            return 0;
        }
        if (!end)
            break;
        line = end + 1;
    }
    if (value_size == 0)
        return -1;
    value[0] = '\0';
    return 0;
}
#endif

#ifdef AUDIT_ENGINE_TESTING
int
audit_engine_test_ssh_access_list_count(const char *list)
{
#if defined(__FreeBSD__)
    return sshd_access_list_count(list);
#else
    (void)list;
    return -1;
#endif
}
#endif

static int
check_ssh_pam_configuration(struct audit_check_result *result)
{
#if defined(__FreeBSD__)
    char output[AUDIT_SSHD_OUTPUT_MAX + 1], use_pam[32];
    struct stat st;
    int fd, rc, enabled;

    if (!result)
        return -1;
    rc = read_sshd_effective_config(output, sizeof(output));
    if (rc == 1) {
        result->status = AUDIT_STATUS_SKIP;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_server_or_default_configuration_unavailable");
        snprintf(result->source, sizeof(result->source), "sshd_-T");
        return 0;
    }
    if (rc != 0 || sshd_value(output, "usepam", use_pam,
                              sizeof(use_pam)) != 0 ||
        (strcmp(use_pam, "yes") != 0 && strcmp(use_pam, "no") != 0)) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_pam_effective_policy_unavailable");
        snprintf(result->source, sizeof(result->source), "sshd_-T");
        return -1;
    }
    enabled = strcmp(use_pam, "yes") == 0;
    if (!enabled) {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_pam_integration_disabled");
        snprintf(result->evidence, sizeof(result->evidence),
                 "use_pam=0;pam_service_file_checked=0");
        snprintf(result->expected, sizeof(result->expected),
                 "openssh_pam_usage_matches_host_authentication_policy");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "review_pam_requirement_against_host_authentication_design");
        snprintf(result->source, sizeof(result->source), "sshd_-T");
        return 0;
    }

    fd = path_open_file("/etc/pam.d/sshd", O_RDONLY, 0);
    if (fd < 0) {
        if (errno == ENOENT) {
            result->status = AUDIT_STATUS_WARN;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "openssh_pam_service_file_missing");
            snprintf(result->evidence, sizeof(result->evidence),
                     "use_pam=1;pam_service_file_present=0");
            snprintf(result->recommendation, sizeof(result->recommendation),
                     "restore_or_configure_the_sshd_pam_service_for_host_policy");
            snprintf(result->source, sizeof(result->source), "/etc/pam.d/sshd");
            return 0;
        }
        if (errno == EPERM || errno == ELOOP) {
            result->status = AUDIT_STATUS_WARN;
            result->severity = AUDIT_SEVERITY_HIGH;
            snprintf(result->summary, sizeof(result->summary),
                     "openssh_pam_service_path_untrusted");
            snprintf(result->evidence, sizeof(result->evidence),
                     "use_pam=1;pam_service_file_opened=0");
            snprintf(result->recommendation, sizeof(result->recommendation),
                     "review_sshd_pam_path_parent_and_symlink_integrity");
            snprintf(result->source, sizeof(result->source),
                     "path_open_file+/etc/pam.d/sshd");
            return 0;
        }
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_pam_service_file_unreadable");
        snprintf(result->source, sizeof(result->source),
                 "path_open_file+/etc/pam.d/sshd");
        return -1;
    }
    if (fstat(fd, &st) != 0) {
        close(fd);
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_pam_service_file_metadata_unavailable");
        snprintf(result->source, sizeof(result->source), "path_open_file+fstat");
        return -1;
    }
    close(fd);

    if (!S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0022) != 0) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_pam_service_file_permissions_untrusted");
    } else if (st.st_size == 0) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_pam_service_file_empty");
    } else {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_pam_service_file_metadata_trusted");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "use_pam=1;pam_service_file_present=1;stack_content_evaluated=0;"
             "regular_file=%d;owner_root=%d;group_or_other_writable=%d;empty=%d",
             S_ISREG(st.st_mode) ? 1 : 0, st.st_uid == 0 ? 1 : 0,
             (st.st_mode & 0022) != 0 ? 1 : 0, st.st_size == 0 ? 1 : 0);
    snprintf(result->expected, sizeof(result->expected),
             "sshd_pam_service_file_is_root_owned_regular_and_not_group_or_other_writable");
    snprintf(result->recommendation, sizeof(result->recommendation),
             result->status == AUDIT_STATUS_INFO ?
             "review_pam_stack_modules_against_host_authentication_policy" :
             "review_and_correct_sshd_pam_service_file_manually");
    snprintf(result->source, sizeof(result->source),
             "sshd_-T+path_open_file+fstat");
    return 0;
#else
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "openssh_pam_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "sshd_-T+/etc/pam.d/sshd");
    return 0;
#endif
}

static int
check_ssh_access_restrictions(struct audit_check_result *result)
{
#if defined(__FreeBSD__)
    char output[AUDIT_SSHD_OUTPUT_MAX + 1];
    char allow_users[8192], allow_groups[8192];
    char deny_users[8192], deny_groups[8192];
    int au, ag, du, dg, rc;
    if (!result)
        return -1;
    rc = read_sshd_effective_config(output, sizeof(output));
    if (rc == 1) {
        result->status = AUDIT_STATUS_SKIP;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_server_or_default_configuration_unavailable");        snprintf(result->source, sizeof(result->source),
                 "/usr/sbin/sshd+/etc/ssh/sshd_config");
        return 0;
    }
    if (rc != 0 ||
        sshd_optional_value(output, "allowusers", allow_users, sizeof(allow_users)) != 0 ||
        sshd_optional_value(output, "allowgroups", allow_groups, sizeof(allow_groups)) != 0 ||
        sshd_optional_value(output, "denyusers", deny_users, sizeof(deny_users)) != 0 ||
        sshd_optional_value(output, "denygroups", deny_groups, sizeof(deny_groups)) != 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_access_restriction_query_incomplete");
        snprintf(result->source, sizeof(result->source), "sshd_-T");
        return -1;
    }
    au = sshd_access_list_count(allow_users);
    ag = sshd_access_list_count(allow_groups);
    du = sshd_access_list_count(deny_users);
    dg = sshd_access_list_count(deny_groups);
    if (au < 0 || ag < 0 || du < 0 || dg < 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_access_restriction_list_malformed");
        snprintf(result->source, sizeof(result->source), "sshd_-T");
        return -1;
    }
    result->status = (au || ag || du || dg) ?        AUDIT_STATUS_INFO : AUDIT_STATUS_WARN;
    result->severity = (au || ag || du || dg) ?        AUDIT_SEVERITY_INFO : AUDIT_SEVERITY_LOW;
    snprintf(result->summary, sizeof(result->summary),
             (au || ag || du || dg) ?
             "openssh_access_restrictions_configured" :
             "openssh_access_restrictions_not_configured");
    snprintf(result->evidence, sizeof(result->evidence),
             "allow_users=%d;allow_groups=%d;deny_users=%d;deny_groups=%d",
             au, ag, du, dg);
    snprintf(result->expected, sizeof(result->expected),
             "ssh_access_allow_and_deny_policy_reviewed");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (au || ag || du || dg) ? "review_access_lists_for_host_role" :
             "consider_allowusers_or_allowgroups_for_restricted_access");
    snprintf(result->source, sizeof(result->source), "sshd_-T");
    return 0;
#else
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "openssh_access_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "sshd_-T");
    return 0;
#endif
}

#if defined(__FreeBSD__)
static int
ssh_weak_algorithm_count(const char *list, int kind)
{
    static const char *const weak_ciphers[] = {
        "3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
        "arcfour", "arcfour128", "arcfour256", "blowfish-cbc",
        "cast128-cbc", NULL
    };
    static const char *const weak_macs[] = {
        "hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96",
        "hmac-sha1-etm@openssh.com",
        "umac-64@openssh.com", "umac-64-etm@openssh.com", NULL
    };
    static const char *const weak_kex[] = {
        "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1", NULL
    };
    const char *const *weak;
    char *copy, *save = NULL, *token;
    int count = 0;
    if (!list || !*list || kind < 0 || kind > 2)
        return -1;
    weak = kind == 0 ? weak_ciphers : (kind == 1 ? weak_macs : weak_kex);
    copy = strdup(list);
    if (!copy)
        return -1;
    for (token = strtok_r(copy, ",", &save); token;
         token = strtok_r(NULL, ",", &save)) {
        const char *const *candidate;
        if (!*token) {
            free(copy);
            return -1;
        }
        for (candidate = weak; *candidate; candidate++) {
            if (strcmp(token, *candidate) == 0) {
                count++;
                break;
            }
        }
    }
    free(copy);
    return count;
}
#endif

#ifdef AUDIT_ENGINE_TESTING
int
audit_engine_test_ssh_weak_algorithms(const char *list, int kind)
{
#if defined(__FreeBSD__)
    return ssh_weak_algorithm_count(list, kind);
#else
    (void)list;
    (void)kind;
    return -1;
#endif
}
#endif

static int
check_ssh_crypto_algorithms(struct audit_check_result *result)
{
#if defined(__FreeBSD__)
    char output[AUDIT_SSHD_OUTPUT_MAX + 1];
    char ciphers[8192], macs[8192], kex[8192];
    int weak_ciphers, weak_macs, weak_kex, rc;
    if (!result)
        return -1;
    rc = read_sshd_effective_config(output, sizeof(output));
    if (rc == 1) {
        result->status = AUDIT_STATUS_SKIP;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_server_or_default_configuration_unavailable");
        snprintf(result->source, sizeof(result->source),
                 "/usr/sbin/sshd+/etc/ssh/sshd_config");
        return 0;
    }
    if (rc != 0 ||
        sshd_value(output, "ciphers", ciphers, sizeof(ciphers)) != 0 ||
        sshd_value(output, "macs", macs, sizeof(macs)) != 0 ||
        sshd_value(output, "kexalgorithms", kex, sizeof(kex)) != 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_crypto_configuration_query_incomplete");
        snprintf(result->source, sizeof(result->source), "sshd_-T");
        return -1;
    }
    weak_ciphers = ssh_weak_algorithm_count(ciphers, 0);
    weak_macs = ssh_weak_algorithm_count(macs, 1);
    weak_kex = ssh_weak_algorithm_count(kex, 2);
    if (weak_ciphers < 0 || weak_macs < 0 || weak_kex < 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_crypto_algorithm_list_malformed");
        snprintf(result->source, sizeof(result->source), "sshd_-T");
        return -1;
    }
    result->status = (weak_ciphers || weak_macs || weak_kex) ?
        AUDIT_STATUS_WARN : AUDIT_STATUS_PASS;
    result->severity = (weak_ciphers || weak_kex) ?
        AUDIT_SEVERITY_MEDIUM :
        (weak_macs ? AUDIT_SEVERITY_LOW : AUDIT_SEVERITY_INFO);
    snprintf(result->summary, sizeof(result->summary),
             (weak_ciphers || weak_macs || weak_kex) ?
             "openssh_legacy_crypto_algorithms_enabled" :
             "openssh_crypto_algorithms_meet_audited_baseline");
    snprintf(result->evidence, sizeof(result->evidence),
             "weak_ciphers=%d;weak_macs=%d;weak_kex_algorithms=%d",
             weak_ciphers, weak_macs, weak_kex);
    snprintf(result->expected, sizeof(result->expected),
             "no_legacy_cbc_arcfour_weak_mac_or_sha1_kex_algorithms");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (weak_ciphers || weak_macs || weak_kex) ?
             "review_legacy_ssh_algorithms_against_client_compatibility" :
             "none");
    snprintf(result->source, sizeof(result->source), "sshd_-T");
    return 0;
#else
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "openssh_crypto_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "sshd_-T");
    return 0;
#endif
}

static int
ssh_root_login_needs_review(const char *value)
{
    if (!value)
        return 1;
    return strcmp(value, "no") != 0;
}

#ifdef AUDIT_ENGINE_TESTING
int
audit_engine_test_ssh_root_login_needs_review(const char *value)
{
    return ssh_root_login_needs_review(value);
}
#endif

static int
ssh_authentication_policy_needs_review(int root_login, int password_auth,
    int publickey_auth, int empty_passwords)
{
    return root_login || password_auth || !publickey_auth || empty_passwords;
}

#ifdef AUDIT_ENGINE_TESTING
int
audit_engine_test_ssh_authentication_policy_needs_review(int root_login,
    int password_auth, int publickey_auth, int empty_passwords)
{
    return ssh_authentication_policy_needs_review(root_login, password_auth,
        publickey_auth, empty_passwords);
}
#endif

static int
ssh_max_auth_tries_needs_review(const char *value)
{
    char *end = NULL;
    long attempts;

    if (!value || value[0] == '\0')
        return 1;
    errno = 0;
    attempts = strtol(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' ||
        attempts < 1 || attempts > 4)
        return 1;
    return 0;
}

#ifdef AUDIT_ENGINE_TESTING
int
audit_engine_test_ssh_max_auth_tries_needs_review(const char *value)
{
    return ssh_max_auth_tries_needs_review(value);
}
#endif

static int
ssh_login_grace_time_needs_review(const char *value)
{
    char *end = NULL;
    long amount, multiplier = 1;

    if (!value || value[0] == '\0')
        return 1;
    errno = 0;
    amount = strtol(value, &end, 10);
    if (errno != 0 || end == value || amount < 0)
        return 1;
    if (*end == 's' && end[1] == '\0')
        multiplier = 1;
    else if (*end == 'm' && end[1] == '\0')
        multiplier = 60;
    else if (*end == 'h' && end[1] == '\0')
        multiplier = 3600;
    else if (*end == 'd' && end[1] == '\0')
        multiplier = 86400;
    else if (*end != '\0')
        return 1;
    if (amount > 60 / multiplier)
        return 1;
    return amount == 0;
}

#ifdef AUDIT_ENGINE_TESTING
int
audit_engine_test_ssh_login_grace_time_needs_review(const char *value)
{
    return ssh_login_grace_time_needs_review(value);
}
#endif

static int
ssh_forwarding_policy_needs_review(int tcp, int agent, int x11)
{
    return tcp || agent || x11;
}

#ifdef AUDIT_ENGINE_TESTING
int
audit_engine_test_ssh_forwarding_policy_needs_review(int tcp, int agent,
    int x11)
{
    return ssh_forwarding_policy_needs_review(tcp, agent, x11);
}
#endif

static int
ssh_gateway_ports_needs_review(const char *value)
{
    if (!value)
        return 1;
    return strcmp(value, "no") != 0;
}

#ifdef AUDIT_ENGINE_TESTING
int
audit_engine_test_ssh_gateway_ports_needs_review(const char *value)
{
    return ssh_gateway_ports_needs_review(value);
}
#endif

static int
ssh_user_environment_needs_review(const char *value)
{
    if (!value)
        return 1;
    if (strcmp(value, "no") == 0)
        return 0;
    return 1;
}

static int
ssh_user_rc_needs_review(const char *value)
{
    if (!value)
        return 1;
    return strcmp(value, "no") != 0;
}

static int
ssh_tunnel_needs_review(const char *value)
{
    if (!value)
        return 1;
    return strcmp(value, "no") != 0;
}

static int
ssh_strict_modes_needs_review(const char *value)
{
    if (!value)
        return 1;
    return strcmp(value, "yes") != 0;
}

static int
ssh_max_sessions_needs_review(const char *value)
{
    char *end = NULL;
    long sessions;

    if (!value || value[0] == '\0')
        return 1;
    errno = 0;
    sessions = strtol(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' ||
        sessions < 1 || sessions > 10)
        return 1;
    return 0;
}

static int
ssh_log_level_needs_review(const char *value)
{
    if (!value)
        return 1;
    return strcmp(value, "VERBOSE") != 0;
}

static int
ssh_accept_env_needs_review(const char *value)
{
    int count;

    if (!value)
        return 1;
    count = sshd_access_list_count(value);
    return count < 0 || count > 0;
}

static int
ssh_expose_auth_info_needs_review(const char *value)
{
    if (!value)
        return 1;
    return strcmp(value, "no") != 0;
}

static int
ssh_permit_open_needs_review(const char *value)
{
    if (!value || value[0] == '\0')
        return 1;
    return strcmp(value, "any") == 0;
}

static int
ssh_permit_listen_needs_review(const char *value)
{
    if (!value || value[0] == '\0')
        return 1;
    return strcmp(value, "any") == 0;
}

static int
ssh_disable_forwarding_needs_review(const char *value)
{
    if (!value)
        return 1;
    return strcmp(value, "yes") != 0;
}

static int
ssh_disable_forwarding_is_effective(const char *value)
{
    return value && strcmp(value, "yes") == 0;
}

#ifdef AUDIT_ENGINE_TESTING
int
audit_engine_test_ssh_disable_forwarding_is_effective(const char *value)
{
    return ssh_disable_forwarding_is_effective(value);
}
#endif

static int
ssh_authentication_methods_needs_review(const char *value)
{
    const unsigned char *p;

    if (!value || value[0] == '\0')
        return 1;
    if (strcmp(value, "any") == 0)
        return 1;
    for (p = (const unsigned char *)value; *p; ++p) {
        if (!((*p >= 'a' && *p <= 'z') ||
              (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') ||
              *p == '_' || *p == '-' || *p == ',' ||
              *p == ':' || *p == ' '))
            return 1;
    }
    return 0;
}

static int
ssh_keyboard_interactive_authentication_needs_review(const char *value)
{
    if (!value)
        return 1;
    return strcmp(value, "no") != 0;
}

static int
ssh_gssapi_authentication_needs_review(const char *value)
{
    if (!value)
        return 1;
    return strcmp(value, "no") != 0;
}

static int
ssh_hostbased_authentication_needs_review(const char *value)
{
    if (!value)
        return 1;
    return strcmp(value, "no") != 0;
}

static int
ssh_max_startups_needs_review(const char *value)
{
    char *end = NULL;
    long start, rate, full;

    if (!value || value[0] == '\0')
        return 1;
    errno = 0;
    start = strtol(value, &end, 10);
    if (errno != 0 || end == value || *end != ':')
        return 1;
    value = end + 1;
    errno = 0;
    rate = strtol(value, &end, 10);
    if (errno != 0 || end == value || *end != ':')
        return 1;
    value = end + 1;
    errno = 0;
    full = strtol(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0')
        return 1;
    if (start < 1 || start > 10 || rate < 1 || rate > 30 ||
        full < 1 || full > 100 || start > full)
        return 1;
    return 0;
}

static int
ssh_stream_local_forwarding_needs_review(const char *value)
{
    if (!value)
        return 1;
    return strcmp(value, "no") != 0;
}

static int
ssh_client_alive_interval_needs_review(const char *value)
{
    char *end = NULL;
    long seconds;

    if (!value || value[0] == '\0')
        return 1;
    errno = 0;
    seconds = strtol(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' ||
        seconds < 1 || seconds > 900)
        return 1;
    return 0;
}

static int
ssh_client_alive_count_max_needs_review(const char *value)
{
    char *end = NULL;
    long count;

    if (!value || value[0] == '\0')
        return 1;
    errno = 0;
    count = strtol(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' ||
        count < 1 || count > 3)
        return 1;
    return 0;
}

#ifdef AUDIT_ENGINE_TESTING
int
audit_engine_test_ssh_user_environment_needs_review(const char *value)
{
    return ssh_user_environment_needs_review(value);
}

int
audit_engine_test_ssh_user_rc_needs_review(const char *value)
{
    return ssh_user_rc_needs_review(value);
}

int
audit_engine_test_ssh_tunnel_needs_review(const char *value)
{
    return ssh_tunnel_needs_review(value);
}

int
audit_engine_test_ssh_strict_modes_needs_review(const char *value)
{
    return ssh_strict_modes_needs_review(value);
}

int
audit_engine_test_sshd_strict_modes_value(const char *output,
    char *value, size_t value_size)
{
    return sshd_value(output, "strictmodes", value, value_size);
}

int
audit_engine_test_ssh_max_sessions_needs_review(const char *value)
{
    return ssh_max_sessions_needs_review(value);
}

int
audit_engine_test_ssh_log_level_needs_review(const char *value)
{
    return ssh_log_level_needs_review(value);
}

int
audit_engine_test_ssh_accept_env_needs_review(const char *value)
{
    return ssh_accept_env_needs_review(value);
}

int
audit_engine_test_ssh_expose_auth_info_needs_review(const char *value)
{
    return ssh_expose_auth_info_needs_review(value);
}

int
audit_engine_test_ssh_permit_open_needs_review(const char *value)
{
    return ssh_permit_open_needs_review(value);
}

int
audit_engine_test_ssh_permit_listen_needs_review(const char *value)
{
    return ssh_permit_listen_needs_review(value);
}

int
audit_engine_test_ssh_disable_forwarding_needs_review(const char *value)
{
    return ssh_disable_forwarding_needs_review(value);
}

int
audit_engine_test_ssh_authentication_methods_needs_review(const char *value)
{
    return ssh_authentication_methods_needs_review(value);
}

int
audit_engine_test_ssh_keyboard_interactive_authentication_needs_review(const char *value)
{
    return ssh_keyboard_interactive_authentication_needs_review(value);
}

int
audit_engine_test_ssh_gssapi_authentication_needs_review(const char *value)
{
    return ssh_gssapi_authentication_needs_review(value);
}

int
audit_engine_test_ssh_hostbased_authentication_needs_review(const char *value)
{
    return ssh_hostbased_authentication_needs_review(value);
}

int
audit_engine_test_ssh_max_startups_needs_review(const char *value)
{
    return ssh_max_startups_needs_review(value);
}

int
audit_engine_test_ssh_stream_local_forwarding_needs_review(const char *value)
{
    return ssh_stream_local_forwarding_needs_review(value);
}

int
audit_engine_test_ssh_client_alive_interval_needs_review(const char *value)
{
    return ssh_client_alive_interval_needs_review(value);
}

int
audit_engine_test_ssh_client_alive_count_max_needs_review(const char *value)
{
    return ssh_client_alive_count_max_needs_review(value);
}
#endif

static int
check_ssh_authentication_policy(struct audit_check_result *result)
{
#if defined(__FreeBSD__)
    char output[AUDIT_SSHD_OUTPUT_MAX + 1];
    char permit_root[64], password_auth[16], publickey_auth[16];
    char empty_passwords[16];
    char tcp_forwarding[16], agent_forwarding[16], x11_forwarding[16];
    char max_auth_tries[16], login_grace_time[32], gateway_ports[32];
    char permit_user_environment[16], permit_user_rc[16], permit_tunnel[32];
    char strict_modes[16], stream_local_forwarding[16], max_startups[64];
    char hostbased_authentication[16], gssapi_authentication[16];
    char keyboard_interactive_authentication[16];
    char authentication_methods[128], max_sessions[16], log_level[32];
    char accept_env[256], expose_auth_info[16];
    char permit_open[512], permit_listen[512];
    char disable_forwarding[16];
    char client_alive_interval[16], client_alive_count_max[16];
    int root_enabled, password_enabled, publickey_enabled;
    int empty_passwords_enabled, max_auth_tries_review;
    int login_grace_time_review, authentication_review, forwarding_review;
    int gateway_ports_review, user_environment_review, user_rc_review;
    int tunnel_review, strict_modes_review, logging_review, accept_env_review;
    int client_alive_review, expose_auth_info_review;
    int permit_open_review, permit_listen_review;
    int disable_forwarding_review, forwarding_disabled;
    int tcp_enabled, agent_enabled, x11_enabled;
    int rc;

    if (!result)
        return -1;
    rc = read_sshd_effective_config(output, sizeof(output));
    if (rc == 1) {
        result->status = AUDIT_STATUS_SKIP;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_server_or_default_configuration_unavailable");
        snprintf(result->source, sizeof(result->source),
                 "/usr/sbin/sshd+/etc/ssh/sshd_config");
        return 0;
    }
    if (rc != 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_effective_configuration_query_failed");
        snprintf(result->source, sizeof(result->source),
                 "sshd_-T");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "review_sshd_config_permissions_syntax_and_includes");
        return -1;
    }
    if (sshd_value(output, "permitrootlogin", permit_root,
                   sizeof(permit_root)) != 0 ||
        sshd_value(output, "passwordauthentication", password_auth,
                   sizeof(password_auth)) != 0 ||
        sshd_value(output, "pubkeyauthentication", publickey_auth,
                   sizeof(publickey_auth)) != 0 ||
        sshd_value(output, "permitemptypasswords", empty_passwords,
                   sizeof(empty_passwords)) != 0 ||
        sshd_value(output, "allowtcpforwarding", tcp_forwarding,
                   sizeof(tcp_forwarding)) != 0 ||
        sshd_value(output, "allowagentforwarding", agent_forwarding,
                   sizeof(agent_forwarding)) != 0 ||
        sshd_value(output, "x11forwarding", x11_forwarding,
                   sizeof(x11_forwarding)) != 0 ||
        sshd_value(output, "maxauthtries", max_auth_tries,
                   sizeof(max_auth_tries)) != 0 ||
        sshd_value(output, "logingracetime", login_grace_time,
                   sizeof(login_grace_time)) != 0 ||
        sshd_value(output, "gatewayports", gateway_ports,
                   sizeof(gateway_ports)) != 0 ||
        sshd_value(output, "permituserenvironment", permit_user_environment,
                   sizeof(permit_user_environment)) != 0 ||
        sshd_value(output, "permituserrc", permit_user_rc,
                   sizeof(permit_user_rc)) != 0 ||
        sshd_value(output, "permittunnel", permit_tunnel,
                   sizeof(permit_tunnel)) != 0 ||
        sshd_value(output, "strictmodes", strict_modes,
                   sizeof(strict_modes)) != 0 ||
        sshd_value(output, "allowstreamlocalforwarding", stream_local_forwarding,
                   sizeof(stream_local_forwarding)) != 0 ||
        sshd_value(output, "maxstartups", max_startups,
                   sizeof(max_startups)) != 0 ||
        sshd_value(output, "hostbasedauthentication", hostbased_authentication,
                   sizeof(hostbased_authentication)) != 0 ||
        sshd_value(output, "gssapiauthentication", gssapi_authentication,
                   sizeof(gssapi_authentication)) != 0 ||
        sshd_value(output, "kbdinteractiveauthentication",
                   keyboard_interactive_authentication,
                   sizeof(keyboard_interactive_authentication)) != 0 ||
        sshd_value(output, "authenticationmethods", authentication_methods,
                   sizeof(authentication_methods)) != 0 ||
        sshd_value(output, "maxsessions", max_sessions,
                   sizeof(max_sessions)) != 0 ||
        sshd_value(output, "loglevel", log_level,
                   sizeof(log_level)) != 0 ||
        sshd_optional_value(output, "acceptenv", accept_env,
                   sizeof(accept_env)) != 0 ||
        sshd_value(output, "exposeauthinfo", expose_auth_info,
                   sizeof(expose_auth_info)) != 0 ||
        sshd_value(output, "permitopen", permit_open,
                   sizeof(permit_open)) != 0 ||
        sshd_value(output, "permitlisten", permit_listen,
                   sizeof(permit_listen)) != 0 ||
        sshd_value(output, "disableforwarding", disable_forwarding,
                   sizeof(disable_forwarding)) != 0 ||
        sshd_value(output, "clientaliveinterval", client_alive_interval,
                   sizeof(client_alive_interval)) != 0 ||
        sshd_value(output, "clientalivecountmax", client_alive_count_max,
                   sizeof(client_alive_count_max)) != 0) {
        result->status = AUDIT_STATUS_ERROR;
        snprintf(result->summary, sizeof(result->summary),
                 "openssh_effective_configuration_incomplete");
        snprintf(result->source, sizeof(result->source), "sshd_-T");
        return -1;
    }

    root_enabled = ssh_root_login_needs_review(permit_root);
    password_enabled = strcmp(password_auth, "yes") == 0;
    publickey_enabled = strcmp(publickey_auth, "yes") == 0;
    empty_passwords_enabled = strcmp(empty_passwords, "yes") == 0;
    tcp_enabled = strcmp(tcp_forwarding, "no") != 0;
    agent_enabled = strcmp(agent_forwarding, "yes") == 0;
    x11_enabled = strcmp(x11_forwarding, "yes") == 0;
    max_auth_tries_review = ssh_max_auth_tries_needs_review(max_auth_tries);
    login_grace_time_review = ssh_login_grace_time_needs_review(login_grace_time);
    authentication_review = ssh_authentication_policy_needs_review(root_enabled,
        password_enabled, publickey_enabled, empty_passwords_enabled) ||
        max_auth_tries_review || login_grace_time_review;
    forwarding_disabled = ssh_disable_forwarding_is_effective(disable_forwarding);
    forwarding_review = !forwarding_disabled &&
        (ssh_forwarding_policy_needs_review(tcp_enabled,
         agent_enabled, x11_enabled) ||
         ssh_stream_local_forwarding_needs_review(stream_local_forwarding));
    gateway_ports_review = !forwarding_disabled &&
        ssh_gateway_ports_needs_review(gateway_ports);
    user_environment_review = ssh_user_environment_needs_review(permit_user_environment);
    user_rc_review = ssh_user_rc_needs_review(permit_user_rc);
    tunnel_review = !forwarding_disabled &&
        ssh_tunnel_needs_review(permit_tunnel);
    strict_modes_review = ssh_strict_modes_needs_review(strict_modes);
    logging_review = ssh_log_level_needs_review(log_level);
    accept_env_review = ssh_accept_env_needs_review(accept_env);
    expose_auth_info_review =
        ssh_expose_auth_info_needs_review(expose_auth_info);
    permit_open_review = !forwarding_disabled &&
        ssh_permit_open_needs_review(permit_open);
    permit_listen_review = !forwarding_disabled &&
        ssh_permit_listen_needs_review(permit_listen);
    disable_forwarding_review =
        ssh_disable_forwarding_needs_review(disable_forwarding);
    client_alive_review =
        ssh_client_alive_interval_needs_review(client_alive_interval) ||
        ssh_client_alive_count_max_needs_review(client_alive_count_max);

    authentication_review = authentication_review ||
        ssh_max_startups_needs_review(max_startups) ||
        ssh_hostbased_authentication_needs_review(hostbased_authentication) ||
        ssh_gssapi_authentication_needs_review(gssapi_authentication) ||
        ssh_keyboard_interactive_authentication_needs_review(
            keyboard_interactive_authentication) ||
        ssh_authentication_methods_needs_review(authentication_methods) ||
        ssh_max_sessions_needs_review(max_sessions);
    result->status = (authentication_review || forwarding_review ||
        gateway_ports_review || user_environment_review || user_rc_review ||
        tunnel_review || strict_modes_review || client_alive_review || logging_review || accept_env_review ||
        expose_auth_info_review || permit_open_review ||
        permit_listen_review || disable_forwarding_review) ?
        AUDIT_STATUS_WARN : AUDIT_STATUS_INFO;
    result->severity = strcmp(permit_root, "yes") == 0 ?
        AUDIT_SEVERITY_HIGH :
        (authentication_review ? AUDIT_SEVERITY_MEDIUM :
         ((forwarding_review || gateway_ports_review || user_environment_review ||
           user_rc_review || tunnel_review || strict_modes_review || client_alive_review || logging_review || accept_env_review ||
          expose_auth_info_review || permit_open_review ||
           permit_listen_review || disable_forwarding_review) ? AUDIT_SEVERITY_LOW : AUDIT_SEVERITY_INFO));
    snprintf(result->summary, sizeof(result->summary),
             result->status == AUDIT_STATUS_WARN ?
             "openssh_authentication_policy_needs_review" :
             "openssh_authentication_policy_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "root_login=%s;password_auth=%s;publickey_auth=%s;"
             "empty_passwords=%s;tcp_forwarding=%s;agent_forwarding=%s;"
             "x11_forwarding=%s;max_auth_tries=%s;login_grace_time=%s;max_startups=%s;hostbased_auth=%s;gssapi_auth=%s;kbd_interactive_auth=%s;authentication_methods=%s;max_sessions=%s;gateway_ports=%s;permit_user_environment=%s;permit_user_rc=%s;permit_tunnel=%s;strict_modes=%s;stream_local_forwarding=%s;client_alive_interval=%s;client_alive_count_max=%s;log_level=%s;accept_env=%s;expose_auth_info=%s;permit_open=%s;permit_listen=%s;disable_forwarding=%s",
             permit_root,
             password_enabled ? "enabled" : "disabled",
             publickey_enabled ? "enabled" : "disabled",
             empty_passwords_enabled ? "enabled" : "disabled",
             tcp_enabled ? "enabled" : "disabled",
             agent_enabled ? "enabled" : "disabled",
             x11_enabled ? "enabled" : "disabled", max_auth_tries,
             login_grace_time, max_startups, hostbased_authentication, gssapi_authentication, keyboard_interactive_authentication, authentication_methods, max_sessions, gateway_ports, permit_user_environment,
             permit_user_rc, permit_tunnel, strict_modes, stream_local_forwarding,
             client_alive_interval, client_alive_count_max, log_level, accept_env,
             expose_auth_info, permit_open, permit_listen, disable_forwarding);
    snprintf(result->expected, sizeof(result->expected),
             "ssh_authentication_and_forwarding_policy_reviewed");
    snprintf(result->recommendation, sizeof(result->recommendation),
             result->status == AUDIT_STATUS_WARN ?
             "review_root_login_password_auth_empty_passwords_publickey_hostbased_gssapi_keyboard_interactive_authentication_methods_session_limits_and_ssh_log_level" :
             "review_ssh_tcp_agent_x11_and_stream_local_forwarding_gateway_ports_user_environment_user_rc_tunneling_strict_modes_idle_session_timeouts_verbose_authentication_logging_and_client_environment_forwarding_auth_info_exposure_and_tcp_and_reverse_tunnel_destinations_and_global_forwarding_policy_against_host_role");
    snprintf(result->source, sizeof(result->source), "sshd_-T");
    return 0;
#else
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "openssh_effective_configuration_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "sshd_-T");
    return 0;
#endif
}


#if defined(__FreeBSD__)
static int
authkey_open_home(const char *home, uid_t uid)
{
    char copy[PATH_MAX], resolved[PATH_MAX], *p;
    int current;
    struct stat st;

    if (!home || home[0] != '/' || !realpath(home, resolved) ||
        strlen(resolved) >= sizeof(copy)) {
        if (errno == 0)
            errno = EINVAL;
        return -1;
    }
    snprintf(copy, sizeof(copy), "%s", resolved);
    current = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (current < 0)
        return -1;
    if (fstat(current, &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != 0 || (st.st_mode & 0022) != 0) {
        close(current);
        errno = EPERM;
        return -1;
    }
    p = copy + 1;
    while (*p) {
        char *end;
        int next, has_more;
        while (*p == '/')
            p++;
        if (!*p)
            break;
        end = p;
        while (*end && *end != '/')
            end++;
        if ((size_t)(end - p) > NAME_MAX ||
            (end - p == 1 && p[0] == '.') ||
            (end - p == 2 && p[0] == '.' && p[1] == '.')) {
            close(current);
            errno = EINVAL;
            return -1;
        }
        has_more = (*end != '\0');
        if (has_more)
            *end = '\0';
        next = openat(current, p,
                      O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            close(current);
            return -1;
        }
        if (fstat(next, &st) != 0 || !S_ISDIR(st.st_mode) ||
            (st.st_uid != 0 && st.st_uid != uid) ||
            (st.st_mode & 0022) != 0) {
            close(next);
            close(current);
            errno = EPERM;
            return -1;
        }
        close(current);
        current = next;
        if (!has_more)
            break;
        p = end + 1;
    }
    return current;
}

static int
authkey_noninteractive_shell(const char *shell)
{
    const char *base;

    if (!shell || shell[0] == '\0')
        return 0;
    base = strrchr(shell, '/');
    base = base ? base + 1 : shell;
    return strcmp(base, "nologin") == 0 || strcmp(base, "false") == 0;
}

#ifdef AUDIT_ENGINE_TESTING
int
audit_engine_test_bsm_count_auditd_processes(const char *input, size_t *count)
{
    char *copy;
    int rc;

    if (!input || !count)
        return -1;
    copy = strdup(input);
    if (!copy)
        return -1;
    rc = bsm_count_auditd_processes(copy, count);
    free(copy);
    return rc;
}

int
audit_engine_test_authorized_key_noninteractive_shell(const char *shell)
{
    return authkey_noninteractive_shell(shell);
}
#endif

static int
authkey_risky_options(const char *line)
{
    char field[2048];
    const char *p = line;
    size_t n = 0, start = 0, i;
    int quoted = 0, escaped = 0, has_option = 0, risky = 0;

    if (!line)
        return -1;
    while (*p && *p != '\n' && *p != '\r') {
        if (escaped)
            escaped = 0;
        else if (*p == '\\' && quoted)
            escaped = 1;
        else if (*p == '"')
            quoted = !quoted;
        else if ((*p == ' ' || *p == '\t') && !quoted)
            break;
        if (n + 1 >= sizeof(field))
            return -1;
        field[n++] = *p++;
    }
    if (quoted || escaped)
        return -1;
    field[n] = '\0';

    /*
     * The first authorized_keys field is either an options list or a key
     * type. Parse comma-separated option names exactly; substring matching
     * misclassified values such as environment-like text inside from=.
     */
    for (i = 0; i <= n; i++) {
        if (i < n && field[i] == '"')
            quoted = !quoted;
        else if (i < n && field[i] == '\\' && quoted) {
            if (i + 1 < n)
                i++;
        } else if (i == n || (field[i] == ',' && !quoted)) {
            size_t end = i, eq = start, key_len;

            while (eq < end && field[eq] != '=')
                eq++;
            if (eq < end) {
                has_option = 1;
                key_len = eq - start;
                if ((key_len == sizeof("command") - 1 &&
                     memcmp(field + start, "command", key_len) == 0) ||
                    (key_len == sizeof("environment") - 1 &&
                     memcmp(field + start, "environment", key_len) == 0))
                    risky = 1;
            }
            start = i + 1;
        }
    }
    if (quoted)
        return -1;
    return has_option ? risky : 0;
}

#ifdef AUDIT_ENGINE_TESTING
int
audit_engine_test_authorized_key_options(const char *line)
{
    return authkey_risky_options(line);
}
#endif

static int
check_authorized_keys(struct audit_check_result *result)
{
    struct passwd *pw;
    size_t accounts = 0, files = 0, missing = 0, unsafe = 0, errors = 0;
    size_t risky = 0, bytes = 0, skipped = 0, noninteractive = 0;
    size_t unsafe_home = 0, unsafe_ssh_dir = 0, unsafe_key_file = 0;

    if (!result)
        return -1;
    setpwent();
    while ((pw = getpwent()) != NULL) {
        int homefd = -1, sshfd = -1;
        struct stat st;
        const char *names[] = { "authorized_keys", "authorized_keys2" };
        size_t i;
        char path[PATH_MAX];
        if (++accounts > AUDIT_ACCOUNT_LIMIT) {
            endpwent();
            result->status = AUDIT_STATUS_ERROR;
            snprintf(result->summary, sizeof(result->summary),
                     "authorized_keys_account_limit_exceeded");
            snprintf(result->source, sizeof(result->source), "getpwent+openat");
            return -1;
        }
        /*
         * Service accounts with an explicit nologin/false shell cannot
         * establish an interactive SSH session; their spool/data homes
         * are outside this authorized_keys inventory.
         */
        if (authkey_noninteractive_shell(pw->pw_shell)) {
            skipped++;
            noninteractive++;
            continue;
        }
        if (!pw->pw_dir || pw->pw_dir[0] != '/' ||
            snprintf(path, sizeof(path), "%s/.ssh", pw->pw_dir) >= (int)sizeof(path)) {
            skipped++;
            continue;
        }
        /* Require a canonical, symlink-free home and .ssh path. */
        homefd = authkey_open_home(pw->pw_dir, pw->pw_uid);
        if (homefd < 0) {
            if (errno == ENOENT) skipped++; else { unsafe++; unsafe_home++; }
            continue;
        }
        if (fstat(homefd, &st) != 0 || !S_ISDIR(st.st_mode) ||
            (st.st_uid != 0 && st.st_uid != pw->pw_uid) ||
            (st.st_mode & 0022) != 0) {
            unsafe++;
            unsafe_home++;
            close(homefd);
            continue;
        }        sshfd = openat(homefd, ".ssh",
                       O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(homefd);
        if (sshfd < 0) {
            if (errno == ENOENT) skipped++; else { unsafe++; unsafe_ssh_dir++; }
            continue;
        }
        if (fstat(sshfd, &st) != 0 || !S_ISDIR(st.st_mode) ||
            (st.st_uid != 0 && st.st_uid != pw->pw_uid) ||
            (st.st_mode & 0022) != 0) {
            unsafe++;
            unsafe_ssh_dir++;
            close(sshfd);
            continue;
        }
        for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            int fd = openat(sshfd, names[i],
                            O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            FILE *fp;
            char *line = NULL;
            size_t cap = 0;
            ssize_t len;
            size_t total = 0;
            if (fd < 0) {
                if (errno == ENOENT) missing++; else { unsafe++; unsafe_key_file++; }
                continue;
            }
            if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
                (st.st_uid != 0 && st.st_uid != pw->pw_uid) ||
                (st.st_mode & 0022) != 0 || st.st_size < 0 ||
                (uintmax_t)st.st_size > 8192U) {
                unsafe++;
                unsafe_key_file++;
                close(fd);
                continue;
            }
            fp = fdopen(fd, "r");
            if (!fp) {
                errors++;
                close(fd);
                continue;
            }
            files++;
            while ((len = getline(&line, &cap, fp)) >= 0) {
                int option_risk;
                if ((size_t)len > 4096U || total + (size_t)len > 8192U) {
                    errors++;
                    break;
                }
                total += (size_t)len;
                bytes += (size_t)len;
                /* Only inspect the options field, never emit key material. */
                option_risk = authkey_risky_options(line);
                if (option_risk < 0) {
                    errors++;
                    break;
                }
                if (option_risk)
                    risky++;
            }
            if (ferror(fp))
                errors++;
            free(line);
            fclose(fp);
        }
        close(sshfd);
    }
    endpwent();
    if (unsafe || risky) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = unsafe ? AUDIT_SEVERITY_HIGH : AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "authorized_keys_permissions_or_options_need_review");
    } else if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "authorized_keys_inventory_incomplete");
    } else {
        result->status = AUDIT_STATUS_PASS;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "authorized_keys_files_have_trusted_permissions");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "accounts=%lu;files_checked=%lu;missing_files=%lu;skipped_homes=%lu;"
             "noninteractive_accounts_skipped=%lu;unsafe_paths_or_files=%lu;"
             "unsafe_home_paths=%lu;unsafe_ssh_dirs=%lu;"
             "unsafe_authorized_keys_files=%lu;risky_option_lines=%lu;read_errors=%lu;bytes_scanned=%lu",
             (unsigned long)accounts, (unsigned long)files, (unsigned long)missing,
             (unsigned long)skipped, (unsigned long)noninteractive,
             (unsigned long)unsafe, (unsigned long)unsafe_home,
             (unsigned long)unsafe_ssh_dir,
             (unsigned long)unsafe_key_file, (unsigned long)risky,
             (unsigned long)errors, (unsigned long)bytes);
    snprintf(result->expected, sizeof(result->expected),
             "interactive_account_authorized_keys_owned_by_root_or_account_and_not_group_or_world_writable");
    snprintf(result->recommendation, sizeof(result->recommendation),
             unsafe ? "review_home_ssh_directory_and_authorized_keys_permissions" :
             (risky ? "review_forced_command_and_environment_options" :
              (errors ? "review_authorized_keys_inventory_errors" : "none")));
    snprintf(result->source, sizeof(result->source),
             "getpwent+getusershell+openat+fstat");
    return result->status == AUDIT_STATUS_ERROR ? -1 : 0;
}
#else
static int
check_authorized_keys(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "authorized_keys_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "getpwent+openat+fstat");
    return 0;
}
#endif



/*
 * Inventory the trust metadata of the conventional sudo/doas policy files.
 * This deliberately does not parse or disclose policy rules.
 */
static int
check_privilege_escalation_policy(struct audit_check_result *result)
{
#if defined(__FreeBSD__)
    static const char *const paths[] = {
        "/usr/local/etc/sudoers",
        "/etc/sudoers",
        "/usr/local/etc/doas.conf",
        "/etc/doas.conf"
    };
    size_t i, checked = 0, missing = 0, unsafe = 0, empty = 0;
    size_t sudo_files = 0, doas_files = 0, errors = 0;

    if (!result)
        return -1;
    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        struct stat st;
        int fd = path_open_file(paths[i], O_RDONLY, 0);
        if (fd < 0) {
            if (errno == ENOENT) {
                missing++;
                continue;
            }
            if (errno == EPERM || errno == ELOOP) {
                unsafe++;
                continue;
            }
            errors++;
            continue;
        }
        checked++;
        if (strcmp(paths[i], "/usr/local/etc/sudoers") == 0 ||
            strcmp(paths[i], "/etc/sudoers") == 0)
            sudo_files++;
        else
            doas_files++;
        if (fstat(fd, &st) != 0) {
            errors++;
            close(fd);
            continue;
        }
        close(fd);
        if (!S_ISREG(st.st_mode) || st.st_uid != 0 ||
            (st.st_mode & 0022) != 0)
            unsafe++;
        if (st.st_size == 0)
            empty++;
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "privilege_policy_metadata_inventory_incomplete");
    } else if (unsafe || empty) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = unsafe ? AUDIT_SEVERITY_HIGH : AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "privilege_policy_file_metadata_needs_review");
    } else if (checked == 0) {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "no_conventional_sudo_or_doas_policy_file_found");
    } else {
        result->status = AUDIT_STATUS_PASS;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "privilege_policy_file_metadata_trusted");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "policy_files_checked=%lu;sudo_policy_files=%lu;doas_policy_files=%lu;"
             "missing_candidates=%lu;untrusted_paths_or_files=%lu;empty_files=%lu;"
             "metadata_errors=%lu",
             (unsigned long)checked, (unsigned long)sudo_files,
             (unsigned long)doas_files, (unsigned long)missing,
             (unsigned long)unsafe, (unsigned long)empty,
             (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "conventional_sudo_and_doas_policy_files_are_root_owned_regular_and_not_group_or_other_writable");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (unsafe || empty || errors) ?
             "review_sudo_and_doas_policy_file_paths_and_metadata" :
             (checked ? "review_policy_rules_separately_for_scope_and_nopasswd" :
              "none"));
    snprintf(result->source, sizeof(result->source),
             "path_open_file+fstat");
    return errors ? -1 : 0;
#else
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "sudo_doas_policy_audit_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
#endif
}

#if defined(__FreeBSD__)
/*
 * Check only the metadata of a small, fixed set of critical directories.
 * /tmp is the sole exception to the no-group/other-write rule and must
 * retain its sticky bit. No directory contents are enumerated.
 */
static int
check_critical_directory_metadata(struct audit_check_result *result)
{
    static const char *const paths[] = {
        "/etc", "/boot", "/root", "/usr", "/var", "/tmp"
    };
    size_t i, checked = 0, missing = 0, unsafe = 0, errors = 0;

    if (!result)
        return -1;
    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        struct stat st;
        int fd = path_open_file(paths[i], O_RDONLY | O_DIRECTORY, 0);

        if (fd < 0) {
            if (errno == ENOENT)
                missing++;
            else if (errno == EPERM || errno == ELOOP)
                unsafe++;
            else
                errors++;
            continue;
        }
        checked++;
        if (fstat(fd, &st) != 0) {
            errors++;
            close(fd);
            continue;
        }
        close(fd);
        if (!S_ISDIR(st.st_mode) || st.st_uid != 0) {
            unsafe++;
            continue;
        }
        if (strcmp(paths[i], "/tmp") == 0) {
            if ((st.st_mode & S_ISVTX) == 0)
                unsafe++;
        } else if ((st.st_mode & 0022) != 0) {
            unsafe++;
        }
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "critical_directory_metadata_inventory_incomplete");
    } else if (unsafe || missing) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = unsafe ? AUDIT_SEVERITY_HIGH : AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "critical_directory_metadata_review_required");
    } else {
        result->status = AUDIT_STATUS_PASS;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "critical_directory_metadata_trusted");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "directories_checked=%lu;missing_directories=%lu;"
             "unsafe_directories=%lu;metadata_errors=%lu",
             (unsigned long)checked, (unsigned long)missing,
             (unsigned long)unsafe, (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "critical_directories_are_root_owned_and_not_group_or_other_writable_except_sticky_tmp");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (unsafe || missing) ?
             "review_critical_directory_ownership_permissions_and_sticky_tmp" :
             (errors ? "review_critical_directory_metadata_errors" : "none"));
    snprintf(result->source, sizeof(result->source),
             "path_open_file+fstat");
    return errors ? -1 : 0;
}
#else
static int
check_critical_directory_metadata(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "critical_directory_metadata_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif

#if defined(__FreeBSD__)
/*
 * Verify ownership and write/read exposure of core local identity and
 * authentication policy files. The SSH daemon configuration is optional.
 * File contents and account hashes are never read.
 */
static int
check_identity_file_metadata(struct audit_check_result *result)
{
    static const struct {
        const char *path;
        int required;
        int private_file;
    } files[] = {
        { "/etc/master.passwd", 1, 1 },
        { "/etc/passwd", 1, 0 },
        { "/etc/group", 1, 0 },
        { "/etc/login.conf", 1, 0 },
        { "/etc/ssh/sshd_config", 0, 0 }
    };
    size_t i, checked = 0, missing_required = 0;
    size_t missing_optional = 0, unsafe = 0, errors = 0;

    if (!result)
        return -1;
    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        struct stat st;
        int fd = path_open_file(files[i].path, O_RDONLY | O_NONBLOCK, 0);

        if (fd < 0) {
            if (errno == ENOENT) {
                if (files[i].required)
                    missing_required++;
                else
                    missing_optional++;
            } else if (errno == EPERM || errno == ELOOP) {
                unsafe++;
            } else {
                errors++;
            }
            continue;
        }
        checked++;
        if (fstat(fd, &st) != 0) {
            errors++;
            close(fd);
            continue;
        }
        close(fd);
        if (!S_ISREG(st.st_mode) || st.st_uid != 0) {
            unsafe++;
            continue;
        }
        if ((st.st_mode & 0022) != 0 ||
            (files[i].private_file && (st.st_mode & 0077) != 0))
            unsafe++;
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "identity_file_metadata_inventory_incomplete");
    } else if (unsafe || missing_required) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),
                 "identity_file_metadata_review_required");
    } else {
        result->status = AUDIT_STATUS_PASS;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "identity_file_metadata_trusted");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "files_checked=%lu;missing_required_files=%lu;"
             "missing_optional_files=%lu;unsafe_files=%lu;metadata_errors=%lu",
             (unsigned long)checked, (unsigned long)missing_required,
             (unsigned long)missing_optional, (unsigned long)unsafe,
             (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "identity_files_are_root_owned_non_writable_by_group_or_others_and_master_passwd_is_private");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (unsafe || missing_required) ?
             "review_identity_database_and_authentication_file_ownership_and_permissions" :
             (errors ? "review_identity_file_metadata_errors" : "none"));
    snprintf(result->source, sizeof(result->source),
             "path_open_file+fstat");
    return errors ? -1 : 0;
}
#else
static int
check_identity_file_metadata(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "identity_file_metadata_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
/*
 * Verify the installed AirBotz executable, rc script and configuration
 * templates by metadata only. The active configuration is optional.
 */
static int
check_airbotz_installation_metadata(struct audit_check_result *result)
{
    static const struct {
        const char *path;
        int required;
        int executable;
    } files[] = {
        { "/usr/local/sbin/airbotz", 1, 1 },
        { "/usr/local/etc/rc.d/airbotz", 1, 1 },
        { "/usr/local/etc/airbotz/airbotz.conf", 0, 0 },
        { "/usr/local/etc/airbotz/airbotz.conf.sample", 0, 0 }
    };
    size_t i, checked = 0, missing_required = 0;
    size_t missing_optional = 0, unsafe = 0, errors = 0;

    if (!result)
        return -1;
    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        struct stat st;
        int fd = path_open_file(files[i].path, O_RDONLY | O_NONBLOCK, 0);

        if (fd < 0) {
            if (errno == ENOENT) {
                if (files[i].required)
                    missing_required++;
                else
                    missing_optional++;
            } else if (errno == EPERM || errno == ELOOP) {
                unsafe++;
            } else {
                errors++;
            }
            continue;
        }
        checked++;
        if (fstat(fd, &st) != 0) {
            errors++;
            close(fd);
            continue;
        }
        close(fd);
        if (!S_ISREG(st.st_mode) || st.st_uid != 0 ||
            (st.st_mode & 0022) != 0 ||
            (files[i].executable && (st.st_mode & 0111) == 0))
            unsafe++;
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "airbotz_installation_metadata_inventory_incomplete");
    } else if (unsafe || missing_required) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),
                 "airbotz_installation_metadata_review_required");
    } else {
        result->status = AUDIT_STATUS_PASS;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "airbotz_installation_metadata_trusted");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "files_checked=%lu;missing_required_files=%lu;"
             "missing_optional_files=%lu;unsafe_files=%lu;metadata_errors=%lu",
             (unsigned long)checked, (unsigned long)missing_required,
             (unsigned long)missing_optional, (unsigned long)unsafe,
             (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "airbotz_binary_and_service_script_are_root_owned_regular_executable_and_not_group_or_other_writable");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (unsafe || missing_required) ?
             "review_airbotz_installation_file_ownership_and_permissions" :
             (errors ? "review_airbotz_installation_metadata_errors" : "none"));
    snprintf(result->source, sizeof(result->source),
             "path_open_file+fstat");
    return errors ? -1 : 0;
}
#else
static int
check_airbotz_installation_metadata(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "airbotz_installation_metadata_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif



#if defined(__FreeBSD__)
/*
 * Inventory SUID/SGID regular files in fixed system executable trees.
 * Traversal is physical, does not cross filesystem boundaries, is bounded,
 * and never reads file contents or emits paths/names.
 */
static int
check_suid_sgid_inventory(struct audit_check_result *result)
{
    static const struct {
        const char *path;
        int required;
    } roots[] = {
        { "/usr/bin", 1 },
        { "/usr/sbin", 1 },
        { "/usr/libexec", 1 },
        { "/usr/local/bin", 0 },
        { "/usr/local/sbin", 0 }
    };
    size_t i, roots_checked = 0, missing_required = 0;
    size_t missing_optional = 0, unsafe_directories = 0, errors = 0;
    size_t entries_scanned = 0, suid_files = 0, sgid_files = 0;
    size_t both_files = 0;
    int output_over_limit = 0;

    if (!result)
        return -1;

    for (i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
        char *root_paths[2];
        FTS *tree;
        FTSENT *entry;

        root_paths[0] = (char *)roots[i].path;
        root_paths[1] = NULL;
        tree = fts_open(root_paths,
                        FTS_PHYSICAL | FTS_NOCHDIR | FTS_XDEV, NULL);
        if (!tree) {
            errors++;
            continue;
        }

        for (;;) {
            errno = 0;
            entry = fts_read(tree);
            if (!entry) {
                if (errno != 0)
                    errors++;
                break;
            }
            if (entries_scanned >= 50000U) {
                output_over_limit = 1;
                break;
            }
            entries_scanned++;

            switch (entry->fts_info) {
            case FTS_D:
                if (entry->fts_level == 0)
                    roots_checked++;
                if (!entry->fts_statp ||
                    !S_ISDIR(entry->fts_statp->st_mode) ||
                    entry->fts_statp->st_uid != 0 ||
                    (entry->fts_statp->st_mode & 0022) != 0) {
                    unsafe_directories++;
                    if (fts_set(tree, entry, FTS_SKIP) != 0)
                        errors++;
                }
                break;
            case FTS_F:
                if (entry->fts_level == 0) {
                    unsafe_directories++;
                    break;
                }
                if (!entry->fts_statp) {
                    errors++;
                    break;
                }
                {
                    int has_suid =
                        (entry->fts_statp->st_mode & S_ISUID) != 0;
                    int has_sgid =
                        (entry->fts_statp->st_mode & S_ISGID) != 0;
                    if (has_suid)
                        suid_files++;
                    if (has_sgid)
                        sgid_files++;
                    if (has_suid && has_sgid)
                        both_files++;
                }
                break;
            case FTS_NS:
            case FTS_ERR:
            case FTS_DNR:
                if (entry->fts_level == 0 &&
                    entry->fts_errno == ENOENT) {
                    if (roots[i].required)
                        missing_required++;
                    else
                        missing_optional++;
                } else {
                    errors++;
                }
                break;
            case FTS_SL:
            case FTS_SLNONE:
                if (entry->fts_level == 0)
                    unsafe_directories++;
                break;
            case FTS_DEFAULT:
                if (entry->fts_level == 0)
                    unsafe_directories++;
                break;
            default:
                break;
            }
        }

        if (fts_close(tree) != 0)
            errors++;
        if (output_over_limit)
            break;
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "suid_sgid_inventory_incomplete");
    } else if (missing_required || unsafe_directories || output_over_limit) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "suid_sgid_inventory_requires_review");
    } else {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "suid_sgid_file_inventory_completed");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "roots_checked=%lu;missing_required_roots=%lu;"
             "missing_optional_roots=%lu;entries_scanned=%lu;"
             "suid_files=%lu;sgid_files=%lu;both_files=%lu;"
             "unsafe_directories=%lu;metadata_errors=%lu;output_over_limit=%d",
             (unsigned long)roots_checked,
             (unsigned long)missing_required,
             (unsigned long)missing_optional,
             (unsigned long)entries_scanned,
             (unsigned long)suid_files, (unsigned long)sgid_files,
             (unsigned long)both_files, (unsigned long)unsafe_directories,
             (unsigned long)errors, output_over_limit);
    snprintf(result->expected, sizeof(result->expected),
             "fixed_system_executable_trees_scanned_without_following_symlinks_or_crossing_filesystems");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (suid_files || sgid_files) ?
             "review_each_suid_sgid_binary_for_necessity_and_package_ownership" :
             (errors || missing_required || unsafe_directories || output_over_limit) ?
             "review_incomplete_suid_sgid_inventory" : "none");
    snprintf(result->source, sizeof(result->source),
             "fts_physical+fts_xdev+fts_stat");
    return errors ? -1 : 0;
}
#else
static int
check_suid_sgid_inventory(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "suid_sgid_inventory_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
/*
 * Inventory BSD file flags on a fixed set of security-sensitive files.
 * This is metadata-only: no file contents are opened or read.
 */
static int
check_sensitive_file_flags(struct audit_check_result *result)
{
    static const char *const paths[] = {
        "/etc/master.passwd",
        "/etc/passwd",
        "/etc/group",
        "/etc/rc.conf",
        "/etc/ssh/sshd_config",
        "/boot/loader.conf",
        "/usr/local/sbin/airbotz",
        "/usr/local/etc/rc.d/airbotz",
        "/usr/local/etc/airbotz/airbotz.conf"
    };
    size_t i, checked = 0, missing = 0, unsafe = 0, errors = 0;
    size_t immutable = 0, append_only = 0, no_unlink = 0, nodump = 0;
    size_t flagged_files = 0;

    if (!result)
        return -1;

    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        struct stat st;
        int fd = path_open_file(paths[i], O_RDONLY | O_NONBLOCK, 0);
        int saved_errno;

        if (fd < 0) {
            saved_errno = errno;
            if (saved_errno == ENOENT) {
                missing++;
            } else if (saved_errno == EPERM || saved_errno == ELOOP ||
                       saved_errno == EACCES) {
                unsafe++;
            } else {
                errors++;
            }
            continue;
        }
        if (fstat(fd, &st) != 0) {
            errors++;
            close(fd);
            continue;
        }
        close(fd);
        if (!S_ISREG(st.st_mode)) {
            unsafe++;
            continue;
        }
        checked++;
        {
            int has_immutable = 0, has_append_only = 0;
            int has_no_unlink = 0, has_security_flag = 0;
#ifdef UF_IMMUTABLE
            if ((st.st_flags & UF_IMMUTABLE) != 0)
                has_immutable = 1;
#endif
#ifdef SF_IMMUTABLE
            if ((st.st_flags & SF_IMMUTABLE) != 0)
                has_immutable = 1;
#endif
#ifdef UF_APPEND
            if ((st.st_flags & UF_APPEND) != 0)
                has_append_only = 1;
#endif
#ifdef SF_APPEND
            if ((st.st_flags & SF_APPEND) != 0)
                has_append_only = 1;
#endif
#ifdef UF_NOUNLINK
            if ((st.st_flags & UF_NOUNLINK) != 0)
                has_no_unlink = 1;
#endif
#ifdef SF_NOUNLINK
            if ((st.st_flags & SF_NOUNLINK) != 0)
                has_no_unlink = 1;
#endif
#ifdef UF_NODUMP
            if ((st.st_flags & UF_NODUMP) != 0)
                nodump++;
#endif
            if (has_immutable) {
                immutable++;
                has_security_flag = 1;
            }
            if (has_append_only) {
                append_only++;
                has_security_flag = 1;
            }
            if (has_no_unlink) {
                no_unlink++;
                has_security_flag = 1;
            }
            if (has_security_flag)
                flagged_files++;
        }
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "sensitive_file_flag_inventory_incomplete");
    } else if (unsafe) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "sensitive_file_flag_paths_require_review");
    } else {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "sensitive_file_flag_inventory_completed");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "files_checked=%lu;missing_files=%lu;unsafe_files=%lu;"
             "immutable_files=%lu;append_only_files=%lu;"
             "no_unlink_files=%lu;nodump_files=%lu;"
             "security_flagged_files=%lu;metadata_errors=%lu",
             (unsigned long)checked, (unsigned long)missing,
             (unsigned long)unsafe, (unsigned long)immutable,
             (unsigned long)append_only, (unsigned long)no_unlink,
             (unsigned long)nodump, (unsigned long)flagged_files,
             (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "sensitive_file_flags_inventoried_without_reading_contents_or_following_symlinks");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (flagged_files || unsafe || errors) ?
             "review_file_flags_and_unsafe_sensitive_paths_in_host_context" :
             "review_whether_sensitive_files_need_explicit_protection_flags");
    snprintf(result->source, sizeof(result->source),
             "path_open_file+fstat:st_flags");
    return errors ? -1 : 0;
}
#else
static int
check_sensitive_file_flags(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "sensitive_file_flag_inventory_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
/*
 * Inventory non-trivial access ACLs on fixed sensitive files.
 * ACLs are read through an already validated descriptor; no ACL text,
 * principals, paths, or file contents are exposed.
 */
static int
check_sensitive_file_acls(struct audit_check_result *result)
{
    static const char *const paths[] = {
        "/etc/master.passwd",
        "/etc/passwd",
        "/etc/group",
        "/etc/rc.conf",
        "/etc/ssh/sshd_config",
        "/boot/loader.conf",
        "/usr/local/sbin/airbotz",
        "/usr/local/etc/rc.d/airbotz",
        "/usr/local/etc/airbotz/airbotz.conf"
    };
    size_t i, checked = 0, missing = 0, unsafe = 0, errors = 0;
    size_t acl_supported = 0, acl_unavailable = 0, extended = 0;

    if (!result)
        return -1;

    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        struct stat st;
        int fd = path_open_file(paths[i], O_RDONLY | O_NONBLOCK, 0);
        int saved_errno, access_ok = 0, nfs4_ok = 0;
        int access_extended = 0, nfs4_extended = 0;
        acl_t access_acl = NULL, nfs4_acl = NULL;

        if (fd < 0) {
            saved_errno = errno;
            if (saved_errno == ENOENT)
                missing++;
            else if (saved_errno == EPERM || saved_errno == ELOOP ||
                     saved_errno == EACCES || saved_errno == ENOTDIR)
                unsafe++;
            else
                errors++;
            continue;
        }
        if (fstat(fd, &st) != 0) {
            errors++;
            close(fd);
            continue;
        }
        if (!S_ISREG(st.st_mode)) {
            unsafe++;
            close(fd);
            continue;
        }

        access_acl = acl_get_fd_np(fd, ACL_TYPE_ACCESS);
        if (access_acl != NULL) {
            access_ok = 1;
            if (acl_is_trivial_np(access_acl, &access_extended) != 0)
                errors++;
        } else if (errno != EOPNOTSUPP && errno != ENOTSUP &&
                   errno != EINVAL) {
            errors++;
        }

        nfs4_acl = acl_get_fd_np(fd, ACL_TYPE_NFS4);
        if (nfs4_acl != NULL) {
            nfs4_ok = 1;
            if (acl_is_trivial_np(nfs4_acl, &nfs4_extended) != 0)
                errors++;
        } else if (errno != EOPNOTSUPP && errno != ENOTSUP &&
                   errno != EINVAL) {
            errors++;
        }

        if (access_acl != NULL)
            acl_free(access_acl);
        if (nfs4_acl != NULL)
            acl_free(nfs4_acl);
        close(fd);

        checked++;
        if (access_ok || nfs4_ok) {
            acl_supported++;
            if ((access_ok && access_extended == 0) ||
                (nfs4_ok && nfs4_extended == 0))
                extended++;
        } else {
            acl_unavailable++;
        }
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "sensitive_file_acl_inventory_incomplete");
    } else if (unsafe) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "sensitive_file_acl_paths_require_review");
    } else {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "sensitive_file_acl_inventory_completed");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "files_checked=%lu;missing_files=%lu;unsafe_files=%lu;"
             "acl_supported_files=%lu;acl_unavailable_files=%lu;"
             "extended_acl_files=%lu;metadata_errors=%lu",
             (unsigned long)checked, (unsigned long)missing,
             (unsigned long)unsafe, (unsigned long)acl_supported,
             (unsigned long)acl_unavailable, (unsigned long)extended,
             (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "sensitive_file_access_acls_inventoried_without_exposing_acl_entries");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (extended || unsafe || errors) ?
             "review_extended_acls_and_sensitive_file_access_in_host_context" :
             "review_sensitive_file_acl_support_and_access_policy");
    snprintf(result->source, sizeof(result->source),
             "path_open_file+fstat+acl_get_fd_np+acl_is_trivial_np");
    return errors ? -1 : 0;
}
#else
static int
check_sensitive_file_acls(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "sensitive_file_acl_inventory_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
static char audit_ipc_socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)] =
    "/var/run/airbotz.sock";
static char audit_log_file_path[PATH_MAX] = "/var/log/airbotz.log";
static char audit_storage_dir_path[PATH_MAX] = "/var/db/airbotz";
static int audit_integrity_signature_required;
static char audit_integrity_public_key_path[PATH_MAX];

int
audit_engine_set_log_file_path(const char *path)
{
    size_t length;

    if (!path || path[0] != '/') {
        audit_log_file_path[0] = '\0';
        errno = EINVAL;
        return -1;
    }
    length = strlen(path);
    if (length == 0 || length >= sizeof(audit_log_file_path)) {
        audit_log_file_path[0] = '\0';
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(audit_log_file_path, path, length + 1);
    return 0;
}

int
audit_engine_set_storage_dir_path(const char *path)
{
    size_t length;

    if (!path || path[0] != '/') {
        audit_storage_dir_path[0] = '\0';
        errno = EINVAL;
        return -1;
    }
    length = strlen(path);
    if (length == 0 || length >= sizeof(audit_storage_dir_path)) {
        audit_storage_dir_path[0] = '\0';
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(audit_storage_dir_path, path, length + 1);
    return 0;
}

int
audit_engine_set_integrity_signature(int required, const char *public_key_path)
{
    size_t length;

    if (required != 0 && required != 1) {
        errno = EINVAL;
        return -1;
    }
    if (!required) {
        audit_integrity_signature_required = 0;
        audit_integrity_public_key_path[0] = '\0';
        return 0;
    }
    if (!public_key_path || public_key_path[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    length = strlen(public_key_path);
    if (length == 0 || length >= sizeof(audit_integrity_public_key_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(audit_integrity_public_key_path, public_key_path, length + 1);
    audit_integrity_signature_required = 1;
    return 0;
}

/* Verify the approved local integrity baseline; never modifies it. */
static int
check_integrity_baseline(struct audit_check_result *result)
{
    struct integrity_baseline_result baseline;
    struct integrity_change *changes = NULL;
    const struct integrity_root_candidate *candidates;
    struct stat st;
    size_t candidate_count = 0, change_count = 0;
    int dirfd = -1, rc, saved_errno;

    if (!result)
        return -1;
    if (!audit_storage_dir_path[0]) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "integrity_state_directory_not_configured");
        snprintf(result->source, sizeof(result->source), "configuration");
        return -1;
    }
    dirfd = path_open_file(audit_storage_dir_path, O_RDONLY | O_DIRECTORY, 0);
    if (dirfd < 0) {
        saved_errno = errno;
    } else if (fstat(dirfd, &st) != 0) {
        saved_errno = errno;
    } else if (!S_ISDIR(st.st_mode) || st.st_uid != 0 ||
               (st.st_mode & 0077) != 0) {
        saved_errno = EPERM;
    } else {
        saved_errno = 0;
    }
    if (saved_errno != 0) {
        if (dirfd >= 0)
            close(dirfd);
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "integrity_state_directory_unavailable_or_untrusted");
        snprintf(result->evidence, sizeof(result->evidence),
                 "errno=%d", saved_errno);
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "review_root_owned_private_integrity_state_directory");
        snprintf(result->source, sizeof(result->source),
                 "path_open_file+fstat:storage_directory");
        return -1;
    }
    if (audit_integrity_signature_required) {
        struct stat manifest_st;
        if (fstatat(dirfd, INTEGRITY_BASELINE_DEFAULT_NAME, &manifest_st,
                    AT_SYMLINK_NOFOLLOW) != 0) {
            saved_errno = errno;
            close(dirfd);
            if (saved_errno == ENOENT) {
                result->status = AUDIT_STATUS_SKIP;
                result->severity = AUDIT_SEVERITY_INFO;
                snprintf(result->summary, sizeof(result->summary),
                         "integrity_baseline_not_initialized");
                snprintf(result->recommendation, sizeof(result->recommendation),
                         "run_airbotz_integrity_init_then_sign_baseline_offline");
                snprintf(result->source, sizeof(result->source),
                         "fstatat:integrity_manifest");
                return 0;
            }
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_HIGH;
            snprintf(result->summary, sizeof(result->summary),
                     "integrity_manifest_metadata_check_failed");
            snprintf(result->evidence, sizeof(result->evidence),
                     "errno=%d", saved_errno);
            snprintf(result->source, sizeof(result->source),
                     "fstatat:integrity_manifest");
            return -1;
        }
        if (integrity_signature_verify_at(dirfd,
                INTEGRITY_BASELINE_DEFAULT_NAME,
                INTEGRITY_BASELINE_DEFAULT_NAME ".sig",
                audit_integrity_public_key_path, 0) != 0) {
            saved_errno = errno;
            close(dirfd);
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_HIGH;
            snprintf(result->summary, sizeof(result->summary),
                     "integrity_baseline_signature_invalid_or_unavailable");
            snprintf(result->evidence, sizeof(result->evidence),
                     "errno=%d", saved_errno);
            snprintf(result->recommendation, sizeof(result->recommendation),
                     "verify_manifest_signature_and_root_owned_public_key_before_audit");
            snprintf(result->source, sizeof(result->source),
                     "integrity_signature_verify_at:Ed25519");
            return -1;
        }
    }
    candidates = integrity_profile_default_candidates(&candidate_count);
    if (!candidates || candidate_count == 0) {
        close(dirfd);
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "integrity_profile_unavailable");
        snprintf(result->source, sizeof(result->source),
                 "integrity_profile_default_candidates");
        return -1;
    }
    rc = integrity_baseline_verify_at(dirfd, INTEGRITY_BASELINE_DEFAULT_NAME,
        0, candidates, candidate_count, INTEGRITY_BASELINE_POLICY_VERSION,
        &changes, &change_count, &baseline);
    saved_errno = errno;
    close(dirfd);
    if (rc != 0) {
        if (saved_errno == ENOENT) {
            result->status = AUDIT_STATUS_SKIP;
            result->severity = AUDIT_SEVERITY_INFO;
            snprintf(result->summary, sizeof(result->summary),
                     "integrity_baseline_not_initialized");
            snprintf(result->recommendation, sizeof(result->recommendation),
                     "run_airbotz_integrity_init_after_reviewing_host_profile");
            snprintf(result->source, sizeof(result->source),
                     "integrity_baseline_verify_at");
            return 0;
        }
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),
                 saved_errno == ESTALE ?
                 "integrity_baseline_policy_mismatch" :
                 "integrity_baseline_verification_failed");
        snprintf(result->evidence, sizeof(result->evidence),
                 "errno=%d", saved_errno);
        snprintf(result->recommendation, sizeof(result->recommendation),
                 saved_errno == ESTALE ?
                 "review_profile_change_before_explicit_baseline_update" :
                 "investigate_integrity_manifest_or_scan_error");
        snprintf(result->source, sizeof(result->source),
                 "integrity_baseline_verify_at");
        return -1;
    }
    result->status = (baseline.changes.added || baseline.changes.removed ||
                      baseline.changes.modified) ?
                     AUDIT_STATUS_WARN : AUDIT_STATUS_PASS;
    result->severity = (result->status == AUDIT_STATUS_WARN) ?
                       AUDIT_SEVERITY_HIGH : AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             result->status == AUDIT_STATUS_WARN ?
             "integrity_baseline_changes_detected" :
             "integrity_baseline_verified");
    snprintf(result->evidence, sizeof(result->evidence),
             "signature=%s;entries=%zu;unchanged=%zu;added=%zu;removed=%zu;modified=%zu;"
             "bytes_hashed=%llu;missing_optional_roots=%zu",
             audit_integrity_signature_required ? "valid" : "not_required",
             baseline.scan.entries, baseline.changes.unchanged,
             baseline.changes.added, baseline.changes.removed,
             baseline.changes.modified,
             (unsigned long long)baseline.scan.bytes_hashed,
             baseline.missing_optional_roots);
    snprintf(result->expected, sizeof(result->expected),
             "approved_system_files_match_the_local_integrity_baseline");
    snprintf(result->recommendation, sizeof(result->recommendation),
             result->status == AUDIT_STATUS_WARN ?
             "investigate_changes_and_update_baseline_only_after_explicit_review" :
             "none");
    snprintf(result->source, sizeof(result->source),
             "integrity_baseline_verify_at+descriptor_relative_sha256_scan");
    integrity_changes_free(changes);
    (void)change_count;
    return 0;
}

int
audit_engine_set_ipc_socket_path(const char *path)
{
    size_t length;

    if (!path || path[0] != '/') {
        audit_ipc_socket_path[0] = '\0';
        errno = EINVAL;
        return -1;
    }
    length = strlen(path);
    if (length == 0 || length >= sizeof(audit_ipc_socket_path)) {
        audit_ipc_socket_path[0] = '\0';
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(audit_ipc_socket_path, path, length + 1);
    return 0;
}

/* Inspect configured IPC and lock metadata without connecting or mutating. */
static int
check_ipc_runtime_metadata(struct audit_check_result *result)
{
    char lock_path[sizeof(audit_ipc_socket_path) + sizeof(".lock")];
    struct stat socket_st, lock_st;
    size_t socket_checked = 0, lock_checked = 0;
    size_t unsafe = 0, errors = 0, missing = 0;
    int n;

    if (!result)
        return -1;
    if (!audit_ipc_socket_path[0]) {
        errors++;
    } else {
        n = snprintf(lock_path, sizeof(lock_path), "%s.lock",
                     audit_ipc_socket_path);
        if (n < 0 || (size_t)n >= sizeof(lock_path)) {
            errors++;
        } else {
            if (path_lstat(audit_ipc_socket_path, &socket_st) != 0) {
                if (errno == ENOENT)
                    missing++;
                else if (errno == EPERM || errno == ELOOP ||
                         errno == EACCES || errno == ENOTDIR)
                    unsafe++;
                else
                    errors++;
            } else {
                socket_checked++;
                if (!S_ISSOCK(socket_st.st_mode) || socket_st.st_uid != 0 ||
                    (socket_st.st_mode & 0077) != 0)
                    unsafe++;
            }

            if (path_lstat(lock_path, &lock_st) != 0) {
                if (errno == ENOENT)
                    missing++;
                else if (errno == EPERM || errno == ELOOP ||
                         errno == EACCES || errno == ENOTDIR)
                    unsafe++;
                else
                    errors++;
            } else {
                lock_checked++;
                if (!S_ISREG(lock_st.st_mode) || lock_st.st_uid != 0 ||
                    lock_st.st_nlink != 1 || (lock_st.st_mode & 0077) != 0)
                    unsafe++;
            }
        }
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "airbotz_ipc_metadata_inventory_incomplete");
    } else if (missing || unsafe) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),                 "airbotz_ipc_metadata_review_required");
    } else {
        result->status = AUDIT_STATUS_INFO;        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "airbotz_ipc_metadata_inventory_completed");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "socket_checked=%lu;lock_checked=%lu;missing_files=%lu;"
             "unsafe_files=%lu;metadata_errors=%lu",
             (unsigned long)socket_checked, (unsigned long)lock_checked,
             (unsigned long)missing, (unsigned long)unsafe,
             (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "configured_ipc_socket_and_lock_are_root_owned_private_objects");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (missing || unsafe || errors) ?
             "review_configured_ipc_socket_and_lock_metadata" :
             "review_airbotz_ipc_metadata_in_host_context");
    snprintf(result->source, sizeof(result->source),
             "path_lstat+fstatat:AT_SYMLINK_NOFOLLOW;configured_socket_path");
    return errors ? -1 : 0;
}
#else
int
audit_engine_set_log_file_path(const char *path)
{
    (void)path;
    return 0;
}

int
audit_engine_set_ipc_socket_path(const char *path)
{
    (void)path;
    return 0;
}

int
audit_engine_set_storage_dir_path(const char *path)
{
    (void)path;
    return 0;
}

int
audit_engine_set_integrity_signature(int required, const char *public_key_path)
{
    (void)required;
    (void)public_key_path;
    return 0;
}

static int
check_integrity_baseline(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "integrity_baseline_verification_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}

static int
check_ipc_runtime_metadata(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "airbotz_ipc_metadata_inventory_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif



#if defined(__FreeBSD__)
/*
 * Run the package manager's checksum verification without updating or
 * repairing package metadata. Pin the executable descriptor before fexecve.
 * Command output is discarded after bounded counting; file paths are not
 * retained or exposed in audit evidence.
 */
static int
check_installed_package_integrity(struct audit_check_result *result)
{
    static char *const argv[] = {
        (char *)"pkg", (char *)"check", (char *)"-s",
        (char *)"-a", NULL
    };
    static char *const envp[] = {
        (char *)"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
        (char *)"LC_ALL=C", NULL
    };
    int executable = -1, pipefd[2] = {-1, -1};
    int status = 0, child_done = 0, eof = 0, timed_out = 0;
    int io_error = 0, output_over_limit = 0;
    size_t output_bytes = 0, diagnostic_lines = 0;
    pid_t child = -1;
    struct timespec start, now;

    if (!result)
        return -1;
    executable = path_open_file("/usr/local/sbin/pkg", O_RDONLY, 0);
    if (executable < 0) {
        if (errno == ENOENT) {
            result->status = AUDIT_STATUS_SKIP;
            result->severity = AUDIT_SEVERITY_INFO;
            snprintf(result->summary, sizeof(result->summary),
                     "package_manager_not_installed");
            snprintf(result->source, sizeof(result->source),
                     "path_open_file:/usr/local/sbin/pkg");
            return 0;
        }
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "package_manager_executable_validation_failed");
        snprintf(result->source, sizeof(result->source),
                 "path_open_file:/usr/local/sbin/pkg");
        return -1;
    }
    {
        struct stat st;
        if (fstat(executable, &st) != 0 || !S_ISREG(st.st_mode) ||
            st.st_uid != 0 || (st.st_mode & 0022) != 0 ||
            (st.st_mode & 0111) == 0) {
            close(executable);
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_HIGH;
            snprintf(result->summary, sizeof(result->summary),
                     "package_manager_executable_metadata_untrusted");
            snprintf(result->source, sizeof(result->source),
                     "path_open_file+fstat:/usr/local/sbin/pkg");
            return -1;
        }
    }
    if (pipe(pipefd) != 0) {
        close(executable);
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "package_integrity_output_pipe_failed");
        snprintf(result->source, sizeof(result->source), "pipe+fexecve");
        return -1;
    }
    if (fcntl(pipefd[0], F_SETFL,
              fcntl(pipefd[0], F_GETFL, 0) | O_NONBLOCK) < 0 ||
        clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        close(executable);
        close(pipefd[0]);
        close(pipefd[1]);
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "package_integrity_setup_failed");
        snprintf(result->source, sizeof(result->source), "fcntl+clock_gettime");
        return -1;
    }
    child = fork();
    if (child < 0) {
        close(executable);
        close(pipefd[0]);
        close(pipefd[1]);
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "package_integrity_worker_start_failed");
        snprintf(result->source, sizeof(result->source), "fork+fexecve");
        return -1;
    }
    if (child == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0 ||
            dup2(pipefd[1], STDERR_FILENO) < 0)
            _exit(126);
        close(pipefd[1]);
        fexecve(executable, argv, envp);
        _exit(127);
    }
    close(executable);
    close(pipefd[1]);
    pipefd[1] = -1;

    while (!eof || !child_done) {
        struct pollfd pfd;
        pid_t waited;

        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            io_error = 1;
            break;
        }
        if ((now.tv_sec - start.tv_sec) * 1000LL +
            (now.tv_nsec - start.tv_nsec) / 1000000LL >= 60000) {
            timed_out = 1;
            break;
        }
        pfd.fd = pipefd[0];
        pfd.events = POLLIN | POLLHUP;
        pfd.revents = 0;
        if (poll(&pfd, 1, 100) < 0 && errno != EINTR) {
            io_error = 1;
            break;
        }
        if (pfd.revents) {
            for (;;) {
                char buffer[1024];
                ssize_t n = read(pipefd[0], buffer, sizeof(buffer));
                if (n > 0) {
                    size_t j;
                    output_bytes += (size_t)n;
                    if (output_bytes > 65536)
                        output_over_limit = 1;
                    for (j = 0; j < (size_t)n; j++) {
                        if (buffer[j] == '\n')
                            diagnostic_lines++;
                    }
                } else if (n == 0) {
                    eof = 1;
                    break;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK ||
                           errno == EINTR) {
                    break;
                } else {
                    io_error = 1;
                    break;
                }
            }
            if (io_error)
                break;
        }
        waited = waitpid(child, &status, WNOHANG);
        if (waited == child)
            child_done = 1;
        else if (waited < 0 && errno != EINTR) {
            io_error = 1;
            break;
        }
    }
    if (timed_out || io_error) {
        (void)kill(child, SIGKILL);
        while (waitpid(child, &status, 0) < 0 && errno == EINTR)
            ;
        close(pipefd[0]);
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 timed_out ? "package_integrity_check_timed_out" :
                 "package_integrity_check_io_failed");
        snprintf(result->evidence, sizeof(result->evidence),
                 "diagnostic_lines=%lu;output_over_limit=%d",
                 (unsigned long)diagnostic_lines, output_over_limit);
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "review_local_pkg_database_and_package_manager_health");
        snprintf(result->source, sizeof(result->source),
                 "fexecve:pkg_check_checksums");
        return -1;
    }
    close(pipefd[0]);

    if (!WIFEXITED(status)) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "package_integrity_check_abnormal_termination");
    } else if (WEXITSTATUS(status) != 0) {
        result->status = diagnostic_lines ?
            AUDIT_STATUS_WARN : AUDIT_STATUS_ERROR;
        result->severity = diagnostic_lines ?
            AUDIT_SEVERITY_HIGH : AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 diagnostic_lines ?
                 "installed_package_checksum_discrepancies_reported" :
                 "package_integrity_check_failed_without_diagnostics");
    } else if (output_over_limit) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "package_integrity_check_output_limit_reached");
    } else {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "installed_package_checksum_check_completed");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "exit_code=%d;diagnostic_lines=%lu;output_bytes=%lu;output_over_limit=%d",
             WIFEXITED(status) ? WEXITSTATUS(status) : -1,
             (unsigned long)diagnostic_lines, (unsigned long)output_bytes,
             output_over_limit);
    snprintf(result->expected, sizeof(result->expected),
             "installed_package_files_match_local_pkg_database_checksums");
    snprintf(result->recommendation, sizeof(result->recommendation),
             result->status == AUDIT_STATUS_INFO ?
             "none" : "review_pkg_checksum_diagnostics_and_verify_changes_against_trusted_package_sources");
    snprintf(result->source, sizeof(result->source),
             "fexecve:/usr/local/sbin/pkg check -s -a");
    return (result->status == AUDIT_STATUS_ERROR) ? -1 : 0;
}
#if defined(__FreeBSD__)
/* Read one bounded JSON string property from a KEV vulnerability object.
 * The CISA feed fields used here are strings; escaped delimiters are decoded
 * conservatively so evidence remains a single, parseable audit field.
 */
static int
cisa_json_string(const char *object, const char *limit, const char *key,
    char *out, size_t capacity)
{
    char needle[64];
    const char *p;
    size_t used = 0, keylen;
    int was_truncated = 0;

    if (!object || !limit || !key || !out || capacity == 0)
        return 0;
    keylen = strlen(key);
    if (keylen + 3 >= sizeof(needle))
        return 0;
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    p = object;
    while (p < limit && (p = strstr(p, needle)) != NULL && p < limit) {
        const char *v;
        if (p + strlen(needle) > limit)
            break;
        v = p + strlen(needle);
        while (v < limit && (*v == ' ' || *v == '\t' ||
               *v == '\r' || *v == '\n')) v++;
        if (v >= limit || *v++ != ':') { p += strlen(needle); continue; }
        while (v < limit && (*v == ' ' || *v == '\t' ||
               *v == '\r' || *v == '\n')) v++;
        if (v >= limit || *v++ != '"') { p += strlen(needle); continue; }
        while (v < limit && *v != '"') {
            unsigned char ch = (unsigned char)*v++;
            if (ch == '\\' && v < limit) {
                ch = (unsigned char)*v++;
                if (ch == 'n' || ch == 'r' || ch == 't' ||
                    ch == 'b' || ch == 'f')
                    ch = ' ';
                else if (ch == 'u') {
                    unsigned k;
                    for (k = 0; k < 4 && v < limit; k++, v++) { }
                    ch = ' ';
                }
            }
            if (ch < 0x20 || ch == ';' || ch == '|' ||
                ch == '~' || ch == '@')
                ch = ' ';
            if (used + 1 < capacity)
                out[used++] = (char)ch;
            else {
                was_truncated = 1;
                break;
            }
        }
        out[used] = '\0';
        return was_truncated ? 2 : 1;
    }
    out[0] = '\0';
    return 0;
}

static const char *
cisa_json_object_end(const char *object, const char *limit)
{
    const char *p;
    int depth = 0, in_string = 0, escaped = 0;

    for (p = object; p < limit; p++) {
        char ch = *p;
        if (in_string) {
            if (escaped) escaped = 0;
            else if (ch == '\\') escaped = 1;
            else if (ch == '"') in_string = 0;
            continue;
        }
        if (ch == '"') in_string = 1;
        else if (ch == '{') depth++;
        else if (ch == '}' && --depth == 0) return p + 1;
    }
    return limit;
}

static void
cisa_packages_for_cve(const char *evidence, const char *cve,
    char *out, size_t capacity, int *incomplete)
{
    const char *p, *limit;
    if (out && capacity > 0) out[0] = '\0';
    if (incomplete) *incomplete = 0;
    if (!evidence || !cve || !out || capacity == 0) {
        if (incomplete) *incomplete = 1;
        return;
    }
    p = strstr(evidence, "package_advisories=");
    if (!p) {
        if (incomplete) *incomplete = 1;
        return;
    }
    p += strlen("package_advisories=");
    limit = strchr(p, ';');
    if (!limit) limit = p + strlen(p);
    (void)vulnerability_inventory_packages_for_cve(p, (size_t)(limit - p),
        cve, out, capacity, incomplete);
}
#endif

#if defined(__FreeBSD__)
/*
 * Compare locally installed package CVEs with the locally cached CISA KEV
 * catalog. This check is offline: only refresh-kev downloads the feed.
 */
static int
check_cisa_kev(struct audit_check_result *result)
{
    const char *path = "/var/db/airbotz/cisa-kev.json";
    struct stat st;
    struct audit_check_result *pkg_result = NULL;
    char *catalog = NULL;
    size_t i, size, used = 0, entries = 0, matches = 0;
    char matched[8192] = "";
    char details[32768] = "";
    size_t details_used = 0, detail_records = 0;
    int details_truncated = 0, package_associations_incomplete = 0;
    int fd = -1, rc = -1, truncated = 0, match_list_truncated = 0;
    long age_days;
    time_t now = time(NULL);
    char cves[8192] = "";
    char *field, *end;

    if (!result) return -1;
    fd = path_open_file(path, O_RDONLY | O_NOFOLLOW, 0);
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != 0 || (st.st_mode & 0022) != 0 ||
        st.st_size < 128 || st.st_size > 16 * 1024 * 1024 ||
        st.st_mtime > now) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "cisa_kev_catalog_missing_or_untrusted");
        snprintf(result->evidence, sizeof(result->evidence),
                 "catalog_available=0;catalog_path=%s", path);
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "run_sudo_airbotz_audit_refresh_kev");
        snprintf(result->source, sizeof(result->source), "open+fstat:cisa_kev");
        if (fd >= 0) close(fd);
        return -1;
    }
    size = (size_t)st.st_size;
    catalog = malloc(size + 1);
    pkg_result = calloc(1, sizeof(*pkg_result));
    if (!catalog || !pkg_result) goto out;
    {
        size_t got = 0;
        while (got < size) {
            ssize_t n = read(fd, catalog + got, size - got);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) goto out;
            got += (size_t)n;
        }
        catalog[size] = '\0';
    }
    close(fd); fd = -1;
    if (!strstr(catalog, "\"vulnerabilities\":") ||
        !strstr(catalog, "\"catalogVersion\":")) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "cisa_kev_catalog_structure_invalid");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "refresh_cisa_kev_catalog_from_official_feed");
        snprintf(result->source, sizeof(result->source), "json_structure:cisa_kev");
        goto out;
    }
    for (i = 0; i < audit_engine_check_count(); i++) {
        const struct audit_check_descriptor *d = audit_engine_check_at(i);
        if (d && strcmp(d->check_id, "SYS-PKG-002") == 0) break;
    }
    if (i == audit_engine_check_count() ||
        audit_engine_run_check(i, pkg_result) != 0 ||
        pkg_result->status == AUDIT_STATUS_ERROR ||
        pkg_result->status == AUDIT_STATUS_SKIP) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "installed_package_cve_inventory_unavailable");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "resolve_sys_pkg_002_before_kev_comparison");
        snprintf(result->source, sizeof(result->source), "audit_engine:SYS-PKG-002");
        goto out;
    }
    field = strstr(pkg_result->evidence, "cves=");
    if (field) {
        field += 5;
        end = strchr(field, ';');
        if (end && (size_t)(end - field) < sizeof(cves)) {
            memcpy(cves, field, (size_t)(end - field));
            cves[end - field] = '\0';
        }
    }
    field = strstr(pkg_result->evidence, "cve_samples_truncated=");
    if (field) truncated = atoi(field + strlen("cve_samples_truncated=")) != 0;
    field = strstr(pkg_result->evidence, "output_truncated=");
    if (field && atoi(field + strlen("output_truncated=")) != 0)
        truncated = 1;
    field = strstr(pkg_result->evidence, "vulnerable_packages=");
    if (field && atoi(field + strlen("vulnerable_packages=")) > 0 &&
        (!cves[0] || strcmp(cves, "none") == 0))
        truncated = 1;
    field = strstr(pkg_result->evidence, "package_advisories_truncated=");
    if (field && atoi(field + strlen("package_advisories_truncated=")) != 0)
        package_associations_incomplete = 1;
    field = strstr(catalog, "\"cveID\"");
    while (field) {
        char id[32];
        size_t n = 0;
        char *value = strchr(field, ':');
        if (!value) break;
        value++;
        while (*value == ' ' || *value == '\t' || *value == '\r' || *value == '\n') value++;
        if (*value++ != '"') { field = strstr(value, "\"cveID\""); continue; }
        while (value[n] && value[n] != '"' && n + 1 < sizeof(id)) n++;
        if (n >= 13 && n < sizeof(id) && value[n] == '"') {
            memcpy(id, value, n); id[n] = '\0';
            if (strncmp(id, "CVE-", 4) == 0) {
                entries++;
                if (cves[0] && strcmp(cves, "none") != 0) {
                    char *hit = strstr(cves, id);
                    while (hit) {
                        int left = hit == cves || hit[-1] == ',';
                        int right = hit[n] == '\0' || hit[n] == ',';
                        if (left && right) break;
                        hit = strstr(hit + 1, id);
                    }
                    if (hit) {
                        char *seen = strstr(matched, id);
                        int duplicate = 0;
                        while (seen) {
                            int left = seen == matched || seen[-1] == ',';
                            int right = seen[n] == '\0' || seen[n] == ',';
                            if (left && right) { duplicate = 1; break; }
                            seen = strstr(seen + 1, id);
                        }
                        if (!duplicate) {
                            int nout = snprintf(matched + used,
                                sizeof(matched) - used, "%s%s",
                                used ? "," : "", id);
                            if (nout > 0 && (size_t)nout <
                                sizeof(matched) - used) {
                                used += (size_t)nout;
                            } else {
                                match_list_truncated = 1;
                            }
                            matches++;
                            if (detail_records < 24) {
                                const char *object = field;
                                const char *object_end;
                                char date_added[32] = "";
                                char due_date[32] = "";
                                char vendor[128] = "";
                                char product[128] = "";
                                char vuln_name[160] = "";
                                char action[2048] = "";
                                char description[768] = "";
                                char packages[512] = "";
                                int package_mapping_incomplete = 0;
                                int detail_n;
                                while (object > catalog && object[-1] != '{')
                                    object--;
                                if (object > catalog)
                                    object--;
                                object_end = cisa_json_object_end(object,
                                    catalog + size);
                                if (cisa_json_string(object, object_end,
                                    "dateAdded", date_added, sizeof(date_added)) == 2)
                                    details_truncated = 1;
                                if (cisa_json_string(object, object_end,
                                    "dueDate", due_date, sizeof(due_date)) == 2)
                                    details_truncated = 1;
                                if (cisa_json_string(object, object_end,
                                    "vendorProject", vendor, sizeof(vendor)) == 2)
                                    details_truncated = 1;
                                if (cisa_json_string(object, object_end,
                                    "product", product, sizeof(product)) == 2)
                                    details_truncated = 1;
                                if (cisa_json_string(object, object_end,
                                    "vulnerabilityName", vuln_name, sizeof(vuln_name)) == 2)
                                    details_truncated = 1;
                                if (cisa_json_string(object, object_end,
                                    "requiredAction", action, sizeof(action)) == 2)
                                    details_truncated = 1;
                                if (cisa_json_string(object, object_end,
                                    "shortDescription", description, sizeof(description)) == 2)
                                    details_truncated = 1;
                                cisa_packages_for_cve(pkg_result->evidence, id,
                                    packages, sizeof(packages),
                                    &package_mapping_incomplete);
                                if (package_mapping_incomplete)
                                    package_associations_incomplete = 1;
                                detail_n = snprintf(details + details_used,
                                    sizeof(details) - details_used,
                                    "%s%s~%s~%s~%s~%s~%s~%s~%s~%s",
                                    details_used ? "|" : "", id,
                                    date_added[0] ? date_added : "na",
                                    due_date[0] ? due_date : "na",
                                    vendor[0] ? vendor : "na",
                                    product[0] ? product : "na",
                                    vuln_name[0] ? vuln_name : "na",
                                    action[0] ? action : "na",
                                    description[0] ? description : "na",
                                    packages[0] ? packages : (package_associations_incomplete ? "unknown_incomplete_inventory" : "unresolved"));
                                if (detail_n > 0 &&
                                    (size_t)detail_n < sizeof(details) - details_used) {
                                    details_used += (size_t)detail_n;
                                    detail_records++;
                                } else {
                                    details_truncated = 1;
                                }
                            } else {
                                details_truncated = 1;
                            }
                        }
                    }
                }
            }
        }
        field = strstr(value + n, "\"cveID\"");
    }
    age_days = (long)((now - st.st_mtime) / 86400);
    snprintf(result->evidence, sizeof(result->evidence),
             "catalog_available=1;catalog_age_days=%ld;kev_entries=%lu;kev_matches=%lu;kev_cves=%s;kev_cve_list_truncated=%d;kev_details=%s;kev_details_count=%lu;kev_details_truncated=%d;package_association_incomplete=%d;package_cve_inventory_incomplete=%d",
             age_days, (unsigned long)entries, (unsigned long)matches,
             used ? matched : "none", match_list_truncated,
             details_used ? details : "none", (unsigned long)detail_records,
             details_truncated, package_associations_incomplete, truncated);
    if (matches) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_CRITICAL;
        snprintf(result->summary, sizeof(result->summary),
                 "installed_packages_match_cisa_known_exploited_vulnerabilities");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "prioritize_affected_packages_and_validate_exposure_and_mitigations");
    } else if (age_days > 30 || truncated) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "cisa_kev_comparison_incomplete_or_stale");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 age_days > 30 ? "refresh_cisa_kev_catalog" :
                 "review_truncated_package_cve_inventory");
    } else {
        result->status = AUDIT_STATUS_PASS;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "no_installed_package_cves_match_current_cisa_kev_catalog");
        snprintf(result->recommendation, sizeof(result->recommendation), "none");
    }
    snprintf(result->expected, sizeof(result->expected),
             "installed_package_cves_are_not_listed_in_cisa_kev");
    snprintf(result->source, sizeof(result->source), "local:CISA-KEV+pkg-audit");
    rc = 0;
out:
    if (fd >= 0) close(fd);
    free(catalog);
    free(pkg_result);
    return rc;
}
#else
static int
check_cisa_kev(struct audit_check_result *result)
{
    if (!result) return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "cisa_kev_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif

#if defined(__FreeBSD__)
/*
 * Check the locally cached FreeBSD vulnerability database. Database refresh
 * is deliberately a separate, explicit CLI operation (pkg audit -F), so a
 * normal audit never initiates outbound network traffic.
 */
static int
check_package_vulnerabilities(struct audit_check_result *result)
{
    static char *const argv[] = {
        (char *)"pkg", (char *)"audit", NULL
    };
    static char *const envp[] = {
        (char *)"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
        (char *)"LC_ALL=C", NULL
    };
    char *output = NULL;
    size_t used = 0, vulnerable_packages = 0, cve_count = 0;
    size_t cve_unique_count = 0, package_samples = 0, cve_samples = 0;
    char packages[1024] = "", cves[8192] = "";
    char *package_advisories = NULL;
    char current_package[128] = "", advisory_cves[8192] = "";
    char advisory_urls[2048] = "";
    int package_advisories_truncated = 0;
    int executable = -1, pipefd[2] = {-1, -1}, status = 0;
    int child_done = 0, eof = 0, timed_out = 0, io_error = 0;
    int pipe_flags;
    int output_truncated = 0, package_samples_truncated = 0;
    int cve_samples_truncated = 0;
    pid_t child;
    struct stat db_stat;
    struct timespec started, current;
    time_t now = time(NULL);
    long db_age_days = -1;

    if (!result) return -1;
    if (stat("/var/db/pkg/vuln.xml", &db_stat) == 0 &&
        S_ISREG(db_stat.st_mode) && db_stat.st_uid == 0 &&
        (db_stat.st_mode & 0022) == 0 && db_stat.st_mtime <= now)
        db_age_days = (long)((now - db_stat.st_mtime) / 86400);
    else {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),
                 "package_vulnerability_database_missing_or_unreadable");
        snprintf(result->evidence, sizeof(result->evidence),
                 "database_path=/var/db/pkg/vuln.xml;database_available=0");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "refresh_vulnerability_database_with_explicit_pkg_audit_F");
        snprintf(result->source, sizeof(result->source),
                 "stat:/var/db/pkg/vuln.xml");
        return -1;
    }
    executable = path_open_file("/usr/local/sbin/pkg", O_RDONLY, 0);
    if (executable < 0) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "package_manager_executable_unavailable");
        snprintf(result->source, sizeof(result->source),
                 "path_open_file:/usr/local/sbin/pkg");
        return -1;
    }
    {
        struct stat st;
        if (fstat(executable, &st) != 0 || !S_ISREG(st.st_mode) ||
            st.st_uid != 0 || (st.st_mode & 0022) != 0 ||
            (st.st_mode & 0111) == 0) {
            close(executable);
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_HIGH;
            snprintf(result->summary, sizeof(result->summary),
                     "package_manager_executable_metadata_untrusted");
            snprintf(result->source, sizeof(result->source),
                     "path_open_file+fstat:/usr/local/sbin/pkg");
            return -1;
        }
    }
    /*
     * pkg audit output can be large. Keep its bounded capture buffer on the
     * heap so the enlarged evidence structure does not exhaust the daemon
     * worker's comparatively small FreeBSD process stack.
     */
    output = malloc(262144U);
    package_advisories = calloc(49152U, 1U);
    if (!output || !package_advisories) {
        free(output);
        free(package_advisories);
        close(executable);
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "package_vulnerability_output_allocation_failed");
        snprintf(result->source, sizeof(result->source), "malloc:pkg_audit_output");
        return -1;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &started) != 0 ||
        pipe(pipefd) != 0) {
        close(executable);
        free(output);
        free(package_advisories);
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "package_vulnerability_output_pipe_failed");
        return -1;
    }
    pipe_flags = fcntl(pipefd[0], F_GETFL, 0);
    if (pipe_flags < 0 ||
        fcntl(pipefd[0], F_SETFL, pipe_flags | O_NONBLOCK) != 0) {
        close(executable);
        close(pipefd[0]);
        close(pipefd[1]);
        free(output);
        free(package_advisories);
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "package_vulnerability_output_pipe_nonblocking_failed");
        snprintf(result->source, sizeof(result->source), "fcntl:O_NONBLOCK");
        return -1;
    }
    child = fork();
    if (child < 0) {
        close(executable); close(pipefd[0]); close(pipefd[1]);
        free(output);
        free(package_advisories);
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "package_vulnerability_worker_start_failed");
        return -1;
    }
    if (child == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0 ||
            dup2(pipefd[1], STDERR_FILENO) < 0) _exit(126);
        close(pipefd[1]);
        fexecve(executable, argv, envp);
        _exit(127);
    }
    close(executable); close(pipefd[1]);
    while (!eof || !child_done) {
        struct pollfd pfd;
        pid_t waited;
        pfd.fd = pipefd[0]; pfd.events = POLLIN | POLLHUP; pfd.revents = 0;
        if (poll(&pfd, 1, 100) < 0 && errno != EINTR) { io_error = 1; break; }
        if (pfd.revents) {
            for (;;) {
                char chunk[1024];
                ssize_t n = read(pipefd[0], chunk, sizeof(chunk));
                if (n > 0) {
                    size_t copy = (size_t)n;
                    if (copy > 262144U - 1U - used) {
                        copy = 262144U - 1U - used;
                        output_truncated = 1;
                    }
                    if (copy) { memcpy(output + used, chunk, copy); used += copy; }
                } else if (n == 0) { eof = 1; break; }
                else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
                else { io_error = 1; break; }
            }
        }
        if (io_error) break;
        waited = waitpid(child, &status, WNOHANG);
        if (waited == child) child_done = 1;
        else if (waited < 0 && errno != EINTR) { io_error = 1; break; }
        if (clock_gettime(CLOCK_MONOTONIC, &current) != 0) {
            io_error = 1; break;
        }
        if ((current.tv_sec - started.tv_sec) * 1000L +
            (current.tv_nsec - started.tv_nsec) / 1000000L >= 60000L) {
            timed_out = 1; break;
        }
    }
    if (timed_out || io_error) {
        (void)kill(child, SIGKILL);
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) ;
        close(pipefd[0]);
        free(output);
        free(package_advisories);
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 timed_out ? "package_vulnerability_check_timed_out" :
                             "package_vulnerability_check_io_failed");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "retry_local_pkg_audit_and_check_package_manager_health");
        snprintf(result->source, sizeof(result->source), "fexecve:pkg_audit");
        return -1;
    }
    close(pipefd[0]);
    output[used] = '\0';
    {
        char *save = NULL, *line;
        for (line = strtok_r(output, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            char *vulnerable = strstr(line, " is vulnerable:");
            char *cve;
            if (vulnerable && vulnerable > line) {
                size_t len = (size_t)(vulnerable - line);
                size_t have = strlen(packages);
                if (current_package[0]) {
                    size_t adv_used = strlen(package_advisories);
                    int n = snprintf(package_advisories + adv_used,
                        49152U - adv_used, "%s%s@%s@%s",
                        adv_used ? "|" : "", current_package,
                        advisory_cves[0] ? advisory_cves : "none",
                        advisory_urls[0] ? advisory_urls : "none");
                    if (n < 0 || (size_t)n >= 49152U - adv_used)
                        package_advisories_truncated = 1;
                }
                current_package[0] = '\0';
                advisory_cves[0] = '\0';
                advisory_urls[0] = '\0';
                vulnerable_packages++;
                if (len < sizeof(current_package)) {
                    memcpy(current_package, line, len);
                    current_package[len] = '\0';
                    if (package_samples < 32 &&
                        len + have + (have ? 1U : 0U) < sizeof(packages)) {
                        if (have) strlcat(packages, ",", sizeof(packages));
                        strlcat(packages, current_package, sizeof(packages));
                        package_samples++;
                    } else {
                        package_samples_truncated = 1;
                    }
                } else {
                    package_samples_truncated = 1;
                    package_advisories_truncated = 1;
                }
            }
            /*
             * pkg audit can print several CVE identifiers on one advisory
             * line. Count every reference, deduplicate identifiers, and
             * retain the bounded unique list in the audit evidence record.
             */
            for (cve = strstr(line, "CVE-"); cve; ) {
                char id[32];
                size_t len = 0, have = strlen(cves);
                while (cve[len] && (isalnum((unsigned char)cve[len]) ||
                       cve[len] == '-') && len + 1 < sizeof(id)) len++;
                if (len >= 12 && len < sizeof(id)) {
                    char *existing;
                    int already_seen = 0;
                    memcpy(id, cve, len); id[len] = '\0';
                    for (existing = strstr(cves, id); existing;
                         existing = strstr(existing + 1, id)) {
                        int left_ok = existing == cves || existing[-1] == ',';
                        int right_ok = existing[len] == '\0' ||
                            existing[len] == ',';
                        if (left_ok && right_ok) {
                            already_seen = 1;
                            break;
                        }
                    }
                    cve_count++;
                    if (current_package[0]) {
                        size_t advisory_used = strlen(advisory_cves);
                        if (advisory_used + len + (advisory_used ? 1U : 0U) <
                            sizeof(advisory_cves)) {
                            if (advisory_used)
                                strlcat(advisory_cves, ",", sizeof(advisory_cves));
                            strlcat(advisory_cves, id, sizeof(advisory_cves));
                        } else {
                            package_advisories_truncated = 1;
                        }
                    }
                    if (!already_seen) {
                        cve_unique_count++;
                        if (cve_samples < 512 &&
                            strlen(id) + have + (have ? 1U : 0U) < sizeof(cves)) {
                            if (have) strlcat(cves, ",", sizeof(cves));
                            strlcat(cves, id, sizeof(cves));
                            cve_samples++;
                            have = strlen(cves);
                        } else {
                            cve_samples_truncated = 1;
                        }
                    }
                    cve += len;
                } else {
                    cve += 4;
                }
                cve = strstr(cve, "CVE-");
            }
            if (current_package[0]) {
                char *url = strstr(line, "https://vuxml.freebsd.org/");
                if (url) {
                    size_t url_len = strcspn(url, " \t\r<>)");
                    size_t url_used = strlen(advisory_urls);
                    if (url_len > 0 && url_len < 1024U &&
                        url_used + url_len + (url_used ? 1U : 0U) <
                            sizeof(advisory_urls)) {
                        if (url_used)
                            advisory_urls[url_used++] = ',';
                        memcpy(advisory_urls + url_used, url, url_len);
                        advisory_urls[url_used + url_len] = '\0';
                    } else if (url_len > 0) {
                        package_advisories_truncated = 1;
                    }
                }
            }
        }
        if (current_package[0]) {
            size_t adv_used = strlen(package_advisories);
            int n = snprintf(package_advisories + adv_used,
                49152U - adv_used, "%s%s@%s@%s",
                adv_used ? "|" : "", current_package,
                advisory_cves[0] ? advisory_cves : "none",
                advisory_urls[0] ? advisory_urls : "none");
            if (n < 0 || (size_t)n >= 49152U - adv_used)
                package_advisories_truncated = 1;
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) > 1) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "package_vulnerability_audit_execution_failed");
    } else if (vulnerable_packages || cve_count) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),
                 "known_package_vulnerabilities_reported");
    } else if (output_truncated) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "package_vulnerability_output_truncated_review_required");
    } else if (WEXITSTATUS(status) == 1) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "pkg_audit_reported_findings_without_parseable_details");
    } else if (db_age_days > 30) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "no_vulnerabilities_reported_but_database_is_stale");
    } else {
        result->status = AUDIT_STATUS_PASS;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "no_known_package_vulnerabilities_in_local_database");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "database_available=1;database_age_days=%ld;vulnerable_packages=%lu;cve_count=%lu;cve_unique_count=%lu;packages=%s;cves=%s;package_advisories=%s;package_advisories_truncated=%d;package_samples_truncated=%d;cve_samples_truncated=%d;output_truncated=%d;exit_code=%d",
             db_age_days, (unsigned long)vulnerable_packages,
             (unsigned long)cve_count, (unsigned long)cve_unique_count,
             packages[0] ? packages : "none",
             cves[0] ? cves : "none",
             package_advisories[0] ? package_advisories : "none",
             package_advisories_truncated, package_samples_truncated,
             cve_samples_truncated, output_truncated,
             WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    snprintf(result->expected, sizeof(result->expected),
             "installed_packages_have_no_known_advisories_in_a_recent_vulnerability_database");
    snprintf(result->recommendation, sizeof(result->recommendation),
             vulnerable_packages || cve_count ?
             "review_each_advisory_and_update_affected_packages_from_trusted_repositories" :
             (WIFEXITED(status) && WEXITSTATUS(status) == 1) ?
             "review_unparsed_pkg_audit_findings" :
             db_age_days > 30 ?
             "refresh_vulnerability_database_with_explicit_pkg_audit_F" :
             output_truncated ? "review_truncated_pkg_audit_output" : "none");
    snprintf(result->source, sizeof(result->source),
             "fexecve:/usr/local/sbin/pkg audit");
    free(output);
    free(package_advisories);
    return result->status == AUDIT_STATUS_ERROR ? -1 : 0;
}
#else
static int
check_package_vulnerabilities(struct audit_check_result *result)
{
    if (!result) return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "package_vulnerability_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif

#else
static int
check_package_vulnerabilities(struct audit_check_result *result)
{
    if (!result) return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "package_vulnerability_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}

static int
check_installed_package_integrity(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "installed_package_integrity_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
/*
 * Inspect the configured AirBotz log file through a validated descriptor.
 * Only type, owner and mode metadata are read; log contents are never read.
 */
static int
check_airbotz_log_metadata(struct audit_check_result *result)
{
    struct stat st;
    size_t checked = 0, missing = 0, unsafe = 0, errors = 0;
    int fd;

    if (!result)
        return -1;
    if (!audit_log_file_path[0]) {
        errors++;
    } else {
        fd = path_open_file(audit_log_file_path,
                            O_RDONLY | O_NONBLOCK, 0);
        if (fd < 0) {
            if (errno == ENOENT)
                missing++;
            else if (errno == EPERM || errno == ELOOP ||
                     errno == EACCES || errno == ENOTDIR)
                unsafe++;
            else
                errors++;
        } else {
            checked++;
            if (fstat(fd, &st) != 0)
                errors++;
            else if (!S_ISREG(st.st_mode) || st.st_uid != 0 ||
                     (st.st_mode & 0077) != 0)
                unsafe++;
            close(fd);
        }
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "airbotz_log_metadata_inventory_incomplete");
    } else if (missing || unsafe) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),
                 "airbotz_log_metadata_review_required");
    } else {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "airbotz_log_metadata_inventory_completed");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "log_checked=%lu;missing_logs=%lu;unsafe_logs=%lu;"
             "metadata_errors=%lu",
             (unsigned long)checked, (unsigned long)missing,
             (unsigned long)unsafe, (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "configured_airbotz_log_is_root_owned_regular_file_with_no_group_or_other_permissions");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (missing || unsafe || errors) ?
             "review_configured_airbotz_log_path_type_owner_and_permissions" :
             "none");
    snprintf(result->source, sizeof(result->source),
             "path_open_file+fstat:configured_log_path");
    return errors ? -1 : 0;
}
#else
static int
check_airbotz_log_metadata(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "airbotz_log_metadata_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
/*
 * Verify AirBotz installation directory trust separately from file metadata.
 * Parent directories must be root-owned directories and not writable by
 * group or other users. No directory contents are enumerated.
 */
static int
check_airbotz_directory_metadata(struct audit_check_result *result)
{
    static const char *const paths[] = {
        "/usr/local",
        "/usr/local/sbin",
        "/usr/local/etc",
        "/usr/local/etc/airbotz",
        "/usr/local/etc/rc.d"
    };
    size_t i, checked = 0, missing = 0, unsafe = 0, errors = 0;

    if (!result)
        return -1;
    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        struct stat st;
        int fd = path_open_file(paths[i], O_RDONLY | O_DIRECTORY, 0);

        if (fd < 0) {
            if (errno == ENOENT)
                missing++;
            else if (errno == EPERM || errno == ELOOP)
                unsafe++;
            else
                errors++;
            continue;
        }
        checked++;
        if (fstat(fd, &st) != 0) {
            errors++;
            close(fd);
            continue;
        }
        close(fd);
        if (!S_ISDIR(st.st_mode) || st.st_uid != 0 ||
            (st.st_mode & 0022) != 0)
            unsafe++;
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "airbotz_directory_metadata_inventory_incomplete");
    } else if (unsafe || missing) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = unsafe ? AUDIT_SEVERITY_HIGH : AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "airbotz_directory_metadata_review_required");
    } else {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "airbotz_directory_metadata_inventory_completed");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "directories_checked=%lu;missing_directories=%lu;"
             "unsafe_directories=%lu;metadata_errors=%lu",
             (unsigned long)checked, (unsigned long)missing,
             (unsigned long)unsafe, (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "airbotz_installation_directories_are_root_owned_and_not_group_or_other_writable");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (unsafe || missing) ?
             "review_airbotz_installation_directory_ownership_permissions_and_paths" :
             (errors ? "review_airbotz_directory_metadata_errors" : "none"));
    snprintf(result->source, sizeof(result->source),
             "path_open_file+fstat:installation_directories");
    return errors ? -1 : 0;
}
#else
static int
check_airbotz_directory_metadata(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "airbotz_directory_metadata_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif

#if defined(__FreeBSD__)
/*
 * Inventory hard-link metadata on fixed sensitive files. A link count
 * above one is contextual evidence for review, not proof of compromise.
 * File contents and link destinations are never read or disclosed.
 */

#if defined(__FreeBSD__)
/*
 * Inventory conventional OpenSSH host-key file metadata only. Private key
 * files must be root-owned and inaccessible to group/other; public keys
 * must be root-owned and not writable by group/other. No key material read.
 */
static int
check_ssh_host_key_metadata(struct audit_check_result *result)
{
    static const struct {
        const char *path;
        int private_key;
    } files[] = {
        { "/etc/ssh/ssh_host_rsa_key", 1 },
        { "/etc/ssh/ssh_host_rsa_key.pub", 0 },
        { "/etc/ssh/ssh_host_ecdsa_key", 1 },
        { "/etc/ssh/ssh_host_ecdsa_key.pub", 0 },
        { "/etc/ssh/ssh_host_ed25519_key", 1 },
        { "/etc/ssh/ssh_host_ed25519_key.pub", 0 }
    };
    size_t i, private_checked = 0, public_checked = 0;
    size_t missing = 0, unsafe = 0, errors = 0;

    if (!result)
        return -1;
    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        struct stat st;
        int fd = path_open_file(files[i].path, O_RDONLY | O_NONBLOCK, 0);
        if (fd < 0) {
            int saved_errno = errno;
            if (saved_errno == ENOENT)
                missing++;
            else if (saved_errno == EPERM || saved_errno == ELOOP ||
                     saved_errno == EACCES || saved_errno == ENOTDIR)
                unsafe++;
            else
                errors++;
            continue;
        }
        if (fstat(fd, &st) != 0) {
            errors++;
            close(fd);
            continue;
        }
        close(fd);
        if (!S_ISREG(st.st_mode) || st.st_uid != 0) {
            unsafe++;
            continue;
        }
        if (files[i].private_key) {
            private_checked++;
            if ((st.st_mode & 0077) != 0)
                unsafe++;
        } else {
            public_checked++;
            if ((st.st_mode & 0022) != 0)
                unsafe++;
        }
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "ssh_host_key_metadata_inventory_incomplete");
    } else if (unsafe) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),
                 "ssh_host_key_metadata_review_required");
    } else {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "ssh_host_key_metadata_inventory_completed");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "private_keys_checked=%lu;public_keys_checked=%lu;"
             "missing_candidates=%lu;unsafe_files=%lu;metadata_errors=%lu",
             (unsigned long)private_checked, (unsigned long)public_checked,
             (unsigned long)missing, (unsigned long)unsafe,
             (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "conventional_ssh_private_host_keys_are_root_owned_and_private_public_keys_are_root_owned_and_not_group_or_other_writable");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (unsafe || errors) ?
             "review_ssh_host_key_ownership_permissions_and_path_safety" :
             "review_ssh_host_key_metadata_inventory_in_host_context");
    snprintf(result->source, sizeof(result->source),
             "path_open_file+fstat:uid_mode");
    return errors ? -1 : 0;
}
#else
static int
check_ssh_host_key_metadata(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "ssh_host_key_metadata_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


static int
check_sensitive_file_hardlinks(struct audit_check_result *result)
{
    static const char *const paths[] = {
        "/etc/master.passwd",
        "/etc/passwd",
        "/etc/group",
        "/etc/rc.conf",
        "/etc/ssh/sshd_config",
        "/boot/loader.conf",
        "/usr/local/sbin/airbotz",
        "/usr/local/etc/rc.d/airbotz",
        "/usr/local/etc/airbotz/airbotz.conf"
    };
    size_t i, checked = 0, missing = 0, unsafe = 0, errors = 0;
    size_t multiply_linked = 0;
    unsigned long long extra_links = 0;

    if (!result)
        return -1;

    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        struct stat st;
        int fd = path_open_file(paths[i], O_RDONLY | O_NONBLOCK, 0);
        int saved_errno;

        if (fd < 0) {
            saved_errno = errno;
            if (saved_errno == ENOENT)
                missing++;
            else if (saved_errno == EPERM || saved_errno == ELOOP ||
                     saved_errno == EACCES || saved_errno == ENOTDIR)
                unsafe++;
            else
                errors++;
            continue;
        }
        if (fstat(fd, &st) != 0) {
            errors++;
            close(fd);
            continue;
        }
        close(fd);
        if (!S_ISREG(st.st_mode)) {
            unsafe++;
            continue;
        }
        checked++;
        if (st.st_nlink > 1) {
            multiply_linked++;
            extra_links += (unsigned long long)st.st_nlink - 1ULL;
        }
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "sensitive_file_hardlink_inventory_incomplete");
    } else if (unsafe || multiply_linked) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "sensitive_file_hardlinks_require_review");
    } else {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "sensitive_file_hardlink_inventory_completed");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "files_checked=%lu;missing_files=%lu;unsafe_files=%lu;"
             "multiply_linked_files=%lu;extra_hard_links=%llu;"
             "metadata_errors=%lu",
             (unsigned long)checked, (unsigned long)missing,
             (unsigned long)unsafe, (unsigned long)multiply_linked,
             extra_links, (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "sensitive_regular_files_have_reviewed_hard_link_counts");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (multiply_linked || unsafe || errors) ?
             "review_sensitive_file_hard_link_counts_and_paths_in_host_context" :
             "review_sensitive_file_hard_link_inventory_in_host_context");
    snprintf(result->source, sizeof(result->source),
             "path_open_file+fstat:st_nlink");
    return errors ? -1 : 0;
}
#else
static int
check_sensitive_file_hardlinks(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "sensitive_file_hardlink_inventory_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
/*
 * Inspect final components of fixed sensitive paths without following
 * symbolic links. Parent directories are opened and pinned by path_lstat().
 * No link targets, path names, or file contents are disclosed.
 */
static int
check_sensitive_path_symlinks(struct audit_check_result *result)
{
    static const char *const paths[] = {
        "/etc/master.passwd",
        "/etc/passwd",
        "/etc/group",
        "/etc/rc.conf",
        "/etc/ssh/sshd_config",
        "/boot/loader.conf",
        "/usr/local/sbin/airbotz",
        "/usr/local/etc/rc.d/airbotz",
        "/usr/local/etc/airbotz/airbotz.conf"
    };
    size_t i, checked = 0, missing = 0, symlinks = 0;
    size_t unsafe = 0, other_types = 0, errors = 0;

    if (!result)
        return -1;

    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        struct stat st;

        if (path_lstat(paths[i], &st) != 0) {
            int saved_errno = errno;
            if (saved_errno == ENOENT)
                missing++;
            else if (saved_errno == EPERM || saved_errno == ELOOP ||
                     saved_errno == EACCES || saved_errno == ENOTDIR)
                unsafe++;
            else
                errors++;
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            symlinks++;
        } else if (S_ISREG(st.st_mode)) {
            checked++;
        } else {
            other_types++;
        }
    }

    if (errors) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "sensitive_path_symlink_inventory_incomplete");
    } else if (symlinks || unsafe || other_types) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "sensitive_path_indirection_requires_review");
    } else {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "sensitive_path_symlink_inventory_completed");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "regular_files=%lu;missing_files=%lu;symlink_files=%lu;"
             "unsafe_paths=%lu;unexpected_types=%lu;metadata_errors=%lu",
             (unsigned long)checked, (unsigned long)missing,
             (unsigned long)symlinks, (unsigned long)unsafe,
             (unsigned long)other_types, (unsigned long)errors);
    snprintf(result->expected, sizeof(result->expected),
             "sensitive_path_final_components_are_regular_files_without_following_symlinks");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (symlinks || unsafe || other_types || errors) ?
             "review_sensitive_path_indirection_and_object_types" :
             "review_sensitive_path_symlink_inventory_in_host_context");
    snprintf(result->source, sizeof(result->source),
             "path_lstat+fstatat:AT_SYMLINK_NOFOLLOW");
    return errors ? -1 : 0;
}
#else
static int
check_sensitive_path_symlinks(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "sensitive_path_symlink_inventory_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
#define SERVICE_INVENTORY_OUTPUT_MAX 32768U
#define SERVICE_INVENTORY_SCRIPT_MAX 512U

/*
 * Run only fixed, read-only system inventory utilities through execve;
 * no command string is interpreted and output/time/environment are bounded.
 */
static int
service_inventory_capture(const char *path, char *const argv[],
                          char *output, size_t output_size)
{
    static char *const envp[] = {
        (char *)"PATH=/sbin:/bin:/usr/sbin:/usr/bin",
        (char *)"LC_ALL=C", NULL
    };
    int pipefd[2] = {-1, -1}, status = 0, eof = 0, done = 0;
    pid_t child;
    size_t used = 0;
    struct timespec start, now;

    if (!path || !argv || !output || output_size < 2)
        return -1;
    output[0] = '\0';
    if (pipe(pipefd) != 0)
        return -1;
    if (fcntl(pipefd[0], F_SETFL,
              fcntl(pipefd[0], F_GETFL, 0) | O_NONBLOCK) < 0)
        goto fail;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
        goto fail;
    child = fork();
    if (child < 0)
        goto fail;
    if (child == 0) {
        int nullfd;
        (void)dup2(pipefd[1], STDOUT_FILENO);
        nullfd = open("/dev/null", O_WRONLY);
        if (nullfd >= 0) {
            (void)dup2(nullfd, STDERR_FILENO);
            close(nullfd);
        }
        close(pipefd[0]);
        close(pipefd[1]);
        execve(path, argv, envp);
        _exit(127);
    }
    close(pipefd[1]);
    pipefd[1] = -1;
    while (!eof || !done) {
        struct pollfd pfd;
        pid_t waited;

        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
            goto terminate;
        if ((now.tv_sec - start.tv_sec) * 1000LL +
            (now.tv_nsec - start.tv_nsec) / 1000000LL >= 3000)
            goto terminate;
        pfd.fd = pipefd[0];
        pfd.events = POLLIN | POLLHUP;
        pfd.revents = 0;
        if (poll(&pfd, 1, 100) < 0 && errno != EINTR)
            goto terminate;
        if (pfd.revents) {
            for (;;) {
                ssize_t n;
                if (used + 1 >= output_size)
                    goto terminate;
                n = read(pipefd[0], output + used,
                         output_size - used - 1);
                if (n > 0) {
                    used += (size_t)n;
                    output[used] = '\0';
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
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return -1;
    return (int)used;

terminate:
    (void)kill(child, SIGKILL);
    while (waitpid(child, &status, 0) < 0 && errno == EINTR)
        ;
fail:
    if (pipefd[0] >= 0)
        close(pipefd[0]);
    if (pipefd[1] >= 0)
        close(pipefd[1]);
    return -1;
}

static int
service_inventory_count_scripts(const char *path, size_t *count)
{
    int fd;
    DIR *directory;
    struct dirent *entry;
    size_t found = 0;

    if (!path || !count)
        return -1;
    *count = 0;
    fd = path_open_file(path, O_RDONLY | O_DIRECTORY, 0);
    if (fd < 0)
        return errno == ENOENT ? 1 : -1;
    directory = fdopendir(fd);
    if (!directory) {
        close(fd);
        return -1;
    }
    for (;;) {
        struct stat st;

        errno = 0;
        entry = readdir(directory);
        if (!entry) {
            if (errno != 0) {
                (void)closedir(directory);
                return -1;
            }
            break;
        }
        if (entry->d_name[0] == '.')
            continue;
        if (fstatat(dirfd(directory), entry->d_name, &st,
                    AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT)
                continue;
            (void)closedir(directory);
            return -1;
        }
        if (S_ISREG(st.st_mode) && (st.st_mode & 0111) != 0) {
            if (++found > SERVICE_INVENTORY_SCRIPT_MAX) {
                (void)closedir(directory);
                return -1;
            }
        }
    }
    if (closedir(directory) != 0)
        return -1;
    *count = found;
    return 0;
}

static int
service_inventory_count_enabled(const char *output,
                                size_t *base_count, size_t *local_count)
{
    char *line, *save = NULL;
    size_t base = 0, local = 0, lines = 0;

    if (!output || !base_count || !local_count)
        return -1;
    for (line = strtok_r((char *)output, "\n", &save);
         line; line = strtok_r(NULL, "\n", &save)) {
        while (*line == ' ' || *line == '\t' || *line == '\r')
            line++;
        if (strncmp(line, "/etc/rc.d/", 10) == 0 &&
            line[10] != '\0') {
            base++;
        } else if (strncmp(line, "/usr/local/etc/rc.d/", 20) == 0 &&
                   line[20] != '\0') {
            local++;
        } else {
            return -1;
        }
        if (++lines > SERVICE_INVENTORY_SCRIPT_MAX)
            return -1;
    }
    *base_count = base;
    *local_count = local;
    return 0;
}

#define SERVICE_INVENTORY_LISTENER_MAX (SERVICE_INVENTORY_SCRIPT_MAX * 4U)

static int
service_inventory_count_listeners(const char *output, size_t *count,
                                   long *process_ids, size_t process_capacity,
                                   size_t *process_count,
                                   size_t *unattributed_count)
{
    char *line, *save = NULL;
    size_t rows = 0, processes = 0, unattributed = 0;
    int first = 1;

    if (!output || !count || !process_ids || process_capacity == 0 ||
        !process_count || !unattributed_count)
        return -1;
    for (line = strtok_r((char *)output, "\n", &save);
         line; line = strtok_r(NULL, "\n", &save)) {
        char *fields[8], *field_save = NULL, *field;
        size_t field_count = 0, i;
        long pid;
        char *end = NULL;

        while (*line == ' ' || *line == '\t' || *line == '\r')
            line++;
        if (*line == '\0')
            continue;
        for (field = strtok_r(line, " \t\r", &field_save);
             field && field_count < sizeof(fields) / sizeof(fields[0]);
             field = strtok_r(NULL, " \t\r", &field_save))
            fields[field_count++] = field;
        if (first) {
            first = 0;
            if (field_count > 0 && strcmp(fields[0], "USER") == 0)
                continue;
        }
        /* sockstat -46l: USER COMMAND PID FD PROTO LOCAL FOREIGN */
        if (field_count != 7 || ++rows > SERVICE_INVENTORY_SCRIPT_MAX * 4U)
            return -1;
        if (strcmp(fields[2], "-") == 0) {
            unattributed++;
            continue;
        }
        errno = 0;
        pid = strtol(fields[2], &end, 10);
        if (errno != 0 || !end || *end != '\0' || pid <= 0 ||
            pid > INT_MAX)
            return -1;
        for (i = 0; i < processes; i++) {
            if (process_ids[i] == pid)
                break;
        }
        if (i == processes) {
            if (processes >= process_capacity)
                return -1;
            process_ids[processes++] = pid;
        }
    }
    *count = rows;
    *process_count = processes;
    *unattributed_count = unattributed;
    return 0;
}

/*
 * Correlate sockstat listener PIDs with procstat executable paths. This is
 * process/executable attribution only; it deliberately does not claim rc.d
 * service ownership.
 */
static int
service_inventory_count_listener_executables(
    const char *output, const long *listener_pids, size_t listener_count,
    size_t *resolved, size_t *unresolved, size_t *base_executables,
    size_t *optional_executables, size_t *other_executables)
{
    unsigned char matched[SERVICE_INVENTORY_LISTENER_MAX] = {0};
    char *line, *save = NULL;
    size_t rows = 0, found = 0, missing = 0;
    size_t base = 0, optional = 0, other = 0;
    int header_seen = 0;

    if (!output || !listener_pids || listener_count >
        SERVICE_INVENTORY_LISTENER_MAX || !resolved || !unresolved ||
        !base_executables || !optional_executables || !other_executables)
        return -1;

    for (line = strtok_r((char *)output, "\n", &save);
         line; line = strtok_r(NULL, "\n", &save)) {
        char *cursor = line, *end = NULL, *pid_text, *comm, *osrel, *path;
        long pid;
        size_t i;

        while (*cursor == ' ' || *cursor == '\t' || *cursor == '\r')
            cursor++;
        if (*cursor == '\0')
            continue;
        pid_text = cursor;
        while (*cursor && *cursor != ' ' && *cursor != '\t')
            cursor++;
        if (*cursor == '\0')
            return -1;
        *cursor++ = '\0';
        while (*cursor == ' ' || *cursor == '\t') cursor++;
        comm = cursor;
        while (*cursor && *cursor != ' ' && *cursor != '\t')
            cursor++;
        if (*cursor == '\0')
            return -1;
        *cursor++ = '\0';
        while (*cursor == ' ' || *cursor == '\t') cursor++;
        osrel = cursor;
        while (*cursor && *cursor != ' ' && *cursor != '\t')
            cursor++;
        if (*cursor == '\0')
            return -1;
        *cursor++ = '\0';
        while (*cursor == ' ' || *cursor == '\t') cursor++;
        path = cursor;
        if (path[0] == '\0')
            return -1;
        (void)comm;
        (void)osrel;

        if (!header_seen && strcmp(pid_text, "PID") == 0) {
            if (strcmp(comm, "COMM") != 0 || strcmp(osrel, "OSREL") != 0 ||
                strcmp(path, "PATH") != 0)
                return -1;
            header_seen = 1;
            continue;
        }
        if (!header_seen)
            return -1;
        if (++rows > SERVICE_INVENTORY_SCRIPT_MAX * 8U)
            return -1;
        errno = 0;
        pid = strtol(pid_text, &end, 10);
        if (errno != 0 || !end || *end != '\0' || pid < 0 ||
            pid > INT_MAX)
            return -1;
        if (pid == 0)
            continue; /* Kernel process; cannot own a userland listener. */

        for (i = 0; i < listener_count; i++) {
            if (listener_pids[i] == pid)
                break;
        }
        if (i == listener_count || matched[i])
            continue;
        matched[i] = 1;
        if (path[0] != '/') {
            missing++;
        } else if (strncmp(path, "/usr/local/", 11) == 0) {
            optional++;
            found++;
        } else if (strncmp(path, "/usr/", 5) == 0 ||
                   strncmp(path, "/bin/", 5) == 0 ||
                   strncmp(path, "/sbin/", 6) == 0) {
            base++;
            found++;
        } else {
            other++;
            found++;
        }
    }
    if (!header_seen)
        return -1;
    for (size_t i = 0; i < listener_count; i++) {
        if (!matched[i])
            missing++;
    }
    *resolved = found;
    *unresolved = missing;
    *base_executables = base;
    *optional_executables = optional;
    *other_executables = other;
    return 0;
}

static int
check_service_inventory(struct audit_check_result *result)
{
    static char *const service_argv[] = {
        (char *)"service", (char *)"-e", NULL
    };
    static char *const sockstat_argv[] = {
        (char *)"sockstat", (char *)"-46l", NULL
    };
    static char *const procstat_argv[] = {
        (char *)"procstat", (char *)"-b", (char *)"-a", NULL
    };
    char enabled_output[SERVICE_INVENTORY_OUTPUT_MAX];
    char listener_output[SERVICE_INVENTORY_OUTPUT_MAX];
    char procstat_output[SERVICE_INVENTORY_OUTPUT_MAX];
    long listener_pids[SERVICE_INVENTORY_LISTENER_MAX];
    size_t base_installed = 0, local_installed = 0;
    size_t base_enabled = 0, local_enabled = 0, listeners = 0;
    size_t listener_processes = 0, unattributed_listeners = 0;
    size_t listener_exec_resolved = 0, listener_exec_unresolved = 0;
    size_t listener_exec_base = 0, listener_exec_optional = 0;
    size_t listener_exec_other = 0;
    int base_rc, local_rc;

    if (!result)
        return -1;
    base_rc = service_inventory_count_scripts("/etc/rc.d", &base_installed);
    local_rc = service_inventory_count_scripts("/usr/local/etc/rc.d",
                                                &local_installed);
    if (base_rc != 0 || local_rc < 0 ||
        service_inventory_capture("/usr/sbin/service", service_argv,
                                 enabled_output, sizeof(enabled_output)) < 0 ||
        service_inventory_capture("/usr/bin/sockstat", sockstat_argv,
                                 listener_output, sizeof(listener_output)) < 0 ||
        service_inventory_capture("/usr/bin/procstat", procstat_argv,
                                 procstat_output, sizeof(procstat_output)) < 0 ||
        service_inventory_count_enabled(enabled_output, &base_enabled,
                                        &local_enabled) != 0 ||
        service_inventory_count_listeners(listener_output, &listeners,
                                          listener_pids,
                                          SERVICE_INVENTORY_LISTENER_MAX,
                                          &listener_processes,
                                          &unattributed_listeners) != 0 ||
        service_inventory_count_listener_executables(
            procstat_output, listener_pids, listener_processes,
            &listener_exec_resolved, &listener_exec_unresolved,
            &listener_exec_base, &listener_exec_optional,
            &listener_exec_other) != 0) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "service_inventory_incomplete");
        snprintf(result->evidence, sizeof(result->evidence),
                 "base_directory=%s;optional_directory=%s;command_or_parse_error=1",
                 base_rc == 0 ? "ok" : (base_rc == 1 ? "missing" : "error"),
                 local_rc == 0 ? "ok" : (local_rc == 1 ? "missing" : "error"));
        snprintf(result->source, sizeof(result->source),
                 "rc.d+service_-e+sockstat+procstat");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "review_service_inventory_sources_and_command_availability");
        return -1;
    }
    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "freebsd_service_capability_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "base_scripts=%lu;optional_scripts=%lu;optional_rc_directory_present=%d;"
             "base_enabled=%lu;optional_enabled=%lu;listening_sockets=%lu;"
             "listener_processes=%lu;unattributed_listener_rows=%lu;"
             "listener_exec_resolved=%lu;listener_exec_unresolved=%lu;"
             "listener_exec_base=%lu;listener_exec_optional=%lu;"
             "listener_exec_other=%lu;rc_service_attribution=not_performed;"
             "running_service_state=not_inferred",
             (unsigned long)base_installed, (unsigned long)local_installed,
             local_rc == 0, (unsigned long)base_enabled,
             (unsigned long)local_enabled, (unsigned long)listeners,
             (unsigned long)listener_processes,
             (unsigned long)unattributed_listeners,
             (unsigned long)listener_exec_resolved,
             (unsigned long)listener_exec_unresolved,
             (unsigned long)listener_exec_base,
             (unsigned long)listener_exec_optional,
             (unsigned long)listener_exec_other);
    snprintf(result->expected, sizeof(result->expected),
             "installed_and_enabled_rc_scripts_and_listening_sockets_reported_without_inferring_all_service_process_states");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "review_enabled_services_and_listening_sockets_against_host_role");
    snprintf(result->source, sizeof(result->source),
             "fstatat_rc.d+service_-e+sockstat_-46l+procstat_-b_-a");
    return 0;
}


#define BSM_TRAIL_ENTRY_MAX 4096U

/*
 * Count only processes whose procstat executable path is exactly auditd.
 * Process identifiers and command-line arguments are deliberately not
 * returned or recorded.
 */
static int
bsm_count_auditd_processes(char *output, size_t *count)
{
    char *line, *save = NULL;
    size_t rows = 0, matches = 0;
    int header_seen = 0;

    if (!output || !count)
        return -1;
    for (line = strtok_r(output, "\n", &save);
         line; line = strtok_r(NULL, "\n", &save)) {
        char *cursor = line, *pid_text, *comm, *osrel, *path, *end = NULL;
        long pid;

        while (*cursor == ' ' || *cursor == '\t' || *cursor == '\r')
            cursor++;
        if (*cursor == '\0')
            continue;
        pid_text = cursor;
        while (*cursor && *cursor != ' ' && *cursor != '\t')
            cursor++;
        if (*cursor == '\0')
            return -1;
        *cursor++ = '\0';
        while (*cursor == ' ' || *cursor == '\t') cursor++;
        comm = cursor;
        while (*cursor && *cursor != ' ' && *cursor != '\t')
            cursor++;
        if (*cursor == '\0')
            return -1;
        *cursor++ = '\0';
        while (*cursor == ' ' || *cursor == '\t') cursor++;
        osrel = cursor;
        while (*cursor && *cursor != ' ' && *cursor != '\t')
            cursor++;
        if (*cursor == '\0')
            return -1;
        *cursor++ = '\0';
        while (*cursor == ' ' || *cursor == '\t') cursor++;
        path = cursor;
        (void)comm;
        (void)osrel;

        if (!header_seen && strcmp(pid_text, "PID") == 0) {
            if (strcmp(comm, "COMM") != 0 ||
                strcmp(osrel, "OSREL") != 0 || strcmp(path, "PATH") != 0)
                return -1;
            header_seen = 1;
            continue;
        }
        if (!header_seen || ++rows > 8192U)
            return -1;
        errno = 0;
        pid = strtol(pid_text, &end, 10);
        if (errno != 0 || !end || *end != '\0' || pid < 0 ||
            pid > INT_MAX)
            return -1;
        if (pid != 0 && strcmp(path, "/usr/sbin/auditd") == 0)
            matches++;
    }
    if (!header_seen)
        return -1;
    *count = matches;
    return 0;
}

/*
 * Inventory only the conventional /var/audit directory. Names and trail
 * contents are never returned; symlinks are not followed.
 */
#if defined(__FreeBSD__)
static int
bsm_inventory_standard_trails(size_t *regular_files, size_t *nonregular,
                               size_t *directory_entries,
                               size_t *symlink_entries, size_t *special_entries,
                               size_t *unsafe_files, uint64_t *total_bytes,
                               uint64_t *newest_age_seconds,
                               int *directory_unsafe)
{
    int fd;
    DIR *directory;
    struct dirent *entry;
    struct stat dst;
    size_t regular = 0, other = 0, directories = 0, symlinks = 0;
    size_t special = 0, unsafe = 0, entries = 0;
    uint64_t bytes = 0, newest_age = 0;
    time_t now;

    if (!regular_files || !nonregular || !directory_entries ||
        !symlink_entries || !special_entries || !unsafe_files ||
        !total_bytes || !newest_age_seconds || !directory_unsafe)
        return -1;
    *directory_unsafe = 0;
    fd = path_open_file("/var/audit", O_RDONLY | O_DIRECTORY, 0);
    if (fd < 0)
        return errno == ENOENT ? 1 : -1;
    if (fstat(fd, &dst) != 0) {
        close(fd);
        return -1;
    }
    if (!S_ISDIR(dst.st_mode) || dst.st_uid != 0 ||
        (dst.st_mode & 0022) != 0)
        *directory_unsafe = 1;
    directory = fdopendir(fd);
    if (!directory) {
        close(fd);
        return -1;
    }
    now = time(NULL);
    if (now == (time_t)-1) {
        closedir(directory);
        return -1;
    }
    errno = 0;
    while ((entry = readdir(directory)) != NULL) {
        struct stat st;
        int dfd = dirfd(directory);

        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;
        if (++entries > BSM_TRAIL_ENTRY_MAX) {
            closedir(directory);
            return -1;
        }
        if (fstatat(dfd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            closedir(directory);
            return -1;
        }
        if (S_ISREG(st.st_mode)) {
            if (st.st_size < 0 || UINT64_MAX - bytes < (uint64_t)st.st_size) {
                closedir(directory);
                return -1;
            }
            regular++;
            bytes += (uint64_t)st.st_size;
            if (st.st_uid != 0 || (st.st_mode & 0022) != 0)
                unsafe++;
            if (st.st_mtime <= now) {
                uint64_t age = (uint64_t)(now - st.st_mtime);
                if (regular == 1 || age < newest_age)
                    newest_age = age;
            }
        } else {
            other++;
            if (S_ISDIR(st.st_mode)) {
                directories++;
            } else if (S_ISLNK(st.st_mode)) {
                symlinks++;
                unsafe++;
            } else {
                special++;
            }
        }
    }
    if (errno != 0) {
        closedir(directory);
        return -1;
    }
    if (closedir(directory) != 0)
        return -1;
    *regular_files = regular;
    *nonregular = other;
    *directory_entries = directories;
    *symlink_entries = symlinks;
    *special_entries = special;
    *unsafe_files = unsafe;
    *total_bytes = bytes;
    *newest_age_seconds = newest_age;
    return 0;
}

static int
bsm_read_audit_directory_policy(int *dir_entries, int *standard_entries,
                                int *custom_entries)
{
    char content[16386];
    size_t used = 0;
    int fd;

    if (!dir_entries || !standard_entries || !custom_entries)
        return -1;
    *dir_entries = *standard_entries = *custom_entries = 0;
    fd = path_open_file("/etc/security/audit_control", O_RDONLY | O_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    {
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
            st.st_uid != 0 || (st.st_mode & 0022) != 0 ||
            st.st_size < 0 || (uintmax_t)st.st_size > 16384U) {
            close(fd);
            return -1;
        }
    }
    for (;;) {
        ssize_t n = read(fd, content + used, sizeof(content) - 1U - used);
        if (n > 0) {
            used += (size_t)n;
            if (used > 16384U) {
                close(fd);
                return -1;
            }
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            close(fd);
            return -1;
        }
    }
    close(fd);
    content[used] = '\0';
    if (memchr(content, '\0', used) != NULL)
        return -1;
    {
        char *line = content;
        while (line < content + used) {
            char *end = memchr(line, '\n',
                               (size_t)((content + used) - line));
            char *value, *tail;

            if (!end)
                end = content + used;
            *end = '\0';
            value = line;
            while (*value == ' ' || *value == '\t' || *value == '\r')
                value++;
            if (strncmp(value, "dir:", 4) == 0) {
                value += 4;
                while (*value == ' ' || *value == '\t')
                    value++;
                tail = value + strlen(value);
                while (tail > value &&
                       (tail[-1] == ' ' || tail[-1] == '\t' ||
                        tail[-1] == '\r'))
                    *--tail = '\0';
                if (*value == '\0')
                    return -1;
                (*dir_entries)++;
                if (strcmp(value, "/var/audit") == 0)
                    (*standard_entries)++;
                else
                    (*custom_entries)++;
            }
            line = end + (end < content + used ? 1 : 0);
        }
    }
    return 0;
}

/*
 * Check live auditd executable presence and aggregate metadata of the
 * conventional trail directory. No audit record contents are opened.
 */
static int
check_bsm_audit_runtime(struct audit_check_result *result)
{
    static char *const procstat_argv[] = {
        (char *)"procstat", (char *)"-b", (char *)"-a", NULL
    };
    char procstat_output[SERVICE_INVENTORY_OUTPUT_MAX];
    size_t auditd_processes = 0, trail_files = 0, nonregular = 0;
    size_t trail_directories = 0, trail_symlinks = 0, trail_special = 0;
    size_t unsafe_trails = 0;
    uint64_t trail_bytes = 0, newest_age = 0;
    int audit_condition = AUC_UNSET, runtime_error = 0;
    int dir_entries = 0, standard_dirs = 0, custom_dirs = 0;
    int trail_checked = 0, trail_missing = 0, trail_dir_unsafe = 0;
    int trail_rc = 1, warning = 0;

    if (!result)
        return -1;
    if (auditon(A_GETCOND, &audit_condition, sizeof(audit_condition)) != 0) {
        runtime_error = errno;
    } else if (audit_condition != AUC_AUDITING &&
               audit_condition != AUC_NOAUDIT &&
               audit_condition != AUC_DISABLED) {
        runtime_error = EINVAL;
    }
    if (service_inventory_capture("/usr/bin/procstat", procstat_argv,
                                  procstat_output,
                                  sizeof(procstat_output)) < 0 ||
        bsm_count_auditd_processes(procstat_output, &auditd_processes) != 0 ||
        bsm_read_audit_directory_policy(&dir_entries, &standard_dirs,
                                        &custom_dirs) != 0) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "bsm_runtime_inventory_incomplete");
        snprintf(result->evidence, sizeof(result->evidence),
                 "process_snapshot=unavailable;directory_policy=unavailable;"
                 "audit_trail_contents=not_read");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "verify_procstat_and_audit_control_access_before_reviewing_bsm_runtime");
        snprintf(result->source, sizeof(result->source),
                 "procstat_-b_-a+audit_control+auditon");
        return -1;
    }
    if (runtime_error != 0) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "bsm_kernel_runtime_query_failed");
        snprintf(result->evidence, sizeof(result->evidence),
                 "audit_runtime_query_error=%d;auditd_processes=%lu;"
                 "audit_trail_contents=not_read",
                 runtime_error, (unsigned long)auditd_processes);
        snprintf(result->source, sizeof(result->source), "auditon(A_GETCOND)");
        return -1;
    }

    if (standard_dirs > 0) {
        trail_rc = bsm_inventory_standard_trails(
            &trail_files, &nonregular, &trail_directories, &trail_symlinks,
            &trail_special, &unsafe_trails, &trail_bytes, &newest_age,
            &trail_dir_unsafe);
        if (trail_rc < 0) {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "bsm_trail_metadata_inventory_failed");
            snprintf(result->source, sizeof(result->source),
                     "fstatat:/var/audit");
            return -1;
        }
        trail_checked = trail_rc == 0;
        trail_missing = trail_rc == 1;
    }

    if (audit_condition == AUC_AUDITING && auditd_processes == 0)
        warning = 1;
    if (auditd_processes > 1)
        warning = 1;
    if (audit_condition != AUC_AUDITING && auditd_processes > 0)
        warning = 1;
    if (audit_condition == AUC_AUDITING && dir_entries == 0)
        warning = 1;
    if ((audit_condition == AUC_AUDITING && trail_missing) ||
        trail_dir_unsafe || unsafe_trails)
        warning = 1;
    if (trail_checked && audit_condition == AUC_AUDITING &&
        trail_files == 0)
        warning = 1;

    result->status = warning ? AUDIT_STATUS_WARN : AUDIT_STATUS_INFO;
    result->severity = warning ? AUDIT_SEVERITY_MEDIUM : AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             warning ? "bsm_runtime_or_trail_metadata_requires_review" :
             ((audit_condition != AUC_AUDITING && auditd_processes == 0) ?
              "bsm_auditing_not_active_runtime_inventory_completed" :
              "bsm_runtime_and_trail_metadata_inventory_completed"));
    snprintf(result->evidence, sizeof(result->evidence),
             "kernel_audit_condition=%s;auditd_processes=%lu;"
             "auditd_executable_path_match=/usr/sbin/auditd;"
             "configured_dir_entries=%d;standard_dir_entries=%d;"
             "custom_dir_entries_not_inspected=%d;trail_directory_checked=%d;"
             "trail_directory_missing=%d;trail_directory_unsafe=%d;"
             "trail_regular_files=%lu;trail_directories=%lu;"
             "trail_symlinks=%lu;trail_special_entries=%lu;"
             "trail_nonregular_entries=%lu;trail_unsafe_files=%lu;"
             "trail_total_bytes=%llu;"
             "newest_trail_age_seconds=%llu;trail_contents=not_read;"
             "trail_names=not_disclosed",
             audit_condition == AUC_AUDITING ? "auditing" :
             audit_condition == AUC_NOAUDIT ? "noaudit" : "disabled",
             (unsigned long)auditd_processes, dir_entries, standard_dirs,
             custom_dirs, trail_checked, trail_missing, trail_dir_unsafe,
             (unsigned long)trail_files, (unsigned long)trail_directories,
             (unsigned long)trail_symlinks, (unsigned long)trail_special,
             (unsigned long)nonregular, (unsigned long)unsafe_trails,
             (unsigned long long)trail_bytes,
             (unsigned long long)newest_age);
    snprintf(result->expected, sizeof(result->expected),
             "auditd_process_and_configured_standard_trail_metadata_are_consistent_with_kernel_audit_state");
    snprintf(result->recommendation, sizeof(result->recommendation),
             warning ?
             "review_auditd_process_kernel_condition_and_audit_trail_directory_permissions_and_retention" :
             ((audit_condition != AUC_AUDITING && auditd_processes == 0) ?
              "bsm_is_not_active_review_whether_auditd_should_be_enabled_for_host_role" :
              "review_bsm_event_selection_and_trail_retention_for_host_role"));
    snprintf(result->source, sizeof(result->source),
             "procstat_-b_-a+auditon+audit_control+fstatat");
    return 0;
}
#else
static int
check_bsm_audit_runtime(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "bsm_runtime_inventory_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif

#if defined(__FreeBSD__)
/*
 * Inventory the conventional BSM audit configuration without reading trail
 * contents or changing auditd state. Custom audit directories are not opened:
 * only the conventional /var/audit path is inspected.
 */
static int
check_bsm_audit_configuration(struct audit_check_result *result)
{
    static char *const sysrc_argv[] = {
        (char *)"sysrc", (char *)"auditd_enable", NULL
    };
    char sysrc_output[256];
    char control[16386];
    size_t control_used = 0, dir_entries = 0, unknown_fields = 0;
    size_t malformed_lines = 0, duplicate_fields = 0;
    unsigned int seen = 0;
    int auditd_enabled = -1, control_present = 0, user_present = 0;
    int audit_runtime_condition = AUC_UNSET, audit_runtime_error = 0;
    int control_unsafe = 0, user_unsafe = 0, control_error = 0;
    int audit_dir_checked = 0, audit_dir_unsafe = 0, audit_dir_missing = 0;
    int standard_audit_dir = 0;
    int fd = -1;
    struct stat st;

    if (!result)
        return -1;
    if (service_inventory_capture("/usr/sbin/sysrc", sysrc_argv,
                                  sysrc_output, sizeof(sysrc_output)) < 0) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "bsm_audit_boot_setting_query_failed");
        snprintf(result->source, sizeof(result->source), "sysrc:auditd_enable");
        return -1;
    }
    {
        const char *value = strstr(sysrc_output, "auditd_enable: ");
        if (!value) {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "bsm_audit_boot_setting_unrecognized");
            snprintf(result->source, sizeof(result->source),
                     "sysrc:auditd_enable");
            return -1;
        }
        value += sizeof("auditd_enable: ") - 1;
        if (strncmp(value, "YES", 3) == 0 &&
            (value[3] == '\n' || value[3] == '\0'))
            auditd_enabled = 1;
        else if (strncmp(value, "NO", 2) == 0 &&
                 (value[2] == '\n' || value[2] == '\0'))
            auditd_enabled = 0;
        else {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "bsm_audit_boot_setting_unrecognized");
            snprintf(result->source, sizeof(result->source),
                     "sysrc:auditd_enable");
            return -1;
        }
    }

    if (auditon(A_GETCOND, &audit_runtime_condition,
                sizeof(audit_runtime_condition)) != 0) {
        audit_runtime_error = errno;
        control_error = 1;
    } else if (audit_runtime_condition != AUC_AUDITING &&
               audit_runtime_condition != AUC_NOAUDIT &&
               audit_runtime_condition != AUC_DISABLED) {
        control_error = 1;
    }

    fd = path_open_file("/etc/security/audit_control", O_RDONLY | O_NONBLOCK, 0);
    if (fd < 0) {
        if (errno != ENOENT)
            control_error = 1;
    } else {
        control_present = 1;
        if (fstat(fd, &st) != 0) {
            control_error = 1;
        } else if (!S_ISREG(st.st_mode) || st.st_uid != 0 ||
                   (st.st_mode & 0022) != 0 || st.st_size < 0 ||
                   (uintmax_t)st.st_size > 16384U) {
            control_unsafe = 1;
        } else {
            ssize_t n;
            do {
                n = read(fd, control + control_used,
                         sizeof(control) - 1U - control_used);
                if (n > 0) {
                    control_used += (size_t)n;
                    if (control_used > 16384U) {
                        control_error = 1;
                        break;
                    }
                }
            } while (n > 0 || (n < 0 && errno == EINTR));
            if (n < 0)
                control_error = 1;
            control[control_used] = '\0';
            if (memchr(control, '\0', control_used) != NULL)
                control_error = 1;
        }
        close(fd);
        fd = -1;
    }

    if (control_present && !control_unsafe && !control_error) {
        char *line = control;
        while (line < control + control_used) {
            char *end = memchr(line, '\n',
                               (size_t)((control + control_used) - line));
            char *colon, *key, *value, *tail;
            unsigned int bit = 0;

            if (!end)
                end = control + control_used;
            *end = '\0';
            key = line;
            while (*key == ' ' || *key == '\t' || *key == '\r')
                key++;
            if (*key != '\0' && *key != '#') {
                colon = strchr(key, ':');
                if (!colon) {
                    malformed_lines++;
                } else {
                    *colon = '\0';
                    value = colon + 1;
                    tail = key + strlen(key);
                    while (tail > key &&
                           (tail[-1] == ' ' || tail[-1] == '\t'))
                        *--tail = '\0';
                    while (*value == ' ' || *value == '\t')
                        value++;
                    tail = value + strlen(value);
                    while (tail > value &&
                           (tail[-1] == ' ' || tail[-1] == '\t' ||
                            tail[-1] == '\r'))
                        *--tail = '\0';
                    if (key[0] == '\0' || value[0] == '\0') {
                        malformed_lines++;
                    } else if (strcmp(key, "dir") == 0) {
                        dir_entries++;
                        if (strcmp(value, "/var/audit") == 0)
                            standard_audit_dir = 1;
                    } else if (strcmp(key, "flags") == 0) {
                        bit = 1U << 0;
                    } else if (strcmp(key, "naflags") == 0) {
                        bit = 1U << 1;
                    } else if (strcmp(key, "policy") == 0) {
                        bit = 1U << 2;
                    } else if (strcmp(key, "minfree") == 0) {
                        bit = 1U << 3;
                    } else if (strcmp(key, "filesz") == 0) {
                        bit = 1U << 4;
                    } else if (strcmp(key, "expire-after") == 0) {
                        bit = 1U << 5;
                    } else if (strcmp(key, "dist") == 0) {
                        bit = 1U << 6;
                    } else if (strcmp(key, "host") == 0) {
                        bit = 1U << 7;
                    } else {
                        unknown_fields++;
                    }
                    if (bit != 0) {
                        if ((seen & bit) != 0)
                            duplicate_fields++;
                        seen |= bit;
                    }
                }
            }
            line = end + (end < control + control_used ? 1 : 0);
        }
    }

    fd = path_open_file("/etc/security/audit_user", O_RDONLY | O_NONBLOCK, 0);
    if (fd >= 0) {
        user_present = 1;
        if (fstat(fd, &st) != 0)
            user_unsafe = 1;
        else if (!S_ISREG(st.st_mode) || st.st_uid != 0 ||
                 (st.st_mode & 0022) != 0)
            user_unsafe = 1;
        close(fd);
    } else if (errno == EACCES || errno == EPERM || errno == ELOOP) {
        user_unsafe = 1;
    } else if (errno != ENOENT) {
        control_error = 1;
    }

    if (standard_audit_dir) {
        fd = path_open_file("/var/audit", O_RDONLY | O_DIRECTORY, 0);
        if (fd < 0) {
            if (errno == ENOENT)
                audit_dir_missing = 1;
            else
                audit_dir_unsafe = 1;
        } else {
            audit_dir_checked = 1;
            if (fstat(fd, &st) != 0)
                audit_dir_unsafe = 1;
            else if (!S_ISDIR(st.st_mode) || st.st_uid != 0 ||
                     (st.st_mode & 0022) != 0)
                audit_dir_unsafe = 1;
            close(fd);
        }
    }

    if (control_error) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "bsm_audit_configuration_inventory_incomplete");
    } else if (control_unsafe || user_unsafe || audit_dir_unsafe ||
               malformed_lines || duplicate_fields ||
               (auditd_enabled && audit_runtime_condition != AUC_AUDITING) ||
               (auditd_enabled && (!control_present || dir_entries == 0 ||
                                   (standard_audit_dir && audit_dir_missing)))) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "bsm_audit_configuration_requires_review");
    } else {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 (auditd_enabled == 0 &&
                  audit_runtime_condition != AUC_AUDITING) ?
                 "bsm_auditing_not_enabled_configuration_inventory_completed" :
                 "bsm_audit_configuration_inventory_completed");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "auditd_boot_enabled=%d;audit_control_present=%d;"
             "audit_user_present=%d;dir_entries=%lu;flags_configured=%d;"
             "naflags_configured=%d;policy_configured=%d;"
             "unknown_fields=%lu;malformed_lines=%lu;duplicate_fields=%lu;"
             "control_unsafe=%d;user_unsafe=%d;audit_dir_checked=%d;"
             "audit_dir_missing=%d;audit_dir_unsafe=%d;"
             "kernel_audit_condition=%s;audit_runtime_query_error=%d;"
             "auditd_process_state=not_queried;trail_contents=not_read",
             auditd_enabled, control_present, user_present,
             (unsigned long)dir_entries, (seen & (1U << 0)) != 0,
             (seen & (1U << 1)) != 0, (seen & (1U << 2)) != 0,
             (unsigned long)unknown_fields, (unsigned long)malformed_lines,
             (unsigned long)duplicate_fields, control_unsafe, user_unsafe,
             audit_dir_checked, audit_dir_missing, audit_dir_unsafe,
             audit_runtime_condition == AUC_AUDITING ? "auditing" :
             audit_runtime_condition == AUC_NOAUDIT ? "noaudit" :
             audit_runtime_condition == AUC_DISABLED ? "disabled" : "unknown",
             audit_runtime_error);
    snprintf(result->expected, sizeof(result->expected),
             "bsm_boot_configuration_and_live_kernel_audit_condition_are_available_for_review");
    snprintf(result->recommendation, sizeof(result->recommendation),
             result->status == AUDIT_STATUS_WARN ?
             "review_auditd_enable_audit_control_fields_and_audit_directory_permissions" :
             (auditd_enabled == 0 &&
              audit_runtime_condition != AUC_AUDITING) ?
             "bsm_is_not_active_review_whether_auditd_should_be_enabled_for_host_role" :
             "review_bsm_event_selection_and_retention_for_host_role");
    snprintf(result->source, sizeof(result->source),
             "sysrc+auditon+path_security+fstat+bounded_read");
    return result->status == AUDIT_STATUS_ERROR ? -1 : 0;
}
#else
static int
check_bsm_audit_configuration(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "bsm_audit_configuration_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif

#define PF_AUDIT_OUTPUT_MAX (PF_RULES_MAX_BYTES + 1U)

static int
check_pf_ruleset(struct audit_check_result *result)
{
    static char *const rules_argv[] = {
        (char *)"pfctl", (char *)"-vvsr", NULL
    };
    static char *const tables_argv[] = {
        (char *)"pfctl", (char *)"-s", (char *)"Tables", NULL
    };
    static char *const info_argv[] = {
        (char *)"pfctl", (char *)"-s", (char *)"info", NULL
    };
    char rules_output[PF_AUDIT_OUTPUT_MAX];
    char tables_output[PF_AUDIT_OUTPUT_MAX];
    char info_output[4096];
    struct pf_rules_report report;
    struct pf_table_inventory inventory;
    int enabled;

    if (!result)
        return -1;
    if (service_inventory_capture("/sbin/pfctl", rules_argv,
                                  rules_output, sizeof(rules_output)) < 0 ||
        service_inventory_capture("/sbin/pfctl", tables_argv,
                                  tables_output, sizeof(tables_output)) < 0 ||
        service_inventory_capture("/sbin/pfctl", info_argv,
                                  info_output, sizeof(info_output)) < 0 ||
        pf_rules_parse_verbose(rules_output, strlen(rules_output),
                               &report) != 0 ||
        pf_rules_analyze_tables(tables_output, strlen(tables_output),
                                &report, &inventory) != 0) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "pf_ruleset_inventory_incomplete");
        snprintf(result->evidence, sizeof(result->evidence),
                 "rules_snapshot=unavailable;tables_snapshot=unavailable;"
                 "parser_or_command_error=1");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "verify_pfctl_access_and_supported_freebsd_output_before_reviewing_rules");
        snprintf(result->source, sizeof(result->source),
                 "pfctl_-vvsr+pfctl_-s_Tables+pfctl_-s_info");
        return -1;
    }
    if (strstr(info_output, "Status: Enabled") != NULL)
        enabled = 1;
    else if (strstr(info_output, "Status: Disabled") != NULL)
        enabled = 0;
    else {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "pf_runtime_state_unrecognized");
        snprintf(result->evidence, sizeof(result->evidence),
                 "rules=%lu;declared_tables=%lu;runtime_status=unrecognized",
                 (unsigned long)report.rule_count,
                 (unsigned long)inventory.declared_table_count);
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "review_pfctl_info_output_and_supported_freebsd_version");
        snprintf(result->source, sizeof(result->source), "pfctl");
        return -1;
    }

    result->status = AUDIT_STATUS_INFO;
    result->severity = AUDIT_SEVERITY_INFO;
    if (!enabled || inventory.missing_table_count != 0 ||
        report.inbound_any_source_ssh_pass_rules != 0 ||
        report.broad_outbound_pass_rules != 0) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_LOW;
    }
    snprintf(result->summary, sizeof(result->summary),
             result->status == AUDIT_STATUS_WARN ?
             "pf_ruleset_patterns_require_operator_review" :
             "pf_ruleset_inventory_completed");
    snprintf(result->evidence, sizeof(result->evidence),
             "pf_enabled=%d;filter_rules=%lu;pass_rules=%lu;block_rules=%lu;"
             "pass_packets=%llu;block_packets=%llu;"
             "broad_outbound_pass_rules=%lu;inbound_any_source_service_rules=%lu;"
             "inbound_any_source_ssh_pass_rules=%lu;empty_table_references=%lu;"
             "missing_rule_tables=%lu;unreferenced_tables=%lu;"
             "ipv4_inbound_table_block_rules=%lu;ipv6_inbound_table_block_rules=%lu;"
             "quick_pass_rules=%lu;quick_block_rules=%lu;"
             "rule_order_semantics=not_evaluated;packet_effectiveness=not_proven",
             enabled, (unsigned long)report.rule_count,
             (unsigned long)report.pass_rules, (unsigned long)report.block_rules,
             (unsigned long long)report.pass_packets,
             (unsigned long long)report.block_packets,
             (unsigned long)report.broad_outbound_pass_rules,
             (unsigned long)report.inbound_any_source_service_rules,
             (unsigned long)report.inbound_any_source_ssh_pass_rules,
             (unsigned long)report.empty_table_references,
             (unsigned long)inventory.missing_table_count,
             (unsigned long)inventory.unreferenced_table_count,
             (unsigned long)report.ipv4_inbound_table_block_rules,
             (unsigned long)report.ipv6_inbound_table_block_rules,
             (unsigned long)report.quick_pass_rules,
             (unsigned long)report.quick_block_rules);
    snprintf(result->expected, sizeof(result->expected),
             "read_only_pf_rule_and_table_inventory_with_runtime_state_and_bounded_pattern_classification");
    snprintf(result->recommendation, sizeof(result->recommendation),
             (!enabled) ?
             "review_whether_pf_should_be_enabled_for_this_host_role" :
             (inventory.missing_table_count != 0) ?
             "review_rule_references_to_undeclared_pf_tables" :
             (report.inbound_any_source_ssh_pass_rules != 0) ?
             "review_exposure_of_inbound_ssh_services_and_management_source_restrictions" :
             (report.broad_outbound_pass_rules != 0) ?
             "review_broad_outbound_pass_rules_against_host_egress_policy" :
             "review_pf_rule_inventory_against_intended_host_policy");
    snprintf(result->source, sizeof(result->source),
             "pfctl_-vvsr+pfctl_-s_Tables+pfctl_-s_info");
    return 0;
}

#else
static int
check_service_inventory(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "freebsd_service_inventory_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}

static int
check_pf_ruleset(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "pf_ruleset_inventory_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
static int
check_samba_server_capability(struct audit_check_result *result)
{
    static const char *const paths[] = {
        "/usr/local/sbin/smbd",
        "/usr/local/etc/rc.d/samba_server",
        "/usr/local/etc/smb4.conf"
    };
    struct stat st[3];
    int present[3] = {0, 0, 0};
    size_t i;

    if (!result)
        return -1;
    for (i = 0; i < 3; i++) {
        if (lstat(paths[i], &st[i]) == 0) {
            present[i] = 1;
            if (!S_ISREG(st[i].st_mode) ||
                (i == 0 && (st[i].st_mode & 0111) == 0)) {
                result->status = AUDIT_STATUS_ERROR;
                result->severity = AUDIT_SEVERITY_MEDIUM;
                snprintf(result->summary, sizeof(result->summary),
                         "samba_server_path_type_or_mode_unexpected");
                snprintf(result->source, sizeof(result->source),
                         "lstat_fixed_host_paths");
                return -1;
            }
        } else if (errno != ENOENT) {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "samba_server_capability_inspection_failed");
            snprintf(result->source, sizeof(result->source),
                     "lstat_fixed_host_paths");
            return -1;
        }
    }
    if (!present[0]) {
        result->status = (present[1] || present[2]) ?
            AUDIT_STATUS_WARN : AUDIT_STATUS_SKIP;
        result->severity = (present[1] || present[2]) ?
            AUDIT_SEVERITY_LOW : AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 (present[1] || present[2]) ?
                 "samba_server_integration_without_server_executable" :
                 "samba_server_capability_not_detected");
    } else {
        result->status = AUDIT_STATUS_INFO;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "local_samba_server_executable_detected");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "server_executable=%d;rc_script=%d;configuration_file=%d;"
             "client_libraries_used_as_server_evidence=0;"
             "runtime_state=not_assessed;effective_policy=not_assessed",
             present[0], present[1], present[2]);
    snprintf(result->expected, sizeof(result->expected),
             "server_capability_identified_independently_of_smb_client_libraries");
    snprintf(result->recommendation, sizeof(result->recommendation),
             "continue_with_local_runtime_and_effective_configuration_assessment_when_server_is_present");
    snprintf(result->source, sizeof(result->source), "lstat_fixed_host_paths");
    return 0;
}
#else
static int
check_samba_server_capability(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "samba_server_capability_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif

#if defined(__FreeBSD__)
static int
samba_count_listener_rows(char *output, long *pids, size_t capacity,
                          size_t *count)
{
    char *line, *save = NULL;
    size_t rows = 0;
    int header_seen = 0;
    if (!output || !pids || !count || capacity == 0)
        return -1;
    for (line = strtok_r(output, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *fields[8], *field_save = NULL, *field, *end = NULL;
        size_t n = 0, i;
        long pid;
        while (*line == ' ' || *line == '\t' || *line == '\r') line++;
        if (*line == '\0') continue;
        for (field = strtok_r(line, " \t\r", &field_save);
             field && n < 8; field = strtok_r(NULL, " \t\r", &field_save))
            fields[n++] = field;
        if (!header_seen && n >= 3 && strcmp(fields[0], "USER") == 0) {
            header_seen = 1;
            continue;
        }
        if (!header_seen || n != 7 || ++rows > SERVICE_INVENTORY_SCRIPT_MAX * 4U)
            return -1;
        if (strcmp(fields[1], "smbd") != 0 || strcmp(fields[2], "-") == 0)
            continue;
        errno = 0;
        pid = strtol(fields[2], &end, 10);
        if (errno || !end || *end || pid <= 0 || pid > INT_MAX)
            return -1;
        for (i = 0; i < *count; i++) if (pids[i] == pid) break;
        if (i == *count) {
            if (*count >= capacity) return -1;
            pids[(*count)++] = pid;
        }
    }
    return header_seen ? 0 : -1;
}

static int
samba_count_matching_executables(char *output, const long *pids,
                                 size_t pid_count, size_t *matched)
{
    char *line, *save = NULL;
    unsigned char seen[SERVICE_INVENTORY_LISTENER_MAX] = {0};
    size_t rows = 0;
    int header_seen = 0;
    if (!output || !pids || pid_count > SERVICE_INVENTORY_LISTENER_MAX ||
        !matched) return -1;
    for (line = strtok_r(output, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *cursor = line, *pid_text, *comm, *osrel, *path, *end = NULL;
        long pid;
        size_t i;
        while (*cursor == ' ' || *cursor == '\t' || *cursor == '\r') cursor++;
        if (!*cursor) continue;
        pid_text = cursor;
        while (*cursor && *cursor != ' ' && *cursor != '\t') cursor++;
        if (!*cursor) return -1;
        *cursor++ = '\0'; while (*cursor == ' ' || *cursor == '\t') cursor++;
        comm = cursor; while (*cursor && *cursor != ' ' && *cursor != '\t') cursor++;
        if (!*cursor) return -1;
        *cursor++ = '\0'; while (*cursor == ' ' || *cursor == '\t') cursor++;
        osrel = cursor; while (*cursor && *cursor != ' ' && *cursor != '\t') cursor++;
        if (!*cursor) return -1;
        *cursor++ = '\0'; while (*cursor == ' ' || *cursor == '\t') cursor++;
        path = cursor;
        if (!header_seen && strcmp(pid_text, "PID") == 0) {
            if (strcmp(comm, "COMM") || strcmp(osrel, "OSREL") || strcmp(path, "PATH"))
                return -1;
            header_seen = 1; continue;
        }
        if (!header_seen || ++rows > SERVICE_INVENTORY_SCRIPT_MAX * 8U) return -1;
        errno = 0; pid = strtol(pid_text, &end, 10);
        if (errno || !end || *end || pid <= 0 || pid > INT_MAX) return -1;
        for (i = 0; i < pid_count; i++) if (pids[i] == pid) break;
        if (i < pid_count && !seen[i]) {
            seen[i] = 1;
            if (strcmp(path, "/usr/local/sbin/smbd") == 0) (*matched)++;
        }
    }
    return header_seen ? 0 : -1;
}

static int
check_samba_runtime_attribution(struct audit_check_result *result)
{
    static char *const sock_argv[] = {(char *)"sockstat",(char *)"-46l",NULL};
    static char *const proc_argv[] = {(char *)"procstat",(char *)"-b",(char *)"-a",NULL};
    char sockets[SERVICE_INVENTORY_OUTPUT_MAX], processes[SERVICE_INVENTORY_OUTPUT_MAX];
    long pids[SERVICE_INVENTORY_LISTENER_MAX];
    size_t pid_count = 0, matched = 0;
    if (!result) return -1;
    if (service_inventory_capture("/usr/bin/sockstat", sock_argv,
                                  sockets, sizeof(sockets)) < 0 ||
        service_inventory_capture("/usr/bin/procstat", proc_argv,
                                  processes, sizeof(processes)) < 0 ||
        samba_count_listener_rows(sockets, pids,
                                  SERVICE_INVENTORY_LISTENER_MAX, &pid_count) != 0 ||
        samba_count_matching_executables(processes, pids, pid_count, &matched) != 0) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary), "samba_runtime_attribution_incomplete");
        snprintf(result->source, sizeof(result->source), "sockstat_-46l+procstat_-b_-a");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "review_local_runtime_inventory_permissions_and_command_output");
        return -1;
    }
    result->status = pid_count == 0 ? AUDIT_STATUS_INFO :
                     (matched == pid_count ? AUDIT_STATUS_INFO : AUDIT_STATUS_WARN);
    result->severity = result->status == AUDIT_STATUS_WARN ?
                       AUDIT_SEVERITY_MEDIUM : AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             pid_count == 0 ? "no_smbd_listener_process_attributed" :
             (matched == pid_count ? "smbd_listener_executable_attributed" :
              "smbd_listener_process_executable_mismatch_or_unresolved"));
    snprintf(result->evidence, sizeof(result->evidence),
             "smbd_listener_processes=%lu;exact_host_executable_matches=%lu;"
             "jails_inspected=0;service_state_inferred=0",
             (unsigned long)pid_count, (unsigned long)matched);
    snprintf(result->expected, sizeof(result->expected),
             "each_smbd_listener_pid_maps_to_usr_local_sbin_smbd");
    snprintf(result->recommendation, sizeof(result->recommendation),
             matched == pid_count ?
             "continue_with_effective_configuration_and_exposure_assessment" :
             "review_unattributed_or_unexpected_smbd_listener_processes");
    snprintf(result->source, sizeof(result->source), "sockstat_-46l+procstat_-b_-a");
    return 0;
}
#else
static int
check_samba_runtime_attribution(struct audit_check_result *result)
{
    if (!result) return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary), "samba_runtime_attribution_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif

#if defined(__FreeBSD__)
static int
check_samba_config_metadata(struct audit_check_result *result)
{
    struct stat st;

    if (!result)
        return -1;
    if (lstat("/usr/local/etc/smb4.conf", &st) != 0) {
        if (errno == ENOENT) {
            result->status = AUDIT_STATUS_SKIP;
            result->severity = AUDIT_SEVERITY_INFO;
            snprintf(result->summary, sizeof(result->summary),
                     "samba_configuration_file_not_present");
            snprintf(result->evidence, sizeof(result->evidence),
                     "configuration_file=absent");
            snprintf(result->recommendation, sizeof(result->recommendation),
                     "review_samba_configuration_only_if_a_local_server_is_intended");
            snprintf(result->source, sizeof(result->source), "lstat_fixed_host_path");
            return 0;
        }
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "samba_configuration_metadata_unavailable");
        snprintf(result->source, sizeof(result->source), "lstat_fixed_host_path");
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        result->status = AUDIT_STATUS_FAIL;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),
                 "samba_configuration_not_regular_file");
    } else if (st.st_uid != 0 || (st.st_mode & 0022) != 0) {
        result->status = AUDIT_STATUS_FAIL;
        result->severity = AUDIT_SEVERITY_HIGH;
        snprintf(result->summary, sizeof(result->summary),
                 "samba_configuration_owner_or_write_permissions_unsafe");
    } else if ((st.st_mode & 0044) != 0) {
        result->status = AUDIT_STATUS_WARN;
        result->severity = AUDIT_SEVERITY_LOW;
        snprintf(result->summary, sizeof(result->summary),
                 "samba_configuration_readable_by_non_owner");
    } else {
        result->status = AUDIT_STATUS_PASS;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "samba_configuration_metadata_hardened");
    }
    snprintf(result->evidence, sizeof(result->evidence),
             "object_type=%s;owner_uid=%lu;mode=%04lo;"
             "group_or_other_writable=%d;group_or_other_readable=%d;"
             "symlink_followed=0",
             S_ISREG(st.st_mode) ? "regular_file" : "non_regular",
             (unsigned long)st.st_uid, (unsigned long)(st.st_mode & 07777),
             (st.st_mode & 0022) != 0, (st.st_mode & 0044) != 0);
    snprintf(result->expected, sizeof(result->expected),
             "root_owned_regular_file_not_writable_or_readable_by_group_or_other");
    snprintf(result->recommendation, sizeof(result->recommendation),
             result->status == AUDIT_STATUS_FAIL ?
             (!S_ISREG(st.st_mode) ?
              "replace_with_root_owned_regular_configuration_file" :
              "set_root_ownership_and_remove_group_or_other_write_access") :
             (result->status == AUDIT_STATUS_WARN ?
              "restrict_samba_configuration_read_access_to_root" :
              "no_metadata_change_required"));
    snprintf(result->source, sizeof(result->source), "lstat_fixed_host_path");
    return 0;
}
#else
static int
check_samba_config_metadata(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "samba_configuration_metadata_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


#if defined(__FreeBSD__)
static int
samba_testparm_value(const char *parameter, char *value, size_t value_size)
{
    char output[1024];
    char *argv[] = {(char *)"testparm", (char *)"-s",
                    (char *)"--parameter-name", (char *)parameter,
                    (char *)"/usr/local/etc/smb4.conf", NULL};
    char *line, *save = NULL;
    size_t length;
    int rc;

    if (!parameter || !value || value_size < 2)
        return -1;
    rc = service_inventory_capture("/usr/local/bin/testparm", argv,
                                   output, sizeof(output));
    if (rc <= 0)
        return -1;
    line = strtok_r(output, "\n", &save);
    if (!line)
        return -1;
    while (*line == ' ' || *line == '\t' || *line == '\r')
        line++;
    length = strlen(line);
    while (length > 0 && (line[length - 1] == ' ' ||
           line[length - 1] == '\t' || line[length - 1] == '\r'))
        line[--length] = '\0';
    if (length == 0)
        return -1;
    if (strncmp(line, parameter, strlen(parameter)) == 0 &&
        line[strlen(parameter)] == '=') {
        line += strlen(parameter) + 1;
        while (*line == ' ' || *line == '\t')
            line++;
        length = strlen(line);
    }
    if (length == 0 || length >= value_size || strtok_r(NULL, "\n", &save))
        return -1;
    memcpy(value, line, length + 1);
    return 0;
}
#endif

static enum audit_status
samba_effective_policy_status(const char *const values[6],
                              size_t *failures_out, size_t *warnings_out)
{
    size_t failures = 0, warnings = 0;

    if (!values || !failures_out || !warnings_out)
        return AUDIT_STATUS_ERROR;
    for (size_t i = 0; i < 6; i++) {
        if (!values[i] || values[i][0] == '\0')
            return AUDIT_STATUS_ERROR;
    }
    if (strncmp(values[0], "SMB2", 4) != 0 &&
        strncmp(values[0], "SMB3", 4) != 0)
        failures++;
    if (strcmp(values[1], "required") != 0) {
        if (strcmp(values[1], "off") == 0)
            failures++;
        else
            warnings++;
    }
    if (strcmp(values[2], "ntlmv2-only") != 0) {
        if (strcmp(values[2], "ntlmv1-permitted") == 0 ||
            strcmp(values[2], "yes") == 0)
            failures++;
        else
            warnings++;
    }
    if (strcmp(values[3], "no") != 0 &&
        strcmp(values[3], "No") != 0) {
        if (strcmp(values[3], "yes") == 0 ||
            strcmp(values[3], "Yes") == 0)
            failures++;
        else
            warnings++;
    }
    if (strcmp(values[4], "Never") != 0) {
        if (strcmp(values[4], "Bad Password") == 0 ||
            strcmp(values[4], "Bad User") == 0)
            failures++;
        else
            warnings++;
    }
    if (strcmp(values[5], "2") != 0) {
        if (strcmp(values[5], "0") == 0)
            failures++;
        else
            warnings++;
    }
    *failures_out = failures;
    *warnings_out = warnings;
    return failures ? AUDIT_STATUS_FAIL :
           (warnings ? AUDIT_STATUS_WARN : AUDIT_STATUS_PASS);
}

#ifdef AUDIT_ENGINE_TESTING
int
audit_engine_test_samba_effective_policy(const char *const values[6],
                                         size_t *failures,
                                         size_t *warnings)
{
    return (int)samba_effective_policy_status(values, failures, warnings);
}
#endif

#if defined(__FreeBSD__)
static int
check_samba_effective_policy(struct audit_check_result *result)
{
    static const char *const parameters[] = {
        "server min protocol", "server smb encrypt", "ntlm auth",
        "lanman auth", "map to guest", "restrict anonymous"
    };
    char values[sizeof(parameters) / sizeof(parameters[0])][128];
    const char *policy_values[sizeof(parameters) / sizeof(parameters[0])];
    struct stat st;
    size_t i, failures = 0, warnings = 0;

    if (!result)
        return -1;
    if (lstat("/usr/local/sbin/smbd", &st) != 0) {
        result->status = errno == ENOENT ? AUDIT_STATUS_SKIP : AUDIT_STATUS_ERROR;
        result->severity = result->status == AUDIT_STATUS_SKIP ?
                           AUDIT_SEVERITY_INFO : AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "samba_local_server_executable_unavailable");
        snprintf(result->source, sizeof(result->source), "lstat_testparm_fixed_paths");
        return result->status == AUDIT_STATUS_SKIP ? 0 : -1;
    }
    if (!S_ISREG(st.st_mode) || (st.st_mode & 0111) == 0 ||
        lstat("/usr/local/etc/smb4.conf", &st) != 0 || !S_ISREG(st.st_mode)) {
        result->status = AUDIT_STATUS_SKIP;
        result->severity = AUDIT_SEVERITY_INFO;
        snprintf(result->summary, sizeof(result->summary),
                 "samba_local_configuration_not_assessable");
        snprintf(result->source, sizeof(result->source), "lstat_testparm_fixed_paths");
        return 0;
    }
    if (lstat("/usr/local/bin/testparm", &st) != 0 ||
        !S_ISREG(st.st_mode) || (st.st_mode & 0111) == 0) {
        result->status = AUDIT_STATUS_ERROR;
        result->severity = AUDIT_SEVERITY_MEDIUM;
        snprintf(result->summary, sizeof(result->summary),
                 "samba_testparm_utility_unavailable");
        snprintf(result->source, sizeof(result->source), "lstat_testparm_fixed_paths");
        return -1;
    }
    for (i = 0; i < sizeof(parameters) / sizeof(parameters[0]); i++) {
        if (samba_testparm_value(parameters[i], values[i],
                                 sizeof(values[i])) != 0) {
            result->status = AUDIT_STATUS_ERROR;
            result->severity = AUDIT_SEVERITY_MEDIUM;
            snprintf(result->summary, sizeof(result->summary),
                     "samba_effective_configuration_query_failed");
            snprintf(result->evidence, sizeof(result->evidence),
                     "parameter_queries_completed=%lu;failed_parameter_index=%lu;"
                     "configuration_contents_exposed=0",
                     (unsigned long)i, (unsigned long)i);
            snprintf(result->recommendation, sizeof(result->recommendation),
                     "verify_testparm_support_and_local_samba_configuration_syntax");
            snprintf(result->source, sizeof(result->source),
                     "testparm_parameter_name_queries");
            return -1;
        }
    }

    for (i = 0; i < sizeof(parameters) / sizeof(parameters[0]); i++)
        policy_values[i] = values[i];
    result->status = samba_effective_policy_status(
        policy_values, &failures, &warnings);
    result->severity = failures ? AUDIT_SEVERITY_HIGH :
                       (warnings ? AUDIT_SEVERITY_MEDIUM : AUDIT_SEVERITY_INFO);
    snprintf(result->summary, sizeof(result->summary),
             failures ? "samba_effective_global_policy_has_unsafe_values" :
             (warnings ? "samba_effective_global_policy_needs_review" :
              "samba_effective_global_policy_hardened"));
    snprintf(result->evidence, sizeof(result->evidence),
             "server_min_protocol=%s;server_smb_encrypt=%s;ntlm_auth=%s;"
             "lanman_auth=%s;map_to_guest=%s;restrict_anonymous=%s;"
             "failed_policies=%lu;review_policies=%lu;configuration_contents_exposed=0",
             values[0], values[1], values[2], values[3], values[4], values[5],
             (unsigned long)failures, (unsigned long)warnings);
    snprintf(result->expected, sizeof(result->expected),
             "SMB2_or_newer;encryption_required;NTLMv2_only;LANMAN_disabled;"
             "guest_mapping_never;restrict_anonymous_2");
    snprintf(result->recommendation, sizeof(result->recommendation),
             failures || warnings ?
             "review_each_reported_effective_parameter_and_apply_changes_manually_then_rerun_audit" :
             "no_change_required_for_assessed_global_authentication_and_protocol_policy");
    snprintf(result->source, sizeof(result->source),
             "testparm_selected_global_parameters");
    return 0;
}
#else
static int
check_samba_effective_policy(struct audit_check_result *result)
{
    if (!result)
        return -1;
    result->status = AUDIT_STATUS_SKIP;
    result->severity = AUDIT_SEVERITY_INFO;
    snprintf(result->summary, sizeof(result->summary),
             "samba_effective_policy_check_requires_freebsd");
    snprintf(result->source, sizeof(result->source), "platform_guard");
    return 0;
}
#endif


static const struct audit_check_descriptor checks[] = {
    {
        "SYS-PLATFORM-001",
        "system",
        "Platform identification",
        AUDIT_PRIVILEGE_NONE,
        check_platform
    },
    {
        "AUTH-ACCOUNTS-001",
        "accounts",
        "Duplicate local account UIDs",
        AUDIT_PRIVILEGE_NONE,
        check_duplicate_uids
    },
    {
        "AUTH-ACCOUNTS-002",
        "accounts",
        "Unexpected UID 0 accounts",
        AUDIT_PRIVILEGE_NONE,
        check_uid_zero_accounts
    },
    {
        "AUTH-ACCOUNTS-003",
        "accounts",
        "Privileged group membership inventory",
        AUDIT_PRIVILEGE_NONE,
        check_privileged_groups
    },
    {
        "AUTH-ACCOUNTS-004",
        "accounts",
        "Interactive shell account inventory",
        AUDIT_PRIVILEGE_NONE,
        check_interactive_shell_inventory
    },
    {
        "AUTH-ACCOUNTS-005",
        "accounts",
        "Root account metadata inventory",
        AUDIT_PRIVILEGE_NONE,
        check_root_account_metadata
    },
    {
        "AUTH-ACCOUNTS-006",
        "accounts",
        "Account expiry metadata inventory",
        AUDIT_PRIVILEGE_NONE,
        check_account_expiry_metadata
    },
    {
        "AUTH-ACCOUNTS-007",
        "accounts",
        "Login class assignment inventory",
        AUDIT_PRIVILEGE_NONE,
        check_login_class_inventory
    },
    {
        "AUTH-ACCOUNTS-008",
        "accounts",
        "Login class policy and resource limit inventory",
        AUDIT_PRIVILEGE_NONE,
        check_login_class_policy
    },
    {
        "AUTH-ACCOUNTS-009",
        "accounts",
        "Account lock and password field state inventory",
        AUDIT_PRIVILEGE_ROOT,
        check_account_password_state
    },
    {
        "AUTH-ACCOUNTS-010",
        "accounts",
        "Login session time policy inventory",
        AUDIT_PRIVILEGE_NONE,
        check_login_session_policy
    },
    {
        "AUTH-ACCOUNTS-011",
        "accounts",
        "Sudo and doas policy file metadata",
        AUDIT_PRIVILEGE_ROOT,
        check_privilege_escalation_policy
    },
    {
        "AUTH-SSH-001",
        "ssh",
        "OpenSSH effective authentication policy",
        AUDIT_PRIVILEGE_ROOT,
        check_ssh_authentication_policy
    },
    {
        "AUTH-SSH-002",
        "ssh",
        "OpenSSH configuration file permissions",
        AUDIT_PRIVILEGE_ROOT,
        check_ssh_config_permissions
    },
    {
        "AUTH-SSH-003",
        "ssh",
        "Authorized keys permissions and risky options",
        AUDIT_PRIVILEGE_ROOT,
        check_authorized_keys
    },
    {
        "AUTH-SSH-004",
        "ssh",
        "OpenSSH cryptographic algorithm policy",
        AUDIT_PRIVILEGE_ROOT,
        check_ssh_crypto_algorithms
    },
    {
        "AUTH-SSH-005",
        "ssh",
        "OpenSSH user and group access restrictions",
        AUDIT_PRIVILEGE_ROOT,
        check_ssh_access_restrictions
    },
    {
        "AUTH-SSH-006",
        "ssh",
        "OpenSSH PAM integration and service file",
        AUDIT_PRIVILEGE_ROOT,
        check_ssh_pam_configuration
    },
    {
        "SYS-KERNEL-001",        "system",
        "Kernel securelevel runtime inventory",
        AUDIT_PRIVILEGE_NONE,
        check_kernel_securelevel
    },
    {
        "SYS-KERNEL-002",
        "system",
        "Kernel securelevel boot/runtime consistency",
        AUDIT_PRIVILEGE_NONE,
        check_kernel_securelevel_boot_consistency
    },
    {
        "SYS-KERNEL-003",
        "system",
        "Kernel process security sysctl inventory",
        AUDIT_PRIVILEGE_NONE,
        check_kernel_security_sysctls
    },
    {
        "SYS-KERNEL-004",
        "system",
        "Kernel ELF memory protection inventory",
        AUDIT_PRIVILEGE_NONE,
        check_kernel_elf_memory_controls
    },
    {
        "SYS-KERNEL-005",
        "system",
        "Kernel runtime mitigation inventory",
        AUDIT_PRIVILEGE_NONE,
        check_kernel_runtime_mitigations
    },
    {
        "SYS-KERNEL-006",
        "system",
        "Kernel entropy initialization and health-test inventory",
        AUDIT_PRIVILEGE_NONE,
        check_kernel_entropy_state
    },
    {
        "SYS-KERNEL-007",
        "system",
        "Kernel core dump privacy policy inventory",
        AUDIT_PRIVILEGE_NONE,
        check_kernel_core_dump_policy
    },
    {
        "SYS-KERNEL-008",
        "system",
        "Kernel process and file descriptor limit inventory",
        AUDIT_PRIVILEGE_NONE,
        check_kernel_resource_limits
    },
    {
        "SYS-KERNEL-009",
        "system",
        "Kernel IPv4 and IPv6 forwarding and redirect inventory",
        AUDIT_PRIVILEGE_NONE,
        check_kernel_network_controls
    },
    {
        "SYS-KERNEL-010",
        "system",
        "Kernel TCP SYN and TCP/UDP blackhole policy inventory",
        AUDIT_PRIVILEGE_NONE,
        check_kernel_tcp_udp_controls
    },
    {
        "SYS-KERNEL-011",
        "system",
        "Kernel ICMP redirect and reply policy inventory",
        AUDIT_PRIVILEGE_NONE,
        check_kernel_icmp_controls
    },
    {
        "SYS-KERNEL-012",
        "system",
        "Kernel superuser privilege policy inventory",
        AUDIT_PRIVILEGE_NONE,
        check_kernel_superuser_policy
    },
    {
        "SYS-BOOT-001",
        "system",
        "Boot and rc configuration file metadata",
        AUDIT_PRIVILEGE_ROOT,
        check_boot_config_metadata
    },
    {
        "SYS-BOOT-002",
        "system",
        "Network and dial-up terminal root login policy",
        AUDIT_PRIVILEGE_NONE,
        check_remote_tty_root_login_policy
    },
    {
        "SYS-BOOT-003",
        "system",
        "Console root login policy inventory",
        AUDIT_PRIVILEGE_NONE,
        check_console_root_login_policy
    },
    {
        "SYS-KERNEL-013",
        "system",
        "Loaded kernel module inventory",
        AUDIT_PRIVILEGE_NONE,
        check_kernel_loaded_modules
    },
    {
        "SYS-BOOT-004",
        "system",
        "Kernel sysctl configuration file metadata",
        AUDIT_PRIVILEGE_ROOT,
        check_sysctl_config_metadata
    },
    {
        "SYS-STORAGE-001",
        "system",
        "Live filesystem mount inventory",
        AUDIT_PRIVILEGE_NONE,
        check_storage_mount_inventory
    },
    {
        "SYS-STORAGE-002",
        "system",
        "Live filesystem mount security flags",
        AUDIT_PRIVILEGE_NONE,
        check_storage_mount_flags
    },
    {
        "SYS-STORAGE-003",
        "system",
        "Sensitive path filesystem separation inventory",
        AUDIT_PRIVILEGE_NONE,
        check_storage_path_separation
    },
    {
        "SYS-STORAGE-004",
        "system",
        "Filesystem block and inode capacity pressure",
        AUDIT_PRIVILEGE_NONE,
        check_storage_capacity_pressure
    },
    {
        "SYS-STORAGE-005",
        "system",
        "Live swap capacity and usage inventory",
        AUDIT_PRIVILEGE_ROOT,
        check_storage_swap_usage
    },
    {
        "SYS-FILES-001",
        "system",
        "Critical filesystem directory metadata",
        AUDIT_PRIVILEGE_ROOT,
        check_critical_directory_metadata
    },
    {
        "SYS-FILES-002",
        "system",
        "Local identity and authentication file metadata",
        AUDIT_PRIVILEGE_ROOT,
        check_identity_file_metadata
    },
    {
        "SYS-FILES-003",
        "system",
        "AirBotz installation file metadata",
        AUDIT_PRIVILEGE_ROOT,
        check_airbotz_installation_metadata
    },
    {
        "SYS-FILES-004",
        "system",
        "SUID and SGID executable inventory",
        AUDIT_PRIVILEGE_ROOT,
        check_suid_sgid_inventory
    },
    {
        "SYS-FILES-005",
        "system",
        "Sensitive file protection flags inventory",
        AUDIT_PRIVILEGE_ROOT,
        check_sensitive_file_flags
    },
    {
        "SYS-FILES-006",
        "system",
        "Sensitive file access ACL inventory",
        AUDIT_PRIVILEGE_ROOT,
        check_sensitive_file_acls
    },
    {
        "SYS-FILES-007",
        "system",
        "Sensitive path symbolic link inventory",
        AUDIT_PRIVILEGE_ROOT,
        check_sensitive_path_symlinks
    },
    {
        "SYS-FILES-008",
        "system",
        "Sensitive file hard link inventory",
        AUDIT_PRIVILEGE_ROOT,
        check_sensitive_file_hardlinks
    },
    {
        "SYS-FILES-009",
        "system",
        "SSH host key file metadata",
        AUDIT_PRIVILEGE_ROOT,
        check_ssh_host_key_metadata
    },
    {
        "SYS-FILES-010",
        "system",
        "AirBotz IPC socket and lock metadata",
        AUDIT_PRIVILEGE_ROOT,
        check_ipc_runtime_metadata
    },
    {
        "SYS-FILES-011",
        "system",
        "AirBotz installation directory metadata",
        AUDIT_PRIVILEGE_ROOT,
        check_airbotz_directory_metadata
    },
    {
        "SYS-FILES-012",
        "system",
        "AirBotz configured log file metadata",
        AUDIT_PRIVILEGE_ROOT,
        check_airbotz_log_metadata
    },
    {
        "SYS-PKG-001",
        "system",
        "Installed package checksum integrity",
        AUDIT_PRIVILEGE_ROOT,
        check_installed_package_integrity
    },
    {
        "SYS-INTEGRITY-001",
        "system",
        "Local system integrity baseline verification",
        AUDIT_PRIVILEGE_ROOT,
        check_integrity_baseline
    },
    {
        "SYS-SERVICES-001",
        "system",
        "FreeBSD service and listening-socket capability inventory",
        AUDIT_PRIVILEGE_ROOT,        check_service_inventory
    },
    {
        "SYS-AUDIT-001",
        "system",
        "BSM audit configuration and metadata inventory",
        AUDIT_PRIVILEGE_ROOT,
        check_bsm_audit_configuration
    },
    {
        "SYS-AUDIT-002",
        "system",
        "BSM auditd process and trail metadata inventory",
        AUDIT_PRIVILEGE_ROOT,
        check_bsm_audit_runtime
    },
    {
        "NET-PF-001",
        "network",
        "PF active ruleset and table inventory",
        AUDIT_PRIVILEGE_ROOT,
        check_pf_ruleset
    },
    {
        "SYS-PKG-002",
        "vulnerability",
        "Installed package security advisories and CVEs",
        AUDIT_PRIVILEGE_ROOT,
        check_package_vulnerabilities
    },
    {
        "SYS-PKG-003",
        "vulnerability",
        "Installed package CVEs listed in CISA Known Exploited Vulnerabilities",
        AUDIT_PRIVILEGE_ROOT,
        check_cisa_kev
    },
    {
        "SVC-SAMBA-001",
        "system",
        "Local Samba server capability discovery",
        AUDIT_PRIVILEGE_ROOT,
        check_samba_server_capability
    },
    {
        "SVC-SAMBA-002",
        "system",
        "Local Samba configuration file metadata",
        AUDIT_PRIVILEGE_ROOT,
        check_samba_config_metadata
    },
    {
        "SVC-SAMBA-003",
        "system",
        "Local Samba listener process attribution",
        AUDIT_PRIVILEGE_ROOT,
        check_samba_runtime_attribution
    },
    {
        "SVC-SAMBA-004",
        "system",
        "Local Samba effective global security policy",
        AUDIT_PRIVILEGE_ROOT,
        check_samba_effective_policy
    },
};

size_t
audit_engine_check_count(void)
{
    return sizeof(checks) / sizeof(checks[0]);
}

const struct audit_check_descriptor *
audit_engine_check_at(size_t index)
{
    if (index >= audit_engine_check_count())
        return NULL;
    return &checks[index];
}

int
audit_engine_selection_matches(size_t index, const char *category,
                               const char *check_id)
{
    const struct audit_check_descriptor *check = audit_engine_check_at(index);

    if (!check)
        return 0;
    if (category && strcmp(category, check->category) != 0)
        return 0;
    if (check_id && strcmp(check_id, check->check_id) != 0)
        return 0;
    return 1;
}

int
audit_engine_run_check(size_t index, struct audit_check_result *result)
{
    const struct audit_check_descriptor *check;
    struct timespec start, end;

    if (!result || !(check = audit_engine_check_at(index))) {
        errno = EINVAL;
        return -1;
    }
    memset(result, 0, sizeof(*result));
    result->schema_version = AUDIT_SCHEMA_VERSION;
    snprintf(result->check_id, sizeof(result->check_id), "%s", check->check_id);
    snprintf(result->category, sizeof(result->category), "%s", check->category);
    snprintf(result->title, sizeof(result->title), "%s", check->title);
    result->privilege = check->privilege;
    result->severity = AUDIT_SEVERITY_INFO;
    {
        time_t now = time(NULL);
        struct tm utc;
        if (now != (time_t)-1 && gmtime_r(&now, &utc) != NULL)
            (void)strftime(result->timestamp, sizeof(result->timestamp),
                           "%Y-%m-%dT%H:%M:%SZ", &utc);
    }
    if (check->privilege == AUDIT_PRIVILEGE_ROOT && geteuid() != 0) {
        result->status = AUDIT_STATUS_SKIP;
        snprintf(result->summary, sizeof(result->summary),
                 "check_skipped_required_privilege_unavailable");
        snprintf(result->evidence, sizeof(result->evidence),
                 "required_privilege=root;effective_privilege=user");
        snprintf(result->recommendation, sizeof(result->recommendation),
                 "run_audit_with_root_privileges");
        snprintf(result->source, sizeof(result->source), "privilege_guard");
        return 0;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
        memset(&start, 0, sizeof(start));
    if (check->run(result) != 0 && result->status != AUDIT_STATUS_ERROR)
        result->status = AUDIT_STATUS_ERROR;
    if (clock_gettime(CLOCK_MONOTONIC, &end) == 0 &&
        (start.tv_sec != 0 || start.tv_nsec != 0)) {
        long long ms = (long long)(end.tv_sec - start.tv_sec) * 1000LL +
            (end.tv_nsec - start.tv_nsec) / 1000000LL;
        if (ms < 0) ms = 0;
        if (ms > 2147483647LL) ms = 2147483647LL;
        result->duration_ms = (long)ms;
    }
    return result->status == AUDIT_STATUS_ERROR ? -1 : 0;
}

const char *
audit_status_name(enum audit_status status)
{
    switch (status) {
    case AUDIT_STATUS_PASS: return "PASS";
    case AUDIT_STATUS_WARN: return "WARN";
    case AUDIT_STATUS_FAIL: return "FAIL";
    case AUDIT_STATUS_INFO: return "INFO";
    case AUDIT_STATUS_SKIP: return "SKIP";
    case AUDIT_STATUS_ERROR: return "ERROR";
    }
    return "ERROR";
}

const char *
audit_severity_name(enum audit_severity severity)
{
    switch (severity) {
    case AUDIT_SEVERITY_CRITICAL: return "CRITICAL";
    case AUDIT_SEVERITY_HIGH: return "HIGH";
    case AUDIT_SEVERITY_MEDIUM: return "MEDIUM";
    case AUDIT_SEVERITY_LOW: return "LOW";
    case AUDIT_SEVERITY_INFO: return "INFO";
    }
    return "INFO";
}

const char *
audit_privilege_name(enum audit_privilege privilege)
{
    switch (privilege) {
    case AUDIT_PRIVILEGE_NONE: return "none";
    case AUDIT_PRIVILEGE_USER: return "user";
    case AUDIT_PRIVILEGE_ROOT: return "root";
    }
    return "unknown";
}
