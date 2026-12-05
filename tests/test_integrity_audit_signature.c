#include "audit_engine.h"

#include <stdio.h>
#include <string.h>

int
main(int argc, char **argv)
{
    struct audit_check_result result;
    size_t i, index = (size_t)-1;
    const char *mode;
    const char *expected_summary;
    enum audit_status expected_status;
    int rc;

    if (argc != 4) {
        fprintf(stderr, "usage: %s <state-dir> <public-key> <mode>\n", argv[0]);
        return 2;
    }
    if (audit_engine_set_storage_dir_path(argv[1]) != 0 ||
        audit_engine_set_integrity_signature(1, argv[2]) != 0) {
        perror("configure audit integrity test");
        return 2;
    }
    mode = argv[3];
    if (strcmp(mode, "valid-signature") == 0) {
        expected_summary = "integrity_baseline_verification_failed";
        expected_status = AUDIT_STATUS_ERROR;
    } else if (strcmp(mode, "tampered-manifest") == 0 ||
               strcmp(mode, "missing-signature") == 0) {
        expected_summary = "integrity_baseline_signature_invalid_or_unavailable";
        expected_status = AUDIT_STATUS_ERROR;
    } else if (strcmp(mode, "missing-manifest") == 0) {
        expected_summary = "integrity_baseline_not_initialized";
        expected_status = AUDIT_STATUS_SKIP;
    } else {
        fprintf(stderr, "unknown test mode: %s\n", mode);
        return 2;
    }

    for (i = 0; i < audit_engine_check_count(); i++) {
        const struct audit_check_descriptor *check = audit_engine_check_at(i);
        if (check && strcmp(check->check_id, "SYS-INTEGRITY-001") == 0) {
            index = i;
            break;
        }
    }
    if (index == (size_t)-1) {
        fprintf(stderr, "SYS-INTEGRITY-001 not registered\n");
        return 1;
    }

    rc = audit_engine_run_check(index, &result);
    if (result.status != expected_status ||
        strcmp(result.summary, expected_summary) != 0) {
        fprintf(stderr, "FAIL: mode=%s rc=%d status=%s summary=%s expected_status=%s expected_summary=%s\n",
            mode, rc, audit_status_name(result.status), result.summary,
            audit_status_name(expected_status), expected_summary);
        return 1;
    }
    printf("PASS: SYS-INTEGRITY-001 mode=%s status=%s summary=%s\n",
        mode, audit_status_name(result.status), result.summary);
    return 0;
}
