#include "audit_engine.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int
main(void)
{
    struct audit_check_result result;
    const struct audit_check_descriptor *check;

    assert(audit_engine_check_count() == 1);
    check = audit_engine_check_at(0);
    assert(check != NULL);
    assert(strcmp(check->check_id, "SYS-PLATFORM-001") == 0);
    assert(check->privilege == AUDIT_PRIVILEGE_NONE);
    assert(audit_engine_check_at(1) == NULL);
    assert(audit_engine_selection_matches(0, "system", NULL));
    assert(audit_engine_selection_matches(0, NULL, "SYS-PLATFORM-001"));
    assert(!audit_engine_selection_matches(0, "network", NULL));
    assert(!audit_engine_selection_matches(0, NULL, "UNKNOWN-CHECK"));

    assert(audit_engine_run_check(0, &result) == 0);
    assert(result.schema_version == AUDIT_SCHEMA_VERSION);
    assert(strcmp(result.check_id, "SYS-PLATFORM-001") == 0);
    assert(result.status == AUDIT_STATUS_INFO);
    assert(result.severity == AUDIT_SEVERITY_INFO);
    assert(result.evidence[0] != '\0');
    assert(result.source[0] != '\0');
    assert(result.platform[0] != '\0');
    assert(result.timestamp[0] != '\0');
    assert(result.duration_ms >= 0);
    assert(audit_engine_run_check(1, &result) != 0);
    assert(strcmp(audit_privilege_name(AUDIT_PRIVILEGE_NONE), "none") == 0);
    assert(strcmp(audit_privilege_name(AUDIT_PRIVILEGE_ROOT), "root") == 0);

    puts("PASS: audit catalog registration, platform result and metadata");
    return 0;
}
