#ifndef AIRBOTZ_IP_REPUTATION_FEED_APPROVAL_AUDIT_H
#define AIRBOTZ_IP_REPUTATION_FEED_APPROVAL_AUDIT_H

#include "ip_reputation_feed_approval.h"

/*
 * Writes one structured approval decision to the configured durable logger.
 * All fields are restricted tokens to prevent log injection. The caller must
 * authenticate the operator and must not mutate approval state unless this
 * function succeeds. Return -1 means the audit event was not confirmed durable.
 */
int ip_rep_feed_approval_audit_log(const char *actor, const char *action,
    const char *source_id, enum ip_rep_feed_approval_state old_state,
    enum ip_rep_feed_approval_state new_state, const char *outcome);

#endif
