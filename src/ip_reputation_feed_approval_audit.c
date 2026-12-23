#include "ip_reputation_feed_approval_audit.h"
#include "logger.h"

#include <errno.h>
#include <string.h>

static int
audit_token_valid(const char *value, size_t capacity)
{
    size_t i, length;

    if (!value || capacity == 0)
        return 0;
    length = strnlen(value, capacity);
    if (length == 0 || length == capacity)
        return 0;
    for (i = 0; i < length; i++) {
        unsigned char c = (unsigned char)value[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'))
            return 0;
    }
    return 1;
}

static const char *
audit_state_name(enum ip_rep_feed_approval_state state)
{
    switch (state) {
    case IP_REP_FEED_APPROVAL_UNREVIEWED: return "UNREVIEWED";
    case IP_REP_FEED_APPROVAL_REVIEWED: return "REVIEWED";
    case IP_REP_FEED_APPROVAL_DOWNLOAD_APPROVED: return "DOWNLOAD_APPROVED";
    case IP_REP_FEED_APPROVAL_REPUTATION_APPROVED: return "REPUTATION_APPROVED";
    case IP_REP_FEED_APPROVAL_SUSPENDED: return "SUSPENDED";
    default: return NULL;
    }
}

int
ip_rep_feed_approval_audit_log(const char *actor, const char *action,
    const char *source_id, enum ip_rep_feed_approval_state old_state,
    enum ip_rep_feed_approval_state new_state, const char *outcome)
{
    const char *old_name = audit_state_name(old_state);
    const char *new_name = audit_state_name(new_state);

    if (!audit_token_valid(actor, 64) ||
        !audit_token_valid(action, 32) ||
        !audit_token_valid(source_id, IP_REP_FEED_CATALOG_ID_LEN) ||
        !audit_token_valid(outcome, 24) || !old_name || !new_name) {
        errno = EINVAL;
        return -1;
    }

    return logger_log_sync("AUDIT",
        "event=feed_approval actor=%s action=%s source=%s old_state=%s new_state=%s outcome=%s",
        actor, action, source_id, old_name, new_name, outcome);
}
