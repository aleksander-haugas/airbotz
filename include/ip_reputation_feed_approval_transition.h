#ifndef AIRBOTZ_IP_REPUTATION_FEED_APPROVAL_TRANSITION_H
#define AIRBOTZ_IP_REPUTATION_FEED_APPROVAL_TRANSITION_H

#include "ip_reputation_feed_approval.h"

/*
 * Validate one explicit operator-requested state transition. This function
 * has no persistence, network, activation or daemon side effects.
 *
 * Allowed transitions:
 * REVIEWED -> DOWNLOAD_APPROVED
 * DOWNLOAD_APPROVED -> REPUTATION_APPROVED
 * REPUTATION_APPROVED -> DOWNLOAD_APPROVED (withdraw reputation permission)
 * DOWNLOAD_APPROVED/REPUTATION_APPROVED -> REVIEWED (withdraw all permission)
 * any valid non-SUSPENDED state -> SUSPENDED
 * SUSPENDED -> REVIEWED only with a fresh review timestamp equal to now.
 *
 * Contract metadata cannot change during an activation/demotion transition.
 * A suspended source must be reviewed again before any permission is granted.
 */
int ip_rep_feed_approval_transition_valid(
    const struct ip_rep_feed_approval *current,
    const struct ip_rep_feed_approval *proposed, time_t now);

#endif
