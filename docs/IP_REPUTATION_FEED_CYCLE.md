# IP reputation feed refresh cycle contract

## Status and scope

The cycle planner, executor callbacks, state codec, atomic state store,
recovery coordinator, and durable recovery-to-acquisition batch wrapper are
connected to the daemon. Startup restores the persisted approval policy,
cycle state and eligible snapshots; the maintenance loop runs a bounded refresh
batch and persists each outcome before dispatching another source.

The built-in candidate catalogue remains inert. Every candidate has download
and reputation activation disabled. This document does not approve any source,
endpoint, license, download, or reputation contribution.

## Components and responsibilities

| Component | Responsibility | Side effects |
|---|---|---|
| Candidate catalogue | Reference-only source identity and candidate type | None |
| Approval record | Reviewed endpoint, provenance, limits, review expiry and separate activation decisions | None during validation |
| Refresh scheduler | Decide whether an approved snapshot is due or expired | None |
| Batch planner | Select a bounded, fair set of due sources | None |
| Cycle coordinator | Record SUCCESS, RETRY, BLOCKED or INVALID; calculate bounded retry | In-memory state only |
| Cycle state codec/store | Encode/decode and atomically persist state by stable source ID | Private storage only |
| Downloader/acquirer | Fetch an explicitly download-approved endpoint and validate/persist a snapshot | Bounded HTTPS and snapshot storage |
| Prefix restore/store | Restore only valid snapshots for reputation-approved sources | In-memory reputation data only |
| Aggregator | Count independent, fresh, reputation-approved sources | In-memory result only |

No component in this list changes PF, firewall rules, service state, or host
configuration.

## Preconditions for any future execution

A source may be considered for a refresh only when all of the following hold:

1. Its source ID exists in the immutable candidate catalogue and its type is
   eligible for feed download.
2. A separately stored operator-reviewed approval record exists and passes
   `ip_rep_feed_approval_valid()` at the current time.
3. Its state is exactly `DOWNLOAD_APPROVED` or
   `REPUTATION_APPROVED`, with `download_approved=1`.
4. The endpoint, independence group, license, attribution, evidence URL,
   resource caps, TTL and review deadline are present and valid.
5. The refresh scheduler says the source is due, and the cycle retry deadline
   has elapsed.
6. The batch planner selects it within the configured per-tick dispatch bound.

Download approval does not imply reputation approval. A successfully acquired
snapshot from a download-only source must never enter the reputation store or
aggregation denominator.

A `REVIEWED`, `UNREVIEWED`, `SUSPENDED`, unknown, expired or malformed
approval must not reach the downloader. A candidate catalogue flag is not an
approval record.

## Startup and recovery contract

The daemon startup recovery follows this order:

1. Initialize the existing private storage layer.
2. Load the explicit operator approval policy. Do not synthesize approvals
   from the candidate catalogue.
3. Validate each approval against the catalogue and current time. Reject
   duplicate source IDs and invalid policy as a complete configuration error.
4. Restore cycle state by source ID, not array position. Newly approved source
   IDs begin with zero state; removed or unknown stored IDs are ignored.
5. Distinguish a genuinely absent first-run state file from corrupt, unreadable,
   truncated, or permission-invalid state. The cycle-store restore API returns
   1 only for absence and initializes zero state in that case; it returns -1
   for corruption or access errors without changing caller state. Only the
   absent first-run case may initialize an empty state. Corruption must not
   silently reset retry or terminal state and must not trigger downloads.
6. Restore snapshots independently, and only through the approval-gated
   snapshot recovery API. A cycle state record is never evidence that a
   snapshot is valid or fresh.
7. Restore reputation prefixes only for currently reputation-approved sources.
   Expired, suspended, download-only, malformed or tampered snapshots do not
   contribute.

The daemon implements this ordered restore during `core_init()`. A missing
approval store is a first-run inactive state; corrupt or inaccessible policy
or cycle state prevents feed processing. Snapshot outcomes remain per-source
and only reputation-approved snapshots enter the in-memory reputation store.

## Per-tick execution and persistence

The daemon maintenance tick:

- Use a monotonic bounded work budget and a small maximum dispatch count.
- Plan from validated approvals and current snapshot metadata.
- Execute selected sources sequentially or through a separately bounded worker
  pool; never create unbounded threads or queues.
- Recheck approval immediately before network access.
- Call only the approved HTTPS acquisition path.
- Record the result as SUCCESS, RETRY, BLOCKED or INVALID.
- Persist the updated cycle snapshot atomically before dispatching another
  source. If persistence fails, stop the batch and do not dispatch further
  sources in that tick.
- Preserve the last known-good feed snapshot on every download, validation,
  provenance, expiry or storage failure.
- Keep diagnostic output bounded and omit credentials, tokens and sensitive
  response bodies.

The basic `ip_rep_feed_cycle_run_batch()` callback is explicit and sequential,
but updates in-memory state without persistence between callbacks; it is not a
durable transaction boundary. The
`ip_rep_feed_cycle_run_batch_durable()` variant accepts an explicit atomic
full-state persistence callback. After each executor outcome it records the
result and requires a successful durable save before invoking the next source.
If persistence fails, it rolls back that source's in-memory state and stops;
previously persisted outcomes remain committed. Its `executed_count` counts
only outcomes whose state was durably persisted. The provided
`ip_rep_feed_cycle_store_persist_callback()` adapter connects the durable
runner directly to `ip_rep_feed_cycle_store_save_for_entries()`. It passes
through every nonzero storage result, including uncertain durability, so the
runner stops rather than dispatching another source.

The recovery coordinator now also exposes
`ip_rep_feed_recovery_run_batch_durable()`. It plans from the restored
approval, cycle and snapshot state, executes the approved acquisition callback,
updates in-memory snapshot metadata only after successful snapshot persistence,
and uses the cycle-store persistence adapter for each result. A persistence
failure stops the batch. The daemon invokes this durable wrapper from its
maintenance loop only after successful policy recovery.

A crash after a feed snapshot is atomically saved but before cycle state is
saved must be safe: on restart, the refresh scheduler must inspect the valid
snapshot timestamp and avoid an unnecessary immediate duplicate fetch. A crash
before a snapshot is saved must leave the previous snapshot intact.

## Result classification

- `SUCCESS`: acquisition and snapshot persistence completed, and metadata
  passed validation. Clear retry failures and update last-success time.
- `RETRY`: transient network, HTTP, DNS, timeout or temporary storage failure.
  Apply bounded exponential backoff.
- `BLOCKED`: policy currently prevents execution, such as missing download
  approval or expired review. Do not retry automatically until policy changes.
- `INVALID`: invalid endpoint/approval, provenance mismatch, parser rejection,
  digest mismatch or other deterministic content/policy failure. Do not retry
  automatically until an explicit review or policy change.

Do not convert an unknown error into SUCCESS. Do not promote approval state
because a download succeeded.

## Resource, privacy and quota limits

- Respect per-source byte, prefix and TTL limits and global batch limits.
- HTTPS only, certificate and hostname verification, no redirects, bounded
  connect/total timeout and bounded response buffers.
- No execution of downloaded scripts, workflows, packages or binaries.
- Do not submit observed IP addresses to feed hosts. Download feeds by source;
  compare addresses locally.
- Preserve upstream license and attribution, and count mirrors/aggregators only
  once per independence group.
- Respect provider-specific quotas separately from feed refresh limits.
- Keep manual reputation lookups reserved where a provider has a quota policy.
- On clock failure, invalid timestamps, corrupt state or storage failure, fail
  closed and do not dispatch new downloads.

## Explicit non-goals

This cycle does not enable sources, rewrite approval policy, alter PF, block
addresses, modify service configuration, or restart the daemon. Download
approval, reputation approval, and any later enforcement action are separate
operator decisions.

## Implementation gates remaining

1. ~~Define and test an explicit, private approval-policy storage/configuration
   format with source-ID uniqueness and atomic replacement.~~
2. ~~Connect the durable runner to the approval store, cycle-state store and
   approved acquisition path, with explicit handling of uncertain storage
   durability.~~ The callable recovery batch wrapper is covered by the local
   HTTPS acquisition integration test.
3. ~~Complete the combined restart/recovery matrix for approval withdrawal,
   review expiry, duplicate IDs, corrupt state, storage failures and no-network
   behavior.~~ The recovery test covers withdrawal, review expiry, duplicate
   IDs, corrupt approval and cycle state, and fail-closed batch dispatch. The
   acquisition integration test covers a mid-batch cycle-state persistence
   failure, stopping later dispatch, and restart recovery of both the committed
   cycle outcome and the independently persisted snapshot. Recovery remains an
   offline path: it restores local policy, cycle state and snapshots and does
   not invoke the downloader or acquisition executor. The dedicated tests and
   full `make test` suite pass on the target FreeBSD environment.
4. ~~Integrate startup recovery, bounded maintenance scheduling, status IPC,
   and the advanced GUI approval workflow.~~ The daemon and GUI integration is
   implemented. Candidate sources remain inactive unless an operator records
   explicit download and reputation approvals. No PF enforcement or service
   configuration changes are part of this integration.
