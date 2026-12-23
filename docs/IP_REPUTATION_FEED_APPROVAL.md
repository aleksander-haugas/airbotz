# IP reputation feed source approval policy

## Status

This document defines a review gate. The candidate catalogue is reference-only:
all candidates remain disabled for downloading and reputation aggregation until
an explicit review approves a concrete endpoint and its operating contract.

A catalogue entry is not evidence that a source is safe, independent, licensed
for redistribution, maintained, or suitable for automatic consumption.

## Approval record

Each approved feed must have a reviewed record containing:

- Stable source ID and human-readable owner/operator.
- Exact HTTPS endpoint, expected content format and redirect policy.
- Source type: original operator, community aggregator, enrichment service,
  directory, or manual reference.
- Independence group and documented upstream attribution.
- License and redistribution/retention terms, or an explicit unresolved status.
- Expected update cadence, TTL, maximum bytes, maximum lines and maximum
  prefixes.
- Address families and accepted record grammar.
- Review date, reviewer, evidence URL and next review date.
- Explicit decisions for download activation and reputation participation.

Unknown license, unclear upstream provenance, ambiguous endpoint semantics, or
unbounded content are rejection conditions, not defaults to permissive behavior.

## Independence and counting

- Count an operator's own feed at most once.
- Mirrors, GitHub copies, repackaged lists and aggregators inherit the original
  upstream independence group; they are not additional votes.
- A directory of DNSBLs is discovery metadata, not a reputation source.
- GeoIP, RDAP, WHOIS and ASN/ISP enrichment are context, not malicious verdicts.
- Manual lookup pages are not machine-feed endpoints.
- Spamhaus ZEN and its constituent lists must not be counted as independent
  observations when they represent overlapping data.
- If upstream provenance cannot be established, mark the source unreviewed and
  exclude it from independent-source counts.

## Download contract (implemented)

An approved endpoint must be fetched only by a bounded downloader with:

- HTTPS certificate and hostname verification enabled.
- Redirects disabled by default; any exception must be separately reviewed and
  constrained to an explicit host allowlist.
- Connect and total timeouts, response byte cap, and bounded header handling.
- No credentials in URLs, logs, diagnostics, or persisted metadata.
- No execution of downloaded content, scripts, repository workflows, or
  binaries.
- Content-type treated as advisory; the parser, not the header, determines
  whether the body is acceptable.
- Strict parser limits for line length, total bytes, prefix count, CIDR syntax,
  and IPv4/IPv6 normalization.
- SHA-256 calculated over the exact downloaded bytes.
- Metadata validation and full feed parsing before a snapshot can replace the
  previous snapshot.
- Atomic persistence. Any network, HTTP, TLS, size, parser, provenance, or
  storage error preserves the last known-good snapshot.
- Fetch timestamp, validation timestamp, source version, digest and prefix
  count recorded for audit.

The downloader must never submit observed IP addresses to a feed host. Feed
retrieval is source-level only; matching happens locally.

## Activation states

1. `UNREVIEWED`: catalogue reference only; no download or reputation use.
2. `REVIEWED`: evidence and contract recorded; still inactive.
3. `DOWNLOAD_APPROVED`: the daemon may fetch the exact endpoint through the
   bounded HTTPS downloader; no reputation contribution is implied.
4. `REPUTATION_APPROVED`: validated snapshots may contribute under the
   documented independence group and freshness policy.
5. `SUSPENDED`: no new fetch or contribution; retain prior snapshot only for
   audit and apply its expiry policy.

Transitions require an explicit authenticated administrative request and
must pass the transition validator and durable audit path. A network success
never promotes a source automatically.

## Explicit transition policy

The pure transition validator is implemented in
`ip_reputation_feed_approval_transition.c`. It accepts only explicit,
validated transitions:

- `REVIEWED` to `DOWNLOAD_APPROVED`.
- `DOWNLOAD_APPROVED` to `REPUTATION_APPROVED`.
- `REPUTATION_APPROVED` back to `DOWNLOAD_APPROVED` to withdraw reputation
  participation without withdrawing download permission.
- Either active approval state back to `REVIEWED` to withdraw all permissions.
- Any valid non-suspended state to `SUSPENDED`, with both permissions cleared.
- `SUSPENDED` to `REVIEWED` only after a fresh review whose
  `reviewed_at` equals the transition time.

Promotion, demotion and suspension preserve the reviewed endpoint, provenance,
limits and review metadata. They cannot be used to change the contract while
changing permissions. Re-review from suspension may replace review evidence
and contract metadata, but it does not grant either permission. A separate
explicit transition is still required for activation.

The validator is deliberately pure: it does not write the approval store,
create an operator identity, authenticate a caller, log an audit event, or
activate a source. The daemon's separate authenticated handler supplies those
controls and uses this validator before each transition. Its dedicated test
is included in `make test`.

## Durable decision audit

The approval audit writer emits structured `AUDIT` records through the
configured logger's synchronous write path. Each event records the actor token,
action, source ID, old state, new state and outcome. Fields are restricted to
ASCII token characters so newline or delimiter injection cannot forge records.
The logger flushes and calls `fsync`; a failed write is returned to the caller
and must prevent the associated approval mutation.

This component does not authenticate the actor, authorize an action, mutate
approval records, or provide tamper-evident remote storage. The actor identity
must come from a separately authenticated administrative boundary, not from
untrusted command text. The shared logger destination must be configured as a
private, owner-only file. The dedicated test verifies durable writes and
rejection of malformed tokens. The daemon exposes the narrow `FEED_REVIEW` and
`FEED_TRANSITION` operations on the separate peer-UID-validated feed-admin
socket; the GUI uses that socket and does not bypass the transition validator.

## Failure and expiry

- A failed refresh never overwrites a valid snapshot.
- Expired snapshots are not fresh observations and must not contribute to the
  current-source denominator or malicious-source numerator.
- An absent, malformed, tampered, or expired snapshot is inconclusive, not
  clean and not malicious.
- Source suspension or license withdrawal prevents new use; retention and
  deletion follow the recorded license and operator terms.

## Refresh cycle contract

The scheduling, recovery and per-source persistence boundary is defined in [IP_REPUTATION_FEED_CYCLE.md](IP_REPUTATION_FEED_CYCLE.md). The daemon restores approvals and cycle state by source ID, and persists each execution result before dispatching another source.

## Durable approval-state contract

The approval store is a separate, versioned record set; it is not the
candidate catalogue and must not infer approval from catalogue metadata.

- Persist records keyed by stable `source_id`, never by catalogue array index.
- Reject duplicate IDs, unknown IDs, unsupported candidate kinds, malformed
  records, and records whose compiled approval-contract revision is stale.
- Each community candidate must expose a monotonically increasing
  `approval_contract_revision` in the built-in catalogue. The approval record
  stores the revision it was reviewed against. Any change to the approved
  endpoint, independence group, upstream attribution, or feed semantics must
  increment that candidate's revision in the same reviewed code change.
- Restore compares the persisted revision with the current catalogue revision.
  A mismatch rejects the complete approval set; it never silently migrates or
  renews the approval. The operator must explicitly review and save a new
  approval against the new contract.
- The catalogue's `reference_url` is evidence/discovery metadata, not the
  approved download endpoint. It must not be compared directly with the
  approval record's `endpoint`.
- Persist download permission and reputation permission as separate booleans.
  Reputation permission is valid only when download permission is also valid.
- A missing store is a first-run condition: every source remains inactive.
  A corrupt, inaccessible, or incompatible store is an error and must not be
  treated as an empty approval set.
- Restore into temporary memory and publish the complete set only after every
  record has passed validation. A failed restore must leave caller state
  unchanged.
- Match restored records by source ID. Newly introduced catalogue entries
  remain unapproved; removed or unknown IDs cannot grant permissions.
- Review expiry is fail-closed: expired records cannot authorize downloads or
  reputation use. Expiry must not silently renew the review date.
- Writes replace the complete record set atomically. A failed write must retain
  the previous durable set.
- No approval-store operation performs network access, downloads a feed,
  activates a source, changes PF, or modifies daemon runtime configuration.

The bounded versioned codec, durable store, recovery path and explicit daemon
administration operations are implemented. The GUI is an operator client for
that narrowly scoped socket; it does not bypass the approval transition policy.

## IPsum format and resource contract

The `stamparm_ipsum` candidate uses the complete upstream `ipsum.txt` file,
not a filtered subset. The parser accepts comment lines beginning with `#`
and tab-separated IPv4 address plus positive decimal occurrence count. It
normalizes each address to `/32`, rejects malformed records, and deduplicates
addresses. The upstream occurrence count is preserved in the exact raw
snapshot for provenance but is not interpreted as independent provider votes
or added to AirBotz's reputation score. IPsum remains one logical source and
one independence group.

The global feed limits are 16 MiB per download and 262,144 parsed prefixes.
An approval with smaller per-source limits remains bounded by those smaller
limits. Existing approvals are not silently expanded when compiled limits
increase. An IPsum approval previously reviewed with the former 1 MiB / 8,192
limits must be explicitly suspended, re-reviewed with the intended limits, and
then separately granted download and reputation permissions. Until that
operator action is complete, the old approval must not be treated as approval
for the full feed.

## Current implementation boundary

The built-in candidate catalogue remains inert: no source is approved by
default. The daemon refreshes only sources with a valid persisted download
approval; a source contributes to reputation only after the separate
reputation approval. The scheduler is bounded and retry-aware. This policy
never enables PF blocking or changes PF configuration.

The approval record now stores `catalog_contract_revision`, and each built-in
candidate exposes a nonzero `approval_contract_revision`. Validation, codec
encoding/decoding, and store restoration reject records whose revision differs
from the current catalogue. A reviewed change to an approved endpoint,
independence group, attribution, or feed semantics must increment the matching
catalogue revision; old records then fail closed and require explicit re-review.
The catalogue `reference_url` remains discovery/evidence metadata and is not
mistaken for the approved feed endpoint. This is a deliberate review-time
invalidation contract: maintainers must increment the revision whenever the
approved contract changes. Review expiry and suspension disable use; re-review of a suspended source
creates a fresh REVIEWED record without permissions, after which each
permission must be granted through its own explicit transition.
