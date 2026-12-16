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

## Download contract (future implementation gate)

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
3. `DOWNLOAD_APPROVED`: exact endpoint may be fetched by a future bounded
   downloader; no reputation contribution implied.
4. `REPUTATION_APPROVED`: validated snapshots may contribute under the
   documented independence group and freshness policy.
5. `SUSPENDED`: no new fetch or contribution; retain prior snapshot only for
   audit and apply its expiry policy.

Transitions require an explicit code/configuration change and tests. A network
success must never promote a source automatically.

## Failure and expiry

- A failed refresh never overwrites a valid snapshot.
- Expired snapshots are not fresh observations and must not contribute to the
  current-source denominator or malicious-source numerator.
- An absent, malformed, tampered, or expired snapshot is inconclusive, not
  clean and not malicious.
- Source suspension or license withdrawal prevents new use; retention and
  deletion follow the recorded license and operator terms.

## Refresh cycle contract

The future scheduling, recovery and per-source persistence boundary is defined in [IP_REPUTATION_FEED_CYCLE.md](IP_REPUTATION_FEED_CYCLE.md). In particular, a daemon adapter must distinguish a missing first-run cycle-state file from corrupt or inaccessible state, restore by source ID, and persist each execution result before dispatching another source. The existing cycle executor is not itself a durable transaction boundary.

## Current implementation boundary

The current catalogue is inert. All candidate entries have
`download_enabled=0` and `reputation_enabled=0`. No feed downloader,
scheduler integration, automatic activation, or new reputation contribution
is enabled by this policy document.
