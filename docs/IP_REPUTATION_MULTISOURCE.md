# IP reputation: DNSBL and multisource design

**Status:** design contract; implementation is incremental.  
**Scope:** the existing IP reputation catalogue, provider observations, DNSBL queries and locally maintained threat feeds.  
**Platform:** FreeBSD; C implementation; daemon-owned persistence.

This document extends the existing `ip_reputation` model. It does not introduce a parallel reputation subsystem and does not claim that planned providers or feed collectors are implemented.

## 1. Goals

- Present one unified result for each public IP while retaining per-source evidence.
- Distinguish malicious listings, general reputation and network-policy listings.
- Count independent provenance groups, not URLs, mirrors, list names or feed copies.
- Keep provider failures, stale data and unsupported address families visible.
- Prefer local matching against downloaded feeds so discovered host IPs are not sent to GitHub or other feed hosts.
- Keep collection, aggregation, risk interpretation and enforcement separate.
- Preserve the last known good observation when a provider is unavailable; never convert an error into a clean result.

## 2. Existing implementation baseline

The current `include/ip_reputation.h` and `src/ip_reputation.c` already provide:

- Source kinds: DNSBL, HTTP API and local feed.
- Categories: malicious, reputation and policy.
- Stable source IDs, operator/provenance metadata, independence groups, refresh intervals and enabled state.
- Observation statuses including LISTED, NOT_LISTED, ERROR, STALE, UNAVAILABLE and UNSUPPORTED.
- An aggregator that counts a provenance group at most once per category and excludes failed or expired observations from the evaluated count.

The current static catalogue contains SpamCop SCBL and AbuseIPDB. Spamhaus DQS client/worker code also exists, but DQS activation is deliberately not assumed: its credential and operational readiness must be verified separately. The current model and catalogue are a starting point, not a completed multisource DNSBL implementation.

## 3. Result and denominator contract

For each category, report:

- `listed_sources`: independent, fresh sources that report the IP.
- `evaluated_sources`: independent, fresh sources that returned either LISTED or NOT_LISTED.
- `error_sources`: sources whose latest attempt failed.
- `stale_sources`: observations past their freshness deadline.
- `unsupported_sources`: sources that cannot evaluate this address family or input.

The compact ratio is `listed_sources/evaluated_sources`, for example `3/8`. It means three independent sources listed the IP out of eight independent sources successfully evaluated. It is not a probability, confidence percentage or severity score.

Do not display `3/10` if only eight sources produced fresh results. In that case show `3/8 evaluated` and separately disclose two unavailable/error sources. A source that is disabled, unconfigured, unsupported or stale is not a negative result.

Only one latest observation per logical source and IP may contribute. Duplicate records and repeated mirrors must not inflate counts. The aggregator must remain deterministic for a supplied `now` value.

## 4. Independence and attribution

Every logical source has a stable ID and an `independence_group`. The group identifies the underlying operator/data provenance, not the download URL.

- Two mirrors of the same upstream list share one independence group.
- A GitHub repository that republishes another provider's feed inherits the upstream provenance group; GitHub is the transport, not the threat-intelligence source.
- Aggregators such as FireHOL are useful distribution mechanisms, but a bundled upstream indicator must retain its original attribution and must not be counted again as an independent FireHOL source.
- Different list names from one provider are not automatically independent.
- A provider may expose multiple classifications from one DNS response. Normalize those classifications separately where required, but keep the same independence group so they cannot multiply the count within a category.

### Spamhaus

Treat Spamhaus ZEN as one provider/data family for malicious reputation. Its SBL/XBL-related return codes must not be counted as separate independent providers.

PBL is a policy classification, not a malicious-compromise verdict. Preserve it under the policy category and do not add it to the malicious numerator. If the same ZEN lookup returns both malicious and PBL codes, classify the codes separately while retaining Spamhaus provenance. Do not query or count the constituent ZEN lists as independent sources.

Spamhaus DQS remains opt-in and unavailable until a valid DQS key, permitted usage, query behavior and operator configuration have been confirmed. A Submission Portal token is not a DQS key.

### Other providers and community feeds

New providers enter the catalogue only after their actual endpoint, data type, address-family support, update cadence, terms/licence, attribution and independence have been reviewed. Do not promote an arbitrary GitHub list to an independent source merely because it has a separate repository.

## 5. Source kinds and collection boundaries

### DNSBL

- Construct query names only from validated public IP addresses and the provider's documented encoding.
- Use bounded resolver timeouts and bounded response parsing.
- Distinguish a documented listing response, NXDOMAIN/not-listed response, resolver failure, provider error and unsupported address family.
- Do not interpret every non-zero DNS answer as malicious; provider return codes must be mapped according to provider documentation.
- Do not leak private, loopback, link-local, multicast, documentation or otherwise non-public addresses to external DNSBL services.

### HTTP API

- Use the provider's documented endpoint, authentication and rate limits.
- Keep credentials outside logs, command lines and persisted observations.
- Enforce TLS verification, bounded response size, bounded timeouts and strict parsing.
- Capture quota/usage metadata where provided; do not infer a quota tier from a single response header.

### Local feed

- Download only from an explicit source allowlist over HTTPS with certificate verification.
- Enforce maximum download bytes, record count, line length, parse time and update duration.
- Validate checksums/signatures when the upstream publishes them; never invent a checksum or treat transport success as authenticity.
- Parse supported IPv4, IPv6 and CIDR entries into a bounded local representation.
- Reject malformed entries safely and report rejected-record counts.
- Write a complete new snapshot to a temporary file and atomically replace the previous snapshot only after validation succeeds.
- Keep source URL, upstream attribution, licence, version/ETag/Last-Modified when available, fetched time, validated time, record count and freshness deadline.
- Never execute downloaded scripts, binaries, build files or repository actions.
- Match discovered IPs against local snapshots. Do not submit the user's IPs to GitHub search, issue trackers or feed repositories.

A failed refresh preserves the last good snapshot. Once its TTL expires, its observations become STALE; a failed refresh must never create NOT_LISTED results.

## 6. Persistence and freshness

Persist observations by IP and logical source, including status, checked time and freshness deadline. Feed metadata additionally records source version and successful validation/update times.

- Refresh intervals are source-specific and distinct from scheduler minimum dispatch pacing.
- A source is evaluated only when its latest observation is fresh and successful.
- Preserve the previous successful result when a refresh fails, while recording the latest failure separately if the history model supports attempt history.
- Do not erase history when a source is disabled or temporarily unavailable.
- Bound history, feed snapshots, record counts and per-cycle work.
- Use the existing secure storage and atomic-write mechanisms.

## 7. Aggregation and interpretation

Aggregate each category independently. A malicious ratio must not mix in policy or general-reputation providers.

Keep the following concepts separate:

1. **Evidence:** which independent sources listed the IP and the exact source results.
2. **Coverage:** how many sources were successfully evaluated, and how many were stale, failed, disabled or unsupported.
3. **Provider metadata:** AbuseIPDB score/report counts, DNSBL return codes and feed provenance.
4. **Risk interpretation:** a later policy layer may interpret corroboration, recency and source quality; it must not relabel a ratio as probability.
5. **Response:** no DNSBL or feed result automatically blocks an IP or changes PF. Any response remains governed by the existing explicit operator policy and approval boundaries.

## 8. Implementation sequence and gates

1. **Catalogue audit:** reconcile every existing source ID, provider state, category, independence group, refresh interval and actual adapter support.
2. **Aggregation contract tests:** cover duplicates, shared provenance, category separation, expired observations, clock bounds, errors, unsupported families and partial coverage.
3. **DNSBL adapter contract:** normalize provider-specific DNS answers and errors without changing the existing GUI.
4. **Feed metadata and parser:** add a bounded, fixture-tested parser and local snapshot format before enabling network downloads.
5. **Feed refresh worker:** add allowlisted HTTPS retrieval, atomic publication, freshness and resource ceilings.
6. **Scheduler integration:** bounded per-source refresh and per-IP matching; do not let one provider monopolize the worker or rate budget.
7. **Unified read-only output:** expose category ratios and per-source drilldown through the existing reputation interfaces without changing their visual layout unless separately requested.

Each step must be implemented and tested independently. Provider activation, credentials, runtime configuration changes, daemon installation and service restart require separate operator authorization. No production service should be restarted as part of catalogue or parser development.

## 9. Explicit non-goals

- Treating a source count as a probability or guaranteed verdict.
- Counting mirrors, sublists or aggregator copies as independent evidence.
- Treating PBL or other policy lists as malicious listings.
- Sending local IP inventories to remote feed repositories.
- Executing content downloaded from a feed repository.
- Automatically adding addresses to PF because they appear in a list.
- Claiming a provider is active, fresh or licensed before verifying it.
