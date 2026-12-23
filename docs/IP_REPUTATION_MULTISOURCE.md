# IP reputation: DNSBL and multisource design

**Status:** implemented in the daemon, read-only IPC and Qt 6 reputation view; operator build validation completed on FreeBSD 15.1. Runtime freshness and provider availability remain host-dependent.  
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
- An aggregator that counts a provenance group at most once per category and excludes failed or expired observations from the evaluated count. The daemon's `IP_REPUTATION_SUMMARY <IP>` read-only IPC handler obtains the latest source observations in the daemon main loop and returns the aggregate counters.

The current static provider catalogue contains SpamCop SCBL, DroneBL, PSBL, UCEPROTECT L1/L2/L3 and AbuseIPDB. UCEPROTECT's three levels share one independence group: L1 is direct-IP evidence; L2/L3 are broader network/ASN scope evidence and are exposed separately rather than counted as additional direct-IP votes. Spamhaus is deliberately paused: the GUI does not issue Spamhaus requests because no ZEN/DQS key is configured. Existing DQS client/worker code is not an indication that the provider is active.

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

## 5. Candidate sources and reference services

Source review, independence, download and activation requirements are defined in [IP reputation feed approval policy](IP_REPUTATION_FEED_APPROVAL.md). All catalogue entries remain inactive until reviewed.


The following resources were requested for evaluation and are recorded as **candidates**, not as activated providers. A link in this section does not imply that AirBotz currently downloads from it, supports its format, has verified its licence, or counts it in the multisource denominator.

### Community and GitHub threat feeds

| Resource | Intended evaluation | Important caveat |
|---|---|---|
| [stamparm/ipsum](https://github.com/stamparm/ipsum) | Aggregated IP threat feed; inspect source attribution, confidence/level semantics and update history. | Aggregated indicators may overlap with other feeds; preserve upstream provenance and avoid double counting. |
| [bitwire-it/ipblocklist](https://github.com/bitwire-it/ipblocklist) | Candidate IP blocklist for local matching. | Verify generation method, upstreams, IPv4/IPv6 coverage, update cadence and licence before use. |
| [iamshab/Malicious-IPs-Feed](https://github.com/iamshab/Malicious-IPs-Feed) | Candidate malicious-IP feed. | Validate provenance, freshness, format, false-positive policy and licence. |
| [criminalip/C2-Daily-Feed](https://github.com/criminalip/C2-Daily-Feed) | Candidate daily command-and-control indicator feed. | Treat as C2-specific evidence; verify access terms, update cadence, format and attribution. |

GitHub is only a transport for these resources. Feed collection must use an explicit allowlist, HTTPS certificate validation, bounded downloads and parsing, and local IP matching. Never execute repository content. If a feed republishes another source, retain that original source's attribution and independence group.

### IP information and enrichment services

| Resource | Intended evaluation | Important caveat |
|---|---|---|
| [ipwhois.net](https://ipwhois.net/) | IP registration/network information and possible enrichment. | Enrichment is not a malicious-list verdict. Verify API availability, terms, privacy implications and rate limits before integration. |
| [ip-db.com](https://ip-db.com/) | Candidate IP lookup/geolocation or network enrichment. | Treat returned location/ownership as contextual metadata, not threat evidence; verify accuracy, API terms and privacy implications. |

These services, if integrated, belong in a separate enrichment field or category. Their geographic or registration metadata must not increment `listed_sources`.

### DNSBL directories and operators

| Resource | Intended evaluation | Important caveat |
|---|---|---|
| [DNSBL.info list](https://www.dnsbl.info/dnsbl-list.php) | Directory for discovering DNSBL operators and their published policies. | A directory is not itself a DNSBL and must never count as a source. Verify each listed operator independently. |
| [UCEPROTECT](https://www.uceprotect.net/) | Candidate DNSBL/policy source. | Review listing levels, semantics, delisting policy, reputation and operational impact. Do not interpret network/provider-wide listings as proof that an individual host is malicious. |
| [PSBL](https://www.psbl.org/) | Candidate DNSBL source. | Verify current operational status, query contract, listing meaning, IPv6 support and terms before activation. |
| [DroneBL](https://www.dronebl.org/) | Candidate DNSBL source for compromised hosts/bot-related indicators. | Verify current service availability, return codes, query contract and listing semantics before activation. |
| [Spamhaus IP/domain reputation check](https://check.spamhaus.org/results/?query=1.2.3.4) | Manual operator-facing lookup and investigation reference. | This URL is a web lookup page, not a DNSBL endpoint or feed. Do not automate scraping or count the page as an independent source; use documented Spamhaus query products only after credentials and terms are confirmed. |

DNSBL candidate onboarding requires checking the operator's current documentation and live service status. Record exact response codes, whether the result is host-specific or network/policy-wide, IPv4/IPv6 support, resolver behavior, TTL/freshness, terms and delisting process. A DNSBL directory entry alone is insufficient evidence to enable a provider.

## 6. Source kinds and collection boundaries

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

## 7. Persistence and freshness

Persist observations by IP and logical source, including status, checked time and freshness deadline. Feed metadata additionally records source version and successful validation/update times.

- Refresh intervals are source-specific and distinct from scheduler minimum dispatch pacing.
- A source is evaluated only when its latest observation is fresh and successful.
- Preserve the previous successful result when a refresh fails, while recording the latest failure separately if the history model supports attempt history.
- Do not erase history when a source is disabled or temporarily unavailable.
- Bound history, feed snapshots, record counts and per-cycle work.
- Use the existing secure storage and atomic-write mechanisms.

## 8. Aggregation and interpretation

Aggregate each category independently. A malicious ratio must not mix in policy or general-reputation providers.

Keep the following concepts separate:

1. **Evidence:** which independent sources listed the IP and the exact source results.
2. **Coverage:** how many sources were successfully evaluated, and how many were stale, failed, disabled or unsupported.
3. **Provider metadata:** AbuseIPDB score/report counts, DNSBL return codes and feed provenance.
4. **Risk interpretation:** a later policy layer may interpret corroboration, recency and source quality; it must not relabel a ratio as probability.
5. **Response:** no DNSBL or feed result automatically blocks an IP or changes PF. Any response remains governed by the existing explicit operator policy and approval boundaries.

## 9. Current integration and validation boundaries

- The daemon aggregates fresh observations by independent provenance group and exposes `IP_REPUTATION_SUMMARY <IP>` through read-only IPC.
- The Qt 6 reputation view polls that summary and displays independent listed/evaluated counts, errors, stale observations, unsupported sources and broader UCEPROTECT network/ASN listings. Provider-specific results remain available separately.
- The displayed ratio is evidence coverage, not a probability or confidence score. Errors, stale data and unsupported sources do not become clean votes.
- Aggregation unit tests and the privileged STATUS integration test have been reported passing by the operator. The GUI and full build targets also compiled successfully after the summary view was added.
- A successful GUI compile and visual inspection do not establish that the currently installed daemon serves the newest IPC response. That requires a separate runtime check against the matching daemon build.

Provider activation, credentials, runtime configuration changes, daemon installation and service restart require separate operator authorization. No production service should be restarted as part of catalogue or parser development.

## 10. Explicit non-goals

- Treating a source count as a probability or guaranteed verdict.
- Counting mirrors, sublists or aggregator copies as independent evidence.
- Treating PBL or other policy lists as malicious listings.
- Sending local IP inventories to remote feed repositories.
- Executing content downloaded from a feed repository.
- Automatically adding addresses to PF because they appear in a list.
- Claiming a provider is active, fresh or licensed before verifying it.
