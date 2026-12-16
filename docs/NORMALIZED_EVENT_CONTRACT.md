# AirBotz Normalized Event and Evidence Contract

Status: version 1 design contract. This document defines the boundary between collectors, parsers, correlation, detections and response. It does not claim that a shared event bus, persistent event store or cross-source correlator is implemented.

## 1. Goals and non-goals

The contract provides one source-neutral representation for observations from SSH logs, packet capture, ARP/Neighbor Discovery, PF/pflog, BSM/auditpipe, service adapters and host-state collectors.

It must:
- preserve what the source actually reported, including uncertainty and missing fields;
- distinguish source event time from the time AirBotz observed the record;
- retain source/parser provenance and bounded supporting evidence;
- allow source-specific details without making the common envelope depend on one protocol;
- keep parsing, detection, severity, policy and enforcement separate;
- bound memory, input size and evidence retention.

It is not a promise of an event bus, durable event history, remote transport, SIEM format, universal session identity or complete cross-source correlation. Version 1 is an in-process data contract first.

## 2. Pipeline and ownership

The required ownership boundaries are:

1. **Collector** obtains bytes or native observations and reports source health/loss counters. It does not decide whether activity is malicious.
2. **Parser/normalizer** validates input and produces a normalized observation. It may classify the event family/type and attach parsing warnings. It does not assign attack confidence/severity or trigger response.
3. **Correlator/detector** consumes normalized observations, applies an identified rule and emits a finding with explicit evidence references and time semantics.
4. **Policy** decides whether a finding warrants an alert, recommendation or an explicitly configured response.
5. **Response adapter** performs only the authorized action and reports its outcome separately.

A normalized event is an observation, not a finding. A finding is not an enforcement action. No parser or collector may mutate PF, storage, host configuration or service state.

## 3. Version 1 event envelope

Every event has the following logical fields. Optional values are represented as absent, never as fabricated defaults.

| Field | Requirement | Meaning |
|---|---|---|
| schema_version | Required | Integer; version 1 for this contract. |
| event_id | Required within one running producer | Producer-local unique sequence/identifier. It is not assumed globally unique or stable across restarts. |
| observed_time | Required | UTC wall-clock observation time when available, plus a process-local monotonic timestamp for live ordering/expiry. |
| source_time | Optional | Time claimed by the source, preserving its original precision and quality. |
| source | Required | Stable collector/source identifier and source instance (for example configured log source or interface). |
| parser | Required when parsing occurred | Parser identifier and version; collector-only native observations may identify their normalizer instead. |
| host | Optional | Host identity as observed/configured, with identity type; do not assume hostname is globally unique. |
| service/process | Optional | Service/process name and PID only when supplied or reliably observed. |
| event | Required | Family, stable event type and source-native type where useful. Unknown is a valid type. |
| subject | Optional | Account or other actor identity, with namespace/type and validity flags. |
| endpoints | Optional | Zero or more typed network endpoints with explicit source/destination/peer/target role. |
| outcome | Optional | Normalized result and reason; unknown remains unknown. |
| attributes | Optional, bounded | Typed source-specific fields not promoted into the common envelope. |
| evidence | Optional, bounded | Provenance and safe reference/excerpt for the input supporting the observation. |
| warnings | Optional, bounded | Parser/normalizer warnings such as truncation, ambiguity or unsupported field. |

### 3.1 Time semantics

Time fields must not be collapsed into one timestamp.

- **source_time** records what the source says. Store the original bounded representation and a quality enum: `absolute_utc`, `absolute_with_offset`, `local_partial`, `inferred`, or `unavailable`. Include parsed UTC only when the source provides enough information to derive it without guessing.
- **observed_time.utc** is when AirBotz observed the record, from the system wall clock. It is useful for display and cross-process context, but can step.
- **observed_time.monotonic_ns** is the monotonic timestamp used for in-process ordering, deadlines and correlation windows. It is process-local and must never be compared across daemon restarts or different hosts.
- If wall-clock acquisition fails, retain monotonic time and mark UTC unavailable. Never substitute source time for observation time.
- Repetition summaries remain one source record with a represented-copy count; do not fabricate timestamps for the represented copies.

### 3.2 Event identity and classification

- Event family is a controlled broad category: `authentication`, `session`, `process`, `network`, `arp`, `neighbor_discovery`, `firewall`, `service`, `audit`, `filesystem`, `collector_health`, or `unknown`.
- Event type is a stable, source-neutral identifier where semantics are genuinely shared. Preserve a source-native type separately; do not force unlike source records into one misleading type.
- Unknown/unclassified records are retained as `unknown` when safe to do so. Unknown is not a parser failure and is never a malicious verdict.
- Event type identifiers are never silently reused for different meanings. Renames require compatibility mapping and documentation.
- A parser may state a factual result such as authentication failed only when the source explicitly supports it. It must not infer intent, compromise, privilege or a successful session from adjacency.

### 3.3 Network endpoints

Each endpoint has an explicit role and address family. Address values are canonical text or fixed binary form; ports are optional and have an independent presence flag. Protocol identifiers use the IANA number when known, otherwise remain unknown with a source-native value retained where useful.

Do not infer a missing source port, destination port, interface, VLAN, MAC, IP address or direction. Link-layer and network-layer addresses are distinct fields. IPv4, IPv6 and link-layer address values must be validated before entering the normalized event.

### 3.4 Attributes and evidence

Attributes are typed key/value pairs, not arbitrary serialized objects. Version 1 value types are boolean, signed/unsigned integer, bounded string and bounded byte digest. Each attribute key is namespaced by its producer (for example `ssh.auth_method`, `packet.tcp_flags`, `arp.sender_mac`). A producer must document units, enum values and whether a value is source-reported or derived.

Evidence records identify:
- the source instance and record/packet sequence where available;
- a digest of the original record when useful and safe;
- an optional short sanitized excerpt, never an unrestricted raw log line or packet payload;
- whether the evidence is complete, truncated, redacted or unavailable.

Credentials, private keys, session secrets and packet payloads are not copied into normalized events. Raw packet payload capture is outside this contract. A digest proves byte identity only; it does not prove that the source was trustworthy.

## 4. Separate finding contract

A detector emits a finding that references one or more event IDs. It does not modify the source events.

A finding contains:
- finding schema version and stable `rule_id` plus detector version;
- stable finding identifier scoped to the detector instance;
- finding type/title and concise explanation;
- severity and confidence as separate values, each with a documented scale;
- first/last observation times and the actual correlation window;
- evidence references (event IDs and the exact fields/attributes used);
- limitations/uncertainty, including missing dimensions or partial source visibility;
- recommended next step, if any.

Severity describes potential impact; confidence describes support for the hypothesis. Neither is assigned by the parser. A finding must not claim compromise solely from an indicator. If evidence is insufficient, emit no finding or an explicitly low-confidence informational finding according to the detector's documented policy.

## 5. Collector health and loss

Source availability is not inferred from the absence of events. Each collector exposes a separate health snapshot or health transition with:
- source identity and state (`available`, `unavailable`, `degraded`, `disabled`, `unknown`);
- last successful read/observation time;
- records/packets received, parsed, ignored, malformed and dropped where measurable;
- kernel/source loss counters where available;
- rotation/recovery/reconnect transitions;
- explicit reason and whether the counter is exact, estimated or unavailable.

A missing counter is not zero. A collector health transition is not an attack event. Detector findings must disclose relevant source gaps or bounded-buffer evictions when those gaps can affect interpretation.

## 6. Boundedness and validation

The implementation must enforce limits before allocating or copying variable-sized input. Initial contract ceilings:

- event envelope: 8 KiB maximum serialized/in-memory payload;
- 32 attributes per event;
- attribute key: 64 bytes; string value: 256 bytes;
- at most 8 endpoint records per event;
- at most 8 evidence references per event;
- sanitized excerpt: 256 bytes;
- at most 16 parser warnings per event.

Exceeding a limit must produce an explicit truncation/rejection indication and a counter; it must never silently turn a partial event into a complete one. Binary payloads are not embedded. These are per-event ceilings, not a total queue, retention or process-memory budget; every future queue/store must define its own aggregate limits and backpressure/drop policy.

Validation rules:
- reject malformed lengths, invalid address encodings, invalid enum values and embedded NUL where the input contract forbids it;
- preserve unknown enum values in a bounded source-native field where possible;
- distinguish absent from present-but-empty;
- use explicit presence flags or tagged optional values, not magic values such as PID 0 or port 0 to mean absent;
- avoid pointers into collector buffers; event data must own or safely reference immutable bounded storage for its documented lifetime;
- never use a source timestamp as a monotonic clock.

## 7. Compatibility and evolution

- The envelope starts at schema version 1.
- Additive optional fields may be introduced without changing existing field meaning.
- Changing units, enum meaning, identity semantics, timestamp semantics or required-field rules requires a new schema version or an explicit migration.
- Consumers must handle unknown optional attributes and unknown event types without crashing or assigning malicious meaning.
- Source-native values remain available so normalization improvements do not erase original semantics.
- Event IDs are references within their documented producer lifetime, not durable global identifiers.
- No cross-host ordering is guaranteed without a separately designed clock/transport model.

## 8. Mapping existing AirBotz sources

| Existing/future source | Normalized family | Important preservation rules |
|---|---|---|
| SSH auth.log reader/parser | authentication, session, collector_health | Preserve explicit auth result/method, yearless local source timestamp quality, PID/address/user presence, repetition count and unknown event types. |
| BPF packet observations | network, collector_health | Preserve interface, link type, captured vs wire length, truncation and protocol parse status; never store payload in the event. |
| ARP and IPv6 Neighbor Discovery | arp, neighbor_discovery | Preserve interface, VLAN when actually parsed, sender/target roles, link-layer identity and parser/trust validation state. |
| PF/pflog | firewall, collector_health | Preserve whether data describes a rule/log observation or a table snapshot; do not treat table membership as proof a packet was blocked. |
| BSM/auditpipe | audit, process, session | Preserve audit record identity, subject/auid, event class, success/failure and audit trail sequence where available; do not infer missing login relationships. |
| Service/host inventory | service, filesystem, process | Preserve observation method and time; distinguish installed, enabled, running and listening states. |

This mapping is a target contract, not a claim that all listed adapters are implemented or that current modules emit this envelope.

## 9. Implementation sequence and acceptance gates

1. Introduce the common C types and validation helpers without changing existing SSH, packet, ARP, audit or integrity behavior.
2. Add conversion at one existing producer boundary first, retaining the current native interfaces and outputs.
3. Add unit tests for absent/present fields, timestamp quality, unknown types, bounds, truncation, IPv4/IPv6/link-layer endpoints and source-health gaps.
4. Add a second independent producer only after the first adapter proves the contract is useful without lossy or misleading mapping.
5. Add cross-source correlation only after at least two producers supply trustworthy event identities and time semantics.

Acceptance requires: documented ownership, bounded memory, no fabricated fields, no raw secrets/payloads, deterministic tests, source-loss visibility and proof that existing behavior remains unchanged. This design document alone does not satisfy runtime implementation or release validation.
