# AirBotz Port Knocking — Design Specification

**Version:** 2.1  
**Status:** Proposed design; not implemented  
**Target platform:** FreeBSD 15.x  
**Scope:** Single-packet authorization (SPA) for the SSH management listener, integrated with PF.

> This is an architecture and protocol specification, not an installation guide. It does not authorize changes to a live PF ruleset, sshd configuration, service state or host firewall. No implementation or production readiness is implied.

## 1. Goals and non-goals

### Goals

- Provide an AirBotz-owned UDP SPA daemon (`airbotz-knockd`) and companion client (`airbotz-knock`).
- Use AES-256-GCM through the maintained OpenSSL/libcrypto EVP API.
- Authorize only the source IPv4 address observed by the receiving kernel.
- Add a temporary source-address lease to a dedicated PF table used only for SSH reachability.
- Keep SSH authentication mandatory; SPA is not authentication to sshd.
- Support independent client credentials, rotation and revocation.
- Bound parsing, cryptographic work, memory, queues, logging, leases and expiry.
- Keep the feature opt-in and separate from the existing SSH detection/blocking pipeline.

### Non-goals

- Replacing SSH authentication or bypassing sshd.
- TCP knock sequences, general-purpose port scanning or a network-wide firewall manager.
- Managing USB tethering (`ue0`), jail interfaces or `bridge0`; initial ingress is Wi-Fi `wlan0` only.
- Automatically editing `/etc/pf.conf`, unrelated PF rules or sshd configuration.
- Automatically enabling the daemon during installation.

## 2. Threat model

### Assumed adversary capabilities

- Passively capture SPA packets and SSH traffic.
- Inject, replay, truncate, enlarge and modify datagrams, including from the same LAN as a client.
- Send high-rate invalid datagrams to the SPA port.
- Hold a valid client credential until it is revoked.
- Spoof source IPv4 addresses where the network permits it.

### Out of scope

- Server kernel or root compromise; physical server access.
- Side-channel attacks against a compromised client device.
- Volumetric denial of service beyond local rate limiting. The SPA listener is not a DDoS mitigation service.
- Compromise of a client device while its credential remains valid.

### Security consequence

SPA gates network reachability to SSH; it does not authenticate the SSH user. A spoofed source may consume best-effort pre-crypto rate-limit capacity, but cannot create a lease without a valid authenticated request. A stolen credential can authorize requests until revocation takes effect, subject to rate and lease limits.

## 3. Architecture

Two independently built executables share one protocol and cryptographic implementation:

- **`airbotz-knockd`:** unprivileged UDP listener, credential lookup, packet validation, cryptography, replay protection, policy, lease accounting and health reporting.
- **`airbotz-knock`:** client-side packet construction and transmission.
- **Shared common code:** wire constants, bounded parser and AES-GCM EVP wrappers. The same source files are compiled and linked into both binaries; there must not be copied protocol implementations.
- **PF helper:** a separate, narrowly privileged process. It is the only component allowed to access `/dev/pf`.

Proposed source layout:

```text
src/knock/
  daemon/
    main.c
    listener.c
    strategies.c
    replay.c
    lease.c
    pf_client.c
    config.c
  helper/
    pf_helper.c
  client/
    main.c
  common/
    wire.h
    protocol.c
    protocol.h
    crypto.c
    crypto.h
  tests/
    unit/
    integration/
```

The daemon does not link to PF APIs. The client does not link to daemon policy or PF code. Shared files are compiled once per target from the same source; no duplicated source copies.

## 4. Privilege separation and PF helper contract

### Daemon

- Runs as a dedicated unprivileged system account, proposed name `_knockd`.
- Reads its credential store and owns its bounded replay, rate-limit and lease state.
- Cannot open `/dev/pf`, run `pfctl`, or modify PF directly.
- Does not accept arbitrary shell commands or arbitrary PF table names from the helper protocol.

### Helper

- A small privileged process is the only component that opens `/dev/pf`.
- Uses the supported FreeBSD PF table API. At implementation time, verify whether `libpfctl` is suitable on the target FreeBSD 15.x release; otherwise use the documented table ioctls and their exact structures. `DIOCADDADDR` is not the table-address API; table operations use the relevant `DIOCR*` operations (including add, delete and get/list operations).
- Enters Capsicum capability mode after opening and restricting its descriptors. The implementation must explicitly test the required `ioctl` command allowlist with `cap_ioctls_limit()` and descriptor rights. Do not claim Capsicum confinement until those operations work in a test VM.
- Holds only the PF descriptor and its authenticated local command channel after confinement.
- Verifies the daemon peer credentials with `getpeereid()`. The expected peer UID is fixed by helper configuration, not supplied in a request.
- Accepts a fixed, versioned, length-bounded binary command protocol. Addresses are encoded as binary IPv4 values, not shell fragments or free-form strings.

### Minimum helper operations

The helper needs more than add/remove because startup reconciliation and deny-list policy require read access:

1. Add one IPv4 address to the fixed `ssh_knock` table.
2. Remove one IPv4 address from that table.
3. Enumerate the current `ssh_knock` table for startup reconciliation and health reporting.
4. Obtain a bounded snapshot of the fixed AirBotz temporary and permanent deny tables, or answer a bounded membership query against those fixed tables.

The helper must reject unknown opcodes, malformed lengths, unsupported address families, unknown table identifiers, oversized batches and trailing data. It must not expose arbitrary table selection or general PF rule modification.

Prefer a `socketpair()` created by a trusted service launcher so the daemon cannot choose an arbitrary helper executable or endpoint. If a UNIX socket is used instead, enforce path ownership/mode and peer credentials. The exact launcher and helper lifecycle remain implementation decisions.

### Failure behavior

If PF is disabled, `/dev/pf` is unavailable, the table is missing, helper communication fails, the deny snapshot is unavailable/stale, or an ioctl fails, no new authorization is granted. A PF update failure must never be reported as a successful knock. Health state records the failure locally; no failure response is sent to the network client.

If Capsicum proves non-viable for the required PF operations, stop and review the privilege boundary before implementation. A minimal setuid-root helper with a fixed, argument-free command protocol is a fallback requiring a separate security review. Direct `fork/exec` of `pfctl` is not the design.

## 5. Transport and ingress scope

- UDP single-packet authorization; no TCP sequence.
- Initial protocol supports IPv4 only.
- The daemon uses an `AF_INET` wildcard UDP socket so DHCP address changes do not require rebinding to a specific local address.
- Every datagram is received with `recvmsg()` and `IP_RECVIF` ancillary data. The daemon checks the receiving interface index against `if_nametoindex("wlan0")`. Missing, malformed or unexpected interface metadata causes silent rejection.
- Interface validation is performed on each received datagram; checking the destination address alone is insufficient.
- The source address used for a lease is the source address returned by the kernel for that datagram. An address inside the encrypted payload can never select a PF entry.
- UDP destination port is configurable, with a documented high-port default selected during implementation. It is not part of the cryptographic protocol.
- The operator must explicitly permit the SPA UDP port on `wlan0` while keeping SSH closed to non-leased sources. The feature does not edit PF rules.
- Packets arriving on `ue0`, `bridge0`, loopback or jail interfaces are rejected.
- Internal address structures should permit a later IPv6 extension, but IPv6 is not accepted in the first milestone. A future IPv6 design must specify `IPV6_RECVPKTINFO`, table representation and independent tests.

An integration test must prove that a datagram arriving through `ue0` is rejected and one arriving through `wlan0` is eligible for protocol validation.

## 6. Cryptographic protocol

### 6.1 Construction

AES-256-GCM using OpenSSL/libcrypto EVP.

| Parameter | Requirement |
|---|---|
| Cipher | AES-256-GCM |
| Key | 32 cryptographically random bytes per credential |
| Nonce | 96 bits, freshly generated with `arc4random_buf()` for every message |
| Tag | 128 bits |
| Key provisioning | Out-of-band; no default, generated-at-install or embedded secret |
| Server key storage | Restricted to `_knockd`; directory mode 0700, files mode 0600 |
| Client key storage | Clear on disk by design; restrictive user-only permissions |

`ilvn/aes256` is not selected for production cryptography. It is a compact AES reference implementation with ECB/CTR primitives, no authenticated-encryption construction, and documented side-channel concerns. Production code uses the platform's maintained EVP implementation.

### 6.2 Nonce policy

Use random 96-bit nonces; do not use a persisted per-client counter. A counter can be reset by restoring a backup or cloning a credential store, risking catastrophic GCM nonce reuse. Random nonces avoid counter rollback across crashes.

The implementation must enforce a documented per-key invocation budget no greater than the applicable NIST SP 800-38D limit for random 96-bit IVs (2^32 invocations), and should set a substantially lower operational rotation threshold. The exact lower threshold must be selected and documented before implementation. Rotation is the operational backstop; key IDs must be unique and collision-checked in the credential store.

The client must not deliberately reuse a nonce with the same key. Nonces are generated from the operating system CSPRNG, never from timestamps, counters, process IDs or ordinary PRNGs.

### 6.3 Wire format v1 (normative)

All multi-byte integers use network byte order. The v1 datagram is exactly 70 bytes.

**Clear envelope**

| Offset | Field | Size | Meaning |
|---:|---|---:|---|
| 0 | `version` | 1 | `0x01` |
| 1 | `msg_type` | 1 | `0x01` = `AUTH_REQUEST` |
| 2 | `key_id` | 8 | Opaque random credential identifier |
| 10 | `nonce` | 12 | GCM nonce |
| 22 | `ciphertext` | 32 | Encrypted fixed-size plaintext |
| 54 | `tag` | 16 | GCM authentication tag |
| | **Total** | **70** | |

**Plaintext (exactly 32 bytes)**

| Offset | Field | Size | Meaning |
|---:|---|---:|---|
| 0 | `timestamp` | 8 | Unsigned Unix epoch seconds |
| 8 | `service_id` | 1 | `0x01` = SSH |
| 9 | `reserved` | 23 | Must be all zero |

**Additional authenticated data (AAD)**

`version || msg_type || key_id || plaintext_length`, where `plaintext_length` is the 2-byte network-order constant 32.

The `key_id` is cleartext because the server must select a credential before decryption. It is an index, not a secret, and is authenticated through AAD. The nonce is supplied as the GCM IV and is therefore cryptographically bound to the authentication tag.

### 6.4 Parsing rules

- For v1, accept exactly 70 bytes. The receive buffer is capped at 256 bytes; use `recvmsg()` truncation flags (including `MSG_TRUNC`) and reject oversized/truncated datagrams. Lengths 0–69 and 71–256 are invalid for v1.
- The 256-byte cap is a defensive transport bound, not permission to accept variable-length v1 messages. A future protocol version must define its own exact length and parser.
- Unknown version, unknown message type, unknown key ID, non-zero reserved bytes, unsupported service ID, malformed ancillary data and invalid length are silently dropped.
- No strings, generic serialization, optional fields or implicit padding.
- Do not log packet contents, plaintext, key bytes, nonce or tag.

### 6.5 Freshness and replay protection

- Packet timestamp window: `|now - timestamp| <= 30 seconds` by default, configurable within documented safe bounds.
- Packet timestamps use `CLOCK_REALTIME`; arithmetic must avoid unsigned/signed overflow and handle future timestamps safely.
- Clients must maintain a reasonably synchronized clock. Clock drift causes rejection; clock changes must not extend leases or replay entries.
- Replay-cache expiry uses `CLOCK_MONOTONIC`, not wall-clock time.
- Replay key: `(key_id, nonce)`. Check and insert only after successful GCM authentication and timestamp validation.
- The replay check-and-insert operation must be atomic. A single-threaded serialized event loop is acceptable; otherwise use a lock or equivalent atomic reservation so two concurrent copies cannot both authorize.
- Replay TTL: 120 seconds. Maximum 10,000 entries globally and 100 per key ID.
- Never evict an unexpired replay entry. If the global or per-key capacity is full, reject new authorizations until capacity becomes available. This deliberately fails closed and can temporarily deny legitimate clients.
- Replay state is bounded; expired entries are reclaimed using monotonic time.

### 6.6 Credential identity and lifecycle

A credential record contains at least:

- globally unique 64-bit `key_id`;
- stable internal `client_id` (not inferred from source IP);
- 32-byte secret;
- enabled/revoked state and metadata needed for rotation.

Allow up to two active keys per client during rotation (current and next). Both key IDs map to the same stable client identity. Rate limits, lease limits and renewal accounting are keyed by `client_id`, not by key ID, so rotating a key cannot reset a client's quotas.

Credential-store format (one record per client or one structured store) remains an implementation decision. Requirements:

- restrictive directory/file ownership and permissions;
- reject symlinks and unexpected file types;
- validate duplicate key IDs and duplicate/conflicting client records;
- reload atomically on `SIGHUP`; malformed reload must preserve the last known-good in-memory store and report unhealthy configuration;
- revocation takes effect for new packets at the next successful reload;
- no secrets in sample configuration, source control, logs, diagnostics or crash reports.

The client key is stored in clear on its device. Device compromise exposes that credential; revocation is the mitigation. This is an explicit threat-model limitation.

## 7. Authorization and PF lease lifecycle

### 7.1 Grant

A valid request authorizes only the kernel-observed source IPv4 address for the SSH service. The daemon asks the helper to add that address to the fixed `ssh_knock` table. The client cannot choose an address or table.

The operator owns the PF table declaration and rule ordering. The feature owns the dynamic contents of `ssh_knock` while enabled. No other component may use this table.

### 7.2 Lease policy

| Policy | Default |
|---|---:|
| Initial lease duration | 300 seconds |
| Minimum interval between renewals | 60 seconds |
| Maximum cumulative active time | 3,600 seconds per rolling 1-hour window |
| Concurrent leases globally | 256 |
| Leases per source IP | 1 |
| Leases per client | 1 |

- Lease expiry is an absolute deadline measured with `CLOCK_MONOTONIC`.
- Renewal is allowed only after the minimum interval and within the rolling cumulative active-time budget for the same stable `client_id` and source IP.
- Accounting must include actual granted intervals, not just request counts. The rolling-window algorithm and boundary behavior must be deterministic and tested.
- At any lease limit, reject the new request. Never evict an existing lease to make room.
- A blocked source cannot obtain or renew a lease.
- The AirBotz blocklist takes precedence over `ssh_knock`; the operator's PF rules must place deny rules before the SSH pass rule.

### 7.3 Expiry and PF semantics

The daemon owns absolute lease expiry and removes expired addresses through the helper. PF's `-T expire <seconds>` is inactivity-based; it is not an absolute lease timer and must not be used as the primary expiry mechanism. An operator may use it only as a secondary safety net.

Expiry closes new connection admission. With PF `keep state`, already established SSH sessions can survive lease expiry. The daemon does not run `pfctl -k` or otherwise kill established states. Operators requiring hard session cutoffs must manage state timeouts or terminate states manually.

### 7.4 Restart and reconciliation

Lease deadlines use monotonic time and are not trusted across reboot or daemon restart. The dedicated `ssh_knock` table is exclusively owned by this feature.

On every daemon startup, before opening the UDP listener:

1. Connect to the helper and verify PF/table health.
2. Enumerate the entire `ssh_knock` table.
3. Remove every existing entry from that dedicated table.
4. Confirm the table is empty.
5. Only then mark the service ready to accept SPA packets.

If enumeration, removal or verification fails, the daemon remains unhealthy and does not listen for authorization requests. This intentionally clears any prior lease rather than trusting stale entries. Shutdown performs best-effort removal of entries tracked by the current process; startup reconciliation is the crash-recovery guarantee.

The daemon never flushes another table, changes PF rules or edits `/etc/pf.conf`.

### 7.5 Existing AirBotz blocking pipeline

- A knock never overrides temporary or permanent AirBotz deny policy.
- Before a new grant or renewal, the daemon must consult a fresh, bounded view of the deny tables through the helper.
- If the deny lookup is unavailable, incomplete or stale beyond its configured maximum age, reject new grants and renewals. Existing leases are not extended; normal expiry continues.
- When the existing blocking pipeline blocks an address, it should remove any corresponding `ssh_knock` lease. The integration must be explicit and tested; until then, PF deny-rule precedence is the mandatory protection.
- A blocklist check and lease add are subject to a race with a concurrent block operation. The implementation must define serialization or recheck immediately before the PF add; PF rule ordering remains the final enforcement boundary.

## 8. Defense-in-depth processing order

For each received datagram:

1. Verify ancillary ingress metadata and require `wlan0`.
2. Apply cheap global and per-source pre-crypto rate limits. These are best-effort because source addresses may be spoofed.
3. Enforce datagram cap, exact v1 length, version and message type.
4. Resolve `key_id` to an enabled credential without revealing whether it exists.
5. Authenticate/decrypt with AES-256-GCM EVP; do not use plaintext before tag verification.
6. Validate service ID, reserved bytes and timestamp window.
7. Atomically check and reserve `(key_id, nonce)` in the replay cache.
8. Apply post-crypto per-client rate limits.
9. Consult a fresh AirBotz deny-list view; fail closed if unavailable.
10. Apply lease limits, renewal interval and rolling active-time budget.
11. Add/update the address in `ssh_knock` through the helper.
12. Commit lease state only after confirmed PF success. If state persistence/commit is uncertain, fail closed and reconcile the PF entry before reporting healthy.

There are no network failure responses: invalid packets are silently dropped, avoiding an authentication oracle. Logs contain bounded outcome categories and minimal metadata only. Never log keys, plaintext, packet bytes, tags or nonces. Logging itself has per-source/global rate limits and bounded storage behavior.

## 9. Resource limits and failure policy

All state has explicit bounds and expiry:

- UDP receive buffer and datagram size;
- pre-crypto source/global rate-limit buckets;
- post-crypto client rate-limit buckets;
- credential count and active keys per client;
- replay cache;
- lease table and rolling-window accounting;
- helper request/response sizes and timeouts;
- log event rate and queue size.

Memory allocation failure, full caches, helper timeout, PF error, uncertain lease state, invalid configuration, stale deny data or unavailable clocks never grant access. No retry loop may become unbounded. Health reporting is local and must not disclose secrets.

## 10. Configuration and operational safety

Configuration exposes:

- enable switch (default off);
- ingress interface (initially fixed to `wlan0`; no wildcard interface mode);
- UDP listen port;
- SSH destination port;
- fixed PF table identifier (`ssh_knock`; not an arbitrary user-supplied table);
- lease duration and bounded renewal policy;
- timestamp tolerance;
- credential-store path;
- pre-crypto and post-crypto rate limits;
- replay and lease capacity limits;
- deny snapshot maximum age;
- redacted logging level.

Sample configuration contains no secrets, real client addresses or production-specific paths.

rc.d integration is added only after the feature and privilege boundary are validated. Installation does not enable the service, open a UDP port, modify PF, change sshd or restart any service. The daemon remains disabled by default.

### Operator documentation must cover

- PF table declaration and exact rule-ordering contract (deny rules before SSH pass).
- Key generation, format, provisioning, permissions and client setup.
- Rotation, two-key overlap and revocation procedure.
- Checking daemon health, leases and `pfctl -t ssh_knock -T show`.
- Diagnosing clock drift, missing PF table, helper failure and stale/unavailable deny data.
- The fact that lease expiry does not terminate established SSH sessions.
- Full disable and removal of orphaned table entries without touching unrelated PF state.
- Client key-at-rest exposure and recovery after client compromise.

## 11. Implementation sequence

1. Finalize credential record format, helper launcher/channel and Capsicum feasibility on FreeBSD 15.x.
2. Implement shared fixed-layout parser and AES-256-GCM EVP wrappers.
3. Add deterministic protocol and cryptographic unit tests.
4. Implement client packet creation and send path.
5. Implement daemon UDP receive, per-datagram `IP_RECVIF` validation, credential lookup, authenticated decryption, timestamp and atomic replay checks.
6. Implement bounded rate limits, blocklist consultation, lease accounting and health reporting.
7. Implement the PF helper, capability restrictions, peer authentication, table enumeration and deny-table lookup.
8. Add rc.d integration, sample configuration and operator documentation; default remains disabled.
9. Test end-to-end in a disposable FreeBSD VM or VNET jail with a disposable PF ruleset.
10. Perform adversarial review, resource-exhaustion tests, restart/expiry/clock tests and a controlled real-network pilot before any production decision.

The first delivery should establish a minimal functional path, but no security-critical validation or negative-test requirement is deferred from release gates.

## 12. Acceptance and release gates

At minimum, tests must demonstrate:

### Protocol and cryptography

- A valid client authorizes only its observed source address and only for the configured lease.
- Wrong key, unknown key ID, invalid tag, unsupported version/type, wrong service, non-zero reserved bytes and malformed ancillary metadata never create a PF entry.
- Every truncated length from 0 through 69 bytes and every oversized/extra length from 71 through 256 bytes is rejected for v1.
- Mutating every envelope field, including AAD-covered fields, causes authentication failure.
- Duplicate valid datagrams with the same `(key_id, nonce)` cannot authorize twice, including concurrent delivery.
- Replay-cache full and per-key capacity full reject new requests without evicting unexpired entries.
- Credential rotation preserves client quotas; revocation blocks new authorization after successful reload; malformed reload preserves last-known-good credentials.
- No key, plaintext, nonce or tag appears in logs or diagnostics.

### Interface and policy

- Packets arriving on `ue0`, `bridge0`, jail interfaces or with missing/invalid `IP_RECVIF` are rejected; `wlan0` packets are correctly identified across DHCP address changes.
- Blocked sources cannot create or renew leases.
- Unavailable or stale deny data fails closed for new grants and renewals.
- Renewal minimum, rolling active-time cap, one-per-client/IP and global lease limits are enforced without evicting existing leases.

### PF, helper and lifecycle

- Helper rejects wrong peer credentials, unknown opcodes/table IDs, malformed messages and invalid addresses.
- Capsicum restrictions permit only the required PF operations and no unrelated descriptor or filesystem access.
- Missing table, PF disabled, helper failure, ioctl failure and resource exhaustion never produce a successful authorization.
- Startup clears and verifies the exclusively owned `ssh_knock` table before the listener becomes ready.
- Restart, crash recovery and clock changes cannot extend or resurrect stale leases.
- Expiry removes only entries in `ssh_knock`; unrelated PF tables/rules and jail networking remain unchanged.
- PF update failure is never reported as authorization success.

### SSH and resource behavior

- SSH public-key authentication remains mandatory after a lease is granted; SPA does not bypass sshd.
- Lease expiry blocks new SSH connections but does not claim to terminate established stateful sessions.
- Flooded/oversized datagrams do not cause unbounded CPU, memory, log growth or queue growth.
- Lease and replay expiry use `CLOCK_MONOTONIC`; only packet freshness uses `CLOCK_REALTIME`.
- Review the cryptographic provider/API path for constant-time tag verification. Timing measurements may detect gross regressions but cannot prove constant-time behavior and are not a standalone acceptance test.

A successful compilation or unit test is not production acceptance. Record FreeBSD release, compiler, exact commit, complete test output, PF state, packet loss, CPU/memory measurements, and false-accept/false-reject results.

## 13. Implementation status

Nothing in this specification claims that `airbotz-knockd`, `airbotz-knock`, the wire protocol, crypto wrappers, PF helper, PF table integration, rc.d service or configuration options already exist.

This document is a proposed design only. Existing AirBotz SSH monitoring and PF blocking behavior remains separate and unchanged. No host configuration or live firewall change is authorized by this document.
