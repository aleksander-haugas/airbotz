# AirBotz Port Knocking — design specification

**Status:** proposed design; not implemented.  
**Target platform:** FreeBSD 15.x.  
**Scope:** protect the SSH management listener through a single-packet authorization (SPA) service integrated with PF.

This document records the intended architecture and security requirements. It is not an installation guide and does not authorize changes to a live PF ruleset, sshd configuration, service state or host firewall.

## 1. Goals and non-goals

### Goals

- Add an AirBotz-owned UDP SPA/port-knocking daemon and a companion client.
- Use authenticated encryption with AES-256-GCM through the maintained OpenSSL/libcrypto EVP API.
- Authorize only the observed source address of a valid request.
- Temporarily add that address to a dedicated PF table for SSH access.
- Keep the existing SSH authentication layer (preferably public-key authentication) mandatory.
- Support independent client credentials and revocation without sharing one fleet-wide secret.
- Apply bounded validation, anti-replay, rate limits, expiry and AirBotz blocklist policy.
- Keep the feature opt-in and separate from the existing SSH detector/blocking pipeline.

### Non-goals

- This is not a replacement for SSH authentication or a way to bypass sshd.
- It is not a general-purpose port scanner, covert channel or network-wide firewall manager.
- It will not manage the USB tethering interface. The initial target is Wi-Fi ingress on `wlan0` only.
- It will not rewrite unrelated PF rules or modify sshd configuration automatically.

## 2. High-level architecture

The feature consists of two independently built programs and shared protocol code:

- **`airbotz-knockd`** — receives SPA datagrams, validates and authorizes requests, tracks leases and updates the dedicated PF table.
- **`airbotz-knock`** — creates and sends authenticated SPA requests from an authorized client.
- **Shared protocol/crypto layer** — fixed packet format, versioning, bounded parsing and cryptographic operations.
- **PF integration** — narrowly scoped operations on the AirBotz-owned `ssh_knock` table.

Proposed source layout (to be reconciled with the repository's existing build conventions before implementation):

```text
src/knock/
  daemon/
    main.c
    listener.c
    protocol.c
    crypto.c
    strategies.c
    replay.c
    pf.c
  client/
    main.c
    protocol.c
    crypto.c
  common/
    protocol.h
    config.h
  tests/
```

The daemon should not become a broad privileged command interpreter. Keep packet parsing, cryptography, policy and lease tracking separate from the smallest possible privileged PF operation boundary. The exact privilege split and FreeBSD PF API will be selected during implementation and reviewed against the current PF operator contract.

## 3. Transport and network scope

- Use UDP single-packet authorization rather than a sequence of exposed TCP knock ports.
- Listen only for packets arriving on `wlan0`; do not accept requests through `ue0`, `bridge0` or jail interfaces.
- The Wi-Fi address can change between networks. The implementation must not hard-code the current IPv4 address. A wildcard receive socket may be used only with a reliable ingress-interface check (for example, packet/interface metadata); binding to an address alone is insufficient when DHCP changes it.
- The UDP destination port is configurable and must be documented in the operator configuration. No fixed port is selected by this design.
- The firewall must allow the SPA UDP traffic on `wlan0` without exposing the SSH port itself to unauthorized sources.
- The daemon must use the source IP observed by the kernel. A source address supplied inside the encrypted payload must never determine the PF entry.

## 4. Cryptographic protocol

### Selected construction

Use **AES-256-GCM** via OpenSSL/libcrypto EVP, with:

| Parameter | Requirement |
|---|---|
| Cipher | AES-256-GCM |
| Key | 32-byte random per-client secret |
| GCM nonce | 96 bits |
| Authentication tag | 128 bits |
| Key provisioning | Out-of-band, random generation; no default or embedded key |
| Key storage | Root-readable configuration/credential store with restrictive permissions |

GCM provides confidentiality and integrity/authenticity. AES-256 by itself is not a complete secure message protocol. ECB and unauthenticated CTR must not be used for SPA packets.

The linked [ilvn/aes256](https://github.com/ilvn/aes256) implementation was considered as a reference, but is **not selected for production cryptography** at this stage. Its own documentation describes a deliberately simple implementation and potential side-channel limitations; its ECB/CTR primitives do not by themselves provide authenticated encryption. Reconsideration would require an independent cryptographic review and a clearly specified authenticated construction. Prefer the platform's maintained libcrypto implementation.

### Packet contents

The versioned, length-bounded authenticated plaintext should contain only the fields needed for authorization, such as:

- Protocol version and message type.
- Client/key identifier.
- Creation timestamp.
- Random request identifier/nonce for replay tracking.
- Requested service identifier (initially SSH only).

The GCM nonce and tag are carried in the packet envelope. The protocol must define byte order, maximum packet size, canonical encoding, version handling and associated authenticated data before code is written. Do not accept arbitrary serialized objects or unbounded strings.

The server derives the client identity from the authenticated key identifier and configured credential record. It does not trust a client-supplied IP address or requested firewall target.

### Freshness and replay protection

- Enforce a narrow configurable timestamp window (initial target: approximately 30 seconds).
- Maintain a bounded replay cache keyed by client identity and request identifier.
- Reject duplicate, expired, future-dated, malformed, unknown-client and unauthenticated packets.
- GCM authentication does **not** prevent replay on its own; timestamp validation and replay state are mandatory.
- Use a cryptographically secure random source for GCM nonces and request identifiers. Never reuse a GCM nonce with the same key.
- Do not send detailed failure responses that create an authentication oracle. Invalid requests should fail silently apart from rate-limited, redacted local telemetry.

### Credential lifecycle

The design calls for independent client credentials, not one shared key for every device. Multiple client identities, per-client enable/disable state and key rotation/revocation should be supported. Whether multi-client administration is part of the first implementation milestone remains an explicit implementation decision.

Never place secrets in source control, command-line arguments, logs, crash reports or sample configuration. Clear temporary key material and crypto contexts with suitable non-optimizable zeroization primitives where available.

## 5. Authorization and PF lease lifecycle

- A valid request authorizes the **observed source IP** for SSH only.
- Add the address to the dedicated PF table `ssh_knock`.
- Initial lease target: **5 minutes**, configurable within safe bounds.
- The daemon owns lease expiry and must remove expired entries. Do not assume PF provides a per-entry timeout for this design.
- Only addresses/leases created by this feature may be removed by its expiry/reconciliation path. Never flush unrelated PF tables or rewrite the complete ruleset.
- On daemon restart or loss of lease state, fail closed: do not silently restore stale authorizations. Recovery behavior must be explicit and tested.
- PF table declaration and rule ordering remain operator-managed. The feature must not silently edit `/etc/pf.conf`.
- If PF is disabled, unavailable or inconsistent with the expected table, authorization fails closed and reports a clear local health state.
- A PF update failure must not be reported as a successful authorization.

The intended filter policy is that SSH remains closed to unlisted sources and is permitted only when the source is present in `ssh_knock`. The current SSH listener/port (2222 in the operator's present configuration) is a deployment setting, not a hard-coded protocol assumption.

## 6. Defense-in-depth strategies

The strategy engine should evaluate all applicable checks before creating a lease:

1. **Interface restriction:** accept only ingress on `wlan0`.
2. **Client identity:** require a configured, enabled client key.
3. **Authenticated encryption:** verify AES-256-GCM tag before using plaintext fields.
4. **Freshness:** reject timestamps outside the allowed window.
5. **Anti-replay:** reject request identifiers already seen for that client.
6. **Rate limiting:** apply bounded per-source and per-client limits before expensive cryptographic work where possible, and stricter limits after repeated invalid traffic.
7. **AirBotz deny policy:** reject sources present in AirBotz temporary or permanent deny/block tables; a knock must never override a block.
8. **Service scope:** initially authorize SSH only; reject unknown service identifiers.
9. **Lease limits:** bound concurrent leases and prevent repeated requests from extending access indefinitely beyond configured policy.
10. **Fail-closed behavior:** malformed configuration, unavailable PF, resource exhaustion or uncertain state must not grant access.

Rate-limit state, replay state and lease state must all have explicit memory bounds and expiry rules. Logs should record outcome category and relevant metadata without secrets, plaintext payloads or reusable authentication material.

## 7. Operational configuration and safety

Configuration should eventually expose:

- Enable/disable switch (default off).
- Allowed ingress interface (initially `wlan0`).
- UDP listen port.
- SSH destination port (deployment setting).
- PF table name (default proposal: `ssh_knock`).
- Lease duration (initial proposal: 300 seconds).
- Timestamp tolerance (initial proposal: 30 seconds).
- Credential database path and client enable/revoke state.
- Per-source/per-client rate limits and bounded cache sizes.
- Logging verbosity with mandatory secret redaction.

No secrets or production addresses belong in the repository's sample configuration.

The feature must integrate with FreeBSD service management only after explicit installation and operator enablement. Installation must not automatically enable the daemon at boot, alter PF, open a UDP port or restart sshd.

## 8. Proposed implementation sequence

1. Finalize packet format, key lifecycle, configuration schema and privilege boundary.
2. Implement shared protocol parsing and AES-256-GCM EVP wrappers.
3. Implement the client and deterministic protocol/crypto tests.
4. Implement the daemon's UDP receive path, interface verification, authentication, timestamp and replay checks.
5. Implement bounded strategy/rate-limit state and redacted telemetry.
6. Implement isolated PF lease add/remove operations for `ssh_knock`.
7. Add rc.d integration, sample configuration and operator documentation; keep service disabled by default.
8. Add end-to-end tests with a disposable PF ruleset and verify that invalid/replayed requests never open SSH.
9. Conduct adversarial review, resource-exhaustion tests, restart/expiry tests and a controlled real-network pilot before considering production use.

The initial delivery should establish a **base functional path** before broad strategy expansion, while security-critical validation and negative tests remain release gates.

## 9. Acceptance and release gates

The module is not complete until tests demonstrate at least:

- Valid authorized client opens SSH only for the observed source IP and configured lease.
- Invalid tag, wrong key, unknown client, malformed packet, unsupported version and wrong interface never create a PF entry.
- Expired and replayed packets never create or renew a lease.
- Revoked credentials stop authorizing new requests.
- AirBotz-blocked sources remain blocked.
- Expired leases are removed, including after clock changes and daemon restart.
- PF failure, daemon failure and resource exhaustion fail closed.
- Flooded or oversized datagrams do not cause unbounded CPU, memory, log or state growth.
- Existing SSH key authentication remains required after the firewall lease is granted.
- The feature does not alter unrelated PF rules/tables or affect jail networking.

A successful unit test or compilation is not production acceptance. Record FreeBSD version, compiler, exact commit, test output, PF state, packet loss, resource measurements and false-accept/false-reject results.

## 10. Current implementation status

Nothing in this specification claims that `airbotz-knockd`, `airbotz-knock`, the packet protocol, crypto wrappers, PF table integration, rc.d service or configuration options already exist. This is a roadmap/design document only. The existing AirBotz SSH monitoring and PF blocking behavior remains separate and unchanged.
