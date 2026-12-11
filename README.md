# AirBotz

**FreeBSD-first host security monitoring, network threat detection, auditing and controlled response.**

AirBotz is a native C security daemon for FreeBSD. It combines SSH authentication monitoring and configurable PF response, passive packet capture, IPv4/IPv6 network discovery and scan-pattern detection, ARP/gateway integrity observations, host security auditing, and a local SHA-256 filesystem baseline.

AirBotz is not a replacement for a full network IDS such as Suricata/Zeek, a vulnerability scanner, or a rootkit signature database. The project deliberately distinguishes implemented code, operationally validated behavior, and remaining work.

## Independent terminal and desktop interfaces

The daemon runs independently of its interfaces. Use `airbotz-cli` for terminal administration, `airbotz-notify-agent` for KDE scan popups, and the optional Qt 6 `airbotz-gui` dashboard. The dashboard can query a dedicated optional read-only IPC endpoint when `readonly_socket_uid` is configured for the desktop account; that socket exposes allow-listed status, LAN inventory, audit, vulnerability and integrity result queries, and is separate from the root-only administrative socket. See [docs/INTERFACES.md](docs/INTERFACES.md), [docs/GUI_QT6.md](docs/GUI_QT6.md) and [docs/DESKTOP_NOTIFICATIONS.md](docs/DESKTOP_NOTIFICATIONS.md).

## Current project status

The active development branch is `rebuild/minimal-pf-ssh`. The current operator validation environment is FreeBSD 15.1-RELEASE-p8 amd64.

### Implemented subsystems

#### 1. Daemon, control plane and PF

- Native C daemon with FreeBSD `rc.d` integration, foreground operation, signal-safe lifecycle handling and resource limits.
- Root-only Unix-domain control socket (0600) with peer-credential checks.
- CLI and STATUS interface for service state, audit jobs, managed IP addresses, ARP/IPv6 device inventory, trusted devices and gateway-baseline operations.
- PF state inspection and separate temporary/permanent address tables.
- Persistent managed-address state, expiry, startup restoration, transactional updates and rollback handling.
- SSH-triggered automatic blocking is configurable and disabled unless explicitly enabled in configuration. It requires PF to be enabled and uses configured thresholds, exemptions and escalating temporary/permanent policy.
- Unknown PF entries are not automatically removed; ownership and reconciliation safety remain explicit design constraints.

#### 2. SSH authentication monitoring and detection

- Bounded reader for configured authentication logs (default `/var/log/auth.log`), including partial records, oversized-line discard, rename rotation, copytruncate, disappearance and recovery.
- Length-aware FreeBSD/OpenSSH syslog parser with IPv4/IPv6 validation and conservative handling of malformed and unknown records.
- Six bounded behavioural correlation rules:
  - source/account brute force;
  - source password spraying;
  - distributed brute force;
  - distributed password spraying;
  - invalid-account enumeration;
  - successful authentication after correlated failures.
- Separate source-attributable failed-authentication path for optional automatic PF blocking.
- Reader health, event, detection, capacity and eviction telemetry exposed through STATUS.

Detection findings are indicators supported by observed log evidence, not proof of compromise. Thresholds and false-positive rates still need evaluation against a sufficiently large, labelled benign/attack corpus. The distributed rules see only the sources visible to this host.

#### 3. Passive network capture and packet parsing

- Optional, explicitly configured FreeBSD `/dev/bpf` capture on named interfaces; capture is disabled unless configured.
- Ethernet and VLAN parsing; IPv4 and IPv6 packet observation.
- TCP, UDP, ICMP and ICMPv6/Neighbor Discovery parsing, with bounds and malformed/truncated packet handling.
- Bounded IPv6 fragment reassembly with expiry, overlap rejection, resource limits and telemetry.
- Kernel BPF receive/drop counters, packet/byte counters, malformed/truncated records and capture-interface health.
- Capture does not require Nmap and does not actively scan remote networks.

#### 4. Network scan and discovery-pattern detection

When network capture and scan detection are enabled, the current code maintains bounded, time-windowed observations and emits alert-only findings for patterns including:

- IPv4 TCP probe signatures compatible with SYN, FIN, NULL, XMAS, ACK and related scan styles.
- UDP scan-compatible probes.
- Vertical scans (many destination ports on a target).
- Horizontal scans and host discovery (one source contacting many destination hosts).
- Distributed scan patterns (multiple sources probing a destination).
- Slow-scan observations with a separate longer window.
- IPv4 ARP host-discovery sweeps.
- IPv6 Neighbor Solicitation sweeps, distributed solicitations and Router Solicitation campaigns.
- Related IPv6 TCP scan observations and response correlation.

These are **traffic-pattern classifications**, not reliable identification of Nmap or any particular scanner. They can also match legitimate inventory, monitoring, vulnerability assessment and application behavior. Findings are currently alert-only; they do not automatically block network scanners.

#### 5. ARP, gateway and IPv6 local-network security observations

- ARP neighbour inventory and IP/MAC conflict observations.
- Gratuitous/unsolicited ARP reply findings and MAC flip-flop observations.
- Configurable trusted IPv4-to-MAC mappings and mismatch findings.
- Default-gateway IPv4/MAC baseline, operator confirmation/reset, and gateway identity mismatch alerts.
- IPv6 device inventory, labels, risk summaries and trusted-router configuration.
- IPv6 Neighbor Discovery conflict and Duplicate Address Detection observations.
- Router Advertisement trust and link-layer consistency findings.
- SEND (Secure Neighbor Discovery) parsing and RSA signature/CGA validation paths, with explicitly pinned trusted-key support and timestamp/replay observations.

These features can reveal ARP spoofing/poisoning indicators and suspicious IPv6 neighbour/router behavior, but they do not constitute a complete layer-2 prevention system. They do not automatically rewrite ARP caches, routes or PF policy. Correct trust configuration, interface coverage, VLAN visibility and validation against real network captures are essential.

#### 6. Host security audit

- Read-only audit engine with 59 registered controls in the current codebase.
- Platform and kernel security metadata, account and group checks, SSH configuration, startup/persistence checks, storage and filesystem metadata, permissions/ownership/flags/ACL observations, IPC metadata and integrity verification.
- Structured findings with check ID, category, status, severity, evidence, recommendation, privilege context and duration.
- Audit worker lifecycle, single-job guard, status polling and cancellation.
- `SYS-INTEGRITY-001` integrates local baseline verification into the audit engine.
- `SYS-AUDIT-001` inventories BSM boot configuration, kernel audit condition and conventional configuration metadata.
- `SYS-AUDIT-002` checks the exact `auditd` executable process and aggregate metadata for conventional `/var/audit` trails when configured; it does not read trail contents or inspect custom paths.
- `NET-PF-001` performs a read-only inventory of the loaded PF filter rules, runtime state and declared tables, with bounded pattern flags for broad outbound passes, inbound SSH exposure and missing table references. It does not evaluate full PF rule-order semantics or prove packet-level effectiveness.

An inventory of kernel modules or filesystem metadata is not equivalent to detecting every rootkit. Full process-hiding, kernel-memory, service-exposure and malware-signature coverage is not claimed.

#### 7. Filesystem integrity baseline

- Root-only `airbotz integrity init`, `verify` and explicit `update --confirm`.
- SHA-256 content hashes and filesystem metadata for the fixed FreeBSD system profile. The volatile `/boot/entropy` seed file is deliberately excluded because FreeBSD regenerates it during boot; the rest of `/boot` remains covered.
- Detection of added, removed and modified entries, manifest corruption and policy drift. The exclusion is part of policy version 2, so manifests created under the earlier policy must be explicitly reinitialized or updated after review.
- No-clobber initialization, atomic manifest replacement, fsync, restrictive state-directory/file permissions and durable audit logging.
- Read-only verification integrated into `SYS-INTEGRITY-001`.

The baseline is local and is not an atomic filesystem snapshot. A privileged attacker who can alter both the host and local state may attack both sides of the comparison. Detached Ed25519 signatures for exported manifests are provided by the separate offline utility described below; the signing private key must remain off the monitored server.

## Ed25519 signing of exported integrity manifests

The companion `airbotz-integrity-sign` utility creates Ed25519 key pairs, signs an exported manifest with a detached 64-byte signature, and verifies that signature. It is intended for an offline signing workflow, not for storing the signing private key on the monitored host.

Build it with the project:

```sh
make airbotz-integrity-sign
```

On a dedicated offline trust workstation, create a key pair (choose new, non-existing output paths):

```sh
./airbotz-integrity-sign keygen airbotz-integrity-private.pem airbotz-integrity-public.pem
```

The private key is created with mode 0600; the public key is mode 0644. Back up the private key securely and keep it offline. Do not copy it to the monitored FreeBSD server or commit it to Git.

On the monitored server, copy the baseline out of the protected state directory using a trusted administrative process. The default file is:

```
/var/db/airbotz/system-baseline.db
```

Transfer that exact file to the offline workstation over a trusted channel. Sign it there:

```sh
./airbotz-integrity-sign sign system-baseline.db airbotz-integrity-private.pem system-baseline.db.sig
```

Transfer the detached signature and manifest back to the host. Verify using a public key whose trust was established independently:

```sh
airbotz-integrity-sign verify system-baseline.db airbotz-integrity-public.pem system-baseline.db.sig
```

The command must print `signature=valid algorithm=Ed25519`. A modified manifest must fail verification. The tool refuses symlink inputs, requires a regular private-key file without group/other permissions, creates outputs without overwriting existing files, and limits manifest inputs to 128 MiB.

**Trust boundary:** signature verification proves that the exact manifest bytes were signed by the corresponding private key. It does not prove that the baseline was clean when signed, nor does it prevent rollback to an older correctly signed baseline. Keep the public key and trusted generation/approval record outside the attacker's control. Review the baseline before signing each intentional update. Optional Ed25519 verification is now enforced by `SYS-INTEGRITY-001` when `integrity_signature_required=true`. Configure `integrity_public_key` to an independently trusted, root-owned public key. The daemon verifies `system-baseline.db.sig` before comparing the baseline; signing remains an offline administrative step. Anti-rollback generation tracking remains future work.

## Configuration and operational safety

- Review `config/airbotz.conf` and the installed sample before enabling optional features.
- Network capture requires explicit interface configuration and suitable privileges. Scan detection depends on capture being enabled and visible traffic; switched networks only expose traffic delivered to the monitored interface.
- Network scan and ARP/IPv6 findings are observational and alert-only.
- PF and automatic SSH blocking are independent explicit configuration decisions. Do not enable automatic blocking until thresholds, exemptions, PF tables and rollback procedures have been reviewed.
- AirBotz does not silently install packages, enable services, change firewall policy, rewrite service configuration or launch active network scans.
- Nmap is not a core dependency and is not used to identify the source of a scan. It may be used separately for authorized active assessments.
- Production authentication logs, credentials, private keys, manifests containing sensitive host details and signatures must not be committed to Git.

## Command reference

For the complete Spanish CLI guide, examples, exit codes and interpretation of audit, integrity, PF, ARP and IPv6 results, see [docs/COMMANDS.md](docs/COMMANDS.md). The source-neutral telemetry model is specified in [docs/NORMALIZED_EVENT_CONTRACT.md](docs/NORMALIZED_EVENT_CONTRACT.md); it is a design contract, not a claim that cross-source event processing is implemented.

## Build and test

On FreeBSD:

```sh
make clean
make
make test
```

The suite includes isolated daemon/service, SSH, PF, storage, IPC, configuration, logger, lifecycle, audit, integrity database/baseline/scanner/comparison/profile and Ed25519 signing tests. `make test` runs the unprivileged suite; the read-only IPC credential test and isolated STATUS integration test report SKIP unless run as root. To include them, run `sudo make test` in a controlled test environment. The separate `sudo make test-integrity-audit-signature` target exercises the root-only SYS-INTEGRITY-001 signature cases. The live PF test is deliberately not part of `make test`: build it with `make test-pf-live`, then run `sudo ./tests/test_pf_live` only when it is safe to make a temporary add/delete of TEST-NET-1 address `192.0.2.10` in the `airbotz_temp` and `airbotz_perm` PF tables. It leaves an already-present test address untouched. Do not run that live test against tables where even a brief test entry would be disruptive.

Optional development targets:

```sh
make fuzz-ssh
make bench-ssh-detection
make eval-ssh-detection
make test-ssh-log-audit
```

A successful build or synthetic test is not proof of production detection quality. Record the FreeBSD release, compiler, exact commit, test output, packet-capture loss, sanitizer results and false-positive/negative measurements.

## Install

```sh
sudo make install
```

Installs `airbotz`, `airbotz-integrity-sign`, the sample configuration and the FreeBSD rc.d script under the configured prefix. Service activation and optional enforcement remain explicit operator decisions.

## Known limitations and roadmap

- Automated signature enforcement by `SYS-INTEGRITY-001`, trusted-key pinning for the manifest, and anti-rollback generation tracking.
- External/centralized baseline escrow and multi-host management.
- Broader FreeBSD service exposure and process-to-listener auditing.
- BSM/auditpipe integration and richer process/kernel telemetry.
- Package vulnerability/advisory integration such as `pkg audit`.
- Expanded rootkit/malware-specific checks; no absolute rootkit-detection claim.
- More complete ARP poisoning and IPv6 rogue-router validation across VLANs and complex topologies.
- Packet-capture integration tests and representative PCAP regression corpus for scan, ARP and IPv6 findings.
- Labelled network and SSH datasets to measure false positives, false negatives, throughput, memory bounds and packet loss.
- Compatibility matrix beyond the current FreeBSD 15.1 operator environment.

## Design principles

- Collection, parsing, correlation, risk assessment, policy and enforcement remain separate.
- Parsers and state tables are bounded; malformed or unknown input is not silently treated as malicious.
- Findings carry evidence and distinguish confidence from severity.
- Resource limits, timeouts, source-health telemetry and capture-loss visibility are security requirements.
- Host audits are read-only by default; baseline changes require explicit operator action.
- A detection indicator is not proof of compromise.
