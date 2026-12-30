# AirBotz

**A FreeBSD-first host security, network visibility and system auditing platform.**

AirBotz is a native C security daemon with independent command-line, notification and optional Qt 6 desktop interfaces. It brings together host security auditing, SSH authentication monitoring, passive network observation, IPv4/IPv6 device intelligence, PF address management, vulnerability intelligence and filesystem integrity verification.

The project is designed for FreeBSD systems that need a local security and operations view without depending on a cloud service. Collection, parsing, correlation, assessment and enforcement are kept separate so that an observation does not silently become a system change.

> **Project status:** active development. The current operator validation platform is FreeBSD 15.1-RELEASE-p8 amd64. This README distinguishes implemented capabilities from opt-in features, known limitations and roadmap work. A successful build or unit test is not a production-readiness certification.

## Contents

- [Current project status and progress](docs/PROJECT_STATUS.md)
- [What AirBotz provides](#what-airbotz-provides)
- [Architecture and interfaces](#architecture-and-interfaces)
- [Host security auditing](#host-security-auditing)
- [SSH monitoring and response](#ssh-monitoring-and-response)
- [Port knocking / SPA design](docs/PORT_KNOCK.md)
- [Network visibility and threat observations](#network-visibility-and-threat-observations)
- [ARP, gateway and IPv6 trust](#arp-gateway-and-ipv6-trust)
- [PF integration and address management](#pf-integration-and-address-management)
- [Vulnerability intelligence](#vulnerability-intelligence)
- [Filesystem integrity](#filesystem-integrity)
- [Service and system activity dashboard](#service-and-system-activity-dashboard)
- [Desktop notifications](#desktop-notifications)
- [Security boundaries and operational safety](#security-boundaries-and-operational-safety)
- [Build, test and install](#build-test-and-install)
- [Documentation](#documentation)
- [Current limitations and roadmap](#current-limitations-and-roadmap)

## What AirBotz provides

| Area | Capability |
|---|---|
| Host security | Structured, read-only FreeBSD security audit checks with evidence and recommendations |
| SSH | Authentication-log parsing, six behavioural correlation patterns, SSH configuration assessment and separately controlled source blocking |
| Network | Optional FreeBSD BPF packet capture, bounded packet parsing and alert-only scan/discovery observations |
| Local network | IPv4 ARP and IPv6 neighbour/router inventory, trust anchors, gateway identity monitoring and risk context |
| Firewall | PF state inspection and managed temporary/permanent address tables |
| Vulnerabilities | Installed package inventory correlated with FreeBSD VuXML advisories, CVEs, CISA KEV and FIRST EPSS data |
| Integrity | SHA-256 filesystem baseline, drift detection and optional detached Ed25519 signature verification |
| Operations | CLI, root-only control IPC, read-only desktop IPC, optional Qt 6 dashboard and KDE notifications |

AirBotz is not a replacement for a full network IDS such as Suricata or Zeek, a complete vulnerability scanner, an endpoint antivirus suite, a rootkit signature database or a centralized SIEM. Its detections are evidence-based indicators and require operational context.

## Architecture and interfaces

The daemon and its interfaces are independent processes:

1. **Core daemon (airbotz)** — SSH log monitoring, packet observation when enabled, local inventory and audit work, persistence, STATUS reporting and configured PF response.
2. **Terminal CLI (airbotz-cli)** — explicit administrative commands and read-only status/audit queries.
3. **Notification agent (airbotz-notify-agent)** — unprivileged KDE session listener for best-effort scan notifications.
4. **Qt 6 dashboard (airbotz-gui)** — optional unprivileged graphical client. It is not required by the daemon or CLI.
5. **Integrity signing utility (airbotz-integrity-sign)** — offline Ed25519 key generation, detached manifest signing and signature verification.

The daemon can continue operating when the CLI exits, the dashboard closes or the notification agent is stopped.

### IPC security boundaries

- The administrative Unix-domain socket is root-only (mode 0600) and checks peer credentials.
- The optional dashboard socket is separate, restricted to the configured desktop UID, mode 0600, and checks peer credentials after accepting a connection.
- The dashboard socket exposes only bounded read-only requests for status, LAN inventory/history, saved audit and vulnerability reports, and saved integrity results.
- The dashboard cannot invoke privileged CLI commands, start audits, refresh vulnerability feeds, scan the filesystem, modify PF, block addresses, control services or rewrite configuration.
- The notification path is one-way. The daemon writes validated records to a private per-user FIFO; it does not start desktop processes or accept commands from the session.

See [docs/INTERFACES.md](docs/INTERFACES.md) and [docs/GUI_QT6.md](docs/GUI_QT6.md).

## Host security auditing

The audit engine currently registers **60 controls**. Results use a structured schema containing a stable check ID, category, title, status, severity, summary, evidence, expected state, recommendation, privilege context, platform, timestamp and execution duration.

Statuses are PASS, WARN, FAIL, INFO, SKIP and ERROR. Severity is reported separately (CRITICAL, HIGH, MEDIUM, LOW, INFO). A warning can represent a policy review item; it is not automatically proof of an exploitable vulnerability.

Current audit coverage includes:

- FreeBSD platform and kernel security metadata.
- Local account and group policy observations.
- OpenSSH effective configuration and related file/key metadata.
- Startup and persistence-related checks.
- Storage, filesystem metadata, permissions, ownership, flags and ACL observations.
- System service/capability inventory.
- FreeBSD BSM audit configuration and runtime/trail metadata.
- PF runtime state and a bounded inspection of loaded filter rules and declared tables.
- Filesystem integrity baseline verification through SYS-INTEGRITY-001.
- Package and vulnerability inventory integration.

### SSH audit controls

The SSH audit uses **sshd -T** to inspect effective OpenSSH policy without editing configuration or restarting sshd. The current control family includes:

- AUTH-SSH-001: effective authentication policy.
- AUTH-SSH-002: SSH configuration file permissions.
- AUTH-SSH-003: authorized_keys permissions and risky key options.
- AUTH-SSH-004: cryptographic algorithm policy.
- AUTH-SSH-005: user/group access restrictions.
- AUTH-SSH-006: PAM integration and service-file observations.

The effective authentication assessment considers root login, password/public-key authentication, empty passwords and related controls. Additional policy checks cover authentication methods, authentication attempt limits, login grace time, forwarding, gateway ports, user environment and RC execution, tunnels, strict modes, session limits, logging, accepted environment variables, authentication-info exposure, permitted forwarding destinations, client-alive settings and global forwarding disablement.

Some checks deliberately apply an AirBotz review baseline. A WARN can mean that an administrator should review a setting for the host's role; it does not necessarily mean the setting is insecure for every deployment. AirBotz does not automatically disable password authentication: an operator must first establish and verify an alternate management path.

**Important boundary:** SSH assessment is read-only. Automatic configuration hardening and service activation are not implied by an audit result and are not performed by these checks.

### Services and BSM audit

The SYS-SERVICES-001 audit is an aggregate, read-only snapshot of:

- Executable service scripts in /etc/rc.d and /usr/local/etc/rc.d.
- Scripts selected as enabled by FreeBSD's service -e processing.
- Current IPv4/IPv6 listening socket rows from sockstat.
- Aggregate listener-process executable-path classification using procstat.

It does not claim a complete PID-to-service mapping and does not start, stop, enable, disable or reconfigure services. A service script being installed or enabled does not prove that its service is healthy or running.

The BSM checks inventory boot configuration, kernel audit condition, conventional configuration metadata, the exact auditd process and aggregate metadata for the conventional /var/audit directory. They do not read audit trail contents or open /dev/auditpipe.

### PF audit

NET-PF-001 observes loaded PF filter rules, runtime state and declared tables. It applies bounded pattern flags for broad outbound passes, inbound SSH exposure and missing table references. It does not evaluate the complete semantics of PF rule ordering or prove packet-level effectiveness.

See [docs/BSM_AUDIT_INVENTORY.md](docs/BSM_AUDIT_INVENTORY.md), [docs/SERVICE_DISCOVERY.md](docs/SERVICE_DISCOVERY.md) and [docs/PF_OPERATOR_CONTRACT.md](docs/PF_OPERATOR_CONTRACT.md).

## SSH monitoring and response

### Authentication log monitoring

AirBotz reads the configured authentication log (by default /var/log/auth.log) using a bounded reader that handles partial records, oversized-line discard, rename rotation, copytruncate, disappearance and recovery.

The parser is length-aware and validates IPv4/IPv6 addresses. Malformed and unknown records are handled conservatively rather than being silently treated as valid authentication events.

### Behavioural correlation

Six bounded, time-windowed patterns are currently correlated:

1. Source/account brute force.
2. Source password spraying across accounts.
3. Distributed brute force.
4. Distributed password spraying.
5. Invalid-account enumeration.
6. Successful authentication after correlated failures.

Reader health, parsed/classified events, detections, capacity and eviction telemetry are exposed through STATUS. Detection findings are indicators supported by observed log evidence, not proof of compromise. Distributed detections can only correlate sources visible to this host, and thresholds still require evaluation against a sufficiently large labelled benign/attack corpus.

### Optional automatic PF blocking

The separate source-attributable failed-authentication path can add an address to configured PF tables when automatic blocking is explicitly enabled. Its policy supports:

- A configurable per-source failure threshold and time window.
- Three temporary escalation durations.
- Promotion to a permanent managed address after configured recurrence.
- Explicit exact-address IPv4/IPv6 exemptions.

Detection findings and blocking are separate. Distributed findings and success-after-failures indicators do not themselves command a block. Automatic blocking is disabled unless deliberately enabled in the active configuration and requires PF integration.

An empty exemption list exempts nobody, including the administrator's current SSH source. Exemptions do not accept CIDR ranges. Review management and recovery addresses, PF rules, table ownership and console/out-of-band access before enabling this feature.

## Network visibility and threat observations

### Passive BPF capture

Optional capture uses FreeBSD /dev/bpf on explicitly configured interfaces. Capture is disabled by default in the sample configuration and is not required for SSH, PF or IPC operation.

The capture/parser path includes:

- Ethernet and supported VLAN parsing.
- IPv4 and IPv6 header and length validation.
- TCP, UDP, ICMP and ICMPv6 metadata parsing.
- IPv6 extension-header traversal with bounds.
- Bounded IPv6 fragment reassembly with expiry, overlap rejection and resource limits.
- ARP and Neighbor Discovery parsing.
- Selected ICMP error quotations and SEND option parsing.
- BPF receive/drop counters, packet/byte totals, malformed/truncated records and interface health.

General packet payloads are not archived. Capture does not require Nmap and does not actively scan remote systems. AirBotz does not request promiscuous mode. On switched networks it sees only traffic delivered to the monitored interface; capture counters cannot prove complete network visibility.

### Scan and discovery observations

When capture and scan detection are separately enabled, bounded correlation can report patterns compatible with:

- IPv4 TCP probe styles, including SYN, FIN, NULL, XMAS and ACK-like observations.
- UDP probe and vertical-port patterns.
- Horizontal host discovery and scan geometry.
- Distributed and slower scan campaigns.
- IPv4 ARP sweeps.
- IPv6 Neighbor Solicitation sweeps, distributed solicitations and Router Solicitation campaigns.
- Selected IPv6 TCP scan observations and IPv6 UDP vertical-scan correlation.
- Related response and ICMP observations.

These are traffic-pattern classifications, not reliable identification of Nmap or any particular scanning tool. Legitimate monitoring, inventory, vulnerability assessment and application traffic can produce similar patterns. Network findings are alert-only: they do not automatically block scanners, alter routes, rewrite neighbour caches or disable interfaces.

The implementation does not claim a complete Nmap-compatible taxonomy, full connection fan-out model, application protocol inspection or PF pflog correlation.

See [docs/NETWORK_CAPTURE.md](docs/NETWORK_CAPTURE.md).

## ARP, gateway and IPv6 trust

AirBotz maintains local-network observations and explicit trust anchors.

### IPv4 / ARP

- ARP neighbour inventory with per-interface and per-IP history.
- IP/MAC conflict observations.
- Gratuitous or unsolicited ARP reply findings.
- MAC flip-flop observations.
- Optional trusted IPv4-to-MAC mappings and mismatch findings.
- Default IPv4 gateway IP/MAC baseline, operator confirmation/reset and identity-change alerts.
- Device labels, risk summaries and paginated CLI inventory.

### IPv6

- IPv6 device inventory and risk context.
- Neighbor Discovery conflict and Duplicate Address Detection observations.
- Router Advertisement trust and link-layer consistency findings.
- Explicit trusted-router mappings.
- SEND parsing and RSA signature/CGA validation paths.
- Optional pinned SEND RSA key hashes and X.509 trust-store/CRL validation paths.

Trust is explicit. AirBotz does not treat LAN membership, RFC1918 addresses or a known MAC address as proof that a device is safe. These observations can expose spoofing and rogue-router indicators, but they are not a complete layer-2 prevention system. Correct interface coverage, VLAN visibility and trust configuration are essential.

## PF integration and address management

AirBotz can inspect PF and manage addresses in separately configured temporary and permanent tables.

Implemented behavior includes:

- Read-only PF enabled/disabled/unavailable state inspection.
- Live snapshots of the configured AirBotz PF tables.
- Comparison of persisted managed addresses with live table contents, including missing/unmanaged drift indicators.
- Explicit CLI add/remove operations for single IPv4 or IPv6 addresses.
- Temporary entries with expiry and permanent entries.
- Persistent state, startup restoration and recurrence state for SSH blocking.
- Transactional storage replacement, durability reporting, rollback handling and fault-injection tests.
- Configurable table names and explicit separation between detection and enforcement.

AirBotz does not silently rewrite the host's PF ruleset. The host ruleset must declare and correctly reference the configured tables. Unknown PF entries are not automatically deleted: safe ownership and reconciliation against independent PF writers remain design constraints. A PF status of enabled does not prove that the intended traffic is blocked.

Live PF tests are deliberately separate from the ordinary test suite because they temporarily add and remove a documentation-range test address in the configured AirBotz tables.

See [docs/PF_OPERATOR_CONTRACT.md](docs/PF_OPERATOR_CONTRACT.md) for the unified PF integration, parser, audit, drift and recovery guide.

## Vulnerability intelligence

AirBotz keeps package inventory, advisory correlation and external prioritization data as distinct operations.

### Local package inventory

The vulnerability inventory command captures installed package name, version and origin using the local FreeBSD package database. It does not contact repositories, install or update packages, or refresh advisory feeds. The snapshot is validated and atomically published; an incomplete or invalid capture does not replace the previous valid inventory.

### FreeBSD VuXML and CVE correlation

The local VuXML database (/var/db/pkg/vuln.xml) is parsed with external entity resolution disabled. Package origins and version ranges are correlated using FreeBSD's native pkg version -t semantics. Results distinguish affected, out-of-range and unknown/incomplete advisory matches.

### CISA KEV and FIRST EPSS

- CISA Known Exploited Vulnerabilities (KEV) data is used to identify CVEs listed as known exploited.
- FIRST EPSS catalog data provides a probability score, percentile and date as prioritization context.
- Feed refreshes are explicit CLI operations; ordinary audit/report viewing does not silently download data.
- Catalog validation and atomic publication preserve the previous valid data if refresh or validation fails.

KEV membership and EPSS scores help prioritize review; they do not prove that a host is exploitable or compromised. Applicability depends on package identity, version range, configuration and deployment context.

The dashboard can display already-produced vulnerability reports, package/CVE counts and KEV/EPSS priority context. Opening the dashboard does not refresh feeds or run package operations.

## Filesystem integrity

### Local SHA-256 baseline

The root-only integrity commands are:

- integrity init — create the initial approved baseline.
- integrity verify — compare the current filesystem against the stored baseline.
- integrity update --confirm — explicitly replace the approved baseline after review.

The fixed initial profile targets FreeBSD 15.1 system roots and records filesystem object type, ownership, mode, size and SHA-256 content hashes for regular files. Symlinks and other filesystem objects are recorded as metadata. Traversal is descriptor-relative, bounded and fails closed: traversal, race, read or resource-limit errors abort the scan rather than returning a partial success.

The verifier reports added, removed and modified entries, manifest corruption and policy drift. The volatile /boot/entropy seed is excluded by the current policy because FreeBSD regenerates it during boot; the rest of /boot remains covered. The exclusion is versioned in the integrity policy, so older manifests may require explicit reinitialization or update after review.

Manifest storage uses restrictive permissions, no-clobber initialization, atomic replacement and durability checks. Verification is integrated into SYS-INTEGRITY-001.

### Offline Ed25519 signatures

The companion airbotz-integrity-sign tool can generate Ed25519 key pairs, sign an exported manifest with a detached 64-byte signature and verify that signature. The signing private key should remain on a separate offline trust workstation.

When integrity_signature_required=true, SYS-INTEGRITY-001 verifies the detached signature using the configured independently trusted public key before comparing the baseline. Signature verification proves that the exact manifest bytes were signed by the matching private key; it does not prove the baseline was clean when signed or prevent rollback to an older correctly signed baseline. Anti-rollback generation tracking remains future work.

The local baseline is not an atomic filesystem snapshot. A privileged attacker who can alter both the host and local state may attack both sides of the comparison. External escrow and independent trust records are recommended for stronger assurance.

## Service and system activity dashboard

The optional Qt 6 dashboard provides a read-only operational view in addition to the daemon's security reports.

Current views include:

- **Summary:** observed device and packet counters, audit review counts, vulnerability indicators and subsystem health.
- **Network:** LAN inventory, device history, connection/context information, capture counters and network findings.
- **Audit:** paginated audit results, status/severity filters, search and per-check evidence/recommendations.
- **Vulnerabilities:** package/CVE results, KEV/EPSS context, filtering and advisory details.
- **Integrity:** baseline availability, verification status, file/object counts and saved change results.
- **Firewall:** PF state, temporary/permanent managed counts and paginated read-only rule information.
- **Services:** service inventory, state/startup/origin filters, resource summaries and activity history.
- **Jails:** jail activity tracking and history where records are available.

Service activity tracking uses validated snapshots. It establishes a baseline on the first observation, records start/stop transitions and recognizes a restart when a running service's PID changes. Unknown observations do not fabricate transitions; disappearance from an inventory is not interpreted as a stop. The jail activity tracker is separately implemented and tested.

The GUI does not manage service lifecycle. It does not enable, start, stop or restart services, modify rc.conf, apply hardening or rewrite service configuration. Some service scripts have custom status hooks that cannot safely be called as root; those states may remain unknown until a dedicated safe probe exists. Resource and service inventories are snapshots, not proof of complete process-to-service attribution.

Build the optional dashboard with make gui; install it separately with make install-gui. Run airbotz-gui as the logged-in desktop user, never as root. Qt6Core is required by the default test suite's activity-helper tests; Qt6Widgets and Qt6Network are required only to build the optional dashboard.

See [docs/GUI_QT6.md](docs/GUI_QT6.md) and [docs/SERVICE_DISCOVERY.md](docs/SERVICE_DISCOVERY.md).

## Desktop notifications

The optional KDE notification channel is a one-way, best-effort path for scan findings. It requires all three features to be explicitly configured:

- Passive network capture.
- Scan detection.
- Desktop notifications and the per-user FIFO/UID.

The agent runs as the desktop user. FIFO ownership, mode, parent-directory permissions and record fields are validated. Delivery is nonblocking; missing listeners or unsafe/unavailable FIFOs cause a notification to be dropped rather than delaying packet processing. Duplicate records are suppressed in a bounded cache.

Notifications are informational only and never block traffic or change PF policy. They do not implicitly enable capture or scan detection.

See [docs/DESKTOP_NOTIFICATIONS.md](docs/DESKTOP_NOTIFICATIONS.md).

## Security boundaries and operational safety

- Host audit checks are read-only by default.
- Packet capture, scan detection and desktop notifications are opt-in and independently configured.
- Network findings are alert-only.
- SSH detection and automatic PF blocking are separate mechanisms.
- Automatic blocking is an explicit operator choice and can block management access if exemptions are incomplete.
- PF table management is distinct from rewriting the host PF ruleset.
- The GUI uses a dedicated read-only socket and cannot perform privileged operations.
- Vulnerability feed refreshes and package inventory snapshots are explicit operations.
- Integrity baseline initialization and updates require explicit root action.
- AirBotz does not silently install packages, enable services, change firewall policy, rewrite service configuration or launch active network scans.
- No service should be enabled merely because it was discovered. Service-specific security assessment and hardening must precede any operator decision to enable it. The broader service-hardening workflow, including Samba, is still under development.
- Review config/airbotz.conf before deployment. The versioned sample currently sets enable_pf=true and automatic_blocking=true, while capture and scan detection are false. Do not copy and activate it without reviewing those values, PF table declarations, SSH exemptions and recovery access.
- Do not commit production authentication logs, credentials, private keys, manifests containing sensitive host details or signatures to Git.

## Build, test and install

### Requirements

- FreeBSD (current operator validation: FreeBSD 15.1-RELEASE-p8 amd64).
- C compiler with C11 support and the system development toolchain.
- OpenSSL/libcrypto, libutil and libkvm as used by the build.
- Qt6Core development files for the activity-helper tests included in `make test`.
- Qt 6 Widgets and Network development files only for the optional dashboard.
- Clang with libFuzzer only for the optional SSH fuzz target.

### Build and test

From the repository:

~~~sh
make
make test
~~~

The test suite covers SSH parsing, log rotation, detection and blocking; packet parsing and network correlation; PF rule parsing and isolated PF behavior; persistence and address management; IPC and configuration; daemon lifecycle and STATUS; audit and vulnerability parsing/correlation; integrity database, baseline, scanner, comparison and profile; Ed25519 signing; rc.d/install behavior; notifications; and GUI service/jail activity state logic.

The ordinary `make test` target includes Qt 6 Core activity-helper tests, but does not build the dashboard executable. Some privileged integration tests report SKIP when run without root. **SKIP is not PASS.** The live PF test is deliberately outside make test because it changes a temporary test address in the configured PF tables. Read its safety instructions before running it.

Useful optional targets include:

~~~sh
make gui
make test-ssh-log-audit
make fuzz-ssh
make bench-ssh-detection
make eval-ssh-detection
make test-pf-live
~~~

- test-ssh-log-audit: offline audit of SSH parser behavior.
- fuzz-ssh: bounded parser fuzzing with Clang/libFuzzer.
- bench-ssh-detection: SSH detector benchmark.
- eval-ssh-detection: labelled synthetic scenario evaluation; reports confusion matrices and is not a production pass/fail gate.
- test-pf-live: builds a live PF test that must be run manually after reviewing its exact table effects.

A successful build or synthetic test does not prove production detection quality. Record the FreeBSD release, compiler, exact commit, test output, packet-capture loss, sanitizer results and false-positive/negative measurements when evaluating a release.

### Install

~~~sh
sudo make install
~~~

The normal install places the daemon, integrity signing utility, CLI launcher, notification agent/frontend, sample configuration and FreeBSD rc.d script under the configured prefix. It does not enable the service at boot or activate optional enforcement.

Install the optional GUI separately:

~~~sh
make gui
sudo make install-gui
~~~

Review the sample and active configuration before starting the service. See [docs/COMMANDS.md](docs/COMMANDS.md), [docs/SSH_SECURITY_GUIDE.md](docs/SSH_SECURITY_GUIDE.md), [docs/OPERATOR_MANUAL.md](docs/OPERATOR_MANUAL.md) and [docs/CONFIG_UPGRADE_ROLLBACK.md](docs/CONFIG_UPGRADE_ROLLBACK.md) for controlled operation, SSH review and upgrade procedures.

## Documentation

| Document | Scope |
|---|---|
| [Project status and progress](docs/PROJECT_STATUS.md) | Current implementation, validation evidence, limitations and prioritized next steps |
| [Test catalog and validation guide](docs/TESTING.md) | Complete test inventory, `make test` membership, optional validation targets, requirements and limitations |
| [Architecture and roadmap](docs/AIRBOTZ_PROJECT_PLAN.md) | Strategic design, security principles and long-term development roadmap |
| [Command reference](docs/COMMANDS.md) | CLI syntax, audit, vulnerability, integrity, PF, ARP and IPv6 commands |
| [Operator manual](docs/OPERATOR_MANUAL.md) | AirBotz service lifecycle, status interpretation, manual IP operations and general recovery |
| [Interfaces](docs/INTERFACES.md) | Daemon, CLI, GUI, notification and IPC security boundaries |
| [Qt 6 dashboard](docs/GUI_QT6.md) | GUI build, installation and read-only data model |
| [Network capture](docs/NETWORK_CAPTURE.md) | BPF capture, parser scope, detection behavior and limitations |
| [Service discovery](docs/SERVICE_DISCOVERY.md) | Read-only service/capability and listening-socket inventory |
| [BSM audit inventory](docs/BSM_AUDIT_INVENTORY.md) | FreeBSD audit configuration and trail metadata checks |
| [Desktop notifications](docs/DESKTOP_NOTIFICATIONS.md) | KDE FIFO notification channel and validation |
| [PF security and operations guide](docs/PF_OPERATOR_CONTRACT.md) | Unified PF integration, managed tables, rule parser, audit indicators, drift, recovery and operational safeguards |
| [SSH security guide](docs/SSH_SECURITY_GUIDE.md) | Unified SSH audit, effective policy, parser, log reader, behavioural detection, manual hardening, PF response safeguards and production gates |
| [Port knocking / SPA design](docs/PORT_KNOCK.md) | Proposed AES-256-GCM UDP authorization daemon/client, replay protection, strategy engine and PF lease model; not implemented |
| [Integrity and signature commands](docs/COMMANDS.md#12-utilidad-ed25519-para-manifiestos-exportados) | Baseline and detached signature workflow |
| [Configuration upgrade/rollback](docs/CONFIG_UPGRADE_ROLLBACK.md) | Controlled binary/configuration upgrade and rollback |
| [Normalized event contract](docs/NORMALIZED_EVENT_CONTRACT.md) | Future-facing event schema contract; not a claim of completed cross-source processing |

## Current limitations and roadmap

The following are **not represented as completed features**:

- Service-specific pre-enable security assessment and guided hardening workflows for third-party services (including Samba), followed by explicit operator approval before enablement.
- Automated SSH configuration remediation. Current SSH checks inspect effective policy and report evidence/recommendations; they do not edit sshd_config or restart SSH.
- The AirBotz UDP SPA/port-knocking daemon and client described in [docs/PORT_KNOCK.md](docs/PORT_KNOCK.md); the document is a design proposal, not an implemented or enabled feature.
- Broader process-to-service and listener attribution, including safe status probes for third-party rc scripts with custom status hooks.
- Full BSM auditpipe collection, event-stream correlation and richer process/kernel telemetry.
- More complete PF ownership/reconciliation that is safe against independent PF writers.
- Expanded rootkit/malware-specific detection and a dedicated antivirus/antimalware engine.
- Safe temporary-file and duplicate-file cleanup workflows with review and recovery.
- External/centralized integrity baseline escrow, anti-rollback generation tracking and multi-host management.
- More complete ARP poisoning and IPv6 rogue-router validation across VLANs and complex topologies.
- Representative packet-capture regression PCAP corpus and broader real-world capture validation.
- Labelled network and SSH datasets to measure false positives, false negatives, throughput, memory bounds and packet loss.
- Compatibility validation across a broader range of FreeBSD releases, architectures and network drivers.

## Design principles

1. **Observe before acting.** Inventory and audit findings do not silently enable services or alter host policy.
2. **Separate detection from enforcement.** A scan observation, SSH finding or audit warning is not itself a block command.
3. **Require explicit approval for sensitive changes.** PF blocking, baseline updates and configuration changes remain deliberate operator actions.
4. **Fail closed on incomplete evidence.** Bounded parsers, strict validation, timeouts and explicit error states prevent partial data from being presented as complete success.
5. **Preserve provenance.** Findings carry evidence, source context, status and severity; confidence and severity are not conflated.
6. **Protect resource and privilege boundaries.** IPC credentials, file ownership, no-follow path handling, bounded buffers and resource limits are part of the security model.
7. **Be honest about visibility.** A local sensor cannot claim to see traffic, processes, services or filesystem state outside its observation boundary.

---

AirBotz is under active development. Treat this README as a map of the current implementation and its boundaries, not as a claim that every roadmap item is already available.
