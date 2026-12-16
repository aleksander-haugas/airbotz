# AirBotz — Current Functional Inventory and Development TODO

Branch: `rebuild/minimal-pf-ssh`  
Last consolidated: 2026-12-06  
Target platform: FreeBSD 15.1 (current operator environment)

> This file is the current source of truth for what AirBotz does, what it does not do, and what remains to be built. It replaces the previous checklist and stale release assumptions. It describes the implementation on this branch, not an aspirational product design. Historical implementation notes and old test transcripts remain in [docs/AUDIT_HISTORY.md](docs/AUDIT_HISTORY.md); they are not current status.

## 1. Product scope today

AirBotz is a **FreeBSD-focused host security monitor and audit daemon** combining SSH authentication monitoring and configurable PF response, opt-in passive BPF network observation, bounded scan-pattern detection, ARP/gateway and IPv6 neighbour observations, read-only host auditing, and filesystem integrity verification.

Its network detections are pattern-based indicators, not a complete signature-driven NIDS. AirBotz is not yet a general-purpose vulnerability scanner, endpoint detection and response platform, or centrally managed multi-host security suite.

The current functional paths include:

1. Read new records from the configured SSH authentication log, parse supported OpenSSH/syslog events and maintain source-health telemetry.
2. Evaluate six bounded SSH behaviour-correlation rules and independently apply the opt-in source-attributable failed-authentication blocking policy.
3. When PF and automatic blocking are enabled, manage temporary/permanent source addresses in configured PF tables, persist state and restore it after restart.
4. Capture packets passively through explicitly configured FreeBSD BPF interfaces and parse supported Ethernet/VLAN, IPv4/IPv6, TCP/UDP, ICMP/ICMPv6 and ARP metadata.
5. Evaluate bounded network reconnaissance patterns, maintain ARP/gateway and IPv6 neighbour observations, and emit alert-only findings.
6. Run read-only host audit controls for platform, accounts, SSH, kernel, boot, storage, files, package metadata, integrity, service/listener inventory and PF ruleset/table inventory.
7. Verify a local filesystem integrity baseline and optionally require an independently trusted Ed25519 signature.
8. Expose daemon state, telemetry, audit jobs and managed IP operations through the root-protected local control interface.

**Important distinction:** SSH behaviour findings and network reconnaissance findings are observational indicators. They do not themselves issue network blocks. The separate SSH blocking policy acts on explicit failed-authentication events attributed to one validated source IP. The PF ruleset audit is read-only and does not change firewall policy.

## 2. Functional inventory

Status meanings:

- **IMPLEMENTED** — the function exists in this branch and its operational scope can be described.
- **PARTIAL** — useful functionality exists, but the stated limitation or missing capability remains.
- **NOT IMPLEMENTED** — no production implementation exists in this branch. A roadmap mention or test fixture does not count as implementation.

### 2.1 SSH log collection — IMPLEMENTED

**What it does**
- Reads the configured file, defaulting to `/var/log/auth.log`.
- Starts at the end of the existing file when initialized; it processes new records rather than replaying the entire historical log.
- Polls for appended records using the configured `poll_interval`.
- Handles records split across reads and waits for the remainder of an incomplete final record.
- Bounds record size; oversized records are discarded and the reader resynchronizes at the next record boundary.
- Detects file replacement/rename rotation, copy-truncate/rewrite, source disappearance and later recovery.
- Tracks source availability, records seen, parsed, classified, unknown, ignored, malformed and oversized, read errors, rotations, missing/recovered transitions, and last-read/last-record times.
- Sends parsed SSH events into the detection and blocking paths.

**What it does not do**
- It does not ingest the entire existing auth.log history on startup.
- It does not collect journald (Linux), remote syslog, Windows events, arbitrary application logs or network packets.
- It does not guarantee that the operating system, syslog daemon or upstream log pipeline delivered every event.
- It does not currently persist a durable event archive or forensic copy of raw authentication records.
- A successful read or a healthy source counter is not proof of end-to-end telemetry completeness.

### 2.2 SSH parser — IMPLEMENTED, FINITE MESSAGE COVERAGE

**What it does**
- Parses bounded FreeBSD/OpenSSH syslog records, including process forms used by sshd, sshd-session and sshd-auth.
- Extracts supported timestamps/envelope information, PID, username, IPv4/IPv6 source address and port when present.
- Recognizes supported authentication outcomes and methods, including failed and accepted password, none, public-key, keyboard-interactive, GSSAPI and hostbased events.
- Recognizes supported invalid-user, PAM authentication/account/session diagnostics, disconnect/session/transport events, protocol and packet errors, MaxStartups messages and selected PerSourcePenalties messages.
- Handles syslog repetition summaries and exposes their additional-copy count separately from the original record.
- Distinguishes parsed SSH records, valid non-SSH records that should be ignored, and malformed records.
- Rejects malformed, oversized, NUL-containing or otherwise invalid input rather than guessing an identity or address.
- Leaves unrecognized SSH messages as unknown instead of silently turning them into authentication failures.

**What it does not do**
- It does not model every message emitted by every OpenSSH version, optional authentication module or vendor patch.
- It does not treat every sshd warning, transport error, disconnect, rate-limit notice or PAM diagnostic as a failed login.
- It does not infer a source address when the record does not contain one.
- It does not prove that an unknown record is malicious.
- It does not parse SSH packet contents, decrypt SSH, inspect commands typed inside an encrypted session or determine what a logged-in user did.
- The parser's supported grammar is not a guarantee of compatibility with future OpenSSH releases without review.

### 2.3 SSH behaviour detection — IMPLEMENTED, SIX RULES

The detector maintains bounded in-memory observations and evaluates independent rolling windows and thresholds from configuration.

| Rule | What triggers the finding | What it does not establish |
|---|---|---|
| Source/account brute force | Repeated explicit failed authentications concentrated on the same source/account identity | That the password guesses were malicious or that the account was compromised |
| Source password spraying | Repeated failures from one source distributed across multiple accounts, subject to per-account caps | That the source is not a shared jump host, NAT or legitimate automation |
| Distributed brute force | Repeated attempts against an account from multiple source addresses, subject to per-source caps | That the addresses are controlled by one attacker |
| Distributed password spraying | Attempts spread across accounts and multiple source addresses, subject to configured caps | That the addresses belong to a coordinated campaign |
| Invalid-account enumeration | Repeated failures involving multiple invalid account names, subject to per-account limits | That every invalid username attempt is malicious |
| Success after failures | Failed and accepted authentication events sharing the detector's exact connection tuple within the configured window | That the success was caused by those failures, or that the account was compromised |

**What it does**
- Uses explicit authentication result semantics rather than counting arbitrary log messages.
- Uses separate configurable windows and thresholds for each rule.
- Accounts for syslog repetition summaries as additional represented events; the original event is processed separately.
- Exposes observed/represented authentication-failure counts, per-rule finding counters, active observation count, ring evictions and partial-visibility state.
- Emits findings as `classification=behavioral_indicator`, with evidence and telemetry-visibility fields.
- Uses bounded observation capacity; the detector reports capacity eviction rather than claiming unlimited history.

**What it does not do**
- It does not decide operator intent, identify approved automation, know jump-host/fleet membership or distinguish a typo from an attack with certainty.
- It does not provide calibrated probabilities, a statistically validated confidence score or proof of compromise.
- It does not automatically block an address because one of these six findings fired.
- It does not correlate SSH findings with PF packet metadata, BSM audit events, process activity or other services.
- It does not provide a complete cross-host distributed view; "distributed" means multiple source addresses visible in this host's observed SSH log.
- Thresholds are configurable operational values, not universal or statistically calibrated values. The authored synthetic evaluator and its candidate-benign ambiguities are documented in the historical audit record; they are not a representative production dataset.

### 2.4 Automatic SSH source blocking — IMPLEMENTED

This is a separate path from the six behaviour-correlation rules.

**What it does**
- Runs only when both `enable_pf=true` and `automatic_blocking=true` are explicitly set in the active configuration.
- Considers explicit failed authentication events for supported methods: password, none, publickey, keyboard-interactive, GSSAPI and hostbased.
- Requires a valid source IP in the event. Events without an attributable address are not blocked.
- Counts failures per source address inside `ssh_block_window_seconds`.
- Applies `ssh_block_threshold` to that per-source count.
- Uses the configured temporary-ban durations as escalation levels:
  - first threshold crossing: `ssh_block_temp_seconds`;
  - second level: `ssh_block_temp_level2_seconds`;
  - third and subsequent non-permanent levels: `ssh_block_temp_level3_seconds`.
- Retains escalation history for `ssh_block_promotion_window_seconds`.
- Promotes the source to the permanent list when its escalation level reaches `ssh_block_permanent_after`.
- Removes the temporary managed entry after permanent promotion; if cleanup fails, the permanent record is retained and takes precedence over the residual temporary copy.
- Refuses to create or renew a temporary entry for an address already in the permanent list. Existing overlaps survive restoration until the temporary copy is removed or expires; expiry never removes the permanent entry.
- STATUS reports the overlap count; LIST emits an overlapping address once as permanent and includes the residual temporary expiry for diagnosis.
- Persists escalation history so recurrence can continue across daemon restarts.
- Skips configured exact-address exemptions in `ssh_block_exempt_addresses` (maximum 16 IPv4/IPv6 addresses). An empty or omitted list exempts nobody.
- Skips an address already present in the permanent managed list.
- Logs temporary/permanent actions and persistence/enforcement failures.

**What it does not do**
- It does not block based on the six correlation findings, distributed findings, transport errors, invalid-user notices alone, or a successful login.
- It does not attribute a multi-source finding to one source and block all addresses involved.
- It does not support CIDR/network-range exemptions; exemptions are exact addresses.
- It does not have a separate configurable policy for each SSH authentication method or each detection rule.
- It does not guarantee that an address is safe to block. If the operator does not configure exemptions, even an administrator's source address can be blocked.
- It does not control PF rules globally, enable PF itself, or create a complete firewall policy. It operates only on the two configured AirBotz PF tables.
- It does not make the PF mutation and disk persistence one atomic transaction. The address manager attempts compensating rollback and reports rollback/durability uncertainty, but an external PF writer or process crash can still create drift.
- It does not automatically delete unknown entries from PF tables or prove exclusive ownership against other PF writers.

### 2.5 Ban lifecycle and recurrence promotion — IMPLEMENTED

**What it does**
- Stores permanent IPs, temporary IPs with absolute expiry timestamps, and SSH blocking escalation history separately.
- Reapplies persisted permanent and unexpired temporary entries to the configured PF tables during startup restoration.
- Removes expired temporary entries from the managed state and temporary PF table during the daemon's periodic loop.
- Restores the escalation history used for recurrence promotion, ignoring history older than the configured promotion window.
- Extends/replaces an existing temporary entry's expiry when a new temporary escalation is applied.
- Promotes repeat offenders to the permanent table according to the configured recurrence count/window.

**What it does not do**
- It does not expire permanent entries automatically.
- It does not promise that PF and disk can never diverge after power loss, an external PF change or an interrupted multi-step operation.
- It does not reconcile by deleting every PF entry absent from the database; unknown entries are deliberately not purged.
- It does not provide a scheduled review/appeal workflow or automatic permanent-ban expiry.
- It does not currently expose a separate command to inspect or reset an address's escalation counter.

### 2.6 PF integration — IMPLEMENTED, LIMITED TO AIRBOTZ TABLE OPERATIONS

**What it does**
- Uses FreeBSD `/sbin/pfctl` to inspect PF status, add/delete addresses and read configured tables.
- Uses separate configurable temporary and permanent tables (sample names: `airbotz_temp`, `airbotz_perm`).
- Validates IPv4/IPv6 addresses and table names before invoking pfctl.
- Executes pfctl with argument vectors rather than constructing a shell command.
- Reports command failures and bounds captured table output (256 KiB and 4096 entries).
- Parses FreeBSD's indented table output and reports actual table entry counts through STATUS.
- Leaves PF table contents in place when the daemon shuts down; shutdown does not flush the tables.

**What it does not do**
- It does not enable or disable PF.
- It does not create, rewrite or audit the host's overall PF ruleset.
- The PF integration itself does not inspect packet payloads, connection states or pflog traffic; the separate opt-in BPF capture path currently observes Ethernet packet headers only.
- It does not yet detect port scans or network sweeps.
- It does not automatically remove unrecognized PF table entries.
- It does not provide race-free reconciliation with independent PF writers.
- PF status being enabled does not by itself prove that the host's ruleset references the AirBotz tables or blocks traffic as intended; that depends on the operator's PF ruleset.

### 2.7 Persistent state and address manager — IMPLEMENTED

**What it does**
- Uses the configured private storage directory (default `/var/db/airbotz`).
- Persists permanent addresses, temporary addresses/expiry timestamps and SSH escalation history in separate files.
- Validates the storage directory and files, uses bounded parsing and atomic replacement (temporary file, flush/fsync and rename).
- Restores valid managed state on daemon startup and removes expired temporary state.
- Coordinates PF operations and storage writes with compensating rollback on pre-commit failures.
- Distinguishes ordinary failure, rollback failure and committed-but-durability-uncertain outcomes.
- Limits managed lists to 4096 entries.

**What it does not do**
- It is not a database server and has no multi-process or multi-thread locking protocol; the current daemon event loop serializes access.
- It does not replicate state to another host or provide remote backup.
- It does not protect against a fully compromised root account or a malicious administrator with control of the host.
- It does not promise atomicity across PF and the filesystem as a single transaction.
- It does not preserve a general security-event history; the persisted state is IP/blocking state, not a forensic event database.

### 2.8 Local control interface and CLI — IMPLEMENTED

**What it does**
- Provides a local Unix-domain control socket, default `/var/run/airbotz.sock`.
- Restricts socket access to root and checks peer credentials.
- Uses bounded request/response framing, input-size limits and operation deadlines.
- Exposes:
  - `STATUS`: daemon state, managed IP counts, PF state/table counts, SSH reader/detection counters, network capture health/packet counters, packet-based ARP conflict counters, and gateway monitor state/current IPv4/MAC/change count;
  - `LIST`: managed permanent addresses and temporary addresses with expiry;
  - `ADD_PERM <IP> permanent`;
  - `DEL_PERM <IP> permanent`;
  - `ADD_TEMP <IP> temporary <seconds>`;
  - `DEL_TEMP <IP> temporary`.
- Provides the local CLI forms:
  - `airbotz status`
  - `airbotz ip list`
  - `airbotz ip add <address> permanent`
  - `airbotz ip add <address> temporary <seconds>`
  - `airbotz ip remove <address> permanent|temporary`
- The local binary in client mode sends requests to the running daemon; it is not a second daemon.

**What it does not do**
- It does not expose a network listener or remote administration API.
- It does not provide user accounts, roles or fine-grained non-root permissions.
- It does not currently provide commands to change configuration, inspect individual SSH findings, query historical events or manage escalation history.
- IP mutation commands are rejected when PF integration is disabled.

### 2.9 Configuration — IMPLEMENTED

**What it does**
- Loads one explicit configuration file; duplicate keys, malformed values, invalid ranges, unknown keys and invalid booleans are rejected.
- Requires explicit `enable_pf=true|false` and `automatic_blocking=true|false`; these are not silently enabled by defaults.
- Validates the opened configuration file as a regular file owned by the daemon effective UID and rejects group/other write permissions.
- Reads paths, table names, polling interval, SSH block policy, exact-address exemptions, six SSH detection policies and opt-in BPF capture settings from configuration.
- Applies the parsed values to the runtime detector, blocker and capture subsystem during initialization.

**Configuration groups**
- Paths: `ssh_log`, `log_file`, `storage_dir`, `socket_path`.
- PF tables and activation: `pf_temp_table`, `pf_perm_table`, `enable_pf`, `automatic_blocking`.
- Polling: `poll_interval`.
- SSH blocking: `ssh_block_threshold`, `ssh_block_window_seconds`, `ssh_block_temp_seconds`, `ssh_block_temp_level2_seconds`, `ssh_block_temp_level3_seconds`, `ssh_block_promotion_window_seconds`, `ssh_block_permanent_after`, `ssh_block_exempt_addresses`.
- SSH detection: `ssh_detection_window_seconds`; per-rule windows and thresholds/caps for brute force, spraying, distributed brute force, distributed spraying, invalid-account enumeration and success-after-failures.
- Network capture: `network_capture_enabled`, `network_interfaces`, `network_capture_buffer_bytes`.
- ARP gateway monitoring: `arp_gateway_monitor_enabled` (explicit true/false; shipped sample enables it, existing active configs must add it to enable monitoring).

**What it does not do**
- It does not reload configuration dynamically; a daemon restart is required for changes to take effect.
- It does not offer a configuration editor or IPC command.
- It does not support CIDR exemptions or arbitrary policy scripting.
- A syntactically valid setting does not imply its threshold is calibrated for every environment.

### 2.10 Logging, daemon lifecycle and FreeBSD service integration — IMPLEMENTED, OPERATIONAL REVIEW STILL OPEN

**What it does**
- Writes operational messages to the configured log file (default `/var/log/airbotz.log`).
- Handles SIGINT/SIGTERM through an orderly stop flag and cleanup path.
- Prevents duplicate initialization in one process and uses the existing single-instance/control-socket protections.
- Provides a FreeBSD rc.d service script and Makefile install/uninstall targets.
- Installs the binary, sample configuration and rc.d script under the configured installation paths; installation does not overwrite the live configuration.
- Uses `service airbotz` for service management on the installed host.

**What it does not do**
- It does not install itself automatically, enable itself in `rc.conf` or silently activate the service.
- It does not restart itself after a crash or implement a supervisor beyond FreeBSD's normal service/daemon mechanisms.
- It does not rotate its own log file.
- It does not dynamically reload configuration.
- A successful build or staged install does not by itself prove every deployment path and host-specific rc.conf override is correct.

### 2.11 Passive network capture and reconnaissance indicators — PARTIAL

**What it does**
- Uses the native FreeBSD BPF cloning device (/dev/bpf) without adding a libpcap dependency.
- Independently, when `arp_gateway_monitor_enabled=true`, queries the FreeBSD default IPv4 route and system ARP neighbour cache every five seconds; this gateway monitor does not depend on BPF capture.
- Opens only explicitly configured interfaces and does not request promiscuous mode. Capture remains disabled unless `network_capture_enabled=true`.
- Supports Ethernet DLT with VLAN-tag traversal. The packet parser validates IPv4 headers and extracts bounded TCP/UDP ports, TCP flags/sequence metadata, ICMP type/code and selected quoted tuples from ICMP destination-unreachable messages.
- Parses IPv6 TCP/UDP, bounded extension-header chains, ICMPv6 error quotations and Neighbor Discovery/SEND messages. IPv6 fragment reassembly is bounded to eight contexts with a 30-second inactivity expiry; overlapping or malformed fragments are rejected.
- Keeps packet processing metadata-only for general traffic; it does not archive arbitrary packet payloads. SEND certificate/options are parsed into bounded structures for protocol validation.
- When `network_scan_detection_enabled=true`, performs bounded, in-memory observation of supported reconnaissance geometry: IPv4 TCP/UDP vertical scans, TCP horizontal/distributed geometry, slow and fragmented vertical patterns, IPv4 ICMP-echo/TCP-SYN/UDP host discovery, IPv6 TCP scan/geometry indicators and IPv6 UDP vertical scans. UDP host geometry is deliberately not treated as horizontal/distributed scanning.
- STATUS reports dedicated IPv6 UDP vertical-scan observation, campaign start/expiry, capacity eviction, source-MAC reset, threshold-alert and active-campaign counters. Active campaign reporting expires idle state against the configured monotonic-time window; counters reset on daemon restart.
- Maintains bounded ARP observations, detects conflicting IPv4-to-MAC claims and gratuitous-ARP conflicts, and emits alert-only findings. ARP sweep tracking is also present.
- Persists the first resolved default gateway/interface/IPv4/MAC tuple atomically under the existing private storage directory, explicitly marked `learned_unconfirmed`.
- Emits alert-only `ARP_GATEWAY_CHANGE` records when the default route interface, gateway IP or observed gateway MAC differs from the persisted baseline; it never silently replaces that baseline.
- Reports gateway monitor state, current gateway IP/MAC and change count in STATUS, separately from BPF capture counters.
- Reports capture state, configured/active interfaces, packet/protocol counts, BPF receive/drop counters, malformed/truncated records, ARP observations, neighbour count, conflicts and evictions through STATUS.
- Retires a BPF descriptor after a read failure without stopping SSH, PF or IPC processing.

**What it does not do**
- It does not yet establish a confirmed/trusted default-gateway MAC baseline. The initial persisted baseline is explicitly unconfirmed.
- It does not persist general neighbour baselines; first-seen mappings are lost on daemon restart.
- It does not yet separate neighbour observations by VLAN ID when multiple VLANs share one interface.
- It does not provide complete Nmap-compatible scan classification, IPv6 UDP horizontal/distributed geometry, application-protocol inspection or vulnerability assessment.
- It does not read PF pflog. It does not correlate packet observations with PF rule decisions or prove that a packet was blocked.
- It supports Ethernet DLT only. A WLAN interface is usable only if its BPF link type is Ethernet; the actual FreeBSD 15.1 wlan0 driver/link type still requires operator validation.
- It cannot guarantee visibility into unicast traffic between other Wi-Fi clients, isolated stations or other VLANs; no promiscuous mode is requested.
- Capture and scan detection are separately opt-in. The shipped sample keeps both disabled; enabling scan detection without enabling capture does not create packet visibility.
- The learned first-seen mapping is not proof that the original MAC was legitimate. Findings are indicators, not proof of poisoning or malicious scanning.
- Network findings are alert-only; they do not change PF, routes, neighbour caches or interface state.

### 2.12 Read-only FreeBSD service capability inventory — PARTIAL

**What it does**
- Adds `SYS-SERVICES-001` to `airbotz audit`.
- Counts executable regular rc scripts in `/etc/rc.d` and `/usr/local/etc/rc.d` without following symlinks.
- Counts boot-enabled rc scripts using the system `service -e` view.
- Counts current IPv4/IPv6 listening socket rows using `sockstat -46l`.
- Uses fixed command paths, no shell, a minimal environment, bounded output and 3-second command deadlines.
- Reports aggregate counts only; it does not disclose service names, process command lines, addresses or ports.
- Does not start, stop, enable, disable, signal or reconfigure services.

**What it does not do**
- It does not infer that a service is stopped because it has no listening socket.
- It does not yet map arbitrary running processes to rc services; invoking third-party rc status methods as root is deliberately avoided.
- Listener PIDs are now cross-referenced with `procstat -b -a` to classify executable path origin in aggregate. This is not package ownership or rc.d service attribution.
- Optional-package coverage is limited to package-provided rc scripts, not all installed packages or capabilities.
- It is an on-demand audit snapshot, not continuous monitoring and not part of STATUS.
- It does not perform service-specific protocol checks or vulnerability assessment.

See [docs/SERVICE_DISCOVERY.md](docs/SERVICE_DISCOVERY.md) for collection semantics and limitations. See [docs/NETWORK_CAPTURE.md](docs/NETWORK_CAPTURE.md) for the packet parser, alert-only reconnaissance scope, opt-in controls and focused regression.

## 3. Current runtime configuration and effective behaviour

The active operator configuration reported for the current FreeBSD 15.1 host has:

- `enable_pf=true`
- `automatic_blocking=true`
- SSH blocking threshold: 8 explicit failed authentications per source in 300 seconds.
- Temporary ban levels: 600 seconds, 3600 seconds, then 86400 seconds.
- Recurrence promotion window: 604800 seconds.
- Permanent promotion after 4 escalation crossings within that window.
- No configured exemption list; therefore no source address is exempt from automatic blocking.
- Six SSH detection rules enabled with their own configured windows/thresholds.

The values above describe the operator's reported active configuration at this consolidation point. They are not hard-coded product-wide defaults and must not be copied over a future operator configuration without review.

**Observed operator behaviour:** the operator reported a real SSH attempt producing authentication-failure and brute-force detection telemetry, and verified the source address in the AirBotz temporary PF table. A subsequent service restart/status showed PF enabled, automatic blocking enabled and one temporary PF entry. This is evidence for that exercised path on the operator's FreeBSD 15.1 host, not a guarantee for every ruleset or deployment.

## 4. Features not implemented in this branch

These are future components, not existing AirBotz capabilities. Do not describe them as implemented until code, runtime integration and appropriate operator validation exist.

### 4.1 Network reconnaissance and packet telemetry — PARTIAL
- Opt-in native BPF capture, Ethernet/VLAN parsing, IPv4 and IPv6 transport metadata, bounded IPv6 fragment reassembly, ARP/ND/SEND parsing and initial scan/host-discovery indicators are implemented as described in section 2.11.
- IPv4 TCP/UDP vertical scan geometry, TCP horizontal/distributed geometry, slow/fragmented patterns, selected ICMP/UDP response correlation, IPv4 host discovery, ARP sweeps, IPv6 TCP scan geometry and IPv6 UDP vertical scans exist as bounded alert-only logic.
- No PF pflog reader or correlation with firewall rule decisions.
- No complete SYN/FIN/NULL/Xmas/ACK/connect, UDP or SCTP technique taxonomy; no complete IPv6 UDP horizontal/distributed scan geometry.
- No complete connection fan-out or packet-rate model and no Nmap-compatible technique classification.
- No network detection-driven blocking policy.

### 4.2 Service discovery and host inventory — PARTIAL
- Read-only aggregate inventory of base/optional rc scripts, boot-enabled rc scripts and IPv4/IPv6 listening socket rows is available through `SYS-SERVICES-001` in `airbotz audit`.
- No general running-process-to-service mapping; non-listening services are not classified as stopped.
- Listener-to-process executable-path attribution is available in aggregate through `procstat -b -a`; no PID, process name or executable path is exposed. This does not yet attribute a process to an rc.d service.
- No automated protocol-level discovery of Samba, CUPS, DNS, HTTP, mail, NFS, FTP, databases or SNMP services.
- No capability matrix exposed through STATUS.
- Optional-package coverage is limited to package-provided rc scripts. See [docs/SERVICE_DISCOVERY.md](docs/SERVICE_DISCOVERY.md).

### 4.3 BSM audit / auditpipe — PARTIAL
- `SYS-AUDIT-001` inventories boot configuration, kernel audit condition and conventional configuration metadata.
- `SYS-AUDIT-002` checks the `auditd` executable process and aggregate metadata of the configured conventional `/var/audit` trail directory, without opening trail contents.
- No BSM auditpipe collector or normalized login, privilege escalation, process execution, file access or policy-change event stream.
- No validation that event-selection expressions cover all events required by the host role, and no correlation between BSM events and SSH/PF activity.

### 4.4 Other service adapters — NOT IMPLEMENTED
No production collectors/parsers/detectors for:
- Samba/SMB;
- CUPS/IPP/printer administration;
- NFS/RPC;
- DNS/BIND;
- HTTP/HTTPS web servers;
- SMTP/mail;
- FTP/inetd;
- DHCP;
- SNMP;
- database services.

### 4.5 Host security auditing and integrity — PARTIAL
- Account/group/UID 0/authorized_keys, kernel/module, startup metadata, storage, filesystem permissions, package checksum and local SHA-256 integrity controls exist.
- `SYS-SERVICES-001` and `SYS-AUDIT-001/002` provide bounded service and BSM inventories.
- Remaining gaps include deeper cron/periodic persistence analysis, general process anomaly detection, service-specific hardening and `pkg audit` vulnerability reporting.

### 4.6 Active scanning and vulnerability assessment — NOT IMPLEMENTED
- No Nmap adapter.
- No authorized-target scope configuration or scan profiles.
- No package vulnerability correlation or remediation workflow.
- No automatic patching, service disabling, file quarantine or host remediation.

### 4.7 Cross-source risk and forensic platform — NOT IMPLEMENTED
- No normalized cross-source event bus/schema shared by SSH, PF, BSM and service adapters.
- No cross-source attack graph or host/user/session risk score.
- No durable event archive, forensic timeline or evidence-retention policy.
- No remote collector/central management server or multi-host dashboard.
- No alert delivery integrations (email, webhook, SIEM, etc.).

## 5. Known limitations and engineering risks in existing functionality

These are real boundaries of the current implementation, not reasons to recreate completed modules.

1. **PF and persistence are coordinated, not one atomic transaction.** Compensating rollback exists, but an interrupted operation or external PF writer can leave drift.
2. **PF ownership/reconciliation is conservative.** Startup restores AirBotz-persisted entries; the daemon does not purge unknown table entries. Safe concurrent reconciliation against independent writers is not proven.
3. **PF ruleset integration is operator-owned.** AirBotz manages table contents but does not ensure the active ruleset references those tables.
4. **Automatic blocking can lock out a legitimate source.** Exact-address exemptions are optional and empty by default; configure management/trusted addresses before enabling blocking on a remote host.
5. **Detection findings are heuristics.** Six rules identify attack-shaped authentication patterns, not intent or confirmed compromise.
6. **Bounded detector memory can evict observations.** The visibility field reports detector-ring capacity degradation only; it is not a complete measure of log-pipeline loss.
7. **Parser coverage is version-dependent.** Unknown SSHD message families remain unknown until their semantics are reviewed and explicitly added.
8. **No dynamic configuration reload.** Configuration changes require controlled service restart.
9. **No general network telemetry.** SSH authentication logs are the only production security-event source currently collected.
10. **No automatic expiry for permanent bans.** Permanent entries require explicit operator removal.

## 6. Current development TODO — work that is genuinely still open

The following work extends or hardens the existing implementation. It must not recreate the completed SSH reader, parser, six detection rules, address manager, storage, IPC or ban lifecycle.

### P0 — Make the existing SSH/PF response operationally safe and observable
- [x] Define and document the operator's PF ruleset contract in `docs/PF_OPERATOR_CONTRACT.md`: exact table references, dual-stack examples, rule ordering/`quick` semantics, read-only table membership checks, rule-counter verification and recovery boundaries. This documents operator-owned PF configuration; it does not change the live ruleset or prove the host's current rules reference the tables.
- [x] Emit a startup `WARN` when both PF and automatic SSH blocking are enabled but `ssh_block_exempt_addresses` is empty. The warning states that legitimate management addresses may be blocked; no address is inferred or exempted automatically.
- [x] Define permanent precedence for overlapping temporary/permanent state. Existing overlaps are retained as recoverable evidence after interrupted promotion; permanent membership is effective, temporary expiry only removes the temporary copy, and new temporary adds are ignored for permanent addresses. STATUS reports overlap=N; LIST emits one permanent row with overlap=temporary and its residual expiry. Policy documented in docs/PF_OPERATOR_CONTRACT.md.
- [x] Add read-only PF drift reporting to STATUS. It compares persisted managed addresses against each configured PF table and reports managed-but-missing and PF-but-unmanaged counts independently for temporary and permanent tables. Snapshot failure is reported as unavailable, not zero. No PF or storage entries are changed. Policy documented in docs/PF_OPERATOR_CONTRACT.md.
- [x] Document conservative recovery for PF/storage divergence and uncertain durability/rollback errors in docs/PF_OPERATOR_CONTRACT.md: capture STATUS/table state, stop the single service before backing up storage, distinguish committed-but-uncertain (-3) from failed compensation (-2), treat unavailable snapshots as unknown, and reconcile without flushing or deleting unmanaged PF entries.
- [x] Document system-clock step effects in docs/PF_OPERATOR_CONTRACT.md: forward steps may expire temporary bans and prune recurrence history early; backward steps may extend bans and retain future-dated recurrence state. Recommend time synchronization, gradual corrections, and explicit review after unavoidable jumps; no automatic clock correction is claimed.

### P1 — Complete SSH detection semantics without inventing intent
- [x] Publish the explicit parser message/event catalogue in docs/SSH_MESSAGE_CATALOGUE.md, classifying recognized families as authentication, session, transport, rate-limit or diagnostic and leaving unrecognized valid sshd records UNKNOWN. Version-specific live fixture coverage remains a separate release parser gate in docs/SSH_PRODUCTION_READINESS.md.
- [x] Keep detection input behind an explicit event-type allowlist: only FAILED_PASSWORD, FAILED_NONE, FAILED_PUBLICKEY, FAILED_KEYBOARD_INTERACTIVE, FAILED_GSSAPI and FAILED_HOSTBASED with auth_result=FAILED are counted. PAM diagnostics/summaries, transport, rate-limit, session and generic error messages are excluded by type, not phrase matching. Catalogue: docs/SSH_MESSAGE_CATALOGUE.md; implementation: src/ssh/ssh_detection.c:is_failed_authentication().
- [ ] Obtain operator context for the four explicitly UNLABELLED cases in tests/eval_ssh_detection.c (stale automation credentials, shared jump-host account rotation, fleet automation and administrator typos followed by success). Do not assign benign/attack labels or include them in confusion metrics until reviewed. The other synthetic attack/control cases are scored separately and are not production ground truth.
- [x] Define trusted automation/jump-host/fleet context as a future explicit operator-managed inventory/configuration layer; until designed, no trust is inferred from IP ranges, DNS, private-address space or behavioural patterns. Current exemptions remain exact-address safeguards only. Policy documented in docs/SSH_PRODUCTION_READINESS.md.
- [x] Document timestamp, repetition-count and per-rule correlation-key semantics in docs/SSH_PRODUCTION_READINESS.md: detections use daemon processing time on CLOCK_MONOTONIC, syslog repeat N counts N additional copies, and each rule's identity/counting key is explicit.

### P2 — Operational completeness of current daemon
- [x] Complete process/resource-limit review: child handling, descriptor/data-segment ceilings, failed-initialization cleanup and rc.d PID recovery on the supported host. FreeBSD 15.1 operator validation confirms RLIMIT_NOFILE 128/128 and RLIMIT_DATA 512 MiB/512 MiB on the running daemon, a normal `service airbotz restart`, isolated PF child/snapshot timeout tests (`make tests/test_pf && ./tests/test_pf`), rc.d stale-PID recovery plus isolated start/status/stop/path validation (`make test-rcd`), and `core_init` failure restoring prior SIGINT/SIGTERM handlers (`make tests/test_core_lifecycle && ./tests/test_core_lifecycle`). RLIMIT_DATA is not a total RSS/virtual-memory cap; no stress test or live PF failure injection is claimed. Evidence and limits are in docs/DAEMON_RESOURCE_REVIEW.md.
- [x] Complete path-security review for every runtime path and its parent directories (SSH source, log, storage, socket and service/PID paths). Source review and hardening are documented in docs/PATH_SECURITY_REVIEW.md. FreeBSD 15.1 operator validation: `make clean && make` completed without warnings/errors; `make test-rcd` passed, including stale-PID recovery, isolated start/status/stop, and rejection of a symlinked executable parent and a group/other-writable executable. The operator also confirmed the installed daemon remained running and `airbotz audit` reported all checks OK. No live service restart or active configuration change was needed for this validation.
- [x] Decide and implement log rotation handling for AirBotz's own log file. Implemented in `src/logger.c` and documented in `docs/LOG_ROTATION.md`: detects rename/create by inode, reopens replacements through the path-security layer, handles copy-truncate by resynchronizing to EOF, and retains the old descriptor while the configured path is absent or unsafe. FreeBSD 15.1 operator validation: `make tests/test_logger && ./tests/test_logger` passed, covering append, rename/create rotation, copy-truncate resynchronization, symlink rejection and non-regular-file rejection.
- [x] Define a controlled configuration-upgrade and rollback procedure that preserves the live config and persistent IP state. Procedure documented in `docs/CONFIG_UPGRADE_ROLLBACK.md`: back up the installed binary, sample, rc.d script, active configuration and the complete configured storage directory while the single daemon is stopped; update only package-managed files; merge sample changes manually; restore the full snapshot on rollback. FreeBSD 15.1 operator validation: `make test-install` passed; staged install/uninstall preserved both the live configuration and persistent IP state.
- [x] Publish a concise operator manual for status interpretation, manual IP operations, exemptions, ban durations, restart behaviour and emergency recovery. Published in `docs/OPERATOR_MANUAL.md` and linked from the README; covers STATUS/AUDIT fields and drift semantics, explicit IP CLI operations, exact-address SSH exemptions and escalation durations, restart/persistence behaviour, and console-based emergency recovery without PF table flushes.

### P3 — New product components, in dependency order
- [x] Define the shared normalized event/evidence contract in [docs/NORMALIZED_EVENT_CONTRACT.md](docs/NORMALIZED_EVENT_CONTRACT.md). Version 1 specifies event/finding separation, source and observation time, provenance, bounded typed evidence, source-health/loss semantics, compatibility and implementation gates. No runtime event bus or cross-source correlator is claimed.
- [x] Add the first read-only service inventory snapshot (`SYS-SERVICES-001`): rc scripts, boot-enabled rc scripts and listening-socket counts. Scope and limitations: [docs/SERVICE_DISCOVERY.md](docs/SERVICE_DISCOVERY.md).
- [ ] Extend service discovery with verified process-to-rc-service attribution, broader optional-package capability reporting and service-specific adapters; do not infer stopped state from absent listeners. Current bounded steps count distinct listener PIDs, report rows without a PID, and cross-reference listener PIDs with procstat executable paths using aggregate base/optional/other classifications. This still does not establish package ownership or PID-to-rc-service mapping.
- [x] Implement the initial opt-in native BPF packet-metadata path and bounded IPv4/IPv6/ARP/ND parsing plus initial reconnaissance indicators. The remaining gaps are PF/pflog correlation, broader scan taxonomy and dedicated packet-parser regression coverage; see section 2.11.
- [ ] Complete network reconnaissance taxonomy: IPv6 UDP horizontal/distributed sweeps, broader TCP scan signatures and connection fan-out. IPv6 UDP vertical scan is now bounded and alert-only; see docs/NETWORK_CAPTURE.md.
- [x] Add the read-only BSM configuration and kernel-condition inventory (`SYS-AUDIT-001`): boot enablement, `auditon(A_GETCOND)` runtime condition, bounded `audit_control` field inventory, conventional audit configuration metadata and `/var/audit` directory metadata.
- [x] Add `SYS-AUDIT-002`: verify the exact `/usr/sbin/auditd` executable through bounded `procstat -b -a` output and inventory aggregate metadata for regular trails under `/var/audit` only when that conventional directory is configured. It does not read trail contents, inspect custom paths or consume `/dev/auditpipe`.
- [ ] Add service-specific adapters only when the corresponding service is installed/configured and representative fixtures are available.
- [ ] Implement the read-only host-integrity/security audit engine with a trusted-baseline lifecycle.
- [ ] Add optional scoped Nmap integration only after authorization, rate-limit, timeout and audit-trail controls are designed.
- [ ] Add cross-source correlation and explainable risk/evidence reporting after at least two independent telemetry sources exist.
- [ ] Add durable event history and alert integrations only after event schema, privacy and retention policies are defined.

## 7. Explicit non-goals for current work

- Do not rebuild the SSH log reader or parser from scratch.
- Do not create a second SSH detector or duplicate the six existing detection rules.
- Do not recreate temporary/permanent ban lifecycle, recurrence promotion, storage or address management.
- Do not create a second daemon, second installation tree or alternate runtime copy.
- Do not change the active configuration or restart the operator's service unless the task specifically requires it and the operator agrees.
- Do not claim network scanning, packet inspection, BSM auditing, service discovery or host integrity checks exist until implemented.
- Do not add tests as a substitute for implementing the requested functionality. Use focused validation to support a concrete change, not as an endless development objective.

## 8. Completion and status rules

A component may be marked **IMPLEMENTED** only when:
1. The production code exists in the current branch.
2. The daemon/runtime path actually invokes it.
3. Its configuration and operational effect are documented.
4. Its limitations and non-capabilities are explicit.
5. Any claimed operator validation identifies the tested platform/path and does not overstate what it proves.

A component remains **PARTIAL** if code exists but it is not wired into the daemon, lacks required configuration, has no operational effect, or has a known blocker that prevents the advertised behaviour.

A roadmap item remains **NOT IMPLEMENTED** until it has production code and runtime integration. Headers, stubs, plans, test-only fixtures and historical commits are not enough.

When this file changes, update the inventory and the relevant TODO together. Remove completed tasks from the active TODO rather than carrying stale historical checklists forward. Keep detailed chronological evidence in `docs/AUDIT_HISTORY.md`.

---

## 9. Current command reference

Run commands against the single installed service and its installed CLI:

```sh
sudo service airbotz status
sudo service airbotz restart
sudo service airbotz stop
sudo service airbotz start

sudo /usr/local/sbin/airbotz status
sudo /usr/local/sbin/airbotz ip list
sudo /usr/local/sbin/airbotz ip add 192.0.2.10 permanent
sudo /usr/local/sbin/airbotz ip add 192.0.2.11 temporary 600
sudo /usr/local/sbin/airbotz ip remove 192.0.2.10 permanent
sudo /usr/local/sbin/airbotz ip remove 192.0.2.11 temporary
```

The example addresses above are documentation-only TEST-NET addresses. Use real addresses only when deliberately managing the live host.

The repository-local `./airbotz` is a client when invoked with `status` or `ip ...`; it is not the installed daemon. Build changes with `make`, then update the one installed binary with `sudo make install` before restarting the single service.

 
### PF verbose-rule analysis — PARTIAL, standalone parser

- A bounded read-only parser for expanded pfctl -vvsr output is implemented in src/pf/pf_rules.c with deterministic tests. The exact FreeBSD `No ALTQ support in kernel` preamble is accepted and counted separately; arbitrary unknown preamble text remains rejected.
- It extracts pass/block rules, direction, family qualifier, quick/state flags, wildcard endpoints, port/table indicators and available counters; non-filter records are counted separately.
- Initial heuristics identify broad outbound pass rules, inbound services accepting any source (including a literal port-2222 counter), IPv4/IPv6 inbound table-block patterns, empty table references, family qualifiers and table references.
- A separate bounded table-list parser correlates rule table references with names from `pfctl -s Tables`, distinguishing missing references from declared-but-unreferenced tables. A `:0` suffix in verbose rule output is retained as a separate zero-count reference indicator; it is not treated as proof that the table is absent.
- El parser rechaza contadores duplicados (`Evaluations`, `Packets`, `Bytes`, `States` y `State Creations`) dentro de una regla, incluso si se repiten en una misma línea; también comprueba el desbordamiento de los totales agregados.
- El parser conserva `Last Active Time` por regla con validación de fecha/hora local; no presupone zona horaria ni convierte el valor a UTC.
- Las líneas de metadatos `[...]` deben estar completas: el parser rechaza corchetes anidados/repetidos, cierres ausentes y texto residual.
- La suma agregada de paquetes pass/block comprueba desbordamiento y rechaza el informe si excede `uint64_t`.
- It does not invoke pfctl, alter rules or feed STATUS yet. Compiled output cannot reliably recover original macros, source-file provenance, anchors or pre-optimization rule ordering.
- Risk classifications remain structural review indicators: explicit positive/negative source and destination table selectors are retained, and `! any` is not treated as a wildcard. Full PF precedence, arbitrary negation expressions, macros, anchors, NAT and routing are not modelled. They are not attack verdicts and do not trigger changes.
- Next: broaden fixtures from representative FreeBSD ruleset output, then design bounded collection and aggregate STATUS reporting without exposing addresses or rule text.


## 3. PF ruleset audit integration — IMPLEMENTED, LIMITED CLASSIFICATION

- `NET-PF-001` is registered in the production audit catalog.
- Uses fixed `/sbin/pfctl` argument vectors and read-only queries: `-vvsr`, `-s Tables`, and `-s info`.
- Reuses bounded command capture (3-second deadline, fixed environment, bounded output) and the bounded PF parser.
- Reports runtime PF enabled/disabled state, filter-rule counts, aggregate pass/block packet counters, table references, missing/unreferenced tables, empty table references, broad outbound passes, inbound any-source service rules, inbound any-source SSH pass rules and quick-rule counts.
- Emits a low-severity WARN for disabled PF, missing rule tables, broad outbound pass patterns or inbound any-source SSH rules. These are review indicators, not proof of an exploitable policy.
- Read-only: does not enable PF, load/reload rules, alter tables or change enforcement.
- Explicit limitations: does not parse the complete PF grammar, model first-match/quick rule-order semantics, expand macros, resolve anchors comprehensively, or prove that a rule actually blocked/allowed observed traffic. Packet effectiveness is not inferred from rule counters.
- FreeBSD validation and runtime output review are still required before treating the new check as production-validated.


## 4. BSM audit configuration inventory — IMPLEMENTED, METADATA ONLY

- `SYS-AUDIT-001` inventories the `auditd_enable` boot setting through fixed `sysrc` arguments.
- Opens conventional `/etc/security/audit_control` and optional `/etc/security/audit_user` through the path-security layer; checks regular-file type, root ownership and group/other write exposure.
- Reads at most 16 KiB of `audit_control`, rejects embedded NUL, counts conventional fields, duplicate recognized fields, malformed lines and unknown fields. It does not disclose event-selection strings or custom directory paths.
- Inspects `/var/audit` metadata only when that exact conventional directory is configured. Custom paths are not traversed.
- Read-only: does not enable/start/reload `auditd`, create directories, read audit trail contents or consume `/dev/auditpipe`.
- Explicit limitations: it does not verify the live daemon state, kernel audit condition, trail freshness/rotation, disk capacity, audit group membership, per-user policy semantics or event completeness. A configured audit policy is not proof that every security event is audited.
- FreeBSD operator build/test validation remains pending.
