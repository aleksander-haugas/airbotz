# AirBotz — Current project status and progress

**Status date:** 2026-12-19  
**Repository:** `aleksander-haugas/airbotz`  
**Active development branch:** `rebuild/minimal-pf-ssh`  
**Operator-validation platform:** FreeBSD 15.1-RELEASE-p8 amd64  
**Overall status:** active development; not declared production-ready.

This document is the current progress snapshot. It separates implemented and operator-tested capabilities from work that remains incomplete. The strategic architecture and longer-term roadmap remain in [AIRBOTZ_PROJECT_PLAN.md](AIRBOTZ_PROJECT_PLAN.md). A feature being visible in the GUI or documented does not mean its underlying engine is complete.

## 1. Executive summary

AirBotz has grown beyond an SSH-only monitor. The repository currently contains a FreeBSD-native C daemon and CLI, a structured host-audit engine, SSH log monitoring and behavioural detection, optional passive network observation, LAN/ARP and IPv6 trust observations, PF integration, package vulnerability correlation, filesystem integrity verification, service inventory/activity snapshots, a read-only Qt 6 dashboard and a separate desktop notification agent.

The current development focus is reliability, service inventory and safe service-security assessment. The immediate operational rule is **observe and assess before enabling**: discovering an installed or disabled service must never be treated as a recommendation to enable it. Service-specific security assessment and hardening must come before any operator decision to enable a service.

The GUI and its documentation are not a substitute for the engines underneath them. Antivirus is currently a demonstration page, and the Dependencies view is a placeholder.

## 2. Current implementation status

| Area | Current status | Boundaries / remaining work |
|---|---|---|
| Core daemon and CLI | Implemented; actively maintained | Continue lifecycle, configuration, privilege, path and regression reviews |
| IPC | Root-only administrative IPC and separate UID-restricted read-only GUI IPC implemented | Continue adversarial and privileged integration validation |
| Host audit engine | Structured engine with 60 registered controls | Expand coverage and validate control semantics on supported FreeBSD releases |
| SSH monitoring | Parser/reader and six behavioural detection rules implemented; observe-only monitoring supported | Detection-quality evaluation, end-to-end pilot, resource/loss measurements and explicit release approval remain |
| SSH configuration audit | AUTH-SSH-001..006 plus SSH host-key metadata check documented and implemented | Assessment/recommendations are not automatic configuration remediation |
| Passive network capture | Optional BPF capture and bounded packet parsing implemented | Coverage depends on interfaces, BPF, topology and capture health; broader real-world PCAP validation remains |
| Network scan observations | Alert-only IPv4/IPv6 scan and discovery pattern observations implemented | Not a complete IDS or reliable identification of a particular scanner; broader labelled evaluation remains |
| LAN / ARP / IPv6 | Inventory/history, gateway and trust observations implemented in stages | Visibility and trust depend on topology, interface coverage and operator-configured trust anchors |
| IP reputation and threat feeds | Multi-source aggregation is integrated into the daemon, read-only `IP_REPUTATION_SUMMARY` IPC and Qt 6 reputation view; local feed snapshots, approval/review workflow, durable recovery/refresh and advanced GUI administration are integrated | Catalogue remains inactive by default; each feed requires explicit download and reputation approval; UCEPROTECT L2/L3 are scope evidence, not extra direct-IP votes; Spamhaus lookup is paused without ZEN/DQS credentials; no automatic PF blocking |
| PF integration | Read-only state/rule inspection and managed temporary/permanent address operations implemented | Safe reconciliation against independent PF writers remains an explicit design constraint |
| Vulnerability intelligence | Local package inventory, VuXML/CVE correlation and KEV/EPSS context implemented | Feed refresh and package inventory are explicit operations; no automatic package upgrades |
| Filesystem integrity | SHA-256 baseline, verification, drift reporting and optional detached Ed25519 signatures implemented | Offline/remote trust, escrow and anti-rollback generation tracking remain |
| Service inventory | Read-only rc.d discovery, enabled/startup state, status snapshots and resource observations implemented | Safe status probing and process-to-service attribution are incomplete for some custom rc.d scripts |
| Service activity | GUI-side service/jail transition tracking implemented and covered by dedicated tests | History begins with observation; it is not a complete historical event source |
| Qt 6 dashboard | Eight navigation sections documented; read-only data views implemented | Antivirus is demo-only; Dependencies is a placeholder; GUI cannot administer host state |
| Desktop notifications | Separate unprivileged KDE notification agent and validated one-way FIFO path implemented | Best-effort delivery; not a response or enforcement channel |
| Samba/service hardening | Not yet a completed workflow | Must assess installed service, configuration, permissions, exposure and privilege model before any enablement recommendation |
| Other service-specific hardening | Incomplete / roadmap | Prioritize detected services based on actual host inventory; do not assume packages are installed |
| Antivirus / antimalware engine | Not implemented | GUI demonstration is fictional; no scanning, quarantine or real-time protection |
| MCP and OMEN | Outside the current development scope | Excluded from the present workstream; do not treat as dependencies or blockers |

## 3. Host audit and SSH progress

### Host audit engine

The audit engine exposes structured results with stable check IDs, status, severity, evidence, expected state and recommendations. Current statuses are PASS, WARN, FAIL, INFO, SKIP and ERROR. Severity is separate from status; WARN is not automatically proof of compromise or exploitability.

The current catalog contains 60 registered controls in `src/audit_engine.c`. Coverage includes FreeBSD platform/kernel metadata, account/group policy, OpenSSH effective policy and file/key metadata, startup/persistence, storage/filesystem permissions and metadata, service/capability inventory, BSM audit configuration, PF state/rules, filesystem integrity and package/vulnerability integration.

### SSH

The SSH workstream now covers more than the original six behavioural detections:

- Effective sshd policy is read through `sshd -T`; the audit does not edit `sshd_config`.
- AUTH-SSH-001 evaluates authentication policy, including the expanded set of authentication and forwarding-related directives.
- AUTH-SSH-002 checks SSH configuration permissions.
- AUTH-SSH-003 checks authorized_keys permissions and risky options.
- AUTH-SSH-004 evaluates cryptographic algorithm policy.
- AUTH-SSH-005 evaluates user/group access restrictions.
- AUTH-SSH-006 evaluates PAM integration and service-file presence.
- SYS-FILES-009 records SSH host-key metadata.
- The daemon's SSH log reader and behavioural rules provide observe-only authentication-abuse findings.

The six behavioural patterns include brute-force-like failures, password spraying, invalid-user enumeration and success-after-failure/session-related correlation. Detection semantics are documented in [SSH_SECURITY_GUIDE.md](SSH_SECURITY_GUIDE.md).

**Not implemented:** automatic sshd configuration remediation. No SSH hardening change, password-authentication change, PF blocking policy change or sshd restart is authorized by an audit result. Confirm an alternative access path before considering any authentication-policy change.

The consolidated [SSH_SECURITY_GUIDE.md](SSH_SECURITY_GUIDE.md) is the canonical SSH operator document. The former fragmented SSH documents were removed after consolidation.

## 4. Service inventory and the required hardening workflow

The current service page and read-only inventory distinguish discovered rc.d scripts, startup configuration and observed runtime state. Running, stopped and unknown must remain separate. A custom status hook is not blindly executed if it may perform non-status actions. An unknown result is not proof that a service is stopped.

The inventory must not become an enablement engine. The required lifecycle for every service is:

1. **Discover:** identify the rc.d script, package/origin, configured startup state, runtime state, listening sockets and associated processes where safely attributable.
2. **Assess:** inspect service version, known vulnerabilities, configuration, file/directory permissions, accounts/groups, privileges, network exposure, PF policy and relevant logs.
3. **Plan hardening:** produce service-specific recommendations and identify operational/access risks. Do not silently edit configuration.
4. **Apply only with approval:** changes require explicit operator authorization and a recoverable plan.
5. **Validate:** re-read effective configuration, permissions, listeners and service state; report each check and any unavailable evidence.
6. **Enable only by separate approval:** passing hardening checks does not automatically enable or start the service.

### Priority sequence

- Finish the general service inventory and safe status/process attribution.
- Complete SSH security assessment and operator-guided hardening workflow.
- Implement Samba assessment and hardening guidance before any Samba enablement recommendation.
- Add other service adapters based on services actually found on the host (for example CUPS, Avahi, PostgreSQL, OpenVPN or other installed services).
- Do not spend this workstream on incomplete MCP or OMEN software.

At present, Samba's rc.d status path is not a safe generic probe: its custom status command can iterate daemons through `run_rc_command`. Until a dedicated read-only probe is designed and validated, its runtime status must remain unknown rather than invoking a potentially mutating path. Do not call Samba reload/start/stop commands as part of inventory.

## 5. GUI progress

The optional Qt 6 GUI is an unprivileged, read-only client using a dedicated UID-restricted Unix socket. It is not the administrative control plane.

The eight current sections are:

1. Resumen
2. Red
3. Auditoría
4. Vulnerabilidades
5. Integridad
6. Firewall
7. Servicios
8. Antivirus (demonstration only)

The Servicios page has Resumen, Inventario, Actividad and Dependencias tabs. Dependencias is still a placeholder. The dashboard cannot start audits, refresh vulnerability feeds, scan files, change PF, block addresses, control services or rewrite configuration.

The complete current behavior, page contents, refresh intervals, IPC request families and limitations are in [GUI_QT6.md](GUI_QT6.md). [INTERFACES.md](INTERFACES.md) remains the concise architecture/security-boundary overview.

## 6. Documentation consolidation completed

The following documentation work has been published on the active development branch:

- [COMMANDS.md](COMMANDS.md): expanded CLI reference and operational distinctions.
- [SSH_SECURITY_GUIDE.md](SSH_SECURITY_GUIDE.md): consolidated SSH audit, detection, manual hardening and operational safeguards.
- [PF_OPERATOR_CONTRACT.md](PF_OPERATOR_CONTRACT.md): unified PF integration, parser, audit, drift and recovery guidance.
- [GUI_QT6.md](GUI_QT6.md): consolidated canonical Qt 6 GUI guide.
- [TESTING.md](TESTING.md): complete test inventory, execution targets, dependencies and validation limits.
- [INTERFACES.md](INTERFACES.md): concise interface architecture and security boundaries.
- [OPERATOR_MANUAL.md](OPERATOR_MANUAL.md): general operator workflow and links to canonical SSH/PF guides.
- README: implementation overview, boundaries and documentation index.

The obsolete fragmented SSH guides and the former separate PF parser guide were removed after their content was consolidated. No test code, fixtures, corpora, scripts, harnesses or benchmarks were part of those documentation removals.

## 7. Validation evidence and interpretation

Operator-shared results from the recent development sequence include successful builds/tests for the audit engine, GUI, daemon and dedicated service/jail activity tests. The multisource reputation aggregation test and privileged STATUS integration test were also reported passing. After the Qt multisource summary was added, `make -j4` and `make gui` completed successfully; the operator reported that the view appears to work. This visual check does not independently verify the runtime IPC response from the installed daemon. The full `make test` suite was also reported successful in an earlier state, with three privileged integration tests skipped when run without root. A skip is not a pass.

The most recently reported audit-engine test output included:

```
PASS: audit catalog, platform metadata, account, SSH, kernel, storage and filesystem, service, BSM audit configuration and PF control checks
```

These are historical operator-reported results, not a claim that every target has been rerun against every later commit. The recent GUI, SSH and PF documentation commits changed documentation only; they do not themselves constitute new code-test runs.

For each future code change, record the exact commit, FreeBSD release, build command, test command and complete result. Do not infer production readiness from compilation or synthetic tests alone. Production evaluation still needs representative fixtures, false-positive/negative review, CPU/memory/I/O bounds, event-loss measurements, recovery testing and supported-release validation.

## 8. Current priorities

### P0 — Complete service inventory safely
- Validate the full rc.d inventory against the target FreeBSD host.
- Improve safe runtime status collection for custom status hooks without invoking lifecycle actions.
- Improve process/listener attribution and retain explicit unknown states.
- Keep service discovery observational.

### P1 — SSH security assessment and hardening workflow
- Review the implemented SSH audit controls against FreeBSD 15.1/OpenSSH effective behavior.
- Validate findings against the actual host configuration without changing it.
- Produce a clear operator hardening plan and recovery checks.
- Keep remediation and service restart out of scope until explicitly approved.

### P2 — Samba pre-enable security assessment
- Design a dedicated read-only Samba configuration/status inspection path.
- Assess package/version, effective smb.conf, permissions, users/groups, share paths, guest access, protocol/security settings, listeners and PF exposure.
- Map each finding to evidence, status, severity and a safe recommendation.
- Do not start, enable, reload or reconfigure Samba as part of assessment.
- Require separate operator approval for applying hardening and a further separate approval for enablement.

### P3 — Other installed services
- Prioritize from the actual inventory rather than an assumed default package set.
- Add service-specific assessment only with bounded, read-only probes and tests.
- Consider CUPS, Avahi, databases, VPN and other installed services as evidence warrants.

### P4 — Reliability and release quality
- Continue IPC, daemon lifecycle, configuration, storage and path-security regression work.
- Expand parser fixtures, malformed-input tests and fuzzing.
- Measure resource ceilings and telemetry loss under load.
- Validate supported FreeBSD versions and representative configurations.
- Document production acceptance and rollback gates.

## 9. Explicit non-goals for the current cycle

- No MCP or OMEN implementation work.
- No automatic enabling, starting, stopping, restarting or reloading of services.
- No automatic service hardening or configuration rewriting.
- No SSH/PF/runtime policy changes without explicit approval.
- No antivirus capability claims based on the GUI demo.
- No destructive cleanup of temporary or duplicate files.
- No claim that every FreeBSD service, process, packet or network segment is visible.

## 10. Definition of progress

A work item is **implemented** only when code exists and its behavior is covered by appropriate tests. It is **operator-validated** only when the exact build/test or runtime result has been reported for the target system. It is **production-ready** only after operational, security, resource, recovery and compatibility acceptance gates are met.

A documentation update is documentation progress, not implementation progress. A successful build is not a production-readiness decision.

---

Related strategic roadmap: [AIRBOTZ_PROJECT_PLAN.md](AIRBOTZ_PROJECT_PLAN.md).
