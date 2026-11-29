# AirBotz — Active Security Audit Checklist

Branch: `rebuild/minimal-pf-ssh`  
Last consolidated: 2026-11-29  
Release target: **SSH 1.0 — monitor-only**

This file contains only current status and actionable work. Each task appears once. Detailed implementation history, intermediate failures, test evidence and commit references are preserved in [docs/AUDIT_HISTORY.md](docs/AUDIT_HISTORY.md). SSH release acceptance criteria are defined in [docs/SSH_PRODUCTION_READINESS.md](docs/SSH_PRODUCTION_READINESS.md).

## Status rules

- `[ ]` Not complete.
- `[~]` In progress or partially implemented; remaining evidence is stated.
- `[x]` Implemented and validated with operator evidence.
- A completed code task does not imply that the entire subsystem or release is production-ready.

## 1. Current baseline

| Area | Current status | Notes |
|---|---|---|
| Storage and persistence | Validated baseline | Atomic replacement, corruption handling, recovery and address-manager rollback tests have operator-reported FreeBSD 15.1 coverage. |
| IPC | Validated baseline | Framing, bounds, timeout, disconnect and root-only socket integration tests passed. |
| PF state and status | Implemented, limited | Status and snapshots exist. Safe concurrent reconciliation/ownership is not proven. |
| SSH parser and reader | Implemented, audit ongoing | Bounded parser, six observe-only rules, rotation/recovery and exact 4096/4097-byte boundary tests. |
| SSH detections | Implemented, calibration open | Six observe-only rules; thresholds remain provisional pending labelled data. |
| Daemon/configuration | Not release-approved | Configuration, lifecycle, path permissions and recovery review remain open. |
| SSH production pilot | Not approved | Requires all applicable gates below and explicit operator approval. |

Latest broad operator-reported code validation: FreeBSD 15.1, after pulling through `b114195`: clean production build completed without warnings; `make test` passed with expected root-only IPC and STATUS skips; and `sudo make test` passed including both root-only integration tests. The IPC bounded server-response deadline/backpressure regression and per-socket server-side SIGPIPE isolation/peer-reset regression are included in this validation. Configuration parser regressions, `fclose()` error handling, and initial configuration-path symlink/non-regular-file rejection passed in earlier validated tranches. This is a validation snapshot for that code state, not blanket approval of production deployment.

## 2. SSH 1.0 — required remaining work

### 2.1 Parser and source corpus

- [~] **SSH-01 — Corpus provenance and compatibility.** Record provenance, platform/OpenSSH version, date/time coverage and usage permission for each external/reference corpus. Confirm which message shapes actually occur on supported FreeBSD/OpenSSH versions. Unknown or unlicensed corpus data must not be treated as authoritative.
- [~] **SSH-02 — Grammar coverage.** Complete the message-family inventory and negative-case review for supported authentication, PAM, disconnect, transport, listener, session and DNS-warning messages. Add sanitized/synthetic regressions for uncovered variants. See [docs/SSHD_PARSER_RESEARCH.md](docs/SSHD_PARSER_RESEARCH.md).
- [~] **SSH-03 — Fuzz and malformed-input assurance.** Continue recorded fuzz campaigns on the exact candidate commit; investigate every crash/sanitizer finding and add a deterministic regression. Fuzz success is evidence, not proof.

### 2.2 Reader health and telemetry

- [~] **SSH-04 — Validate counters against local reference data.** Compare seen, parsed, classified, unknown, malformed, oversized, read-error, rotation and source-availability counters against known local fixtures/reference logs. Explain discrepancies and confirm timestamp semantics. Keep raw production logs local; do not upload or commit them.
- [x] **SSH-05 — Reader framing and recovery baseline.** Partial records, oversized-line discard/resynchronization, rename rotation, missing-source recovery, copytruncate/regrowth and read-error recovery have synthetic coverage and operator-reported FreeBSD validation. The 4096/4097-byte boundary regression is included. Reopen only if a new defect is found.

### 2.3 Detection quality

- [~] **SSH-06 — Labelled benign/attack evaluation.** Build repeatable synthetic or sanitized scenarios for all six rules. Measure false positives, false negatives, precision and recall; include normal administration, automation, NAT/shared sources, distributed attempts, repetition summaries and incomplete connection identities.
- [~] **SSH-07 — Threshold and correlation review.** Reassess provisional thresholds, 300-second windows, concentration caps, expiry, ring eviction and success-after-failure tuple requirements against the labelled scenarios. Document environment-specific tuning and limitations. Do not infer compromise from a finding alone.
- [~] **SSH-08 — Performance and saturation characterization.** Refresh the five-scenario synthetic benchmark on the current tree. Record CPU, memory, latency, ring occupancy, evictions and per-rule findings. Do not claim production capacity or general speedups from host-specific synthetic results.

### 2.4 Configuration, daemon and privilege boundary

- [x] **SSH-09 — Configuration parser audit.** FreeBSD 15.1 operator validation passed for duplicate keys, overlong physical lines, embedded NUL bytes, empty SSH/log paths, strict decimal poll intervals, PF table identifier grammar, distinct temporary/permanent table names and `fclose()` error handling. `ssh_log`/`log_file` are bounded nonempty path strings (relative paths remain accepted for compatibility); `storage_dir`/`socket_path` must be absolute. Filesystem ownership, permissions, symlink, traversal and replacement safety are explicitly deferred to SSH-10. No production configuration was changed.
- [~] **SSH-10 — Filesystem permissions and path safety.** Initial source review identified path-following and metadata-validation gaps in config, application-log and SSH-log opens; storage validates its final directory component and data files but not every ancestor; IPC validates the final socket object but relies on trusted parent directories. No PID-file path currently exists in the configuration or reviewed startup flow. Validated tranche: the configuration loader uses `O_NOFOLLOW` and `fstat()` regular-file validation; isolated symlink/directory regressions passed FreeBSD 15.1 validation through `66f07a9`. Operator-validated reader tranche: the SSH reader uses descriptor-first regular-file checks for initial open and rotation, with symlink/directory regressions. FreeBSD 15.1 operator validation of `test_ssh_rotation` passed after commit `24a32b2`, including append after EOF, rename drain, missing-path recovery, copytruncate/regrowth, partial records and 4096/4097-byte framing. Investigation showed the apparent append-after-EOF failure was a test-fixture defect: the oversized fixture's write length excluded the terminating newline of its following record, and the assertion expected that record too early. The fixture and expected count were corrected; temporary diagnostics were subsequently removed in `7cba41d` and `2e5e79b`. The application logger uses `O_NOFOLLOW`, validates the opened descriptor as regular, and its append/symlink/directory tests passed operator validation on FreeBSD 15.1 after pulling the cleaned tree at `9c0e7af` and running `make clean`, `make`, `make test` and `sudo make test` (including root-only IPC). The subsequent logger policy requires the opened file to be owned by the daemon's effective UID and applies `fchmod(0600)` to existing and newly created files. Its regression creates an owner-owned 0644 file and asserts that initialization changes it to 0600. Operator validation passed after pulling `7bd8f6a`: `make tests/test_logger`, `./tests/test_logger`, `sudo make tests/test_logger` and `sudo ./tests/test_logger` all completed successfully on FreeBSD 15.1, so the owner/mode policy tranche is validated. Storage path hardening is implemented and operator-validated on FreeBSD 15.1 after pulling `cb05510`: `make tests/test_storage`, `./tests/test_storage`, `sudo make tests/test_storage` and `sudo ./tests/test_storage` all passed. Absolute components are walked with descriptor-relative openat(O_NOFOLLOW), dot/dot-dot components are rejected, writable ancestors are restricted to root-owned sticky directories, the validated database directory descriptor is retained, and storage file/temp creation, replacement and cleanup use openat/renameat/unlinkat relative to that pinned descriptor. Regressions cover ancestor symlink redirection, dot-dot traversal and refusing /tmp as the final database directory, including under root. IPC socket parent hardening is implemented and operator-validated on FreeBSD 15.1: every absolute parent component is opened descriptor-relatively with O_NOFOLLOW, must be root-owned, and may be group/world-writable only when it is a root-owned sticky directory (for example /tmp). Dot and dot-dot components and symlinked parents are rejected. Synthetic root-only regressions cover symlinked and traversal parent paths. After pulling through 0bc8606, the operator ran `make tests/test_ipc`, `./tests/test_ipc` (expected root-required SKIP), and `sudo ./tests/test_ipc` (PASS: root-only socket permissions and client/server round trip). No production paths or permissions were changed. The subsequent single-instance tranche adds a persistent `${socket_path}.lock` file, validates it as a root-owned regular file with one link, enforces mode 0600, and acquires a non-blocking exclusive `flock()` before inspecting or removing a stale socket. The descriptor remains held for the IPC lifetime and is released on shutdown; the lock file is intentionally persistent. A root-only fork regression verifies stale-socket recovery, lock-file ownership/mode/type, and rejection of a concurrent second initializer. Operator validated the single-instance tranche on FreeBSD 15.1 after pulling `f2faa5a`: warning-free clean production build, direct unprivileged IPC test (expected root-required SKIP), `sudo ./tests/test_ipc` (PASS), `make test` (PASS with expected IPC SKIP), and `sudo make test` (PASS including IPC). Follow-up commit `2a0009e` corrected the non-root peer regression's newline literals so the test sends a real `PING` frame and reports failures correctly. The operator then pulled through `2a0009e`, repeated the clean warning-free build, direct IPC test, `sudo ./tests/test_ipc`, `make test` and `sudo make test`; all passed, including the root-only non-root-peer credential rejection test. No production socket path or daemon was accessed.
- [~] **SSH-11 — Process lifecycle.** Initial early-signal tranche implemented and operator-validated on FreeBSD 15.1: SIGINT/SIGTERM handlers are installed before configuration loading and runtime initialization; startup checks the stop flag between initialization stages and unwinds initialized resources through `core_shutdown()`. The isolated regression forks children, forces configuration loading to fail, raises each signal, and verifies the orderly stop path. After pulling through `c22044c`, the operator ran the lifecycle test directly, then `make test` and `sudo make test`; all passed, including root-only IPC. The full-suite run also validated the address-manager rollback test correction (`fd732f9`, `c22044c`), which replaces directory-renaming assumptions with deterministic storage write-failure injection because storage retains its validated directory descriptor. Lifecycle commits: `30dae2e`, `5caf9e7`, `08aa8e9`, `6ff59c0`. This is not completion of SSH-11: the single-instance lock and tested stale-socket recovery tranche are now operator-validated, but PID-file behavior (no PID-file path has yet been identified), child handling and resource limits remain open.
- [~] **SSH-12 — IPC and daemon end-to-end review.** Operator-validated coverage on FreeBSD 15.1 includes peer credential rejection, request framing/size bounds, the 3-second absolute server request deadline, malformed frames, disconnects, single-instance startup/stale-socket recovery, response framing, and the complete 10-second client-operation deadline. The response-framing tranche was validated after `b6dea3b`. The subsequent full-operation deadline tranche (`4850f8a`, `db25351`, `09a615a`) is now also operator-validated: after pulling through `1eabee1`, the operator reported a warning-free clean production build, `sudo ./tests/test_ipc` PASS, `make test` PASS (root-only IPC test skipped as expected), and `sudo make test` PASS including IPC. The root integration includes the 11-second stalled-peer timeout regression and response framing cases. The client socket is nonblocking and one absolute monotonic deadline covers connect, request write and response read; `SO_NOSIGPIPE` is enabled where available. The root-only `tests/test_status` integration harness is now operator-validated on FreeBSD 15.1. After pulling through `cf01e7a`, the operator reported a warning-free clean production build; `sudo ./tests/test_status` PASS; `make test` PASS with the expected root-only IPC/STATUS skips; and `sudo make test` PASS including both IPC and isolated STATUS. The test starts a child daemon with disposable config, empty synthetic SSH log, isolated storage/log/socket paths and `enable_pf=false`, requests STATUS through the real IPC client, and verifies the PF-disabled state plus the complete zeroed SSH telemetry field set. Implementation: `4127e3d`, `124c1ae`; Makefile integration: `0723920`. The server-side bounded response-delivery tranche is operator-validated on FreeBSD 15.1 after pulling through `8886cb6`: accepted IPC sockets are switched to nonblocking mode before response delivery, and one 3-second monotonic deadline bounds the complete response write so a root client that stops reading cannot stall the single-threaded daemon indefinitely. A test-only `AIRBOTZ_IPC_TESTING` hook constrains the accepted socket send buffer; `test_stalled_response_write()` requests a maximum-size synthetic response, deliberately does not read, then verifies the server closes with a partial response after its write deadline. Commits: `b819d5f` (bounded response writer), `ce08464` (test-only backpressure hook), `f93448d` (regression), `991f64a` (test build flag), and `8886cb6` (fixes the maximum-size request test handler, which had rejected its own padded `PING` fixture). The operator reported `sudo ./tests/test_ipc` PASS, `make test` PASS with expected root-only skips, and `sudo make test` PASS including IPC and isolated STATUS; the prior clean production build completed without warnings. The SIGPIPE isolation follow-up is operator-validated on FreeBSD 15.1 after pulling through `b114195`: on platforms with `SO_NOSIGPIPE`, accepted server sockets set the option individually and `ipc_init()` no longer changes the process-wide SIGPIPE disposition; platforms without the socket option retain the prior fallback. A root-only peer-reset regression exercises a client that submits a maximum-size synthetic response request and resets the connection while the server is backpressured on the large reply; the subsequent normal round trip verifies the server remains alive. The operator reported a warning-free clean production build, `sudo ./tests/test_ipc` PASS, `make test` PASS with expected root-only skips, and `sudo make test` PASS including IPC and isolated STATUS. Commits: `ced1bfc` (per-socket suppression), `2997604` (peer-reset regression), `45574e3` (request-frame literal correction), `3570542` (large-response backpressure coverage), and `b114195` (audit record). Same-process IPC shutdown/restart cleanup regression `6c71bc1` is operator-validated on FreeBSD 15.1 after pulling through `d596f8e`: `sudo ./tests/test_ipc` passed with the restart-cleanup assertion, `make test` passed with expected root-only skips, and `sudo make test` passed including IPC and isolated STATUS. The reported clean production build completed without warnings. A further isolated STATUS integration assertion is now added in `c516a34`: after SIGTERM it verifies the listener socket is removed and the final logger stop record exists; FreeBSD validation is pending. No production service, PF state, configuration or authentication log was accessed or changed. No production service, PF state, configuration or authentication log was accessed or changed.
- [ ] **SSH-13 — Service integration.** Review the rc.d script, foreground behavior, install/uninstall and service defaults. Verify automatic startup remains disabled by default. Do not enable or restart the production daemon during audit work.

### 2.5 Pilot, release and rollback

- [ ] **SSH-14 — Isolated end-to-end pilot.** Use a disposable test configuration and synthetic/test log source. Verify event flow, STATUS, missing-source transitions, restart recovery and no unintended PF/configuration changes.
- [ ] **SSH-15 — Resource and loss measurement.** Measure CPU, resident memory, disk I/O, processing delay, event loss, counter saturation and behavior under burst load on the target class of FreeBSD host.
- [ ] **SSH-16 — Operational documentation.** Publish install, configuration, status/diagnostic, upgrade, disable, rollback, backup and recovery instructions. Document log privacy and evidence-retention policy.
- [ ] **SSH-17 — Release candidate verification.** Freeze an exact commit; record FreeBSD release, architecture and compiler; run clean build, full unprivileged/root tests and the release-required fuzz/load campaigns; review the final diff and obtain explicit operator go/no-go approval.
- [ ] **SSH-18 — Observation period.** Run the approved monitor-only pilot for an agreed period. Review every finding and source-health anomaly before considering any enforcement capability.

## 3. Separate PF enforcement work — NOT part of SSH 1.0

These items must not delay a monitor-only SSH release unless the implementation unexpectedly mutates PF during observation. They are blockers for any future automatic response.

- [~] **PF-01 — Ownership and reconciliation design.** Current snapshot followed by separate PF mutations is not atomic against independent PF writers. Prove exclusive ownership or design an atomic ownership mechanism before deleting or reconciling entries.
- [ ] **PF-02 — Reconciliation failure and rollback tests.** Add only after PF-01 establishes a safe ownership model. Cover concurrent writers, partial failures, expiry, restart, rollback and unknown entries.
- [ ] **PF-03 — Enforcement safeguards.** Require dry-run preview, allowlists for management/trusted networks, expiry, reason/evidence, audit trail, operator override, emergency disable and default-off behavior.
- [ ] **PF-04 — Separate approval.** Automatic blocking requires its own design review, test campaign and explicit production approval. SSH findings remain observe-only until then.

## 4. Completed foundational areas

The following areas have substantial implementation and operator-reported test evidence. Detailed evidence and commit history are in [docs/AUDIT_HISTORY.md](docs/AUDIT_HISTORY.md).

- [x] Storage atomicity, corruption handling, crash recovery and address-manager consistency tests.
- [x] IPC request framing, malformed/oversized request handling, disconnects, queued clients, absolute deadline and root-only socket integration.
- [x] PF status parsing, bounded table snapshots and hardened `pfctl` execution/diagnostics.
- [x] SSH parser/reader integration, bounded event extraction, repetition summaries and reader recovery tests.
- [x] Six bounded SSH observe-only detection rules and weighted-summary semantics.
- [x] Detection ring/hash capacity invariants and telemetry saturation tests.
- [x] Exact 4096/4097-byte reader framing boundary regression.

These checkmarks describe completed foundations only. They do not close SSH-01 through SSH-18 or grant production approval.

## 5. Deferred product roadmap — outside SSH 1.0

Track these in [docs/AIRBOTZ_PROJECT_PLAN.md](docs/AIRBOTZ_PROJECT_PLAN.md), not as SSH 1.0 blockers:

- FreeBSD release/capability matrix for optional collectors.
- Service inventory and listening-socket discovery.
- PF/libpcap network metadata and connection-pattern detection.
- Optional Nmap adapter with explicit scope and authorization.
- BSM/auditpipe collection and cross-source correlation.
- Conditional service adapters for Samba/SMB, CUPS/IPP, NFS/RPC, DNS, HTTP, SMTP, FTP, DHCP and SNMP.
- Read-only host-integrity audit, trusted baselines and account/startup/process checks.
- Session recording, explainable cross-module risk scoring and forensic reporting.
- Comparative benchmarks against Fail2ban/SSHGuard using identical labelled datasets.

## 6. Non-negotiable safety constraints

- Work only on `rebuild/minimal-pf-ssh`; do not modify `main`.
- Keep SSH automatic blocking disabled.
- Keep `airbotz_enable=NO` until a separate approval explicitly authorizes activation.
- Do not alter production configuration, restart production services or mutate active PF state during audit work.
- Do not write to or upload production authentication logs. Raw logs remain local and uncommitted; use synthetic TEST-NET fixtures or properly sanitized data.
- Never delete PF entries whose ownership is not proven.
- Mark a task `[x]` only when its specific implementation and required validation evidence are recorded. A historical checkmark is not evidence for a new code revision.
