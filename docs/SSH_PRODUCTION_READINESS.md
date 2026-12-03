# SSH 1.0 — Production Readiness and Release Gates

Status: **NOT APPROVED FOR PRODUCTION ENFORCEMENT**. The current target is a controlled, monitor-only pilot on FreeBSD. This document is the release acceptance checklist, not evidence that unchecked work has passed.

Branch under development: `rebuild/minimal-pf-ssh`.

## 1. Release scope

SSH 1.0 is a host-local monitor. It reads the configured SSH authentication log, parses supported records, updates bounded observe-only detections, and exposes status through the root-only local IPC socket.

Included:
- compiled defaults and distributed sample both keep `enable_pf=false` and `automatic_blocking=false`; PF integration is disabled unless an operator explicitly changes both settings;
- while PF integration is disabled, IPC address ADD/DEL commands are rejected (STATUS and LIST remain read-only);
- bounded SSH/syslog parsing and explicit event classification;
- incremental log reading, partial-record handling, oversized-record discard, rotation and copytruncate recovery;
- six bounded detections: source/account brute force, source password spraying, distributed brute force, distributed password spraying, invalid-account enumeration, and success after correlated failures;
- reader/detection telemetry and local STATUS;
- existing persistence, PF state inspection and address-management functionality.

Excluded from SSH 1.0:
- automatic PF blocking is not approved for production use in the SSH 1.0 release target. The separate opt-in response path exists in code but is disabled in both compiled defaults and the distributed sample configuration. Trusted SSH source exemptions (`ssh_block_exempt_addresses`) are optional (up to 16 exact IPv4/IPv6 addresses); with no exemptions, any source—including the administrator's current address—can be blocked if enforcement is explicitly enabled. CIDR is not supported; NAT/dynamic addresses must be accounted for;
- automatic sshd configuration changes, account changes, package installation or service enablement;
- network scanning, packet-capture detection, SMB/CUPS/NFS/DNS/HTTP adapters;
- BSM/auditpipe collection and session/TTY recording;
- claims of compromise based solely on authentication logs.

## 2. Current evidence

The operator has reported successful FreeBSD 15.1 validation through `73a2fa9`: `make clean`, warning-free `make`, `make test` and `sudo make test` all passed. Both suites passed the isolated rc.d lifecycle harness and the new `tests/test_install.sh` staged-install regression; the unprivileged run had the expected root-required IPC/STATUS skips, while the privileged run passed IPC and isolated STATUS without skips. The staged-install test uses a disposable `DESTDIR` with `PREFIX=/opt/airbotz` and `RCDIR=/usr/local/etc/rc.d`; it verifies binary/sample/rc.d placement, no live config, no misplaced rc script, modes 0555/0640/0555, PREFIX substitution and `airbotz_enable=NO`. This does not touch live install paths. The monitor-only default and IPC read-only guard are included in the previously validated core baseline. The reader framing regression covers a 4096-byte record, a 4097-byte oversized record and dispatch of the following valid record. The rc.d lifecycle harness validates wrapper start/status/stop and stale-PID recovery in isolation, not actual boot-time rc.d discovery or production operation. The latest rc.d tranche also prevalidates the configurable daemon PID path, rejecting symlinked parent/final components, untrusted directory ownership/modes, unsafe final directories, and existing non-regular or untrusted-owner PID files. The operator validated this on FreeBSD 15.1 after `2ca7f99` with `sh -n rc.d/airbotz` and `make test-rcd`; the isolated harness passed stale-PID recovery, start/status/stop, `/tmp` final-parent rejection and symlink rejection. This remains a path-based preflight before daemon(8)'s pidfile(3) open, not an atomic open immune to same-privilege races. It does not validate real service installation or boot-time discovery. Upgrade/uninstall behavior and actual rc.d discovery remain unvalidated. SSH-13 through SSH-18 remain open.

Earlier fuzz campaigns have exercised the parser with no crash or sanitizer report in the supplied outputs; campaigns have also found defects that were fixed. Fuzzing is ongoing evidence, not proof of correctness.

The six detection rules have a 37-scenario synthetic evaluation covering labelled attack/control patterns, authentication-method variation and explicit PAM/MaxStartups non-authentication diagnostics. Four operational-context candidates (stale automation credentials, shared jump-host account rotation, fleet automation and administrator typos followed by success) are explicitly UNLABELLED and excluded from confusion matrices until an operator supplies context. The labelled synthetic cases are not production ground truth. Provisional thresholds have not been calibrated against a sufficiently broad, operator-reviewed benign/attack corpus. Synthetic benchmarks are not production capacity guarantees.

The operator ran the six-scenario `make bench-ssh-detection` benchmark after `d6fb7ac`; its initial saturated-ring baseline is recorded in `docs/AUDIT_HISTORY.md`. The occupancy-tier extension was refined in `fefc80d` to add a 4,096-event source-spray warm-up before timing. The operator then ran three consecutive complete benchmark executions on FreeBSD 15.1. Every tier in every run maintained exactly 1,024/2,048/3,072/4,096 active observations at 25/50/75/100% occupancy, reported one expected source-spray finding, and recorded zero capacity evictions. Median latency (ns/event), by run and ascending occupancy: run 1 — 59,497 / 183,041 / 207,117 / 326,135; run 2 — 89,096 / 134,669 / 282,438 / 384,239; run 3 — 60,049 / 134,717 / 283,897 / 314,027. Occupancy ordering is consistent, but cross-run medians vary materially; within-run sample spreads ranged from 2.6% to 37.2%. The benchmark supports only a qualitative scaling observation for this synthetic source-spray path, not a stable capacity estimate. Other scenario timings also vary between runs. A subsequent resource-measured run on FreeBSD 15.1-RELEASE-p7 amd64 (Clang 19.1.7, 16 logical CPUs) completed in 32.43 s real / 32.42 s user, with 8,148 KiB maximum RSS, 0 swaps and 3 page faults. These figures describe the complete benchmark process, not isolated daemon memory or idle overhead. That run's occupancy medians were 65,885 / 181,652 / 214,974 / 343,948 ns/event at 25/50/75/100%, with spreads 45.1% / 20.8% / 4.1% / 29.5%; active counts and expected detection remained correct with zero capacity evictions. Timing variability remains material. CPU, memory and compiler/host metadata are now captured for this run, but representative workload mixes, daemon-only resource measurements, long-duration behavior and sustainable production capacity remain unmeasured. SSH-08 remains open; see `AUDIT_TODO.md` and `docs/AUDIT_HISTORY.md`.

## 3. Mandatory acceptance gates

### G1 — Parser and reader correctness
- [x] Validate the PAM account-denial and session-setup error classifications on FreeBSD 15.1. Operator pulled through `74bfaa2`, rebuilt only `tests/test_ssh` without warnings, and ran it successfully on 2026-11-30. This validates the focused synthetic cases, not the complete parser grammar or real-host corpus.
- [ ] Complete the current grammar/negative-case audit for supported FreeBSD/OpenSSH versions.
- [ ] Expand sanitized fixtures for message variants actually observed on the target.
- [ ] Measure unknown, malformed and oversized counters against local reference logs without exporting raw logs.
- [ ] Verify partial lines, rotation, copytruncate, missing/reappearing source, read errors and recovery.
- [ ] Run clean build, full tests and a recorded fuzz campaign on the exact release commit.
- [ ] Record supported message coverage and known parser blind spots.

### G2 — Detection quality
- [ ] Build labelled benign and attack scenarios using synthetic or sanitized data.
- [ ] Verify each rule's exact counts, threshold crossing, expiry, eviction and duplicate behavior.
- [ ] Measure false positives, false negatives, precision and recall.
- [ ] Tune thresholds and document allowlist policy for the target environment.
- [ ] Document that success-after-failure is correlation evidence, not proof of compromise.
- [ ] Confirm missing fields and ambiguous process/connection identities never get fabricated.

### G3 — Daemon, configuration and privilege boundary

Configuration trust hardening is in progress: `config_load()` validates the opened descriptor as a regular file, requires ownership by the daemon's effective UID, and rejects group/other write bits while retaining compatibility with the packaged 0640 sample mode (`1147f22`). Focused tests reject 0660 and accept 0640 (`375f71e`); target-host validation is pending. This is not a complete filesystem-path audit: ancestor directory trust and SSH source/PID/runtime path policy remain open.
The SSH log reader now applies the same opened-descriptor trust policy: the source must be a regular file owned by the daemon's effective UID and must not be group/other-writable; mode 0640 remains accepted (`ca171ac`). Focused rotation-test coverage rejects 0660 and accepts 0640 (`04cba6d`), pending target-host validation. Parent-directory ownership/modes remain unaudited. Config, application-log and SSH-log opens now use `path_open_file()`: it walks absolute parent paths with descriptor-relative `openat(O_NOFOLLOW)`, rejects symlinked/dot/dot-dot ancestors and untrusted writable directories, retains the validated parent descriptor, then opens the final component relative to that descriptor. This removes the check/open race for these three consumers. On FreeBSD 15.1, after `69d57ae`, the config, logger and SSH rotation targets compiled without warnings and all passed, including the config regression for an untrusted writable parent. Custom paths under non-root-owned ancestor directories are rejected by design. This is focused test evidence, not a production filesystem audit.

- [ ] Audit config parsing: unknown/duplicate keys, ranges, path validation and invalid combinations.
- [ ] Verify ownership and permissions for config, log, storage, PID and socket paths.
- [ ] Verify signal handling, clean shutdown and resource cleanup.
- [ ] Verify PID-file correctness, stale PID/socket recovery and single-instance behavior. The rc.d wrapper uses `/var/run/airbotz.pid` via `daemon(8)`; source/staged shell syntax and alternate-PREFIX/standard-RCDIR staging passed on FreeBSD 15.1. A FreeBSD-only `tests/test_rcd.sh` integration harness exercises stale-PID recovery and `rc.subr` start/status/stop with a disposable native test executable/config/PID file; it passed both as part of the unprivileged suite through `e85b324` and the privileged full suite through `5e2b223`.
- [ ] Verify IPC peer credential checks, framing limits, absolute deadlines, pathname races and error paths. Focused FreeBSD 15.1 IPC tests cover peer credentials, framing/deadlines, instance locking and parent-descriptor cleanup; server lock/stale-socket inspection and cleanup are descriptor-relative, but AF_UNIX `bind()`/`connect()` remain pathname-based and same-privilege race resistance is not proven.
- [ ] Confirm startup restore and runtime operation do not alter unrelated PF rules/tables.
- [ ] Verify the service remains disabled by default and does not change sshd settings.

### G4 — End-to-end monitor-only pilot
- [ ] Use an isolated test configuration and test log source; do not point experiments at production logs or mutate active PF state.
- [ ] Validate STATUS counters and source-health transitions against known synthetic input.
- [ ] Run representative benign traffic and controlled authentication-failure scenarios.
- [ ] Measure CPU, resident memory, I/O, processing delay, event loss and saturation behavior.
- [ ] Exercise daemon restart and host reboot recovery in a disposable test environment.
- [ ] Operate in monitor-only mode for an agreed observation period and review every finding.
- [ ] Define operator alert handling and evidence-retention policy.

### G5 — Release and rollback
- [ ] Freeze the exact commit and record FreeBSD release, architecture and compiler.
- [ ] Run `make clean && make && make test && sudo make test` on that commit.
- [ ] Run and record fuzz/load tests required by the release policy.
- [ ] Review the final diff, configuration sample, rc.d script, install/uninstall behavior and permissions. The Makefile separates `RCDIR` (default `/usr/local/etc/rc.d`) from `PREFIX` (binary/config paths); alternate-PREFIX staging has been operator-validated. The isolated staged-install test now has FreeBSD 15.1 operator validation as part of both `make test` and `sudo make test`; uninstall/upgrade permission checks and actual service discovery remain open.
- [ ] Publish installation, upgrade, disable, rollback and troubleshooting instructions.
- [ ] Obtain explicit operator approval before installing or activating on a production host.

## 4. PF response is a separate release

SSH 1.0 remains monitor-only. The branch contains an opt-in SSH blocking implementation (configured threshold/window, temporary escalation levels and permanent promotion). The compiled defaults and distributed sample keep both `enable_pf` and `automatic_blocking` false. This code is not production-approved. Trusted-source exemptions are optional; without them, the administrator's own SSH source may be blocked. A PF-response release must not be approved until all of the following are true:

- AirBotz has a provable ownership model for its PF tables, or uses an atomic mechanism that cannot delete another administrator's entries.
- Table updates, expiry, restart reconciliation, rollback and concurrent external PF writers are tested.
- Management, loopback, trusted networks and recovery paths are protected.
- Every proposed action has a dry-run preview, reason, evidence, expiry and audit record.
- Operator override and emergency disable are tested.
- Automatic response is default-off and requires a separate explicit policy decision.

The current PF snapshot-plus-mutation model is not atomic against independent PF writers. Do not automatically delete snapshot differences or unknown entries. P2/P3 in `AUDIT_TODO.md` remain release blockers for automated reconciliation, not for monitor-only SSH observation.

## 5. Data handling

- Raw `auth.log`, `SSH.log`, usernames, addresses and host-specific evidence stay on the operator's machine.
- Never commit raw production logs, credentials, private keys or sensitive host metadata.
- Only synthetic TEST-NET fixtures or carefully sanitized samples with documented permission may enter the repository.
- Do not upload logs to external services for debugging.
- Reports and diagnostic output must be bounded and must not expose secrets.

## 6. Go/no-go decision

**GO for a monitor-only production pilot** requires G1–G5 to be checked, evidence recorded in `AUDIT_TODO.md`, and explicit operator approval.

**NO-GO** if parser/reader loss is unexplained, detection false positives are unknown, daemon recovery is untested, privileges/paths are unclear, PF ownership is ambiguous for any automated mutation, or rollback is not proven.

Passing SSH monitor-only gates does not authorize automatic PF blocking. That requires a separate design, test campaign and approval.


### rc.d discovery and upgrade contract (FreeBSD 15.1 source review)

FreeBSD's `/etc/rc` runs the base `/etc/rc.d` scripts first, then performs a second `rcorder` pass that includes the directories in `local_startup`. The FreeBSD 15.1 defaults set `_localbase` to `/usr/local` unless the host's `user.localbase` overrides it, and set `local_startup="${_localbase}/etc/rc.d"`. Therefore the project's default `RCDIR=/usr/local/etc/rc.d` matches the standard FreeBSD local startup directory, but a host-specific `local_startup` override must be checked before installation. The rc.d script's `PROVIDE: airbotz`, `REQUIRE: LOGIN`, executable mode 0555 and `KEYWORD: shutdown` make it a new-style `rcorder` script; the legacy `.sh` filename rule does not apply to this metadata-driven form. The shutdown pass includes local startup scripts with the `shutdown` keyword and reverses their dependency order.

Upgrade behavior is deliberately non-automatic: `make install` replaces the package-managed executable, sample config and rc.d script, but does not edit the live `airbotz.conf`, enable the service, or restart a running daemon. An already-running process must be handled explicitly by the operator; after an approved upgrade, check the installed version and plan a controlled service restart only if the service has separately been authorized. Before uninstall, an operator must stop any running instance; the current uninstall target removes package files but does not stop a daemon or remove its runtime PID/socket state. No live install, service state or PF configuration was touched during this source review.

References: FreeBSD 15.1 `rc(8)` (two-phase `rcorder` startup and local scripts): https://man.freebsd.org/cgi/man.cgi?manpath=FreeBSD+15.1-RELEASE&query=rc&sektion=8 ; FreeBSD 15.1 `rc.conf(5)` (`local_startup`): https://man.freebsd.org/cgi/man.cgi?manpath=FreeBSD+15.1-RELEASE&query=rc.conf&sektion=5 ; FreeBSD 15.1 defaults source (`local_startup` default): https://github.com/freebsd/freebsd-src/blob/releng/15.1/libexec/rc/rc.conf.


## 7. Timestamp, repetition and correlation semantics

### Record timestamps

- The syslog timestamp is parsed and retained as event metadata. It is not used as the detection-window clock.
- Detection observations are timestamped when the daemon processes the record, using CLOCK_MONOTONIC. Sliding-window expiry and rule thresholds therefore use monotonic elapsed time and are not reordered by a wall-clock correction.
- A delayed or backfilled log record is observed at read/processing time, not retroactively inserted at its original syslog time. Detection windows describe daemon observation time.
- SSH blocking recurrence persistence is separate: its persisted last_seen field is wall-clock time, so system-clock steps can affect recurrence expiry as described in PF_OPERATOR_CONTRACT.md.

### Syslog repetition summaries

- "message repeated N times: [ ... ]" means N additional copies of the enclosed record; the first occurrence was already emitted separately by syslogd.
- The parser stores N in repetition_count, sets is_repetition_summary, and parses the enclosed message as the event.
- Detection weight is N for a repetition summary and 1 for an ordinary record. It does not add N+1, because the original event is counted separately.
- N must be positive and fit in unsigned int; malformed, zero, overflowing or structurally incomplete summaries remain unclassified and do not receive a guessed weight.
- The summary envelope timestamp is the syslog summary time. It is not a reconstructed timestamp for each suppressed copy. All N represented observations are attributed to the daemon's processing time of that summary record.
- Weighted counters saturate rather than wrapping when their integer range is exceeded.

### Detection correlation keys

| Rule | Correlation key and counted evidence |
|---|---|
| Source/account brute force | Source IP + username; failed-authentication observations within the configured brute-force window |
| Source password spray | Source IP; failed-authentication observations across distinct usernames, constrained by the per-account maximum |
| Distributed brute force | Username across source IPs; failed-authentication observations within the distributed brute-force window |
| Distributed password spray | Distinct usernames across source IPs; failed-authentication observations within the distributed-spray window and per-source/per-account limits |
| Invalid-account enumeration | Source IP + invalid-user username; invalid-user failed-authentication observations, distinct-account and per-account limits |
| Success after failures | Exact parsed source IP + source port + username + sshd process kind + PID; failed authentication followed by accepted authentication within the configured window |

Missing identity fields are not fabricated. Rules that require a username do not count observations without one. Success-after-failures requires every key component; it deliberately does not correlate on IP alone because NAT, concurrent clients and multiple sshd workers can make that ambiguous. PID reuse and process restarts remain limitations of this log-derived connection identity, not proof of a cryptographically unique connection.

The configured windows and thresholds are provisional. A detection is a behavioural indicator from log evidence, not proof of malicious intent or compromise.


## 8. Trusted automation, jump hosts and fleet sources

The current SSH policy has no implicit trust based on address ranges, hostnames, reverse DNS, private-address space, source-port patterns or apparent automation behaviour.

The only current SSH blocking exemption mechanism is the explicit exact-address list configured by the operator in ssh_block_exempt_addresses. It accepts individual IPv4/IPv6 addresses, not CIDR ranges. It is an enforcement safeguard, not an inventory or identity system, and it does not change detection evidence or label a source as benign.

If a future release needs to distinguish automation, jump hosts or fleet agents, that context must be supplied through a separately designed, explicit operator-managed inventory/configuration layer with:
- exact source identity and ownership, not inferred IP heuristics;
- documented scope, expiry/review owner and change history;
- clear precedence against detection and enforcement;
- safe handling of shared NAT/jump-host addresses so trust does not silently cover unrelated users;
- monitor-only visibility of matched context before any enforcement effect.

Until such a layer is designed and approved, these sources are evaluated by the same detection rules as other sources. Candidate benign scenarios in the synthetic evaluation are not automatic exemptions and are not production ground truth.
