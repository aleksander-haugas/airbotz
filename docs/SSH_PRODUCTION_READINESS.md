# SSH 1.0 — Production Readiness and Release Gates

Status: **NOT APPROVED FOR PRODUCTION ENFORCEMENT**. The current target is a controlled, monitor-only pilot on FreeBSD. This document is the release acceptance checklist, not evidence that unchecked work has passed.

Branch under development: `rebuild/minimal-pf-ssh`.

## 1. Release scope

SSH 1.0 is a host-local monitor. It reads the configured SSH authentication log, parses supported records, updates bounded observe-only detections, and exposes status through the root-only local IPC socket.

Included:
- monitor-only default: omitted enable_pf means PF integration is disabled, and the sample configuration explicitly sets enable_pf=false;
- while PF integration is disabled, IPC address ADD/DEL commands are rejected (STATUS and LIST remain read-only);
- bounded SSH/syslog parsing and explicit event classification;
- incremental log reading, partial-record handling, oversized-record discard, rotation and copytruncate recovery;
- six bounded detections: source/account brute force, source password spraying, distributed brute force, distributed password spraying, invalid-account enumeration, and success after correlated failures;
- reader/detection telemetry and local STATUS;
- existing persistence, PF state inspection and address-management functionality.

Excluded from SSH 1.0:
- automatic PF blocking or deletion;
- automatic sshd configuration changes, account changes, package installation or service enablement;
- network scanning, packet-capture detection, SMB/CUPS/NFS/DNS/HTTP adapters;
- BSM/auditpipe collection and session/TTY recording;
- claims of compromise based solely on authentication logs.

## 2. Current evidence

The operator has reported successful FreeBSD 15.1 validation of the full suite through `5e2b223`: `sudo make test` passed all tests, including the isolated rc.d stale-PID recovery/start/status/stop harness, root-only IPC integration and isolated STATUS/SIGTERM cleanup. The preceding unprivileged suite through `e85b324` also passed, with the expected root-only IPC/STATUS skips, and the production build completed without warnings. Earlier staged-install checks through `20a885a` validated `PREFIX=/opt/airbotz` with `RCDIR=/usr/local/etc/rc.d`, correct script/binary/sample-config placement and shell syntax. The monitor-only default and IPC read-only guard are included in the previously validated core baseline. The reader framing regression covers a 4096-byte record, a 4097-byte oversized record and dispatch of the following valid record. The rc.d lifecycle harness validates wrapper start/status/stop and stale-PID recovery in isolation, not actual boot-time rc.d discovery or production operation. A new `tests/test_install.sh`/`make test-install` tranche stages installation under a disposable `DESTDIR` and checks path layout, sample-only configuration, default-disabled service and file modes; this code is awaiting FreeBSD operator validation. Upgrade/uninstall behavior and actual rc.d discovery remain unvalidated. SSH-13 through SSH-18 remain open.

Earlier fuzz campaigns have exercised the parser with no crash or sanitizer report in the supplied outputs; campaigns have also found defects that were fixed. Fuzzing is ongoing evidence, not proof of correctness.

The six detection rules are implemented and tested, but their provisional thresholds have not been calibrated against a sufficiently broad, labelled benign/attack corpus. Synthetic benchmarks are not production capacity guarantees.

## 3. Mandatory acceptance gates

### G1 — Parser and reader correctness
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
- [ ] Audit config parsing: unknown/duplicate keys, ranges, path validation and invalid combinations.
- [ ] Verify ownership and permissions for config, log, storage, PID and socket paths.
- [ ] Verify signal handling, clean shutdown and resource cleanup.
- [ ] Verify PID-file correctness, stale PID/socket recovery and single-instance behavior. The rc.d wrapper uses `/var/run/airbotz.pid` via `daemon(8)`; source/staged shell syntax and alternate-PREFIX/standard-RCDIR staging passed on FreeBSD 15.1. A FreeBSD-only `tests/test_rcd.sh` integration harness exercises stale-PID recovery and `rc.subr` start/status/stop with a disposable native test executable/config/PID file; it passed both as part of the unprivileged suite through `e85b324` and the privileged full suite through `5e2b223`.
- [ ] Verify IPC peer credential checks, framing limits, absolute deadlines and error paths.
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
- [ ] Review the final diff, configuration sample, rc.d script, install/uninstall behavior and permissions. The Makefile separates `RCDIR` (default `/usr/local/etc/rc.d`) from `PREFIX` (binary/config paths); alternate-PREFIX staging has been operator-validated. A new isolated staged-install test checks file placement and modes but awaits FreeBSD operator validation; uninstall/upgrade permission checks and actual service discovery remain open.
- [ ] Publish installation, upgrade, disable, rollback and troubleshooting instructions.
- [ ] Obtain explicit operator approval before installing or activating on a production host.

## 4. PF response is a separate release

SSH 1.0 does not automatically block. A future PF-response release must not be approved until all of the following are true:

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
