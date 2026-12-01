# SSHD Parser Research and Detection Engineering Log

Status: bounded SSH/syslog parser and production log reader are implemented and iteratively hardened; parser grammar coverage, corpus provenance/measurement, adversarial testing and detection-quality evaluation remain in progress.
Validated target observed by the operator: FreeBSD 15.1-RELEASE-p7 / OpenSSH 10.0p2. This is a tested environment, not yet a complete supported-version matrix.
Scope: OpenSSH/sshd authentication and connection logs consumed by AirBotz on FreeBSD. This document is the chronological research and engineering log; current detection semantics live in [SSHD_DETECTION_DESIGN.md](SSHD_DETECTION_DESIGN.md), release gates in [SSH_PRODUCTION_READINESS.md](SSH_PRODUCTION_READINESS.md), and task evidence in [../AUDIT_TODO.md](../AUDIT_TODO.md). Raw production logs remain local and must not be committed.

## 1. Objectives

Build a robust, conservative SSH telemetry parser that:

- Parses real OpenSSH/sshd records across supported message variants and operating-system logging formats.
- Extracts structured fields without assuming fixed whitespace positions: timestamp, host, process/program, PID, event type, username, source address, source port, authentication method, protocol, session identifiers, and relevant reason/status fields when present.
- Distinguishes authentication outcomes, invalid-user probes, connection lifecycle, protocol negotiation, disconnects, and post-authentication/session evidence.
- Correlates events over time and across process/session/source dimensions to identify brute force, password spraying, username enumeration, distributed attempts, opportunistic scanning, and suspicious successful access.
- Produces explainable detections with evidence, confidence, time window, and supporting event counts. It must not claim certainty where logs only support a hypothesis.
- Keeps parsing, detection, policy, and enforcement separate. No automatic SSH blocking is enabled by this research.

## 2. Research references reviewed

### 2.1 Fl1x — SSHD Logs Parse Forensics

URL: https://fl1xh.github.io/posts/sshd_parse_forensics/

Useful observations:
- Authentication logs are mixed service logs; identify the sshd/PAM event source rather than treating every auth.log line as SSH.
- Extract successful and failed authentication, invalid usernames, and source addresses.
- Aggregate distinct usernames and source IPs instead of relying only on individual lines.
- Connection disconnect messages can be useful reconnaissance signals.

Limitations and AirBotz interpretation:
- The article is an introductory manual workflow, not a formal OpenSSH grammar or a complete scanner detector.
- Fixed awk field positions are fragile across message variants and IPv6.
- A "Received disconnect" event alone does not prove port scanning. Legitimate clients, health checks, interrupted sessions, and scanners can all disconnect. Treat it as a connection-lifecycle observation and correlate it with timing, authentication progress, volume, and other evidence.
- AirBotz should parse fields structurally and avoid treating a single disconnect as a malicious verdict.

### 2.2 kamer-heap — SSH Log Forensics

URL: https://github.com/kamer-heap/ssh-log-forensics/

Useful observations:
- Preserve evidence and build a chronological timeline before drawing conclusions.
- Compare pre-incident and post-incident baselines.
- Correlate repeated failures, a later successful authentication, session-open records, and subsequent system activity.
- Treat persistence and post-compromise claims as hypotheses unless corroborated by additional artifacts.

Limitations and AirBotz interpretation:
- The repository describes a specific Linux incident; its IPs, usernames, commands, and sequence are case data, not universal signatures.
- A successful login after failures is high-value context, but not proof of compromise by itself.
- Authentication logs alone do not establish which commands were run or whether persistence was installed.

### 2.3 Security Arsenal — TTY Log Forensics

URL: https://securityarsenal.com/blog/tty-log-forensics-turning-honeypot-attacker-keystrokes-into-production-ssh-defense

Useful observations:
- Post-authentication behavior can reveal intent that is invisible in ordinary authentication logs.
- Common investigative stages include host/environment reconnaissance, payload retrieval, execution, cleanup, persistence, and lateral movement preparation.
- TTY/session telemetry becomes substantially more useful when correlated with authentication identity, source address, and session time.

Critical telemetry boundary:
- TTY keystrokes, shell commands, process execution, and terminal output are NOT normally present in sshd auth.log.
- These detections require a separately configured and supported telemetry source (session recording, audit subsystem, process accounting, eBPF, or a compatible FreeBSD mechanism). AirBotz must not pretend to infer commands from authentication events.
- The article's concrete collection mechanisms are Linux-oriented. Any FreeBSD implementation needs a separate feasibility, privacy, performance, and operational review.
- Post-login command patterns belong in a future session-telemetry module, not in the current auth.log parser.

### 2.4 Noel-BijuJohn — HTB Brutus SSH Forensics

URL: https://github.com/Noel-BijuJohn/htb-brutus-ssh-forensics

Useful observations:
- Frequency analysis can identify dominant brute-force sources.
- Timing can help distinguish automated bursts from longer interactive sessions.
- Correlating authentication logs with login accounting artifacts (for example Linux wtmp) improves timeline reconstruction.
- Detection engineering can map multi-stage activity to MITRE ATT&CK and produce rules for SIEM consumers.

Limitations and AirBotz interpretation:
- This is a lab/simulation case study, not a representative universal dataset.
- IP frequency alone misses distributed password spraying and can overstate NAT/shared-source activity.
- Linux wtmp parsing is not directly portable to FreeBSD. FreeBSD login accounting and available audit records require their own format-specific handling.
- A root login or a new account event should be interpreted in host policy and baseline context, not automatically declared malicious.

## 3. Initial event taxonomy

The parser should normalize raw messages into stable event categories. The exact taxonomy will be refined against the supplied corpus.

| Family | Candidate events / evidence |
|---|---|
| Authentication failure | Failed password, failed public-key/authentication, PAM authentication failure |
| Invalid identity | Invalid user, unknown user, user not allowed, account policy rejection |
| Authentication success | Accepted password, Accepted publickey, Accepted keyboard-interactive, other accepted methods |
| Connection lifecycle | Connection from, connection closed, disconnected, Received disconnect, reset/timeout |
| Pre-authentication abuse | MaxStartups/drop, repeated unauthenticated connections, protocol/banner anomalies |
| Negotiation | KEX, cipher/MAC/host-key negotiation failures or incompatibility where logged |
| Session lifecycle | session opened/closed, subsystem request, shell/command/PTY evidence where available |
| Operational/security context | sshd start/reload, configuration/key errors, PAM/account restrictions |

Do not assume every OpenSSH version or syslog configuration emits every family. Unknown messages must remain safely classifiable as unknown/other and must not crash or poison parser state.

## 4. Detection hypotheses (not yet implementation rules)

All detections must be based on a bounded time window, normalized source identity, event counts, and explainable evidence. Thresholds will be calibrated using the supplied samples and benign baselines; no universal threshold is committed here.

1. **Brute force:** many failed authentication attempts from one source, potentially across one or several usernames, in a short window.
2. **Password spraying:** one or a small set of passwords cannot be inferred from standard sshd logs; operationally, detect a source attempting many distinct usernames with low attempts per username. Label this as spraying-like behavior, not proof of password reuse.
3. **Username enumeration:** repeated invalid/nonexistent usernames or account-policy probes, with source and time correlation.
4. **Distributed brute force:** similar username targeting or failure bursts from multiple source addresses. Avoid merging unrelated events solely because usernames match.
5. **Success after attack activity:** successful authentication following failures from the same source/account or correlated campaign. Raise priority, but do not label compromise without more evidence.
6. **Root/direct privileged access:** successful privileged-account access, scored against local policy and baseline; legitimate administration remains possible.
7. **Connection scanning/probing:** repeated short-lived connections, disconnect-before-authentication, protocol/banner anomalies, or high connection rates. A single disconnect is insufficient.
8. **Authentication method anomalies:** unexpected method changes, repeated negotiation/authentication failures, or success using a method disallowed by expected policy when that policy is available.
9. **Session anomalies:** unusual session timing, rapid open/close loops, or multiple sessions from a source/account; require careful baseline and session correlation.
10. **Post-authentication intrusion chain:** reconnaissance, download-and-execute, persistence, cleanup, and lateral movement indicators. This is out of scope for auth.log-only parsing and requires independent command/process/TTY telemetry.

## 5. Predictive / behavioral scoring principles

AirBotz may estimate that an ongoing sequence resembles a known attack pattern, but it must not claim to predict an attacker's future actions with certainty.

- Start with deterministic event facts and transparent aggregation.
- Use sequence context: e.g. connection -> invalid user -> repeated failures -> accepted authentication -> session opened.
- Score independent dimensions separately: source rate, username diversity, failure/success ratio, connection duration/behavior, account privilege, and deviation from host baseline.
- Keep confidence and severity distinct. High event volume may be high confidence that probing occurred, but not necessarily high impact.
- Explain every score with contributing events and time window.
- Avoid hard-coded threat-intelligence verdicts from tutorial/lab IP addresses.
- Support IPv4, IPv6, loopback, mapped addresses, and correct port parsing.
- Handle NAT, shared egress, proxies, and distributed sources as attribution uncertainty.
- Do not block or alter PF based on a score during parser development.

## 6. Parser engineering requirements

- Treat syslog envelope parsing and sshd message parsing as separate layers.
- Support BSD syslog forms and common Linux/syslog variants; preserve raw timestamp text when year/timezone cannot be determined.
- Do not assume month/day timestamps include a year or timezone. Avoid fabricating either.
- Parse IPv4 and IPv6 with inet_pton; do not use whitespace-index extraction.
- Parse bracketed PID/process names and newer process labels such as sshd-session where present.
- Handle usernames containing unusual characters and messages with optional phrases.
- Bound line length and field sizes; reject or explicitly mark truncated/malformed records.
- Correctly handle partial lines at read boundaries; do not parse a fragment as a complete event.
- Preserve unknown message text for later analysis without unbounded memory use.
- Make parsing deterministic and side-effect free; detection/correlation belongs in a separate layer.
- Add reference samples for each observed message shape, negative cases, malformed input, IPv4/IPv6, long lines, embedded NUL, and version-specific variants.
- Test on FreeBSD 15.1 and keep portable C/POSIX assumptions explicit.

## 7. Current AirBotz baseline (reviewed on branch rebuild/minimal-pf-ssh)

Files reviewed:
- `src/ssh/ssh_parser.c`
- `src/ssh/ssh_parser.h`
- `src/ssh/ssh.c`
- `src/ssh/ssh_detection.c`
- `tests/test_ssh.c`
- `tests/test_ssh_rotation.c`
- `tests/test_ssh_detection.c`
- `Makefile`

Current implementation (this section supersedes the obsolete initial-parser description in earlier revisions of this document):
- The parser has a structured `ssh_event` result; it is no longer limited to the legacy `ssh_classify()` string helper.
- Syslog-envelope parsing recognizes the FreeBSD forms currently covered by tests, including `sshd`, `sshd-session`, and `sshd-auth` process labels, with and without a hostname where supported by the tested grammar. Timestamp text is retained without fabricating a year or timezone.
- Authentication events carry distinct event types and normalized method/result fields for the implemented password, none, public-key, keyboard-interactive/PAM, GSSAPI, and hostbased forms. Partial and postponed outcomes are distinct from failed and accepted outcomes.
- Identity and endpoint extraction is bounded. IPv4/IPv6 literals and ports are validated; malformed or incomplete fields are not silently converted into identities.
- Connection/disconnect, session/PAM, transport/protocol, listener/sshd diagnostic, MaxStartups, and PerSourcePenalties events have distinct representations where their exact grammars are implemented.
- Syslog repetition summaries preserve the original event shape and the number of additional represented copies.
- The reader handles bounded records, partial input, oversized-record discard/resynchronization, rename rotation, missing-source recovery, and copytruncate/regrowth. Valid non-SSH syslog records are ignored separately from malformed records.
- Six bounded SSH detections are implemented as observe-only rules. Detection thresholds remain provisional and have not been calibrated against a sufficiently broad labelled benign/attack corpus.
- Legacy `ssh_extract_address()` and `ssh_classify()` helpers remain in the source for compatibility/tests; they are not a complete description of the structured parser path.

Known gaps:
- R1 corpus provenance and inventory remain open. The local operator snapshot and synthetic fixtures do not constitute a broad, licensed, representative OpenSSH corpus.
- The tested target includes FreeBSD 15.1-RELEASE-p7 / OpenSSH 10.0p2, but a complete supported FreeBSD/OpenSSH version matrix is not established.
- The parser catalogue still needs exact message-shape and negative-case review against authoritative upstream documentation/source and properly licensed, sanitized samples. Source-informed synthetic tests must not be described as captured production records.
- Unknown and malformed production records need further privacy-preserving aggregate review; raw authentication logs must remain local.
- Session identifiers, richer negotiation attributes, and post-authentication command/process activity are not generally available from auth.log and must not be inferred when absent.
- Detection quality, false-positive rates, and threshold calibration remain separate open work; parser recognition alone does not establish malicious behavior.

## 7.1 Current source-level message inventory (not a reference corpus)

This inventory is derived from the current parser implementation. It records what the code recognizes; it does not establish that every form occurs on a supported FreeBSD/OpenSSH release.

| Family | Currently represented message forms |
|---|---|
| Authentication failures | Failed password, failed none, failed publickey, failed keyboard-interactive/PAM, failed GSSAPI-with-MIC |
| Authentication success | Accepted password, publickey, keyboard-interactive, hostbased and GSSAPI-with-MIC |
| Identity and PAM | Invalid user, input_userauth_request invalid user, PAM authentication failure, check-pass, failure summary, max retries |
| Connection lifecycle | Received disconnect with optional port/reason, server disconnect, connection closed/disconnected |
| Session lifecycle | PAM session opened/closed with username and optional UID attribution |
| Transport/protocol | Read/write/banner/key-exchange/negotiation errors, bad protocol identification, bad packet length, corrupted MAC, missing identification |
| Service/host diagnostics | Server listening, reverse-DNS mismatch warnings, sshd error/fatal, syslogin logout error |
| Syslog behavior | Repetition summaries with additional-copy weighting; BSD syslog envelope and sshd/sshd-session/sshd-auth process labels |

The authentication-method extension adds distinct event types for failed public-key, keyboard-interactive/PAM and GSSAPI-with-MIC records, and accepted hostbased and GSSAPI-with-MIC records. It deliberately does not feed these new event types into the existing password-failure detection rules: method-specific correlation and detection semantics require a separate design decision. Implementation commits: `95a45ca`, `b84a65c`, `82d697d`. The operator validated the focused regression on FreeBSD 15.1 on 2026-11-30 after removing and rebuilding only `tests/test_ssh` without warnings and running it successfully. The parser now also populates a normalized auth_method field (none, password, publickey, keyboard-interactive, GSSAPI or hostbased) independently of success/failure outcome. This allows downstream consumers to group authentication methods without reverse-parsing the event type. Implementation commits: 627e9a8 and 128700c; focused assertions: 168b077. The operator validated the normalized-field assertions on FreeBSD 15.1 on 2026-11-30 after pulling through `1e32bcb` and running `make tests/test_ssh` plus `./tests/test_ssh` successfully. The event taxonomy now also distinguishes failed hostbased authentication as `SSH_EVENT_FAILED_HOSTBASED`, with `auth_method=HOSTBASED` and the existing bounded identity/endpoint extraction path (commits `525730c`, `512d029`); the operator validated it on FreeBSD 15.1 on 2026-11-30 after removing and rebuilding only `tests/test_ssh` without warnings and running the test successfully. This remains a separate authentication event and is not counted by password-only detection rules.

Known source-level gaps include other OpenSSH authentication methods or wording variants not enumerated above, protocol/session identifiers, richer disconnect and negotiation attributes, and version-specific differences. The next catalogue pass must distinguish confirmed upstream/documented message forms from locally observed forms and synthetic examples. Do not treat this inventory as empirical coverage.

### 7.3 FreeBSD OpenSSH 10.0p2 process split and syslog envelope

FreeBSD's OpenSSH 10.0p2 update moves the user-authentication phase out of the per-connection `sshd-session` process into a separate `sshd-auth` executable. Consequently, authentication records may carry the `sshd-auth[PID]` process tag, while session and connection-lifecycle records may carry `sshd-session[PID]`; the listener remains `sshd[PID]`. AirBotz already has distinct process-kind values and accepts all three tags. Its FreeBSD envelope parser also accepts the observed hostname-less form, in addition to hostname-prefixed syslog records.

A focused regression now covers a hostname-less `sshd-auth` failed keyboard-interactive/PAM event, including process kind, invalid-user marker, username, IPv6 source, port and `[preauth]` phase. This is a synthetic compatibility fixture derived from the documented FreeBSD process split and the hostname-less envelope shape observed in the operator's local FreeBSD logs; it is not represented as a captured production record. The operator validated this regression on FreeBSD 15.1 after pulling through commit 8b912cf: the focused SSH parser test was rebuilt without warnings and passed.

Reference: FreeBSD source update to OpenSSH 10.0p2, which documents the authentication split: https://cgit.freebsd.org/src/commit/?id=7ca599aa6139

### 7.4 Repository fixture inventory and provenance boundary

A source-level inventory of `tests/test_ssh.c` on this branch found 145 direct calls to `ssh_parse_record()` / `ssh_parse_record_n()` with literal record inputs. These are repository-owned regression fixtures, not an external corpus and not captured production records. They include positive grammar cases, malformed/negative cases, and version-informed synthetic compatibility cases. The count is a count of parser-call fixtures, not a count of unique message shapes: some inputs are repeated deliberately and several calls exercise invalid variants of the same family.

The fixture set covers authentication outcomes and methods; invalid-user and PAM/account/session diagnostics; disconnect and connection lifecycle; transport and protocol/packet errors; listener and reverse-DNS diagnostics; repetition summaries; MaxStartups; PerSourcePenalties drop/summary/state messages; syslog envelope/process-tag validation; and bounded input/identity/port validation. IPv4 and IPv6 appear in relevant endpoint families. These categories overlap because a fixture can exercise more than one parser property.

Provenance record:
- Artifact: `tests/test_ssh.c`, branch `rebuild/minimal-pf-ssh`.
- Origin: repository-maintained test code; literal records are authored regression inputs.
- Classification: synthetic/test fixtures, including source-informed variants; none is asserted to be a captured production record unless separately documented as such.
- Platform target: FreeBSD 15.1; OpenSSH compatibility focus includes the FreeBSD OpenSSH 10.0p2 process split.
- Permission: repository-owned project test material; no third-party corpus license is being asserted.
- Redaction: fixtures use documentation IP ranges and synthetic usernames; they do not contain raw production authentication logs.
- Coverage limitation: this fixture inventory demonstrates tested parser behavior only. It does not establish prevalence, completeness, or compatibility across every FreeBSD/OpenSSH release.

This closes only the provenance description for the repository's own fixture set. SSH-01 remains open until any external/reference corpus has individually recorded provenance, version, date/time coverage, and permission for use, and until supported target-version message shapes are independently confirmed. Do not manufacture a corpus or promote synthetic fixtures into empirical evidence.


### 7.5 FreeBSD 15.1 / OpenSSH 10.0p2 source-to-parser cross-check

The parser grammar was compared directly with the source shipped on the FreeBSD `releng/15.1` branch. Relevant files include `crypto/openssh/auth.c`, `auth2.c`, `auth-pam.c`, `kex.c`, `packet.c`, `serverloop.c`, `sshd.c`, and `srclimit.c`.

Two exact target-version message mismatches were confirmed and corrected:

- **Reverse-DNS lookup failure:** FreeBSD 15.1's `packet.c` emits `reverse mapping checking getaddrinfo for HOST [ADDRESS] failed.`. The parser previously required a different, longer `failed - POSSIBLE BREAK-IN ATTEMPT!` suffix. It now accepts the exact target-source suffix while retaining the previously tested legacy form and strict hostname/IP validation.
- **Invalid protocol banner:** FreeBSD 15.1's `kex.c` emits `Bad remote protocol version identification: '...'`. The parser previously recognized only the alternate `Bad protocol version identification '...' from ADDRESS port PORT` form. It now recognizes the source-defined target form, preserves the quoted identification when it fits the bounded field, and rejects an unterminated quote or trailing junk.

Regression fixtures for both exact source strings were added to `tests/test_ssh.c`. Parser commit: `f5f2a81`; regression commit: `ee1492c`. Operator validation on FreeBSD 15.1 after pulling through `4d8917b`: `make tests/test_ssh` compiled without warnings and `./tests/test_ssh` passed. This validates the focused parser regression set only; it does not close the remaining negative-case/version-compatibility review.

The same source review identified additional messages that are not currently represented by dedicated event types. A focused review of three `auth.c`/`kex.c` forms confirms why they must not be promoted to attack evidence without separate semantics: `probed from ADDRESS port PORT with VERSION.  Don't panic.` and `scanned from ADDRESS port PORT with VERSION.  Don't panic.` are emitted by `kex.c` only when OpenSSH's compatibility flags identify the corresponding client patterns, immediately before the connection is closed; the wording is a server-side compatibility classification, not proof of malicious reconnaissance. `ROOT LOGIN REFUSED FROM ADDRESS port PORT` is emitted by `auth_root_allowed()` when the configured `PermitRootLogin` policy rejects the attempted root authentication method; it is a policy refusal, not a password failure, and the message does not include the method. `auth_maxtries_exceeded()` separately emits `maximum authentication attempts exceeded for ... from ADDRESS port PORT ssh2` at error severity and disconnects with `Too many authentication failures`; reaching this limit does not establish that the attempts were password guesses. These exact forms remain unmodelled rather than being folded into authentication-failure detections. The `serverloop.c` messages were then checked against their call sites. `Read error from remote host ADDRESS port PORT: ERROR` is emitted for a failed socket read when `errno != EPIPE`; `EPIPE` takes a separate `Connection closed by ADDRESS port PORT` path. It is therefore a transport-read diagnostic with a system error string, not an authentication result. `Timeout, client not responding from CONNECTION_ID` is emitted only after the configured `ClientAliveCountMax` threshold is exceeded; `CONNECTION_ID` is formatted as the optional log preamble followed by remote address and `port PORT`. This is a server-side client-liveness timeout, distinct from the packet-layer connection timeout and from pre-authentication `LoginGraceTime`. Both are logged with `logit()` and terminate the relevant session, but neither establishes malicious activity. They remain unmodelled pending an explicit event-contract decision; do not infer failed authentication or attack evidence from them. The `srclimit.c` review distinguishes several daemon-internal diagnostics from connection outcomes. The existing parser already models the `srclimit_penalise:` new active/deferred penalty and activation messages as `SSH_EVENT_PERSOURCE_PENALTY_DEFERRED` / `SSH_EVENT_PERSOURCE_PENALTY_ACTIVATED`, without copying their CIDR into event identity; it also models `drop connection #...` as a distinct PerSourcePenalties drop and the rate-limited dropped-connection summary. Other source messages are not currently dedicated events: `verbose_f()` reports a full penalty table, a newly added active/deferred penalty, or activation; `debug_f()` reports an existing penalty and remaining duration; `debug3_f()` reports exempt addresses and early removals on table overflow. These describe the daemon's penalty bookkeeping, not independent authentication attempts. `srclimit_penalty_info()` is called from the `SIGINFO` status path and uses `logit()` to print IPv4/IPv6 penalty counts and each masked client network, reason and remaining/expired status; it is an operator-requested state dump, not a per-connection event. Separately, `sshd.c`'s `drop_connection()` logs an actual rejected connection with remote/local endpoints and either `PerSourcePenalties` or `Maxstartups` reason; this path is already represented by the parser's drop event and rate-limited summary handling. The remaining internal table messages are intentionally unmodelled: parsing them would add little to the six observe-only detections, could expose source networks, and risks confusing policy bookkeeping with authentication evidence. Do not promote them into failed-authentication counts or attack detections.

Authentication log construction in `auth.c` is generic: it formats the method and optional submethod supplied by the selected authentication module. AirBotz deliberately recognizes a finite set of methods currently represented in its event model (password, none, publickey, keyboard-interactive/PAM, GSSAPI-with-MIC and hostbased). This is not a promise to recognize every optional method, platform-specific submethod, or locally compiled authentication module. Unknown method variants must remain non-detection evidence until separately sourced and modelled.

This pass is a source comparison against the FreeBSD 15.1 target tree, not a representative runtime corpus. It does not close SSH-01 or the full SSH-02 negative-case/version-compatibility review.


A further negative-case review found that two PAM diagnostics were matched too loosely. The previous parser classified any message containing the phrase `authentication failure` as `SSH_EVENT_PAM_AUTH_FAILURE`, even when it was unrelated diagnostic prose. It also accepted a PAM failure-summary phrase without validating that the count token was decimal. The parser now requires the observed `pam_unix(sshd:auth): authentication failure;` prefix and requires a decimal count before `more authentication failures;`. Focused regressions confirm that incidental prose, nonnumeric counts and embedded lookalike prefixes remain unknown (or retain their explicit generic error severity) and do not expose an `rhost` as a PAM event. Changes: `ba0b5d9` and `cd44bf4`. Operator-validated on FreeBSD 15.1 after pulling through `fc9a1e9`: `make clean`, `make tests/test_ssh` compiled without warnings and `./tests/test_ssh` passed. This narrows classification to the existing fixture grammar; it does not claim support for every PAM implementation or module.


The subsequent pass found the same substring-matching weakness in the PAM check-pass diagnostic: a message containing the marker as incidental prose could be promoted to `SSH_EVENT_PAM_CHECK_PASS`. Matching is now anchored at the beginning of the message, with a regression proving that an embedded lookalike remains unknown (commits `c68e54a`, `2fae188`). Operator-validated on FreeBSD 15.1 after pulling through `e1047eb`: clean focused rebuild completed without warnings and `./tests/test_ssh` passed. This change only tightens the existing observed message form.

## 8. Staged work plan

- [x] R0. Record research references, initial taxonomy, detection hypotheses, telemetry boundaries, engineering requirements, and current parser gaps. Documentation only; no parser behavior changed.
- [ ] R1. Inventory and fingerprint the additional sample corpus. Record provenance, OS/distribution, OpenSSH version if known, log format, time coverage, and whether samples are synthetic, lab, honeypot, or production. Remove or redact secrets and personal data before committing reference samples.
- [ ] R2. Build a message catalogue from real samples. Group exact raw message shapes by event family and identify optional/variable fields.
- [ ] R3. Define normalized event schema and parser grammar before implementation.
- [ ] R4. Implement the syslog envelope and sshd message parser with strict bounds and safe malformed-record handling.
- [ ] R5. Add reference-sample-driven parser tests and regression coverage for every catalogued message shape.
- [ ] R6. Add time-window correlation for brute force, spraying-like behavior, enumeration, distributed campaigns, and success-after-failure.
- [ ] R7. Add explainable scoring and baseline-aware severity; calibrate false positives against benign samples.
- [ ] R8. Assess optional FreeBSD session/process telemetry for post-authentication behavior. Keep it separate from auth.log parsing and disabled unless explicitly configured.
- [ ] R9. Validate on FreeBSD, document performance/resource limits, and complete security review.

## 9. Sample corpus handling

The additional samples mentioned for this work must be reviewed before rules are finalized. For each file, capture:
- source/provenance and permission/license to use;
- platform and OpenSSH version, if known;
- whether the data is real, synthetic, lab, or honeypot;
- timestamp format/timezone and rotation/collection method;
- redaction status for IPs, usernames, hostnames, and secrets;
- expected event labels, if supplied, kept separate from parser ground truth.

Do not commit raw production logs or credentials. Prefer sanitized, minimal reference samples that preserve message structure. Keep original evidence outside the repository unless there is explicit permission and a clear data-handling decision.

## 10. Related outstanding audit note

IPC I4 is still awaiting validation. On the latest FreeBSD 15.1 run, `sudo ./tests/test_ipc` reported: `FAIL: idle IPC client was not timed out cleanly`. The unprivileged `make test` skips the root-only IPC integration test, so it does not clear this failure. Keep I4 open until the idle-client timeout behavior is diagnosed and the root integration test passes.

## 11. Research source links

- Fl1x, SSHD Logs Parse Forensics: https://fl1xh.github.io/posts/sshd_parse_forensics/
- kamer-heap, SSH Log Forensics: https://github.com/kamer-heap/ssh-log-forensics/
- Security Arsenal, TTY Log Forensics: https://securityarsenal.com/blog/tty-log-forensics-turning-honeypot-attacker-keystrokes-into-production-ssh-defense
- Noel-BijuJohn, HTB Brutus SSH Forensics: https://github.com/Noel-BijuJohn/htb-brutus-ssh-forensics


## 13. Additional research references and interpretation

### WarnHack — SSH Backdoor Detection / Forensic Audit Guide
URL: https://warnhack.com/blog/ssh-backdoor-detection-forensic-audit-guide
The page could not be retrieved reliably during this review. It is recorded as a pending reference, not as a source whose detailed claims have been verified. Before adopting any specific indicator, inspect the page and cross-check it against FreeBSD-native artifacts and the user's sample corpus.

### SSHwatch — SSH Forensic Analysis
URL: https://www.sshwatch.com/ssh-forensic-analysis-6-essential-commands-to-investigate-potential-breaches/
Useful themes: timeline reconstruction, authentication log aggregation, authorized_keys review, session recording, socket/process correlation, packet metadata and SSH binary/config integrity checks. Important portability corrections: examples using `ss`, Linux `/proc`, `md5sum`, `tlog`, `ausearch`, `aureport`, Sleuth Kit and tshark are not FreeBSD base assumptions. On FreeBSD, prefer `sockstat`, `procstat`, `netstat`, `sha256`, `mtree`, BSM tools and `tcpdump` where appropriate. File timestamps and hashes need a trusted baseline; a modified authorized_keys file is an indicator requiring investigation, not proof of compromise.

### DevCloudLab — SSH Access Auditing and Session Logging
URL: https://devcloudlab.com/blog/ssh-access-auditing-session-logging/
Useful themes: increase sshd log detail only after verifying FreeBSD's packaged OpenSSH supports the selected LogLevel; use key fingerprints and session lifecycle where logged; consider ForceCommand/session wrappers only as an explicit opt-in. The article's journald/systemd/auditd Linux workflow is not portable. FreeBSD's native `script(1)` may support controlled terminal recording, but it changes the login path and does not cover every non-interactive, SFTP, forwarding or escape scenario. Never claim tamper-proof logging from a local root-owned file alone.

### SSH-MITM documentation
URL: https://docs.ssh-mitm.at/
SSH-MITM is an active MITM proxy that terminates and forwards SSH connections, enabling visibility into authentication, session, file-transfer and forwarding behavior from an authorized interception position. It is useful as a research reference for what endpoint auth logs cannot reveal, but it is not a passive FreeBSD host sensor, not a default-system tool, and not suitable as a dependency for the AirBotz host agent. Deploying it would change the trust path and require explicit authorization and network architecture.

### Better Stack — SSH Logging
URL: https://betterstack.com/community/guides/logging/ssh-logging/
Useful themes: syslog facility, authentication log review, LogLevel trade-offs and operational logging. Linux-specific journalctl/systemd examples are excluded. AirBotz must parse actual FreeBSD syslog records and avoid assuming fixed awk field positions.

### SecureDebug — SSH Penetration Testing
URL: https://securedebug.com/ssh-penetration-testing-tools-and-techniques/
Useful threat-model themes: password/key attacks, weak server configuration, forwarding/tunneling, exposed versions and algorithm negotiation. Tools such as Nmap, Hydra, Ncrack, Metasploit and external OSINT are not dependencies for the native AirBotz sensor. Configuration assessment should use the installed `sshd -T`/configuration validation capabilities where supported, compare against version-aware policy, and never apply hardening changes automatically.

### SSH-Audit — Hardening Guides
URL: https://www.sshaudit.com/hardening_guides.html
Useful themes: review KEX, cipher, MAC, host-key and signature algorithms; hardening must be version-aware. The site lists a community-developed FreeBSD guide and explicitly distinguishes community guides from officially tested guides. AirBotz should inspect the actual installed OpenSSH version and effective configuration; do not copy Linux paths, algorithm lists, or directives blindly. Hardening recommendations should be advisory, explain compatibility impact, and require operator approval.

### FreeBSD primary documentation
- Security Event Auditing Handbook: https://docs.freebsd.org/en/books/handbook/audit/
- `audit(4)`: https://man.freebsd.org/cgi/man.cgi?query=audit&sektion=4
- `auditpipe(4)`: https://man.freebsd.org/cgi/man.cgi?query=auditpipe&sektion=4
- `praudit(1)`: https://man.freebsd.org/cgi/man.cgi?query=praudit&sektion=1
- `auditreduce(1)`: https://man.freebsd.org/cgi/man.cgi?query=auditreduce&sektion=1

These primary sources establish that FreeBSD has a BSM audit subsystem, audit trails, filtering/formatting tools, and an auditpipe live-event facility. Actual availability and event coverage must be checked on the target kernel and configuration; this is not equivalent to Linux auditd or a complete SSH session recorder.


## 14. Relationship to the wider AirBotz project

The SSHD parser is one service adapter within the broader FreeBSD-first detection and host-audit architecture documented in [AIRBOTZ_PROJECT_PLAN.md](AIRBOTZ_PROJECT_PLAN.md). The shared platform will separate native collectors, service parsers, normalized evidence, correlation, risk assessment and policy/enforcement.

SSHD-specific implementation must not absorb responsibilities belonging to other modules:
- PF/libpcap and optional Nmap handle network reconnaissance evidence.
- BSM/auditpipe and host auditors provide independent post-authentication/system evidence when configured.
- Samba, CUPS and other service parsers are conditional adapters, not SSH parser features.
- Host integrity/rootkit-inspired checks belong to a separate read-only audit engine.

The project dependency policy distinguishes FreeBSD base facilities from optional packages. FreeBSD provides tcpdump/libpcap and BSM audit facilities on the target platform, subject to capability and configuration checks. Nmap, Samba and CUPS are optional external packages. Nmap is an explicitly scoped active-audit tool, never a mandatory runtime dependency.



## 14. Initial sample-corpus findings (2026-11-28)

### 14.1 Confirmed local implementation target

- Operating system: FreeBSD 15.1-RELEASE-p7.
- OpenSSH: OpenSSH_10.0p2, OpenSSL 3.5.9 (29 Sep 2026).
- Current host `/var/log/auth.log`: approximately 977 KiB at collection time; no rotated `auth.log*` files were present.
- Additional files examined by the operator: `~/Downloads/auth.log` (4,100 sshd-matching lines in the initial count) and `~/Downloads/OpenSSH_2k.log` (2,000 sshd-matching lines). Their original publisher, platform, OpenSSH version, date range and license/permission still need to be recorded; do not assume they were generated by the local FreeBSD/OpenSSH 10.0p2 system.

### 14.2 Initial observed message shapes

The following exact or near-exact message bodies were observed in the supplied samples. Counts below are outputs of exploratory AWK grouping and are not yet authoritative event counts because the scripts used mutually exclusive substring branches and overlapping broad terms.

| Message shape / signature | Observed exploratory count | Parser interpretation |
|---|---:|---|
| `pam_unix(sshd:auth): check pass; user unknown` | 331 in auth.log; 135 in OpenSSH_2k.log | PAM account lookup/authentication context; do not equate this alone with a distinct network attempt |
| `pam_unix(sshd:auth): authentication failure; ... rhost=... user=...` | 147+ variants in auth.log; 277 in OpenSSH_2k.log | PAM authentication failure with optional remote host and username fields |
| `input_userauth_request: invalid user <name> [preauth]` | 45 admin; 43 blank-name variant; other names also observed | Invalid account request before authentication; preserve empty/missing username distinctly |
| `Disconnecting: Too many authentication failures [preauth]` | 189 in auth.log; 3 in OpenSSH_2k.log | Authentication-attempt limit reached; not necessarily password brute force (public-key offering can trigger it) |
| `reverse mapping checking getaddrinfo for <hostname> [<address>] failed - POSSIBLE BREAK-IN ATTEMPT!` | 80 and 2 in OpenSSH_2k.log for two observed variants | Reverse-DNS forward-confirmation mismatch warning; suspicious context, not proof of compromise or scanning |
| `Received signal 15; terminating.` | 4 in auth.log | sshd process lifecycle/termination event |
| `Server listening on <address-family/address> port <port>.` | 3 each for IPv4 wildcard and IPv6 wildcard on port 2222 | sshd listener/startup operational event, not an authentication event |
| `pam_unix(sshd:auth): authentication failure; ... rhost=...` with no `user=` field | Multiple variants | Parser must allow optional/missing username; do not shift fields positionally |

Other observed exploratory categories included `error:`, `fatal:`, `Starting session`, `Received signal`, `root` references and PAM records. These need a second pass using exact message bodies and independent tags. The earlier `other_sshd` and `unclassified` totals are not a single event family.

### 14.3 Corrections to the exploratory inventory

- Earlier AWK commands used `else if`; each record was assigned to only the first matching category. This undercounts overlapping attributes and can hide event dimensions.
- The `Disconnected` and `Received disconnect` checks overlap semantically and may have counted the same message in separate runs. They must be distinct only when the actual OpenSSH message grammar supports that distinction.
- A broad search for `root` is not a root-login detector. It can match usernames, paths, hostnames or unrelated text. Root access must be derived from a parsed authentication-success record and its normalized account field.
- `PAM authentication failure` and `Failed password` may describe the same authentication attempt at different layers. Correlation must avoid counting them as two independent attempts without a stable process/connection/time key.
- `POSSIBLE BREAK-IN ATTEMPT` is OpenSSH's wording for a reverse-mapping check failure. Treat it as a DNS consistency warning and contextual signal, not a verdict.
- `Too many authentication failures` indicates the server disconnected after an authentication-attempt limit. It does not by itself establish password guessing.
- Operational records such as listener startup and SIGTERM must be parsed but excluded from authentication attack counters.

### 14.4 Required parser fields suggested by these samples

The normalized event model must support:
- event family and subtype;
- raw sshd message body (bounded) and parse status;
- syslog timestamp, hostname, program/process name and PID where present;
- username with explicit states: present, absent, empty, invalid-account label, or unknown;
- remote hostname (if supplied), remote address and port as independent optional fields;
- pre-authentication marker;
- PAM facility/module and PAM message subtype;
- authentication method/result when actually present;
- disconnect reason / attempt-limit reason;
- operational lifecycle action, signal, listener address family and port;
- independent tags/attributes so one event can carry multiple facts without being forced into a single substring bucket.

### 14.5 Next research actions

1. Record provenance, source URLs, licenses/permissions, platform and OpenSSH versions for both downloaded corpora.
2. Extract a bounded list of distinct raw sshd message bodies for each sample file, retaining exact punctuation and optional-field variants.
3. Build a message catalogue with stable IDs and mark each entry as observed, inferred, or not yet verified.
4. Define the normalized event schema and correlation keys before changing parser behavior.
5. Turn each accepted message shape into a named automated test case using the phrase “reference sample”; unknown and malformed messages also need explicit test cases.
6. Re-run counts with independent predicates/tags rather than mutually exclusive `else if` classification.


### 14.6 Third corpus: local `SSH.log` inventory (operator-run, 2026-11-28)

The operator examined `~/Projects/airbotz/SSH.log` locally. The raw file was not uploaded to the repository.

File facts reported by the operator:
- `file`: ASCII text with CRLF line terminators.
- SHA-256: `89eee9e36c182722f9fadc6e5617a4818ffc66109e7e222b8f9e8b78fc3aa2f3`.
- `wc -l`: 655,146 newline characters/terminated lines.
- `grep -c 'sshd'`: 655,147 matching records; the difference is consistent with a final matching line without a terminating newline, but this should be confirmed with a byte-level check before treating it as fact.
- The AWK inventory also counted 655,147 records containing `sshd`.

An independent-predicate inventory reported the following counts. These are raw matching-line counts, not deduplicated authentication attempts or sessions:

| Predicate / observed family | Matching lines |
|---|---:|
| Failed password | 197,587 |
| PAM authentication failure | 155,057 |
| Connection closed | 68,958 |
| Received disconnect | 48,705 |
| PAM failure summary | 38,163 |
| PAM max-retries notice | 37,963 |
| Server-initiated disconnect | 37,299 |
| PAM check pass | 19,852 |
| Reverse-DNS warning | 18,909 |
| `input_userauth_request` | 14,594 |
| `Invalid user` | 14,594 |
| Connection reset | 955 |
| Accepted password | 182 |

No matches were reported for failed/accepted public-key predicates. This means only that those exact strings were not found by the supplied expressions; it does not establish that the source server had public-key authentication disabled.

Representative exact message shapes observed in the operator's sample output:

- Invalid account is represented by at least two separate lines: `Invalid user webmaster from 173.234.31.186` and `input_userauth_request: invalid user webmaster [preauth]`. They are distinct log records about the same authentication context and must not automatically become two independent attempts.
- PAM emits distinct records: `pam_unix(sshd:auth): check pass; user unknown`, `pam_unix(sshd:auth): authentication failure; ...`, `PAM 5 more authentication failures; ...`, and `PAM service(sshd) ignoring max retries; 6 > 3`.
- Failed authentication includes `Failed password for invalid user <name> from <address> port <port> ssh2`, as well as valid-looking account names such as `root`.
- The corpus contains `Failed none for invalid user 0 from <address> port <port> ssh2`; this is not matched by a `Failed password` predicate and needs its own message-catalogue entry.
- Client disconnect: `Received disconnect from <address>: 11: Bye Bye [preauth]`.
- Server disconnect: `Disconnecting: Too many authentication failures for <user> [preauth]`.
- Reverse-DNS mismatch: `reverse mapping checking getaddrinfo for <hostname> [<address>] failed - POSSIBLE BREAK-IN ATTEMPT!`.
- Pre-authentication connection closure: `Connection closed by <address> [preauth]`.
- Other pre-authentication observations include `Did not receive identification string from <address>`.
- Abrupt socket failures include `fatal: Write failed: Connection reset by peer [preauth]` and `fatal: Read from socket failed: Connection reset by peer [preauth]`. The parser must preserve the fatal/error subtype as well as the reset cause rather than flattening both into a generic connection-reset label.
- Successful password authentication is followed in the examples by PAM session-open/session-close records. These should be separate lifecycle events and correlated cautiously; the sample includes a session-close username that differs from the preceding successful-login examples, so do not pair records by adjacency alone.

Classification and counting corrections:
- The first exclusive AWK pass put `input_userauth_request: invalid user ...` into `userauth_request` before it could reach the later `invalid_user` branch. The independent-predicate pass shows 14,594 matches for each signature. These are two message shapes, not evidence that each individual line matched both predicates.
- The independent-predicate pass is useful for inventory but its totals are intentionally non-exclusive and must not be summed to estimate attempts.
- `Connection reset` appears inside `fatal:` messages. Preserve both the OpenSSH severity prefix and the underlying socket error.
- The earlier `OTHER` bucket includes meaningful unclassified messages such as identification-string absence and `Failed none`; it is not a homogeneous event type.
- `Received disconnect`, `Disconnecting:`, and `Connection closed` remain distinct message families.
- PAM records, failed-password records and disconnect records may all describe one broader connection/authentication sequence. Correlation must use parsed connection/process/time evidence and must not infer one attack per line.

The corpus origin, generating OS/distribution, OpenSSH version, date coverage, timezone, provenance URL and usage permission remain unknown. Do not label it as FreeBSD/OpenSSH 10.0p2 data without independent evidence. The reported CRLF format and SHA-256 are file-level fingerprints only.



### 14.7 Temporal coverage, EOF and additional message predicates

Further operator-run inspection of the same local `SSH.log` established:
- First displayed records: `Dec 10 06:55:46`, hostname `LabSZ`.
- Last displayed records: `Jan 7 17:22:01`, hostname `LabSZ`.
- The syslog timestamps omit the year and timezone. The sample therefore spans a visible Dec-to-Jan boundary, but the calendar year(s), timezone and exact elapsed duration cannot be established from these lines alone.
- `tail -c 4 SSH.log | od -An -tx1` returned bytes `64 3d 30 29` (ASCII `d=0)`). The final record has no trailing LF; given the earlier `file` result of CRLF line terminators, the file has CRLF-terminated records but an unterminated final record.
- This is a useful reader test requirement: at definitive EOF, a non-empty final record without LF must be handled according to the reader contract; a buffer fragment caused by a non-final read boundary must not be prematurely emitted as a complete record.

Additional independent predicate counts:
| Predicate | Matching lines |
|---|---:|
| Any message beginning with/matching `Failed ` | 198,019 |
| `error:` | 1,126 |
| `fatal:` | 961 |
| `Did not receive identification string` | 838 |
| `Failed none` | 432 |
| `Accepted ` | 182 |

These predicates overlap: `Failed none` is included in the broad `Failed ` count. Do not sum the counts as distinct events. The broad error/fatal counts are string matches, not a fully parsed severity taxonomy. No matches were reported by the supplied expressions for `kex_exchange_identification`, `Unable to negotiate`, `no matching`, `MaxStartups`, `banner exchange`, `Connection from`, or `Disconnected from`; absence in this corpus does not mean these OpenSSH message families are unsupported or impossible.

Parser/catalogue implications:
- Add a distinct authentication-failure subtype for `Failed none`; do not normalize it to `Failed password`.
- Add `Did not receive identification string from <address>` as a pre-identification connection event, not an authentication failure.
- Preserve `error:` and `fatal:` severity prefixes independently from parsed causes such as socket reset. The same record may have both a severity and a transport-error attribute.
- Preserve raw syslog timestamp text and hostname. Do not invent a year or timezone for this corpus.
- The sample's first/last displayed timestamps are not enough to determine exact coverage, ordering across year rollover, or elapsed time. Record them as observed endpoints only.

### 14.8 Error/fatal variants and repeated successful-authentication groups

Further operator-run extraction of the same local `SSH.log` produced these representative message bodies:

- `error: Received disconnect from <address>: 3: com.jcraft.jsch.JSchException: Auth fail [preauth]`
- `error: Received disconnect from <address>: 14: No more user authentication methods available. [preauth]`
- `fatal: Write failed: Connection reset by peer [preauth]`
- `fatal: Read from socket failed: Connection reset by peer [preauth]`

Interpretation and parser requirements:

- The `error:` prefix is an OpenSSH log-severity label; the message body still describes a received/client-originated disconnect. Preserve the severity and the disconnect direction as separate attributes.
- Preserve the numeric SSH disconnect reason code (examples 3 and 14) and the peer-supplied reason text as separate fields. Do not treat the JSch exception text or “No more user authentication methods available” as a local sshd internal failure.
- The `fatal:` prefix must also be preserved independently from the cause. In the observed examples, the cause is a peer-side TCP reset during a read or write while still in `[preauth]`. This is not evidence by itself that the sshd daemon or host failed, nor proof of an attack.
- The parser should recognize the underlying `Received disconnect` grammar both with and without a leading severity prefix, emitting one normalized disconnect event per raw record (not separate error and disconnect events).
- Keep transport operation (`Read` / `Write`), socket cause (`Connection reset by peer`), OpenSSH severity and authentication phase as distinct attributes.

The operator also grouped `Accepted` records by authentication method, username and source address, deliberately omitting source port. The highest observed groups were:

| Accepted-password account | Source address | Matching records |
|---|---|---:|
| hxu | 111.222.107.90 | 25 |
| fztu | 119.137.63.195 | 14 |
| curi | 61.187.54.9 | 12 |
| curi | 137.189.241.248 | 11 |
| curi | 137.189.90.232 | 10 |
| fztu | 119.137.62.123 | 9 |
| zachary | 218.17.80.182 | 7 |
| curi | 222.240.177.42 | 7 |
| jmzhu | 222.125.40.98 | 6 |
| jmzhu | 113.116.236.34 | 6 |

These are repeated accepted-authentication log records grouped by a textual key, not proven unique TCP connections, concurrent sessions or malicious activity. Repeated records may represent reconnects or repeated logins. Further correlation must use the syslog timestamp, sshd PID, source port, session-open/close records and other available connection context. Do not pair records by adjacency alone.

The corpus therefore adds two important modeling constraints: (1) log severity and security impact are separate dimensions; (2) accepted authentication is an outcome event, while session establishment and subsequent activity are separate evidence. A successful login should not be labeled malicious solely because it repeats or comes from an unfamiliar address.

### 14.9 Authentication-to-session correlation by PID and username

A further operator extraction displayed accepted-password, PAM session-open and PAM session-close records for selected accounts, retaining the original syslog timestamp and sshd PID. The corpus contains directly observed same-PID sequences, for example:

```text
Dec 10 09:32:20 LabSZ sshd[24680]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2
Dec 10 09:32:20 LabSZ sshd[24680]: pam_unix(sshd:session): session opened for user fztu by (uid=0)
Dec 10 09:45:06 LabSZ sshd[24680]: pam_unix(sshd:session): session closed for user fztu
```

This is a strong local correlation candidate: timestamp order, PID and username agree. It is not a universal guarantee that every accepted authentication produces a PAM session-open record, or that all lifecycle records will be present in a partial log.

For the nine accounts included in the operator's aggregate, the counts were:

| User | Session opened | Session closed |
|---|---:|---:|
| curi | 63 | 67 |
| hxu | 38 | 38 |
| fztu | 30 | 30 |
| jmzhu | 25 | 21 |
| zachary | 7 | 7 |
| suyuxin | 11 | 11 |
| yuewang | 4 | 4 |
| xxchen | 3 | 3 |
| tzhao | 1 | 1 |
| **Total** | **182** | **182** |

The global totals balance, but per-user totals do not: curi has four more close records than open records, while jmzhu has four more open records than close records. This is direct evidence that aggregate equality must not be used to infer per-user pairing. Possible explanations include incomplete records, overlapping sessions, log-boundary effects or other lifecycle behavior; this sample alone does not determine which explanation applies.

Parser/correlation requirements:

- Keep authentication success, PAM session open and PAM session close as distinct event types.
- Retain timestamp, sshd PID, username, source address and source port whenever present.
- Use PID + username + event ordering as a strong within-process correlation key, while accounting for PID reuse after process exit or daemon restart. PID alone is not a durable session identifier.
- Do not pair by username alone, by adjacency alone, or by equality of aggregate open/close counts.
- Represent unmatched opens/closes and missing lifecycle evidence explicitly; do not silently discard or fabricate counterpart events.
- A successful authentication without a corresponding session-open record in the available log must remain an authentication success with session state unknown/unobserved, not be upgraded to a confirmed interactive session.
- The displayed operator output was truncated to 300 lines and selected five accounts, so it is illustrative rather than a complete per-PID census.

## 14.10. Third-corpus failed-password distribution by account and source

The operator's local `SSH.log` analysis combines explicit `Failed password` records with syslog-compressed `message repeated N times` summaries. The summary count is added as represented failures; these are represented log events, not independently verified connections or unique attack sessions.

Account distribution:
- `root`: 323,827 represented failures from 588 distinct source IPs (about 93.97% of the 344,627 represented failures counted by this extraction).
- `admin`: 8,073 from 440 source IPs.
- Other accounts are substantially lower in this corpus (next examples: `test` 543, `oracle` 489, `support` 486).

Source distribution reveals two different patterns:
- High-volume, single-account sources: e.g. `59.63.188.30` generated 86,294 represented failures against one account; `58.242.83.25` generated 43,147 against one account.
- Higher username-diversity sources: `115.238.230.180` generated 839 represented failures across 158 distinct usernames; `119.7.221.129` generated 1,650 across 113 usernames; `183.62.140.253` and `139.219.191.138` each generated 10,852 across 51 usernames.

Interpretation:
- Keep account failure volume, source-IP volume, and distinct usernames per source as separate features.
- The high-diversity examples are candidates for spraying-like behavior or username enumeration, not proof of password spraying. Standard sshd failure logs do not reveal whether the same password was reused.
- The high-volume single-account examples are consistent with concentrated brute-force activity, but temporal distribution and session boundaries are still needed.
- Counts are corpus-specific, extracted from exact `Failed password` message forms and syslog repetition summaries. They are not calibrated detection thresholds and must not be used as universal blocking rules.
- The source file remains local; no raw log or IP list has been committed as a reference sample.


### 14.11 Temporal distribution and source diversity by day

The operator's temporal extraction combines explicit `Failed password` records and syslog-compressed repetition summaries. The original AWK month conversion used `index("JanFeb...Dec", month) / 3`, so the displayed month keys are zero-based after integer formatting: `00` = January and `11` = December. The date labels below are interpreted with that correction. The file's observed Dec-to-Jan boundary is retained; year and timezone remain unknown.

Observed concentration points:
- Highest explicit-record minute: 74 at Dec 12 04:28; adjacent minutes also show 71 at 04:27 and 73 at 04:29. This is a short high-density burst in the logged records.
- Other high explicit-record minutes include Dec 10 13:21 (66), Dec 17 02:06 (64), Jan 2 09:28 (58), Jan 2 09:27 (57), and Jan 3 04:40 (56).
- Highest explicit-record hours include Jan 3 02:00 (2,534), Jan 3 01:00 (2,509), Jan 3 03:00 (2,448), Dec 10 13:00 (2,413), Jan 3 04:00 (2,321), and Dec 12 04:00 (2,165).
- Daily output shows both explicit records and repetition-summary counts. For example, Jan 4 has 14,822 explicit records and 62,567 represented repetitions across 12,520 summary records; Dec 31 has 2,445 explicit records and 4,596 represented repetitions across 923 summary records. These are counts from this extraction, not unique sessions.

Source diversity by date:
- Jan 5: 115.238.230.180 appears against 158 distinct usernames with 839 represented failures.
- Jan 4: 218.4.104.194 appears against 134 usernames with 168 represented failures.
- Dec 18: 87.120.255.161 appears against 123 usernames with 163 represented failures.
- Dec 12: 42.159.145.29 appears against 121 usernames with 384 represented failures.
- Jan 4 and Jan 3: 119.7.221.129 appears against 113 usernames with 439 represented failures on each date in this extraction.
- Dec 30: 139.219.191.138 appears against 51 usernames with 10,852 represented failures.
- Dec 10: 183.62.140.253 appears against 51 usernames with 10,852 represented failures.

Interpretation and limitations:
- Separate explicit-line rate, repetition-summary volume, source attempt volume and distinct-target diversity. They measure different things.
- The high-density minutes/hours are counts of explicit records only; compressed repetitions are intentionally not distributed into their original event minutes because the summary line does not expose those exact timestamps.
- Repetition counts are attributed to the timestamp of the syslog summary record. They may represent events suppressed over an interval, so they are not precise event-time assignments and can distort per-minute, per-hour and per-day attribution near interval boundaries.
- Source/day aggregates likewise inherit the summary record's timestamp. Treat them as log-record-time aggregates, not exact attack-session timelines.
- The corpus crosses a visible Dec-to-Jan boundary, but without year/timezone the exact elapsed duration and UTC ordering cannot be asserted. Preserve the raw timestamp and add a normalized timestamp only when external context establishes the missing fields.
- High distinct-username counts are spraying-like/enumeration candidates, not proof of password reuse. No threshold or automatic blocking rule is derived from these observations.
- The month-key offset is an analysis-script defect, not a parser finding. Future analysis must use an explicit month map (Jan=1 ... Dec=12) and chronological sorting across year rollover.


## 15. Initial parser implementation: expanded event catalogue

The first parser implementation is being extended against the observed third-corpus message families. The current C event taxonomy now distinguishes:

- Authentication outcomes: failed password, failed `none`, accepted password/public-key/keyboard-interactive, invalid user.
- PAM evidence: authentication failure, `check pass; user unknown`, aggregated `N more authentication failures`, and `PAM service(sshd) ignoring max retries`.
- Connection lifecycle: client-originated `Received disconnect`, server-originated `Disconnecting:`, connection closed/disconnected, and missing SSH identification string.
- DNS consistency warning: reverse-mapping failure with a separately extracted IP address. This is a warning/evidence item, not an attack verdict.
- Session lifecycle: PAM session opened/closed.
- OpenSSH severity: `error:` and `fatal:` are retained in a separate severity field. A severity-prefixed client disconnect remains a received-disconnect event; a generic fatal record remains an sshd-fatal event. Severity is not itself a maliciousness score.

Synthetic regression cases use documentation-only TEST-NET IPv4/IPv6 addresses. The raw `message` field retains the original severity prefix while the event type is determined from the message body. The taxonomy is an initial vertical slice; transport operation/cause, pre-authentication phase, protocol negotiation, and strict RFC3164/RFC5424 envelope support remain future work. Structured peer disconnect reason-code/text extraction is now implemented in a follow-up change and awaits FreeBSD validation.

The expanded taxonomy and tests are committed but have not yet been validated by the operator on FreeBSD. Do not mark R3/R4 complete until the updated branch passes a clean build and test run, followed by broader malformed-input and fuzz coverage.


### 15.1 Strict syslog envelope validation

The parser's first envelope implementation accepted only the traditional yearless RFC3164-like form used by the current samples:

`Mon DD HH:MM:SS hostname sshd[PID]: message`

and the corresponding `sshd-session[PID]:` process name. A hardening pass now validates the envelope before classification:

- Month must exactly match one of the twelve English three-letter month names.
- Day must be numeric and within the month-specific range. February 29 is accepted because the syslog envelope omits the year; February 30 and 31 are rejected.
- Time must be exactly `HH:MM:SS`, with hour 00–23 and minute/second 00–59.
- Hostname must be non-empty and fit the fixed event buffer; it is not silently truncated.
- Process token must have exact `sshd[decimal-PID]:` or `sshd-session[decimal-PID]:` syntax. PID must be non-zero decimal and fit the PID field / signed 32-bit process-ID range.
- Message body must be non-empty and fit the fixed message buffer. Overlong bodies are rejected rather than silently truncated. Embedded CR/LF inside the message is rejected; a normal terminal LF or CRLF is stripped.
- The parser retains the raw yearless timestamp text; it does not invent a year or timezone.

Synthetic regression tests cover invalid month/day/time/PID/process syntax, month-specific day limits, leap-day acceptance, embedded line breaks and oversized message bodies. This remains a deliberately narrow RFC3164-like parser, not full RFC3164/RFC5424 support. Hostname character grammar, syslog priority/version headers, timezone/year handling and fuzz testing remain open. The hardening commit is awaiting operator validation on FreeBSD.


### 15.2 FreeBSD validation and fuzz harness

The strict envelope implementation passed the operator's FreeBSD 15.1 validation after correcting CR/LF character constants: `make clean`, production `make` with no compiler warnings, and `make test` with all applicable non-root tests passing. The root-only IPC test was skipped because the run was unprivileged; this does not change the separate I4 status.

The initial `tests/fuzz_ssh_parser.c` harness completed a 60-second run on Clang 19.1.7 with 26,842,940 executions, 96 coverage counters and 232 features, without a crash or sanitizer report. A subsequent review identified that the original harness called the NUL-terminated API, meaning an embedded NUL could hide trailing bytes from the parser. That run therefore did not establish binary-input coverage.


### 15.3 Explicit-length parsing and first fuzz findings

The parser now exposes `ssh_parse_record_n(const void *data, size_t length, struct ssh_event *event)`. It rejects empty input, embedded NUL bytes and records longer than 4096 bytes, copies accepted input into a bounded NUL-terminated working buffer, and then applies the existing strict syslog grammar. The legacy `ssh_parse_record(const char *, ...)` remains as a compatibility wrapper. The fuzz harness now passes the original byte array and explicit length, so bytes after an embedded NUL are no longer invisible.

The same review hardened numeric port extraction: decimal accumulation checks the 65535 bound before multiplication/addition, preventing unsigned wraparound on very long digit sequences. Username extraction no longer silently truncates an oversized username into a different-looking identity; the username field remains unavailable while other independently parsed evidence (such as source address) can still be retained. Decimal range parsing also guards the digit-versus-maximum comparison before subtraction.

Synthetic regression tests cover embedded NUL rejection with trailing data, valid non-NUL-terminated byte slices, very long decimal ports and usernames exceeding the fixed field. These changes were validated by the operator on FreeBSD 15.1 at commit `4ec5c0e`, including a repeat 60-second length-aware fuzz campaign; results and limitations are recorded in section 15.4. The follow-up seeded corpus is a separate, not-yet-validated change.


### 15.4 Explicit-length parser validation and seeded fuzz corpus

The operator validated commit `4ec5c0e` on FreeBSD 15.1:
- `make clean` and production `make` completed without compiler warnings.
- `make test` passed all applicable non-root tests: SSH parser, PF, SSH log rotation, storage and address manager. The IPC integration test correctly skipped because the run was unprivileged; its separate root-only timeout issue remains tracked under I4.
- `make fuzz-ssh` used Clang 19.1.7 with libFuzzer, AddressSanitizer and UndefinedBehaviorSanitizer. The length-aware harness passed the original byte array and explicit length into `ssh_parse_record_n()`, rather than allowing an embedded NUL to hide trailing bytes.
- The 61-second run completed 29,924,832 executions, reached 70 coverage counters and 194 features, and reported no crash or sanitizer finding.

The campaign began without a seed corpus. The fuzzer's reported peak RSS reached approximately 573 MiB; this is the instrumented fuzz process, not the production daemon, but it should be monitored during longer campaigns and when running on constrained systems.

A sanitized synthetic seed corpus has now been added under `tests/fuzz_ssh_corpus/` with 20 records using documentation-only TEST-NET IPv4/IPv6 addresses. It covers failed/accepted authentication methods, invalid users, PAM evidence, reverse-DNS warnings, missing identification, client/server disconnects, connection closure, session lifecycle, severity-prefixed disconnects and fatal transport errors. The `make fuzz-ssh` target now passes this directory to libFuzzer so mutations begin from valid parser paths rather than only arbitrary short bytes.

The operator subsequently ran the seeded campaign on FreeBSD 15.1 after the parser review fixes in commits `a7f025e` and `5df1ea6`:
- Clean production build and all applicable non-root `make test` targets passed without compiler warnings. The root-only IPC integration test skipped because this run was unprivileged; I4 remains open.
- The 61-second seeded fuzz run completed 4,426,609 executions, reached 405 coverage counters and 1,096 features, and reported no crash or ASan/UBSan finding. Peak instrumented-process RSS was approximately 580 MiB.
- Coverage increased from the earlier seeded run's 391 counters to 405 after the parser hardening. Feature count changed from 1,099 to 1,096; libFuzzer's corpus reduction and feature accounting mean these figures should be treated as campaign observations, not a monotonic quality score.
- Review fixes now reject embedded CR/LF anywhere in the record envelope or body (while permitting one normal trailing LF, CRLF or CR terminator) and avoid silently truncating oversized PAM session usernames. Dedicated regression tests passed.

The first fuzz target version had pointed libFuzzer directly at the tracked seed directory and produced 1,083 untracked mutations alongside the 20 checked-in seeds. The operator removed only untracked files with `git clean -fd -- tests/fuzz_ssh_corpus`, then verified exactly 20 files, zero untracked files and no Git changes. The target was hardened to copy immutable seeds into a disposable `mktemp` directory and remove that directory on exit, so future fuzz runs do not mutate the source corpus.

The 20 seed files remain synthetic and use documentation-only TEST-NET IPv4/IPv6 addresses; no raw user log data or observed source IP inventory is committed. R5 remains open for broader message-shape coverage, additional negative/false-positive cases and longer fuzz campaigns. A successful fuzz run is useful robustness evidence, not proof of correctness or security.


### 15.5 SSH disconnect reason codes and peer-supplied text

The parser now extends `SSH_EVENT_RECEIVED_DISCONNECT` with independently bounded fields for:
- source address (IPv4 or IPv6);
- optional source port when the message uses the `port N` form;
- numeric SSH disconnect reason code (accepted range 0–255);
- peer-supplied reason text, excluding a trailing `[preauth]` marker;
- the existing OpenSSH severity field, which remains independent of the normalized event type.

The parser recognizes both observed forms with no source port (for example `Received disconnect from 203.0.113.8: 11: Bye Bye [preauth]`) and forms containing a port (for example `Received disconnect from 203.0.113.9 port 49152: 3: Auth fail [preauth]`). An `error:`-prefixed disconnect remains one `SSH_EVENT_RECEIVED_DISCONNECT` event with error severity. The reason code and text are only marked present when their respective bounded parsing succeeds; malformed/out-of-range codes are not partially accepted. This data is descriptive evidence, not an attack verdict. In particular, text such as `No more user authentication methods available` is peer-supplied disconnect context, not proof of an sshd internal error.

Synthetic tests use TEST-NET addresses and cover reason codes 3, 11 and 14, IPv4/IPv6, optional ports, severity prefixes and malformed numeric codes. The implementation also rejects overlong source-port tokens rather than truncating them into a potentially valid value. Regression coverage includes an eight-digit zero-padded token. Commits: `4e22d39`, `7b02946`, `50ebbcb`, `2dfe587`, `457d54c`. These commits have not yet been validated by the operator on FreeBSD; the next validation must include a clean warning-free build, the full applicable test suite, and the seeded fuzz target. Authentication phase extraction and transport operation/cause remain separate follow-up work.


### 15.6 Follow-up fuzz campaign after disconnect-reason parser changes

After the disconnect-reason extraction changes, the operator supplied the final output of another seeded 61-second libFuzzer campaign:
- 7,221,103 executions completed.
- The recommended dictionary included relevant message fragments such as `Received disconnect from `, `PAM service(sshd) ignoring max retries;`, `more authentication failures;`, `session opened/closed for user`, `rhost=`, `[preauth]`, and authentication method prefixes, alongside binary mutation tokens.
- No crash or sanitizer report appeared in the supplied output excerpt.

This is evidence that the fuzzer continued to exercise message-shaped and malformed byte sequences. The excerpt did not include final coverage/feature/RSS statistics, and it is not a substitute for the new unit tests or a full clean build. The disconnect-reason implementation remains pending explicit confirmation of `make clean && make` and `make test` on FreeBSD. R5 remains open; fuzz success does not prove correctness.


### 15.7 Authentication phase and transport operation/cause

The parser now exposes an intentionally conservative authentication-phase field. It sets SSH_AUTH_PHASE_PREAUTH only when the record contains OpenSSH's explicit [preauth] marker. Records without that marker remain SSH_AUTH_PHASE_UNKNOWN; absence of the marker is not evidence that authentication succeeded or that a session is post-authentication. The raw message is retained unchanged.

Transport classification is represented separately from OpenSSH severity and connection direction:
- Operation: read, write, identification/banner exchange, key exchange, or algorithm negotiation.
- Cause: connection reset, timeout, broken pipe, or EOF.
- A recognized transport operation/cause produces SSH_EVENT_TRANSPORT_ERROR; error/fatal remains independently recorded in the severity field.
- Generic severity-prefixed messages without a recognized transport signature remain SSH_EVENT_SSHD_ERROR or SSH_EVENT_SSHD_FATAL.
- Client-originated Received disconnect, server-originated Disconnecting, ordinary connection closure and the existing missing-identification event retain their own event types. In particular, peer-supplied reason text containing words such as Connection reset must not rewrite a client disconnect into an internal transport error.

Synthetic TEST-NET tests cover explicit/unknown phase, read/write reset, banner timeout, key-exchange identification, broken pipe, EOF, and a disconnect reason that resembles a transport cause. These changes are committed but await operator validation on FreeBSD 15.1. The current operation/cause catalogue is deliberately limited to observed/common signatures; it is not a complete OpenSSH transport taxonomy. Do not infer successful authentication, attack intent, or session state from phase/transport fields alone.


### 15.8 Fuzz harness schema synchronization

The operator validated the authentication-phase and transport-classification changes on FreeBSD 15.1: clean production build, non-root test suite, and `sudo make test` all passed, including root-only IPC. The first seeded fuzz run then stopped on an assertion in `tests/fuzz_ssh_parser.c`: the harness still treated `SSH_EVENT_SSHD_FATAL` as the maximum valid event type, even though `SSH_EVENT_TRANSPORT_ERROR` had been added after it. The reproducer was a valid fatal read-reset record and the assertion rejected the new event enum. This was a stale harness invariant, not a reported memory-safety finding. The harness now accepts `SSH_EVENT_TRANSPORT_ERROR`, checks bounds for auth phase/transport operation/transport cause, and verifies NUL termination of the new disconnect-reason field (commit `1c06d0f`). The operator reran `make fuzz-ssh` against the seeded corpus: 6,332,415 executions completed in 61 seconds with `FUZZ_EXIT=0`; the supplied final output showed no crash or sanitizer report. The campaign therefore clears the stale harness assertion and provides additional parser robustness evidence. It does not establish semantic correctness, full message coverage or absence of all memory-safety defects. R5 remains open for broader message-shape coverage, corpus expansion and longer campaigns.


### 15.9 Transport-classifier false-positive hardening

A review of the first transport classifier found that substring matching could promote an unrelated severity message to a transport event merely because its text mentioned `Connection reset` or `Broken pipe`. Operation signatures are now anchored at the beginning of the message body (read, write, banner exchange, key exchange and negotiation). When no operation is identified, cause-only classification is allowed only when the message itself begins with a recognized transport-cause phrase. Existing direction/lifecycle guards remain in place, so peer-supplied disconnect text cannot override a received-disconnect event.

New synthetic regression tests assert that incidental `Connection reset by peer` and `Broken pipe` wording in unrelated `error:` / `fatal:` diagnostics remains a generic SSHD error/fatal event with unknown transport fields. Existing read/write, banner, key-exchange, timeout, EOF and disconnect-direction cases remain in the suite. Parser commit: `78cfc41`; test commit: `6bbabb9`. These latest changes have not yet been validated on FreeBSD; rerun clean build, full tests and seeded fuzzing before treating this refinement as validated.


### 15.10 FreeBSD validation of transport-classifier false-positive hardening

The operator pulled the changes through commit `775d1fa` and validated the subsequent parser/test commits `78cfc41` and `6bbabb9` on FreeBSD 15.1:

- `make clean` and production `make` completed without compiler warnings.
- `make test` passed all applicable unprivileged tests; the IPC integration test correctly skipped without root.
- `sudo make test` passed, including the root-only IPC socket integration test.
- Seeded `make fuzz-ssh` completed 7,042,600 executions in 61 seconds with `FUZZ_EXIT=0`; the supplied final output contained no crash or sanitizer report.

This validates the newly added false-positive regression cases and the current transport-classifier implementation against the tested corpus. It is not proof of complete OpenSSH message coverage or absence of all parser defects. The operator's `git status --short` showed only expected untracked local sample logs and build artifacts; raw logs remain excluded from Git. The classifier review item is now closed; broader SSHD grammar, schema and corpus coverage remain open.


### 15.11 Production SSH reader integration — FreeBSD validation passed

A code-path review found that the parser had been implemented and fuzzed as a standalone API, but the production SSH tailer still used the older substring-based `ssh_classify()` function. This meant the normalized parser taxonomy was not yet feeding the running daemon. The reader has now been changed to call `ssh_parse_record_n()` and dispatch each valid parsed event through a callback into the core. The core logs normalized event type, severity, authentication phase, PID, username, source address/port and transport operation/cause; unknown message types remain safely unclassified and are not logged as detections. No correlation engine, PF response or automatic blocking is introduced.

The reader now assembles newline-delimited records in a fixed 4096-byte buffer. Partial records are retained between polling cycles; complete records are parsed using explicit lengths, so embedded NUL is rejected. Oversized records are discarded through the next newline, preventing a suffix from being treated as a fresh syslog record. A final unterminated record is flushed only when the file is rotated or the reader shuts down. The existing inode-rotation/copytruncate behavior is retained, with partial-buffer reset on rewrite and pending-record drain on rename.

The rotation integration test now uses valid synthetic syslog envelopes and checks normalized callback dispatch, initial-EOF behavior, append/no-duplicate processing, pending unterminated record on rename, missing-path recovery, copytruncate/regrowth, partial-record completion after a later newline, and oversized-record discard followed by successful parsing of the next record. FreeBSD 15.1 validation passed: `make clean && make` completed without warnings; `make test` passed all applicable tests (IPC skipped as expected without root); `sudo make test` passed all tests including root-only IPC; seeded `make fuzz-ssh` completed 6,688,150 parser executions in 61 seconds with `FUZZ_EXIT=0` and no reported crash/sanitizer finding. The fuzz target exercises the parser API, while reader framing and rotation are covered by `test_ssh_rotation`. R4.1 is closed. Commits: `37b8b17`, `9ac9258`, `5e9fc80`, `2abc58a`, `e325b68`, `7b73db3`, `514be69`, `65397d3`, and header/API correction `3cccd88`.


### 15.12 Integration header/API mismatch found and corrected

The first operator build of the production-reader integration failed in `src/core.c`: the public `include/ssh.h` header remained at the legacy one-argument `ssh_init(const char *)` declaration and did not include `ssh_parser.h`. Consequently the compiler could not see `enum ssh_event_type` or the `SSH_EVENT_*` constants used by the new core callback. This was an integration-header omission, not a parser runtime failure. The header now includes `ssh_parser.h`, declares the `ssh_event_handler` callback type, and exposes the three-argument `ssh_init(path, handler, context)` signature. Fix commit: `3cccd88`. Operator must rerun clean build, unit/integration tests (including root IPC), and seeded fuzz before this integration is considered validated.


### 15.13 FreeBSD validation of production-reader integration

After correcting the public header/API mismatch (section 15.12), the operator reran validation on FreeBSD 15.1. `make clean` and `make` succeeded without warnings. `make test` passed the SSH parser, PF, SSH reader/rotation, storage and address-manager tests; IPC was skipped in the unprivileged run as expected. `sudo make test` passed all tests including root-only IPC socket permissions and client/server round trip. The seeded `make fuzz-ssh` campaign completed 6,688,150 executions in 61 seconds and returned `FUZZ_EXIT=0`, with no crash or sanitizer report in the supplied output. The fuzz target tests the parser API, not the file-reader state machine; the latter's partial-line, oversized-line, append, rename, missing-path and copytruncate behavior is covered by `test_ssh_rotation`. This closes the production parser-reader integration slice only; broader parser grammar and event correlation remain open.


### 15.14 Syslog compressed repetition summaries — FreeBSD validation passed

The operator supplied five real local examples in the form `message repeated 5 times: [ Failed password for root from <IPv4> port <port> ssh2]`. The parser recognizes the strict wrapper `message repeated N times: [ <original SSHD message>]`, validates a positive decimal count without unsigned overflow, requires the closing bracket at end of message, unwraps the enclosed message, and classifies it through the ordinary SSHD message classifier. Malformed wrappers, zero counts, and overflow counts remain unclassified; they are not guessed or partially accepted.

The normalized event retains the outer syslog timestamp, hostname and PID. `is_repetition_summary` marks the record as a summary and `repetition_count` stores N, the number of additional copies represented by the summary. The timestamps of those additional copies are unknown; the outer timestamp is the summary observation time, not an asserted timestamp for each copy. The parser/core do not expand N into fabricated events. Core logging includes both summary flag and count. The first ordinary message emitted before syslog starts summarizing repetitions may already exist in the log; a future correlator must account for that and must not double-count it when combining the original record with the N additional copies.

Synthetic regressions cover the observed failed-password IPv4 form, nested invalid-user IPv6 with `[preauth]`, zero count, decimal overflow, and malformed wrapper. The fuzz harness checks that summary flags and counts remain consistent. Implementation commits: `d6a518f`, `758600b`, `84d343f`, `93cc6fc`, `4c510a2`. The operator validated on FreeBSD 15.1 after pulling through `e28f4df`: `make clean` and production `make` completed without warnings; `make test` and `sudo make test` passed, including root-only IPC; seeded `make fuzz-ssh` completed 6,475,459 executions in 61 seconds with `FUZZ_EXIT=0` and no reported crash or sanitizer finding. This closes the repetition-summary parser slice, not the broader SSHD grammar or correlation engine.

### 15.15 Additional observed invalid-user and reverse-DNS forms

The third local corpus inventory surfaced two message shapes that the parser previously left unclassified:

- `input_userauth_request: invalid user <username> [preauth]`: this is classified as `SSH_EVENT_INVALID_USER`, with `invalid_user=1`, the bounded username when present, and `SSH_AUTH_PHASE_PREAUTH` from the explicit marker. This record has no source address or port in the observed form. It is a distinct log line from `Invalid user <username> from <address>`; those lines may describe the same authentication context and must not automatically be counted as two independent attempts. An absent/empty username remains unavailable rather than being fabricated.
- `Address <address> maps to <hostname>, but this does not map back to the address - POSSIBLE BREAK-IN ATTEMPT!`: this is classified as `SSH_EVENT_REVERSE_DNS_WARNING`, extracting the address only when it is a valid IPv4/IPv6 literal. The full warning suffix is required; similar incomplete wording remains unknown. This is DNS forward-confirmation evidence, not proof of malicious activity.

Synthetic regressions cover the observed IPv4 DNS form, a malformed near-match, a populated invalid username, and an empty username. These parser/test changes are committed as `9e77c60` and `38f78fc`; they await FreeBSD clean-build, full test and seeded-fuzz validation. The raw `SSH.log` and its source-address inventory remain local and are not committed.

### 15.16 FreeBSD validation of additional invalid-user and reverse-DNS forms

The operator pulled the parser/test changes through commit `65be9ff` and validated them on FreeBSD 15.1:
- `make clean` and production `make` completed without compiler warnings.
- `make test` passed all applicable tests; the root-only IPC test correctly skipped in the unprivileged run.
- `sudo make test` passed, including root-only IPC socket permissions and client/server round trip.
- Seeded `make fuzz-ssh` completed 7,180,354 executions in 61 seconds with `FUZZ_EXIT=0`; the supplied output showed no crash or sanitizer report.

This validates the regression cases for `input_userauth_request: invalid user <username> [preauth]` and the strict reverse-DNS mismatch form. The invalid-user request record has no source address/port in the observed shape; the parser does not fabricate either. The two invalid-user message forms and related PAM/authentication records may describe the same underlying attempt, so future correlation must deduplicate cautiously rather than treating every line as an independent login attempt. Reverse-DNS mismatch remains contextual DNS evidence, not an attack verdict. The raw sample corpus and source-address inventory remain local and are not committed. R5.2 is closed; broader SSHD grammar, correlation and false-positive evaluation remain open.

### 15.17 Additional observed SSH protocol and operational messages — FreeBSD validation passed

The residual local corpus inventory identified five message families: 22 `Bad protocol version identification` records, one `Bad packet length`, one `Corrupted MAC on input`, six `Server listening on` records, and one `syslogin_perform_logout: logout() returned an error` record. The inventory grouped by a 140-character prefix, so these are raw matching-record counts, not unique connections or attacks.

The parser now has separate event types for each family. Bad protocol identification preserves the bounded quoted identification payload (including an explicitly empty payload) and extracts a validated source address/port when the standard `from <address> port <port>` suffix is present. The payload is untrusted client input and must not be interpreted as a trustworthy software identity; HTTP, TLS and Telnet-looking bytes are protocol-mismatch evidence, not proof of malicious intent. Bad packet length is accepted only as a positive decimal value within the unsigned 32-bit range and stores the numeric value separately. Corrupted MAC is a distinct protocol-integrity event, not an authentication failure. Server listener startup is operational state and extracts a validated local address/port; syslogin logout error is an operational/accounting error, not an attack classification. Malformed quoted identification and invalid/overflow packet lengths remain unknown.

Synthetic regression tests cover HTTP identification, empty identification, IPv6 source, malformed quoting, valid/overflow packet length, corrupted MAC, IPv4/IPv6 listener addresses, ports and syslogin logout error. The fuzz harness bounds the new enum and checks termination of the added identification buffer. Core logging maps the new event types and packet-length field; no correlation, PF action or automatic blocking is introduced. Implementation commits: 82cbda1, 016e96e, 26816dc, 7e92804, f505ab2. The operator's initial clean production build completed without warnings. After the test-only stale expectation was corrected in commit 3b0e9b1, FreeBSD 15.1 validation passed: `make test` and `sudo make test` both passed, including root-only IPC; seeded `make fuzz-ssh` completed 7,391,561 executions in 61 seconds with `FUZZ_EXIT=0` and no crash or sanitizer report in the supplied output. This validates the tested message shapes and regressions, not complete OpenSSH-version coverage or the absence of all parser defects. Raw SSH.log remains local and is not committed. R5.3 is closed; cross-version semantic review and additional negative cases remain follow-up work.


### 15.18 OpenSSH 10.0 authentication helper process name

OpenSSH 10.0 moved the user-authentication protocol phase from the per-connection `sshd-session` binary into a separate `sshd-auth` helper. The official OpenSSH 10.0 release notes state that some log messages may consequently originate from `sshd-auth` rather than `sshd-session` (see https://www.openssh.org/releasenotes.html, OpenSSH 10.0, “Potentially-incompatible changes”). The parser previously accepted only `sshd[PID]` and `sshd-session[PID]`, so valid authentication records tagged `sshd-auth[PID]` could be rejected at the syslog-envelope stage before message classification.

The envelope validator now also accepts the exact `sshd-auth[decimal-PID]:` process token and applies the same nonzero, bounded PID validation. Synthetic regressions cover both `Failed password` and `Accepted publickey` records with IPv6 source address and port, plus rejection of a non-decimal sshd-auth PID. Parser commit: `ec560f4`; tests commit: `b7eea58`. These tests are pending operator validation on FreeBSD 15.1. No process relationship is inferred between `sshd-auth` and `sshd-session`; success-after-failure continues to require the exact PID/port/address/account tuple actually present in the records.

### 15.19 Strict port-token boundaries in operational SSH events

A parser review found that three non-authentication message paths extracted a decimal prefix from a port token without validating the token boundary: listener startup (Server listening on), protocol-identification mismatch (Bad protocol version identification), and peer disconnect (Received disconnect). A malformed value such as 22junk could therefore be exposed as port 22 in the normalized event.

The parser now requires a complete 1–5 digit token and a context-appropriate terminator. Listener startup permits the terminal period used by OpenSSH's Server listening on ... port 22. form; protocol-identification endpoints require end-of-message or whitespace; disconnect endpoints permit the colon that introduces the SSH disconnect reason code. All paths still apply the numeric range check 1–65535. Invalid suffixes leave the port unavailable rather than accepting a numeric prefix.

Synthetic regressions cover 22junk in all three message families and retain positive coverage for the normal terminal-period listener format and disconnect reason parsing. Parser commit: 0221c38; test commit: 43c60cb. Operator validated on FreeBSD 15.1 after pulling through 957ab97: warning-free clean production build, `make test`, `sudo make test` (including root-only IPC), and seeded fuzz campaign (6,608,801 executions in 61 seconds; no crash or sanitizer report in the supplied output). No detector thresholds, PF behavior, daemon configuration, or production logs were changed.

### 15.20 Strict packet-length token boundary

A follow-up parser review found that `parse_packet_length()` accepted a decimal
prefix whenever the next character was a period, even if arbitrary non-whitespace
text followed it. That could turn a malformed token such as
`Bad packet length 1819045217.junk` into a valid numeric field.

The parser now accepts the number only when the token ends at NUL or whitespace,
or when a terminal period is followed by NUL/whitespace. This preserves the
observed OpenSSH form `Bad packet length 1819045217. [preauth]` while rejecting
the malformed suffix. Regression tests cover both the malformed suffix and a
valid terminal period. FreeBSD operator validation is pending.

### 15.21 Strict endpoint address tokens

Review found that the shared endpoint extractor removed a trailing period from
the address token before validating it as an IP literal. This could accept
malformed values such as `203.0.113.8.` as a valid address, even though the
message grammar supplies a bare IP token. The extractor now validates the
complete address token without punctuation trimming. Regression cases cover
both protocol-identification source endpoints and listener startup addresses;
the adjacent port remains independently parsed. The operator validated
this change on FreeBSD 15.1: warning-free clean production build, `make test`,
and `sudo make test` all passed, including the root-only IPC socket permission
and client/server round-trip checks. The seeded SSH fuzz campaign completed
7,557,278 executions in 61 seconds with no crash or sanitizer report in the
supplied output. No production configuration, PF behavior, automatic blocking,
or raw log data was changed.


### 15.22 Standalone invalid-user diagnostic flag

A code-path audit found an inconsistency between two observed OpenSSH
invalid-account message families. The parser classified
`Invalid user <name> from <address>` as `SSH_EVENT_INVALID_USER`, but left
the normalized `invalid_user` flag unset. The separate
`input_userauth_request: invalid user <name> [preauth]` path already set
that flag.

The standalone diagnostic now sets `invalid_user` as well. A synthetic
regression checks the event type, flag, username, IPv4 address and source
port. This is a parser metadata consistency fix, not a change to detection
semantics: the SSH detector deliberately counts only explicit
`SSH_EVENT_FAILED_PASSWORD` records as authentication attempts, so an
`Invalid user` diagnostic alone must not increment brute-force or account
enumeration evidence. Parser commit: eb00290; test commit: f0a4731. The operator validated this on FreeBSD 15.1: after `make clean`, `make test` rebuilt the production binary and test executables without warnings and passed all unprivileged tests (IPC skipped as expected); `sudo make test` passed all tests including root-only IPC socket permissions and client/server round trip. Seeded `make fuzz-ssh` completed 6,887,787 executions in 61 seconds with no crash or sanitizer report in the supplied output. This closes the standalone invalid-user flag consistency regression only; it does not change detector semantics or close the broader parser audit.

A follow-up detector-boundary regression now feeds eight synthetic standalone `SSH_EVENT_INVALID_USER` diagnostics, each with a distinct username and the same TEST-NET source, directly into the detection engine. It asserts that these diagnostics do not increment `auth_failures_observed`, occupy the authentication-observation ring, or trigger invalid-account enumeration. This protects the semantic boundary: invalid-user diagnostics are useful parser metadata, but only explicit `SSH_EVENT_FAILED_PASSWORD` records are authentication-attempt evidence for the current rules. Test commit: 416f8f7. The operator validated this detector-boundary regression on FreeBSD 15.1: the clean production build completed without compiler warnings, `make test` passed all unprivileged tests (IPC skipped as expected), and `sudo make test` passed all tests including root-only IPC socket permissions and client/server round trip. No fuzz rerun was needed because this was a detector-test-only change. The regression is validated; no production detector behavior was changed.


### 15.23 Strict username token handling in input_userauth_request

A final identity-token review found that the input_userauth_request: invalid user ... parser path copied only the first whitespace-delimited token and silently ignored any additional text. A malformed record such as `invalid user bad account [preauth]` could therefore expose `bad` as though it were the complete username. The parser now exposes the username only when it is a single token followed by end-of-message or the optional `[preauth]` marker; malformed extra tokens leave the username unavailable while preserving the invalid-user event and preauth metadata. Synthetic regressions cover the malformed two-token form and the normal one-token form. Parser commit: `79dff26`; test commit: `d00aa66`. Operator validation on FreeBSD 15.1 passed after pulling the corresponding audit update: clean build, `make test`, `sudo make test` including root-only IPC, and seeded fuzzing (6,332,415 executions in 61 seconds, exit 0, no crash or sanitizer report in the supplied output). No detector thresholds, PF behavior, production configuration, daemon, or logs changed.


### 15.24 Strict PAM session username token handling

A parser review found that the PAM session-opened/session-closed paths copied the first whitespace-delimited token and ignored any remaining text. Malformed text such as `session opened for user bad account by (uid=0)` could therefore expose `bad` as a session identity. The parser now requires a single username token followed only by end-of-message or the exact optional `by (uid=N)` attribution. It preserves the session event classification while leaving the username unavailable for malformed suffixes. Synthetic regressions cover malformed open/close identities and a valid close attribution. Parser commit: `d7f68a9`; test commit: `331e5b4`. Operator validation on FreeBSD 15.1 passed after pulling the corresponding audit update: clean build, `make test`, `sudo make test` including root-only IPC, and seeded fuzzing (6,604,944 executions in 61 seconds, exit 0, no crash or sanitizer report in the supplied output). No detector thresholds, PF behavior, production configuration, daemon, or logs changed.


### 15.25 Terminal preauth marker in received-disconnect reasons

A grammar review found that the received-disconnect parser searched for the first ` [preauth]` substring and treated everything after it as ignorable. A malformed record such as `Bye Bye [preauth] extra` could therefore expose a truncated reason and reason code as if the suffix were valid. The parser now accepts the marker only when it is the exact terminal suffix. If text follows it, the event and independently parsed endpoint remain available, but reason code/text metadata are withheld. Synthetic regressions cover trailing junk after the marker. Parser commit: `8fedde5`; test commit: `3789189`. Operator validation on FreeBSD 15.1 passed after pulling the corresponding audit update: clean build, `make test`, `sudo make test` including root-only IPC, and seeded fuzzing (6,656,493 executions in 61 seconds, exit 0, no crash or sanitizer report in the supplied output). No detector thresholds, PF behavior, production configuration, daemon, or logs changed.



### 15.26 Joint validation of received-disconnect endpoint and reason suffix

A consistency review found that the received-disconnect parser could reject an
invalid source port but still accept a following reason code when the malformed
port token ended immediately before the reason delimiter. This was inconsistent:
a junk-suffixed port already prevented reason parsing, while an oversized
numeric port could leave the reason code available.

The parser now treats an explicitly supplied port and the subsequent reason
suffix as one grammar unit. The port must be a complete decimal token in the
range 1–65535 and fit the parser's bounded token buffer; otherwise the
disconnect event and independently validated address remain available, but
port, reason code and reason text are withheld. Synthetic regressions cover
an oversized token, port zero and port 65536, while valid IPv4/IPv6 disconnect
forms remain covered. Parser commit: `34a0084`; test commit: `ad9d0d3`. Operator validation on FreeBSD 15.1 passed after pulling through `dfc7e39`: clean build, `make test`, `sudo make test` including root-only IPC, and seeded fuzzing (6,916,349 executions in 61 seconds, exit 0, no crash or sanitizer report in the supplied output). No detector thresholds, PF behavior, production configuration, daemon, or logs changed.



### 15.27 SSH reader exact record-size boundary — FreeBSD validation passed

The SSH reader discards records larger than its 4096-byte framing buffer
through the next newline and preserves the following record. The regression
sends a 4096-byte record and confirms it reaches the parser (where its
oversized message field is rejected), then sends a 4097-byte record and
confirms the reader counts it as oversized and discards it through the
newline. A valid record immediately after the oversized line is dispatched,
proving framing resynchronization.

The initial FreeBSD run exposed a test-accounting defect, not a reader defect:
the 4096-byte case correctly incremented `records_malformed`, but a later
assertion still expected the old total. The expected total was corrected to
include both the boundary record and the synthetic invalid syslog record.
Test correction: `169203a`; research update: `912c546`.

Operator validation on FreeBSD 15.1 after pulling through `3d6283c`:
`make clean`, warning-free `make`, `make test` (all unprivileged tests
passed; IPC skipped without root), and `sudo make test` (all tests passed,
including root-only IPC permissions and client/server round trip). The
4096/4097-byte framing regression passed. No production reader behavior was
changed.


### 15.28 Configuration parser bounds and stream-close handling — FreeBSD tranche validation

The configuration parser now reads physical lines byte-by-byte, rejects embedded NUL bytes and lines exceeding its 1023-byte payload limit, rejects duplicate and unknown keys, and validates strict decimal poll intervals and PF table identifiers. The operator validated this tranche on FreeBSD 15.1: clean production build without warnings, full `make test`, and `sudo make test` all passed, including root-only IPC. The configuration-path contract was reviewed: SSH log and application log paths are bounded, nonempty strings and remain relative-path capable for compatibility; storage and control-socket paths must be absolute. Ownership, permissions, symlink handling, directory traversal and replacement races are separate filesystem-safety work under SSH-10. A follow-up change makes a failed `fclose()` invalidate an otherwise successful parse; that specific close-error change is awaiting operator validation. No production configuration or service was changed.


### 15.29 Initial filesystem and path-safety audit (SSH-10)

A source-level review of the current startup and file-access paths identified several areas requiring explicit policy and isolated regression coverage before hardening:

- The configuration loader uses `fopen(path, "r")`; it does not currently reject a symlink, verify that the opened object is a regular file, or validate owner/mode of the configuration file.
- The application logger uses `fopen(path, "a")`; it follows symlinks and does not verify the opened object's type, owner or permissions.
- The SSH reader uses `fopen(path, "r")` both initially and after rotation. It follows symlinks and does not verify that the opened descriptor is a regular file. Rotation checks device/inode identity after a path `stat()`, but the path can change between checks and open.
- Storage checks the configured directory's final component with `lstat()`, requires a directory owned by the effective user, and applies mode 0700. Storage data files use `O_NOFOLLOW` where available, then validate regular-file type and owner and apply mode 0600. Parent path components are not individually verified, so ancestor symlinks and directory replacement races need review.
- IPC checks an existing final path with `lstat()`, requires a root-owned socket before stale-socket removal, binds under umask 077 and applies mode 0600. Parent directory trust and path-component replacement/races remain assumptions to document or eliminate.
- No PID-file path or PID-file implementation was found in the reviewed configuration and startup flow; do not invent one as part of this audit.

These are review findings, not claims that an exploit has been demonstrated. The daemon's root-only IPC requirement means ownership and privilege policy must be explicit. Before changing behavior, define compatibility for custom test paths and expected production owners/modes; add temporary-directory tests for symlinks, non-regular files, wrong owners where feasible, permissive modes, ancestor components, and rotation replacement. Do not test against or change the live `/var/log/auth.log`, active socket, production storage, or service. No code, production configuration, PF state, or file permissions were changed in this audit slice.


### 15.30 Initial configuration-file open hardening (SSH-10)

The configuration loader previously used `fopen(path, "r")`, which followed a
symlink at the final path component and did not verify the type of the object
actually opened. It now uses `open(O_RDONLY | O_NOFOLLOW)`, then `fstat()`
on that descriptor and rejects anything that is not a regular file before
wrapping the descriptor in a stdio stream. This avoids a pathname
`stat()`/open mismatch for the final component. It does not yet validate
owner or mode, and it does not claim to secure ancestor directory components.
Regression tests create disposable temporary paths and assert rejection of
both a symlink and a directory. Implementation: `aa1bbaf`; tests:
`4b4bb9d`. FreeBSD operator validation is pending. No production
configuration, permissions, service, PF state, or log files were changed.


### 15.31 SSH reader descriptor-first opens and rotation checks (operator validation pending)

The SSH log reader previously used `fopen(path, "r")` for both its initial
source and rotated files. It now opens with `O_RDONLY | O_NOFOLLOW`, checks
the descriptor with `fstat()`, and accepts only regular files before
converting the descriptor to a stream. Rotation now securely opens the current
pathname first and compares the validated descriptor's device/inode with the
currently-followed descriptor. This removes the prior pathname-`stat()` then
`fopen()` sequence and prevents the reader from following a final-component
symlink during initial open or rotation. The existing drain-before-switch and
copytruncate/regrowth behavior is retained.

Synthetic reader tests now reject both a symlink source and a directory source
in a disposable temporary directory. These tests do not touch
`/var/log/auth.log`. Implementation commit: `b0fd8f7`; test commit:
`b816385`; audit checklist update: `022ee05`. FreeBSD operator validation is
pending. This tranche does not yet validate file owner/mode, protect ancestor
directory components, or harden the application logger, storage ancestors or
IPC parent directory. A path that cannot be securely opened is treated as
temporarily unavailable; the existing descriptor is retained until a valid
replacement path is observed. No production configuration, permissions,
service, PF state, or log files were changed.



### 15.31 Initial application-log open hardening (SSH-10)

The application logger previously used `fopen(path, "a")`, which followed a
symlink at the final path component and did not verify the type of the object
opened. It now opens with `O_APPEND | O_CREAT | O_NOFOLLOW`, validates the
opened descriptor with `fstat()`, and rejects objects that are not regular
files before converting the descriptor to a stdio stream. Newly created log
files request mode 0600; this does not change the mode of an existing file.
Ownership and existing-file permission policy remain open and must be defined
before this work is considered complete.

Isolated tests cover successful append to a regular temporary file, rejection
of a final-component symlink without modifying its target, and rejection of a
directory. The test is included in `make test`. Implementation: `c1ffb25`;
test: `be382ca`; Makefile integration: `4a208c3`. FreeBSD operator
validation is pending. No production log path, permissions, service, PF state,
or raw log data was changed.


### 15.32 SSH reader polling after EOF

A FreeBSD 15.1 operator run exposed that a record appended after the reader
had reached EOF was not consumed by a subsequent `ssh_process()` call. The
file size had increased, but the record and its unknown-event counter remained
invisible even after a second poll. The reader now clears stream indicators
and performs `fseeko(stream, 0, SEEK_CUR)` before each polling read. This
synchronizes the stdio stream at its current logical offset and resets EOF
state before checking for newly appended bytes. A focused regression asserts
that an appended synthetic unclassified record is consumed in the very next
poll and increments both the parsed and unknown counters. FreeBSD operator
validation is pending; this is a targeted reader fix, not evidence that the
full SSH-10 tranche is validated. No production log, service, PF state or
configuration was changed.


### Authentication progress outcomes

OpenSSH's `auth_log()` emits three distinct non-failure/success outcomes: `Postponed` when an authentication method is deferred and `Partial` when a method succeeds but additional authentication is still required; otherwise it emits `Accepted` or `Failed`. The emitted record shares the method/submethod, username, source address and port envelope. AirBotz now represents `Partial` and `Postponed` with distinct generic event types and a normalized `auth_result`, while retaining the normalized `auth_method` and bounded identity/endpoint extraction. The first focused fixtures cover public-key partial and postponed records. These outcomes are not authentication failures and must not enter password-failure detection. Implementation: `20bdd6e`, `4427d06`, `6f1abd3`; tests: `020df77`. Operator validation is pending. Source reference: OpenSSH portable `auth.c` `auth_log()` format and outcome selection, https://github.com/openssh/openssh-portable/blob/master/auth.c.


### Post-authentication PAM policy and session failures

OpenSSH's authentication path can log an authentication method as accepted and then deny the account during the subsequent PAM account check. The upstream `auth2.c` calls `fatal("Access denied for user %s by PAM account configuration", ...)` when that check fails; this is not a failed-password event and must not be counted as one. AirBotz now classifies that exact message as `SSH_EVENT_PAM_ACCOUNT_DENIED` and extracts only a single-token username followed by the exact policy-denial suffix, permitting the optional terminal `[preauth]` marker. Malformed multi-token identities remain unavailable.

The parser also classifies fatal `PAM: pam_open_session():` and `PAM: pam_setcred():` messages as `SSH_EVENT_PAM_SESSION_ERROR`, rather than collapsing them into a generic sshd fatal event. These are post-authentication/session setup failures and are not authentication failures. Existing `SSH_EVENT_SESSION_OPENED` / `SSH_EVENT_SESSION_CLOSED` events remain separate lifecycle evidence and are recognized only when the message begins with the exact `pam_unix(sshd:session): session opened|closed for user ` envelope; incidental mentions inside unrelated diagnostics remain unclassified as session events; an `Accepted` authentication record alone is not treated as proof that a PAM session opened successfully.

Implementation: `43579d0`, `178d39c`, `67b275c`; focused regression: `783a891`. Operator validation pending. Upstream format/control-flow references: OpenSSH portable [`auth2.c`](https://github.com/openssh/openssh-portable/blob/master/auth2.c#L2456-L2514) and [`auth.c`](https://github.com/openssh/openssh-portable/blob/master/auth.c#L440-L485).


## 7.2 MaxStartups and per-source connection limiting

OpenSSH's connection-admission diagnostics are distinct from authentication failures. Older OpenSSH source emits the state messages `beginning MaxStartups throttling`, periodic `in MaxStartups throttling ... connections dropped`, `exited MaxStartups throttling ...`, and drop records ending in `past MaxStartups`. The OpenSSH 10.0p2 update in the FreeBSD source tree changed the drop-reason token to `Maxstartups` and introduced a separate `PerSourcePenalties` reason. These reasons must not be conflated.

AirBotz now represents:
- `maxstartups_throttling`: entry/periodic state messages from versions that emit them;
- `maxstartups_recovered`: the legacy exit message;
- `maxstartups_drop`: a dropped connection whose complete endpoint grammar and both IP literals/ports validate.

The drop parser accepts the legacy `past MaxStartups` and OpenSSH 10.0p2 `Maxstartups` suffixes. It extracts only the remote address and remote port into the event. A `PerSourcePenalties` record remains distinct and currently unclassified; it is deliberately not mislabeled as MaxStartups. Malformed endpoint fields and unknown reason tokens remain unclassified. These events are operational admission-control evidence, not authentication failures or an automatic attack verdict, and they do not feed the SSH authentication detector.

Synthetic parser regressions cover legacy and 10.0p2 reason spellings, IPv4/IPv6 remote endpoints, state summaries, malformed addresses/counts, and rejection of the separate `PerSourcePenalties` reason. FreeBSD 15.1 operator validation of the subsequent parser tranche and full suite is recorded in `AUDIT_TODO.md`; these synthetic cases do not establish target-host occurrence.

References:
- FreeBSD source update to OpenSSH 10.0p2: https://cgit.freebsd.org/src/commit/?id=7ca599aa6139
- OpenSSH 10.0p2 discussion documenting the `Maxstartups` spelling change: https://lists.mindrot.org/pipermail/openssh-bugs/2025-June/026855.html


### 7.4 PerSourcePenalties drop reasons and rate-limit summaries

FreeBSD's OpenSSH 10.0p2 source checks per-source penalties before MaxStartups.
The listener's drop record retains the common endpoint envelope
`drop connection #N from [remote]:port on [local]:port REASON`, but the
reason is distinct from MaxStartups. The source defines these penalty reasons:
failed authentication, attempted authentication by invalid user, connections
without attempting authentication, connection prohibited by RefuseConnection,
exceeded LoginGraceTime, and caused crash.

AirBotz now classifies only those exact reason suffixes as
`persource_penalty_drop`; the already-validated remote address and port are
retained. They are admission-control outcomes, not fresh authentication
attempts, and must not enter the authentication-failure detector. The separate
`PerSourcePenalties logging rate-limited: additional N connections dropped`
message is represented as `persource_penalty_summary` and intentionally
contains no address or port. Unknown reason strings and malformed counts remain
unclassified.

The related `srclimit_penalise:` diagnostics are now represented separately:
`persource_penalty_deferred` covers a newly recorded deferred penalty;
`persource_penalty_activated` covers both a newly active penalty and a
previously deferred penalty becoming active. The parser accepts only the exact
source-defined `ipv4: new CIDR deferred|active penalty of N seconds for
penalty: REASON` and `CIDR: activating ipv4|ipv6 penalty of N seconds for
penalty: REASON` forms. It validates address-family/CIDR consistency,
prefix-length bounds, positive decimal duration and one of the six known
penalty reasons. The CIDR is deliberately not copied into the event, and these
events carry no source address or port. Unknown reasons, family mismatches,
malformed prefixes and invalid durations remain unclassified. These are
daemon-side policy-state diagnostics, not authentication attempts or attack
verdicts, and they do not feed authentication-failure detection.

Synthetic regressions cover IPv4/IPv6 deferred and activated records, newly
active penalties, all six known reasons across the drop/state grammars, malformed
family/prefix/duration and unknown reasons. Operator validation on FreeBSD 15.1 passed after pulling through `8669314`: focused parser and offline-audit tests passed without warnings; the full `make test` suite passed, both root-only IPC/STATUS tests passed, and `make fuzz-ssh` completed 6,526,852 executions in 61 seconds without a reported crash or assertion failure. This validates the tested synthetic grammars and integration paths, not every OpenSSH variant or production deployment.

References:
- FreeBSD OpenSSH `sshd.c` drop selection and rate-limit summary:
  https://cgit.freebsd.org/src/tree/crypto/openssh/sshd.c?id=bb5c77e9d281d6def6835d48249898764bc6a5fe
- FreeBSD OpenSSH `srclimit.c` penalty reason vocabulary and activation logic:
  https://cgit.freebsd.org/src/tree/srclimit.c?id=2137aa9d9fd3f2a3ebc1aa12c6e56ece99fa067c


### PAM authentication-failure source-address field boundary

The PAM authentication-failure envelope is already anchored to the exact
`pam_unix(sshd:auth): authentication failure;` prefix. A follow-up review
found that its optional `rhost=` extraction still searched for that substring
without checking the beginning of a PAM field. A value such as
`ruser=alice_rhost=192.0.2.77` could therefore be mistaken for the source
address.

The parser now accepts `rhost=` only at the start of the message or after
whitespace/a semicolon, and continues searching if an incidental embedded
substring is found. The value is still accepted only as a complete valid IP
token. Regressions cover an embedded substring with no actual `rhost` field
and an embedded substring followed by a correctly delimited field.

Implementation: `bc04488`; tests: `950ee14`. FreeBSD operator validation
is pending. This change only hardens optional address extraction from PAM
diagnostic records; it does not change event classification, detector inputs,
thresholds or enforcement behavior.
