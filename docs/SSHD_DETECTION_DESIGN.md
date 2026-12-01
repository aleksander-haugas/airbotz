# SSHD Detection Design — FreeBSD-first

Status: six observe-only detection rules and the production SSH reader have operator-reported validation on FreeBSD 15.1. Threshold suitability, labelled-corpus evaluation, broader parser coverage, daemon/release review and performance characterization remain open.

Release target: SSH 1.0 monitor-only. The mandatory deployment gates are maintained in [SSH_PRODUCTION_READINESS.md](SSH_PRODUCTION_READINESS.md). This document describes implemented semantics and remaining design constraints; it does not authorize PF actions, change production configuration or claim complete OpenSSH grammar coverage.

## 1. Current implementation boundary

The current branch has:
- a bounded, length-aware syslog/SSHD parser with explicit unknown events;
- normalized event types for authentication, PAM, disconnects, sessions, transport/protocol errors and selected operational messages;
- a production log tailer with partial-line handling, oversized-record discard, rename rotation and copytruncate recovery;
- dispatch into the core, which writes normalized SSH event summaries and invokes six bounded observe-only detectors: source/account brute force, source password spraying, distributed brute force, distributed password spraying, invalid-account enumeration, and success after failures.

The core includes bounded SSH detections for source/account brute force, source and distributed password spraying, distributed brute force, invalid-account enumeration, and success after failures on an exact connection tuple. Unknown events are still ignored by the SSH callback. Risk scoring and richer alert reporting are not implemented. The separate opt-in SSH block path skips exact IPv4/IPv6 addresses configured in `ssh_block_exempt_addresses`; the list is limited to 16 exact addresses (no CIDR), and enabling automatic blocking requires at least one configured exemption. Operators must account for the address sshd actually observes, including NAT and dynamic-address changes.

The separate automatic block path accepts explicit failed-authentication methods with a validated source address. Its per-address escalation level is persisted atomically in the private storage directory (`ssh_blocking.list`) alongside the temporary/permanent address lists. The promotion window uses wall-clock timestamps so the level survives daemon restarts; the short authentication-counting window is intentionally reset on restart. A missing history file is treated as a fresh installation, while malformed or inaccessible history prevents startup rather than silently discarding escalation state. The default configuration remains `enable_pf=false` and `automatic_blocking=false`; operators must explicitly enable PF-backed blocking and configure trusted source exemptions.

The reader opens the configured log at EOF on daemon startup and intentionally does not replay historical records. It handles partial records, oversized-line discard, rename rotation, copytruncate/regrowth, missing-path recovery and read errors. STATUS exposes bounded reader counters (seen, parsed, classified, unknown, malformed, oversized, read errors, rotations and source availability/recovery) plus last-read/last-record timestamps. These counters provide operational visibility but do not prove that every sshd event was emitted by the source or successfully observed; unexplained gaps and counter semantics still require local-corpus evaluation.

## 2. Event semantics and evidence quality

Parsing must describe what the record says, not decide whether it is malicious.

- Failed password, Failed none, PAM authentication failure, PAM check-pass, PAM failure summary and PAM max-retries are distinct record types. One authentication interaction can emit several of them.
- Invalid user and input_userauth_request: invalid user may refer to the same underlying interaction. Do not count them as separate attempts without corroborating connection evidence.
- Received disconnect is client-originated; Disconnecting is server-originated. Preserve this direction.
- Connection closed / Disconnected from are lifecycle observations, not authentication failures.
- Accepted authentication is success, but does not by itself prove a privileged action or a fully established interactive session.
- session opened / session closed are account lifecycle records. They may be unmatched, delayed, or emitted by PAM; adjacency is not a valid pairing rule.
- Reverse-DNS mismatch, bad protocol identification, bad packet length and corrupted MAC are contextual protocol/network evidence, not standalone proof of malicious intent.
- error / fatal severity remains independent from event family and attack confidence.
- [preauth] explicitly establishes a pre-authentication marker. Its absence must remain unknown, not be interpreted as post-authentication.
- Syslog message-repeated summaries represent additional copies observed by syslog compression. The summary timestamp is not the timestamp of every represented copy. Never synthesize per-copy timestamps or double-count the ordinary record that may precede the summary.

Every normalized field must carry availability/quality semantics. Missing IP, username, port, PID or timestamp must remain missing; never infer one from a neighboring line.

## 3. Time model for correlation

The existing RFC3164-style timestamp has month/day/time but no year or timezone. It cannot safely be used as a globally ordered timestamp across year boundaries, clock corrections or hosts.

Current implementation uses a monotonic observation-time watermark for bounded detector windows and expiry. This avoids using the yearless RFC3164 source timestamp as a reliable clock for live correlation. The parser retains the source timestamp as log evidence, but it does not safely establish a globally ordered absolute time because the record lacks year and timezone.

Operational implications:
1. Use monotonic time for live window expiry and threshold correlation.
2. Treat the source timestamp as yearless/local evidence; do not silently attach a year or timezone.
3. Any future operator-facing absolute timeline must add an explicit timestamp-quality model and clock/source metadata.
4. Startup begins at EOF, so historical replay is not part of current detector semantics. Rotation/recovery is handled by the reader, but replayed or delayed-event correlation is not claimed.

A syslog repetition summary contributes its represented additional-copy weight at the summary's observation time. It remains one bounded observation and must not be expanded into fabricated per-copy timestamps or double-counted with the ordinary record that may precede it.

## 4. Correlation dimensions

Use independent, explainable dimensions rather than one opaque score:

- source address: failures, distinct target accounts, methods and connection fan-out;
- target account: failures across sources, invalid-user status and later success;
- source + target account: repeated attempts against one account;
- connection evidence: source address + source port + sshd PID + bounded time window, where fields are present and trustworthy;
- process/session evidence: PID + username + event order + time, while accounting for PID reuse and unmatched PAM lifecycle events;
- host/service: hostname, configured log source and sshd process context.

Source port and PID are supporting keys, not universal identifiers. NAT, proxies, reused ports, multiple sshd workers and missing fields can make a connection key incomplete. A correlation result must expose which keys were actually available.

Do not join events solely because they are adjacent in the log or share a username.

## 5. Initial detection hypotheses

Implement and report these as separate hypotheses, not a single generic attack label:

1. Repeated authentication failures from one source — count distinct authentication interactions, not raw lines.
2. Spraying-like source behavior — one source targets many distinct accounts in a window. This is a hypothesis, not proof of password reuse.
3. Distributed account targeting — one account receives failures from many distinct sources in a window.
4. Invalid-account enumeration — distinct invalid account names and source diversity, separated from ordinary failed authentication.
5. Success after failures — successful authentication following failures, scoped by source/account and window; report sequence evidence without claiming compromise.
6. Protocol/connection anomaly — repeated bad identification, malformed packet, MAC or transport failures. Keep separate from authentication abuse.
7. Privileged-account access — successful authentication/session for sensitive accounts, correlated with account policy and trusted administration sources. Do not treat root alone as proof of malicious activity.
8. Session lifecycle inconsistency — unmatched open/close observations or unusual duration only when trustworthy timestamps and pairing evidence exist.

Thresholds must not be copied from the sample corpus. They require labelled benign and malicious datasets, environment-specific configuration, allowlists and false-positive evaluation.

## 6. Bounded state and resource safety

The correlation engine must have explicit limits for:
- total active source/account/connection keys;
- per-key counters and distinct-account/source cardinality;
- event age and window duration;
- memory use and eviction policy;
- maximum alerts per interval and report size;
- input queue/backpressure and behavior when limits are reached.

Eviction and saturation must be observable. On capacity exhaustion, AirBotz must degrade to a documented partial-visibility state, not silently allocate without bound or claim complete detection. Hash-table design must resist attacker-controlled high-cardinality keys.

No raw untrusted message text should be interpolated into line-oriented logs without escaping. Keep sanitized evidence excerpts bounded and optional; protect secrets and privacy.

## 7. Finding contract

A finding should include:
- stable rule ID and rule version;
- hypothesis/category and concise explanation;
- source/account/host dimensions actually observed;
- first/last observed time and window quality;
- raw event count and deduplicated interaction count separately;
- supporting event references and missing-evidence flags;
- severity and confidence as separate values;
- threshold/baseline used and allowlist match, if any;
- state-capacity or source-health warnings;
- recommended operator action.

A parser event is not a finding. Severity from OpenSSH is not AirBotz confidence. Confidence must reflect evidence quality and correlation strength.

## 8. Response boundary

The SSH 1.0 release target remains monitor-only. The branch now also contains a separate, opt-in SSH response path:
- only explicit `SSH_EVENT_FAILED_PASSWORD` records with a validated source address are counted;
- the historical SSH rule is 5 failures in 300 seconds, a 600-second temporary block on the first threshold, and permanent promotion on the second threshold while the recurrence state is retained (600 seconds of inactivity resets that state);
- repeat-summary records contribute only their additional-copy count;
- `automatic_blocking=true` is rejected unless `enable_pf=true`; both options default to false;
- permanent entries are added before temporary entries are removed, so a failed temporary cleanup cannot undo the permanent block.

This implementation is not production-approved or enabled by the sample configuration. It does not change PF rules or reload PF. Management/trusted-address allowlists, protected recovery paths, full response audit/override and the PF ownership/concurrency release gates remain outstanding. Keep both options disabled until the separate PF-response approval is complete.

## 9. Required validation before SSHD detection is production-usable

1. Finish corpus inventory with provenance, platform/version, year/timezone and permission documented where available. Raw user logs remain local; only synthetic/sanitized samples may enter Git.
2. Measure unknown/unclassified and malformed records by message family, without publishing raw sensitive log lines.
3. Add positive and negative parser cases from supported FreeBSD/OpenSSH versions.
4. Continue validating collector health counters (source missing/reappeared, rotation, truncation/regrowth, read errors, discarded oversized records, last-read/last-record timestamps and event counts) against local reference logs; the bounded reader telemetry and STATUS fields are implemented.
5. Preserve the implemented monotonic-window and bounded-ring semantics. Add absolute source-time quality only if a future reporting/correlation feature needs it; do not infer year/timezone from RFC3164 records.
6. Build labelled benign/malicious test scenarios and assert exact deduplicated counts, threshold crossings and finding explanations.
7. Tune thresholds against the target environment; measure precision, recall, false-positive rate, latency, CPU, memory, I/O and event loss.
8. Test restart, log rotation, clock jumps, year boundary, delayed records, syslog repeat summaries, high-cardinality attacks and state exhaustion.
9. Validate on the supported FreeBSD/OpenSSH release matrix and document exact telemetry coverage.
10. Release first in monitor-only mode. PF response is a separate, later approval gate.

## 10. Explicit non-goals and limits

- Passive SSH log parsing cannot reveal encrypted command contents.
- A log record is not a guaranteed unique TCP connection or authentication attempt.
- A local root/kernel compromise can tamper with local logs and AirBotz evidence.
- No parser can classify every message from every OpenSSH build without versioned samples and ongoing regression coverage.
- Benchmark claims against Fail2ban/SSHGuard require identical labelled datasets and published methodology; do not claim superiority before that work.


## 11. Initial implementation — source/account brute force and password spraying

Both rules are deliberately bounded and observe-only. They use only normalized `SSH_EVENT_FAILED_PASSWORD` records with a valid parsed IPv4/IPv6 source address. PAM failures, invalid-user diagnostics, disconnects and transport errors are not counted as separate authentication attempts.

### 11.1 Source/account brute force

- Counts failed-password observations from the same canonical source address against the same non-empty parsed username. The account label in the finding is sanitized before logging because usernames originate from untrusted remote input.
- Initial threshold: 8 observations in a 300-second monotonic window. These are provisional engineering values, not thresholds inferred from reference samples.
- Emits once when the source/account count crosses the threshold; a later crossing can occur after the old observations expire.
- Records without a parsed username are excluded from both account-specific brute-force and password-spray correlation.

### 11.2 Source password spraying

- Counts failures from one canonical source across distinct non-empty usernames in the same 300-second monotonic window.
- Provisional trigger: at least 8 failed-password observations, at least 5 distinct accounts, and no more than 2 observations against any one account.
- This is intentionally a separate pattern from repeated attempts against one account. It does not detect distributed spraying across multiple source addresses.
- A finding is emitted only when all three conditions become true; it is not repeated for every subsequent failure while the condition remains true.

### 11.3 Distributed brute force against one account

- Aggregates failed-password observations for one parsed username across canonical source IP addresses.
- Provisional trigger: at least 8 observations, at least 5 distinct source IPs, and no more than 2 observations from any one source within the 300-second monotonic window.
- Emits once when the combined pattern crosses all conditions. A single source repeatedly attacking one account does not satisfy this rule.
- The rule is a heuristic, not proof of coordination: shared NAT, proxy infrastructure, botnets and legitimate distributed clients can produce overlapping patterns. Findings remain observe-only and provisional.
- Distributed password spraying (multiple accounts attacked across multiple IPs) is a different pattern and is not implemented by this rule.

### 11.4 Distributed password spraying (validated implementation)

- Aggregates explicit failed-password observations across the bounded 300-second monotonic window, using canonical source IPs and parsed usernames.
- Provisional trigger: at least 8 observations, at least 5 distinct accounts, at least 5 distinct source IPs, no more than 2 observations for any one account, and no more than 4 observations from any one source.
- The per-account and per-source caps reduce cases dominated by a single target or origin. This remains a heuristic: it does not prove that the sources are coordinated or that a password was reused.
- Uses the same fixed-size correlation ring and bounded scratch hash table; no unbounded per-account/per-source allocations are introduced. STATUS exposes a separate finding counter.
- Emits a single observe-only finding on threshold crossing. No PF action is taken.
- Thresholds are provisional and require labelled benign/attack corpus evaluation before production tuning.

### 11.5 Invalid-account enumeration (validated implementation)

- Counts only `SSH_EVENT_FAILED_PASSWORD` records whose parser explicitly sets `invalid_user`, with a valid source address and parsed non-empty username. The separate `input_userauth_request: invalid user` diagnostic has no source IP in the currently supported shape and is not counted as an independent attempt.
- Provisional trigger: at least 8 failed-password observations from one canonical source in 300 seconds, at least 5 distinct invalid usernames, and no more than 2 observations for any one username.
- A repeated guess against one invalid username is not enumeration. Valid-account failures do not contribute. The rule is a heuristic and can still be triggered by legitimate scanners or inventory checks.
- Uses the existing bounded observation ring and fixed hash aggregation; emits one observe-only finding on threshold crossing. STATUS exposes `ssh_invalid_account_enumeration_findings`. No PF action is taken.
- Thresholds require labelled-corpus and deployment-specific tuning.

### 11.6 Success after authentication failures (initial implementation)

- Correlates explicit `SSH_EVENT_FAILED_PASSWORD` observations followed by an accepted password, public-key, or keyboard-interactive authentication event.
- Requires an exact connection tuple: canonical source IP, source port, sshd PID, and parsed username. Missing fields or a mismatch fail closed; there is no fallback to IP/account-only correlation because NAT and shared clients would create ambiguous matches.
- Provisional trigger: at least 3 failed-password observations for that exact tuple within the 300-second monotonic window, followed by an accepted authentication event. A successful event consumes the matching observations for this rule so a second Accepted record cannot duplicate the finding.
- Syslog repetition summaries contribute their represented additional-copy weight, but preserve their observed timestamp and therefore retain reduced temporal precision.
- Emits an observe-only finding with sanitized account label and connection evidence. STATUS exposes `ssh_success_after_failure_findings`. It does not assert compromise, password correctness, or malicious intent, and it invokes no PF action.
- Strict PID/port matching intentionally trades coverage for lower false-positive risk. It may miss valid sequences where OpenSSH changes process context or a log record omits the source port; those cases remain uncorrelated until a stronger session identifier is available.
- The threshold is provisional and requires labelled-corpus and deployment-specific evaluation.

### 11.8 Synthetic saturation benchmark (initial harness)

- Follow-up correction: invalid-account scratch buckets now retain their username key directly rather than resolving it through an observation-ring index; this is pending a fresh FreeBSD clean build and full detection test validation.

- Rollback decision: after the invalid-account enumeration regression persisted across two fixes, the fused multi-rule metrics implementation was reverted to the previously FreeBSD-tested separate aggregation paths. This rollback is pending a fresh operator clean build and test run; performance optimization is paused until correctness is reconfirmed.

- `make bench-ssh-detection` builds and runs an opt-in benchmark; it is deliberately excluded from `make test` and the production binary.
- The harness warms the detector with 4096 synthetic failed-password observations, filling the bounded ring, then measures 10000 additional observations with unique TEST-NET 198.18.0.0/15 source addresses and synthetic usernames.
- The logger writes to `/dev/null` to avoid terminal or disk logging dominating the measurement. The harness reports elapsed time, average nanoseconds per event and events per second.
- This is a repeatable saturation workload, not a representative traffic mix or a performance guarantee. Record FreeBSD release, CPU model, compiler/build flags and at least three runs; compare median results before/after any optimization. Do not compare results across different hardware as if they were controlled.
- The detector computes pre-event and post-event metrics by scanning the bounded active ring. Hash aggregation is bounded to fixed 8192-slot scratch tables; optimizations must preserve exact threshold-crossing and finding semantics.
- Baseline operator run (FreeBSD 15.1-RELEASE-p7, AMD Ryzen 9 5900HX, Clang 19.1.7): three saturated runs measured 404821, 349810 and 471253 ns/event; median 404821 ns/event (~2470 events/s). These are host-specific synthetic results, not a production capacity claim.
- First optimization uses generation-tagged reusable scratch tables for source password-spray, invalid-account enumeration and distributed brute-force aggregation. It avoids clearing 8192 buckets on each call and updates maximum counters during insertion/aggregation rather than scanning the entire scratch table afterward. Operator validation passed on FreeBSD 15.1: clean warning-free production build, `make test`, and `sudo make test` including root-only IPC. Three post-change benchmark runs measured 359448, 367571 and 359371 ns/event; median 359448 ns/event (~2782 events/s), approximately 11.2% lower median ns/event than baseline. This is a host-specific synthetic comparison, not a production capacity claim.
- Second optimization applied generation-tagged reusable scratch tables to both distributed password-spray aggregation dimensions (distinct accounts and distinct sources), updating maximum counts during aggregation. It removed two per-call scratch-table clears and two full-table maximum scans while preserving the bounded ring, thresholds, weights and finding logic. Operator validation on FreeBSD 15.1 passed: clean warning-free build, `make test`, and `sudo make test` including root-only IPC. Ten benchmark runs measured 323121, 345078, 346019, 346797, 413621, 322311, 366983, 322045, 339632 and 405381 ns/event; median 345548.5 ns/event (~2894 events/s), approximately 14.6% below baseline. The run-to-run variance remains notable; these are synthetic host-specific results, not a production capacity claim.
- A further optimization skips invalid-account enumeration aggregation for failed-password events not marked `invalid_user`, because such events cannot modify that rule's evidence set. Operator validated commit `3cab6d6` on FreeBSD 15.1: clean warning-free build, `make test`, and `sudo make test` including root-only IPC. Five subsequent benchmark runs measured 401791, 412755, 391143, 319533 and 340107 ns/event (median 391143 ns/event, ~2557 events/s). The result is noisier and slower than the prior ten-run median of 345548.5 ns/event; this cross-run comparison does not establish an isolated regression or benefit.
- A subsequent seven-run batch under controlled idle conditions measured 311142, 313957, 332405, 420651, 417021, 376402 and 353236 ns/event (median 353236 ns/event, ~2831 events/s). The median is ~12.7% below the initial baseline median (404821 ns/event) and ~2.2% above the preceding ten-run median (345548.5 ns/event). Best-to-worst spread remains 35.2%, so the benchmark still has substantial host/run variability. These measurements do not establish an isolated benefit or regression from the invalid-user fast-path optimization; do not make further algorithmic changes based on this evidence alone. No production log, PF state, network connection or daemon process is used.

### 11.8.1 Benchmark harness refinement (operator-validated)

- The harness now performs five separately timed samples of 5000 events each after the 4096-event warmup, and reports each sample plus median, minimum, maximum and best-to-worst spread. Each invocation measures 25000 events rather than one 10000-event interval.
- Synthetic event structures and their address/account strings are prepared before each timed sample. The measured interval now focuses on `ssh_detection_process_at()` rather than the two `snprintf()` calls and event initialization in the previous harness.
- Every sample still supplies unique synthetic TEST-NET source addresses and usernames. The detector remains saturated at its 4096-entry ring capacity; logger output remains `/dev/null`. The benchmark is opt-in and does not run as part of `make test` or production.
- Operator validation on FreeBSD 15.1 passed: clean warning-free production build, `make test`, and `sudo make test` including root-only IPC. Three invocations produced per-run medians of 423841, 409573 and 333260 ns/event. Across all 15 samples the median was 390414 ns/event, with a 319881–435266 ns/event range; individual invocation spreads were approximately 31.8–35.5%. The revised timed region excludes event construction, so these numbers are not directly comparable with the original harness. The variability is still too high to attribute small changes to code.


### 11.8.2 Distributed password-spray aggregation pass consolidation (operator-validated)

- `get_distributed_spray_metrics()` now traverses the active observation ring once and updates the account and source scratch hash tables during that same traversal, rather than performing two separate full-ring passes.
- The account and source hash tables remain independent, fixed-size, generation-tagged structures. Hash keys, weights, caps, threshold predicates, pre-event/post-event comparisons, eviction semantics and finding output are unchanged.
- This is a bounded loop-fusion change only; it does not change detector policy, production configuration, PF state, logging inputs or daemon behavior. Operator validation on FreeBSD 15.1 passed: clean warning-free production build, `make test`, and `sudo make test` including root-only IPC. Three refined-benchmark invocations (15 samples) measured 317121, 365818, 414501, 426975, 441360, 315810, 320389, 338700, 401367, 408165, 310634, 316726, 346870, 388407 and 429644 ns/event. The combined median is 365818 ns/event (~2734 events/s), range 310634–441360; compared with the immediately preceding refined-harness median of 390414 ns/event, this is 6.3% lower. Within-invocation spreads were 29.2–39.2%, and per-invocation medians were 414501, 338700 and 346870 ns/event, so the result is favorable but not conclusive. These synthetic host-specific measurements are not a production capacity claim.

### 11.8.3 Mixed and attack-pattern workload benchmark (operator-validated)

- The opt-in benchmark runs five independent scenarios: low-failure normal authentication (98.98% accepted password, 1% PAM authentication-failure records, 0.02% failed password), repeated source/account brute force, single-source password spraying, distributed password spraying, and high-cardinality failures without a parsed username. Each scenario resets detector state and performs its own warmup.
- Each scenario reports five timed samples of 2500 prebuilt events. Event construction is outside the timed interval; logging goes to `/dev/null`. The normal scenario models one isolated failed attempt every 5000 records followed by a successful authentication on the same tuple; other records are successful authentication or PAM noise. This intentionally stays below the current detection thresholds. Spray scenarios keep account/source cardinality high enough that the configured per-account/per-source caps are not accidentally exceeded by the benchmark generator.
- The harness now fails with a diagnostic if any scenario's detector counters, represented-attempt count, active-ring occupancy or capacity-eviction count differs from its explicit expected result. This prevents timing output from being treated as valid when a workload no longer exercises the intended detector path.
- Operator validated the fail-fast assertions on FreeBSD 15.1 after commit `cb9e825`: warning-free clean production build, `make test`, `sudo make test` including root-only IPC, and `make bench-ssh-detection` all passed. All five scenarios matched exact expectations. In this invocation, medians were 217 ns/event (mixed normal), 409204 (source/account brute force), 510162 (single-source spray), 318632 (distributed spray), and 350 (full-ring missing-username). Mixed normal ended with 4 failures, 4 active entries and no evictions; each saturated scenario ended with 16596 failures, 4096 active entries and 12500 evictions. Finding counters were zero in mixed-normal and username-less scenarios, and exactly one in the intended brute-force, source-spray and distributed-spray scenarios. The high spread in normal and spray samples makes these host-specific timing data only; the run validates harness assertions, not a throughput gain or production capacity.
- All addresses are synthetic TEST-NET 198.18.0.0/15 values; no production logs, PF state, network connections or daemon processes are used. Operator validated on FreeBSD 15.1: `make clean`, warning-free `make`, `make test`, and `sudo make test` passed, including root-only IPC. Two benchmark invocations produced the expected counters: no findings in the mixed-normal and missing-username scenarios, and exactly one finding in each intended source/account brute-force, source-spray and distributed-spray scenario. Across 10 samples per scenario, combined medians were 207.5 ns/event (mixed normal; 204–255), 441465.5 ns/event (source/account brute force; 427130–451224), 444217.5 ns/event (single-source spray; 410212–531934), 365522 ns/event (distributed spray; 307428–429410), and 20171.5 ns/event (full ring, unique sources without usernames; 19944–20365). Saturated scenarios ended with 4096 active observations and 12500 capacity evictions; mixed normal ended with 4 active observations and no evictions. The source/spray results varied notably between invocations, so these numbers are indicative host-specific synthetic measurements, not stable capacity guarantees and not evidence of a real-world performance improvement. Results from these distinct scenarios must be interpreted separately and are not directly comparable with the previous single high-cardinality scenario.

### 11.8.5 Reuse source/account aggregation for brute-force counts (functional validation passed; performance benefit unproven)

- The source/account brute-force pre-event count is now read from the same source-scoped username aggregation used by source password-spray detection, eliminating its separate full-ring traversal.
- To preserve exact brute-force counts and syslog repetition-summary weights, the source-spray scratch bucket stores a saturating 64-bit account weight rather than the previous threshold-capped byte. The spray rule's maximum-per-account predicate remains semantically identical: values above its cap still fail the predicate.
- Existing tests cover seven ordinary failures followed by a repetition summary with one additional copy crossing the source/account brute-force threshold, as well as spray/brute-force separation. Operator validated code commit `bbdda38` on FreeBSD 15.1: clean build, `make test`, and `sudo make test` passed, including root-only IPC, and all five benchmark scenarios retained their expected finding counters. The initial build emitted three missing-field initializer warnings; follow-up commit `9a61161` fixes all three. Operator validated commit `c831a70` on FreeBSD 15.1 with `make clean`, warning-free `make`, `make test`, and `sudo make test`, including root-only IPC.
- Across the two benchmark invocations (10 samples per scenario), combined medians were 219 ns/event (mixed normal), 456144 ns/event (source/account brute force), 406158.5 ns/event (single-source spray), 351300.5 ns/event (distributed spray), and 346.5 ns/event (full-ring missing-username). The brute-force median is slower than the previous two-run medians of 403634 and 431603 ns/event; spray measurements are variable. The change is functionally validated but has not demonstrated a performance improvement. These are synthetic host-specific measurements, not production capacity claims.
- Historical-status correction: the earlier source/account aggregation reuse described above was removed when commit `c6e58a3` restored the separately validated helpers; the reattempt in `2f31e33` was also absent from the branch. A narrower reattempt is now present in current code commit `ca65618`; see section 11.8.7 for its separate measurements and validation status. The historical measurements in this subsection must not be attributed to the current implementation.

### 11.8.6 Metrics-fusion experiment rolled back; regression-test accounting corrected

- The fused ring-aggregation experiment (`3b7c02d` and follow-ups) repeatedly failed the invalid-account-enumeration test on FreeBSD, including after isolating its scratch table. It was therefore rolled back in code commit `c6e58a3` to the previously validated separate aggregation helpers. No fused implementation remains in the active detector.
- After rollback, the same assertion still failed. Inspection showed the test counted the cumulative contents of its shared log file: earlier scenarios had already emitted valid invalid-account-enumeration findings, while the later negative scenario incorrectly expected the lifetime total to equal one. Commit `841adcf` fixes the test to compare the finding count before and after that negative scenario. This changes test accounting only; it does not change detector code, thresholds or production logging.
- Operator validation on FreeBSD 15.1 after commits `c6e58a3` and `841adcf`: `make clean`, warning-free `make`, `make test` and `sudo make test` all passed, including root-only IPC. The invalid-account-enumeration regression now passes alongside brute-force, source/distributed spraying, success-after-failure, windows, thresholds, expiry, summaries and capacity telemetry.
- Two five-scenario benchmark invocations retained the expected counters: zero findings for mixed-normal and username-less workloads; exactly one finding for source/account brute force, single-source spray and distributed spray. Per-invocation medians (ns/event) were: mixed normal 220 and 217; source/account brute force 419431 and 394451; single-source spray 393200 and 399875; distributed spray 428707 and 322000; full-ring missing-username 348 and 305. The two-run median-of-medians is respectively 218.5, 406941, 396537.5, 375353.5 and 326.5 ns/event. Within-run spread was variable, especially in the first mixed-normal and single-source-spray runs; these synthetic host-specific results do not establish a general throughput gain or production capacity guarantee.
- The benchmark is opt-in and uses synthetic TEST-NET events, prebuilt outside the timed region, with logging to `/dev/null`; it does not touch production logs, PF state, network connections or daemon processes. R6 performance audit remains open. No automatic blocking or PF action is connected.
### 11.8.4 Username-less failure fast path (operator-validated)

- When a failed-password event has no valid parsed username, the detector still stores the bounded observation in the 4096-entry ring. This preserves capacity-eviction and partial-visibility telemetry, but skips all pre/post account-dependent aggregations because none of the current six rules can use such an observation.
- Operator validated code commit `a3de798` on FreeBSD 15.1: `make clean`, warning-free production `make`, `make test`, and `sudo make test` all passed, including root-only IPC.
- The five-scenario benchmark retained the expected finding counters: zero findings for mixed normal and username-less workloads; exactly one finding for source/account brute force, single-source spraying and distributed spraying. Two invocations produced per-run medians (ns/event): mixed normal 213 and 187; source/account brute force 403634 and 431603; single-source spray 505265 and 378123; distributed spray 313448 and 316400; full-ring unique-source failures without usernames 298 and 310.
- The username-less full-ring scenario previously measured 20199 and 20155 ns/event; it now measures 298 and 310 ns/event, approximately 98.5% lower latency (about 65–68x faster). The other attack scenarios are mixed and variable; single-source spray spreads were 36.7% and 46.1%. Do not claim a general throughput gain from these measurements. They are synthetic, host-specific and not production capacity guarantees. The R6 performance audit remains open.

### 11.7 Shared evidence and limits

- A syslog repetition summary contributes its explicit number of additional copies, not one plus that number. The summary remains one bounded observation and does not synthesize timestamps. The represented copies have reduced temporal precision.
- The correlation store is a fixed 4096-entry ring. It expires entries by monotonic time and reports capacity evictions and partial visibility. The pre-event detection state is evaluated after any required eviction, so an evicted observation cannot incorrectly suppress a threshold crossing.
- Source keys are canonicalized with `inet_pton()` / `inet_ntop()`. Equivalent IPv4/IPv6 textual forms share a key. Invalid or unterminated address fields are rejected. IPv4-mapped IPv6 addresses remain in the IPv6 family and are not merged with native IPv4 addresses.
- Per-account spray counts use a fixed-size hash table bounded above the maximum ring occupancy; scratch memory and correlation state are bounded.
- STATUS exposes `ssh_auth_failures` as the number of classified failed-password records accepted by the detector, and `ssh_auth_failures_represented` as the weighted number of attempts represented by those records. For an ordinary record both counters increase by one; for a repetition summary with N additional copies, the record counter increases by one and the represented counter by N. The summary remains one bounded observation with reduced temporal precision. STATUS also exposes local and distributed findings, active ring entries, capacity evictions and partial-visibility state.
- Capacity eviction reduces finding confidence because older evidence may have been lost. Each eviction refreshes the global partial-visibility deadline to 300 seconds after that eviction; sustained capacity pressure therefore keeps `ssh_detection_partial=1`, and the flag clears only when 300 seconds have elapsed since the most recent eviction. The ring still expires observations independently by their own timestamps. The detector never infers an account from adjacent log records.
- Deterministic tests verify that a second eviction refreshes the deadline: partial visibility remains set at the first eviction's 300-second boundary and clears at the exact boundary 300 seconds after the second eviction. They also verify independent ring-entry expiry. Operator validated these regressions on FreeBSD 15.1 after commit `ce4f07f` with a clean warning-free build, `make test`, and `sudo make test` including root-only IPC. No production detector logic changed.
- Thresholds require tuning against labelled benign and attack datasets. No inference should be drawn from the frequency of messages in a small reference corpus.
- No PF command, address-manager mutation, service change or automatic block is invoked.

Distributed brute force against one account is implemented and validated on FreeBSD 15.1. Operator validation after the distributed-rule implementation: `make clean`, warning-free production `make`, `make test`, and `sudo make test` all passed; the latter included root-only IPC. The `test_ssh_detection` regression explicitly passed the local/distributed brute-force and source password-spray correlation scenarios, including windows, thresholds, expiry, repetition summaries and capacity telemetry. This validates the tested implementation and scenarios, not threshold suitability for every deployment. Distributed password spraying is implemented and validated on FreeBSD 15.1. Operator validation: `make clean`, warning-free production `make`, `make test`, and `sudo make test` passed, including root-only IPC. The regression test explicitly covers the distributed-spray threshold boundary and a single-source negative case. This validates the tested behavior, not threshold suitability across deployments. Invalid-account enumeration is implemented and validated on FreeBSD 15.1. Operator validation: `make clean`, warning-free production `make`, `make test`, and `sudo make test` passed, including root-only IPC. The regression explicitly covers multiple distinct invalid usernames, repeated attempts against one invalid username, and valid-account failures as a negative case. This validates the tested behavior, not threshold suitability across deployments. Success-after-failure uses a strict available-field tuple: canonical source IP, client source port, sshd PID and username. It requires all fields on the accepted event and a source port on each matched failure. Matching observations are consumed only after an Accepted event reaches the finding threshold; a below-threshold Accepted event preserves evidence for a later success, while a threshold-crossing event consumes the tuple's matched observations to prevent duplicate findings. Existing FreeBSD 15.1 operator validation covers a qualifying three-failure sequence, duplicate accepted-event suppression, below-threshold behavior, source-port/PID mismatch rejection and missing tuple fields. Follow-up synthetic tests now exercise two interleaved connections that share source IP/account/PID but differ by client port, and connections that share source IP/account/client port but differ by PID; these latest additions await operator validation. This tuple is the strongest correlation key available in the parsed log fields, not a kernel-issued or cryptographically unique connection ID. PID and source-port reuse within the 300-second window remains a theoretical ambiguity, so the finding is observe-only evidence, not proof of a unique transport session. Correlation coverage can also be lost when OpenSSH log records omit a required field. Risk scoring remains future work.

The first FreeBSD run of the incomplete-port/PID regression tests exposed a consumption-order defect: below-threshold Accepted events marked observations consumed before checking the threshold. Fixed in `178c3a6` by separating evidence counting from consumption. Operator validated on FreeBSD 15.1: warning-free clean build, `make test` and `sudo make test` passed, including root-only IPC and the new incomplete-field regressions.


### SSHD process identity in authentication correlation

- The parser now preserves the envelope process role as `SSH_PROCESS_SSHD`, `SSH_PROCESS_SSHD_SESSION`, or `SSH_PROCESS_SSHD_AUTH`; the numeric PID alone is no longer the complete process identity in the normalized event.
- Success-after-failure observations retain the process role and require an exact role match in addition to canonical source IP, client source port, PID and username. An event with unknown process role fails closed for this correlation rule.
- This deliberately does not infer that `sshd-auth` and `sshd-session` records belong to one connection merely because address, port, account or timestamp appear similar. Cross-process correlation needs an independently validated connection identifier and is not implemented here.
- Synthetic regression coverage includes same numeric PID with different process roles: the cross-role Accepted event must not correlate, while the same-role Accepted event can complete the threshold. FreeBSD operator validation is pending.

- Defensive validation: the success-correlation path accepts only the three declared process roles (`SSHD`, `SSHD_SESSION`, `SSHD_AUTH`). `UNKNOWN` and out-of-range enum values fail closed. Synthetic regression tests verify both invalid cases leave evidence available for a later valid same-role Accepted event. FreeBSD operator validation pending.


### Monotonic watermark and statistics reads

The detector applies one monotonic-time watermark to both event processing and statistics queries. A statistics read may advance that watermark and expire observations; a subsequently processed event with an older supplied timestamp is clamped to the watermark rather than moving time backwards. This prevents already-expired evidence from becoming active again and avoids extending a correlation window through clock regression.

A regression test now records seven source/account failures, advances time through `ssh_detection_get_stats_at()` until those observations expire, and then submits an eighth failure carrying an older timestamp. The expected result is one active observation and no brute-force finding. Test commit: `98e74d8`. Operator validated on FreeBSD 15.1 after pulling through `af24e11`: clean warning-free production build, `make test` (root-only IPC skipped as expected), and `sudo make test` (including IPC socket permissions and client/server round trip) all passed. No production detector logic was changed.


### Failed-password record and represented-attempt counters

The detector maintains two separate cumulative counters. `auth_failures_observed` counts accepted failed-password records, while `auth_failures_represented` adds each record's effective weight. Ordinary records have weight one; a syslog repetition summary contributes its explicit additional-copy count (not one plus that count). Both counters saturate at `ULLONG_MAX`. STATUS publishes them as `ssh_auth_failures` and `ssh_auth_failures_represented`, respectively. The ring still stores one observation per input record; the represented count does not imply synthetic timestamps or independent observations.

Synthetic tests verify an ordinary-plus-summary sequence and a standalone repetition summary, including the distinction between record count, represented attempts and active ring observations. Operator validated on FreeBSD 15.1 after pulling through `a83e5a7`: `make clean`, warning-free production `make`, `make test` (IPC skipped without root), and `sudo make test` (including root-only IPC socket permissions and client/server round trip) all passed.

A saturation review found that cumulative record/finding/eviction counters use saturating increments, represented-attempt counters use saturating addition, weighted ring aggregations saturate their totals, threshold-local account/source buckets cap at `maximum + 1`, and the partial-visibility deadline saturates at `UINT64_MAX`. The parser rejects repetition-count decimal overflow before conversion to `unsigned int`. Boundary regressions now cover the maximum representable `unsigned int` summary count and a detector observation with that maximum weight, while asserting that the event still occupies exactly one ring slot and increments the record counter once. Test commits: `6476cd0`, `b59bf4a`. Operator validated after pulling through `b53cfbb` on FreeBSD 15.1: clean warning-free production build, `make test`, and `sudo make test` all passed, including root-only IPC socket permissions and client/server round trip. Direct `ULLONG_MAX` saturation is not practically reachable through the public bounded ring/event interface without a test-only state mutation hook; no such hook was introduced.

A follow-up regression suite exercises repetition weights across all weighted aggregate rules: source password spraying, distributed brute force, distributed password spraying, and invalid-account enumeration. Positive cases use five records with weight two each and verify ten represented attempts; negative cases use one identity with weight three to prove the per-account/per-source caps still reject the finding. Source/account brute force is checked at seven represented attempts and at the exact threshold of eight. Initial FreeBSD runs exposed four stale absolute-count assumptions in tests sharing a cumulative log; commits `4dd6684`, `109fdcc`, `cd3a529`, and `d0c2199` corrected them by snapshotting each rule's pre-scenario finding count. These were test-isolation fixes, not detector defects. Operator validated after pulling through `1f7baf6` on FreeBSD 15.1: `make clean`, warning-free production `make`, `make test`, and `sudo make test` all passed, including root-only IPC socket permissions and client/server round trip. All six detection rules' weighted semantics and concentration caps passed. No production detector logic, thresholds or PF behavior changed.


### 11.8.7 Minimal source/account aggregation reuse reattempt (operator-validated)

- Code commit `ca65618` extends the existing source-scoped spray metrics pass to also calculate the weighted count for the current target username. It removes the separate `count_source_user_failures()` traversal while retaining saturating 64-bit target-account totals and the existing per-account spray maximum semantics.
- Operator validation on FreeBSD 15.1: `make clean`, production `make`, `make test` and `sudo make test` completed; all tests passed, including root-only IPC. All five benchmark workloads retained their exact expected finding and capacity counters.
- Three benchmark invocations produced per-run medians (ns/event): mixed normal 199/198/200; source/account brute force 441746/419972/435335; single-source spray 508363/390978/392592; distributed spray 406532/332275/295524; full-ring missing-username 320/312/308. The median-of-medians versus the immediately preceding baseline is 202→199 (-1.5%), 429568→435335 (+1.3%), 461412→392592 (-14.9%), 323643→332275 (+2.7%), and 314→312 (-0.6%), respectively. This suggests a workload-specific single-source spray improvement, not a general detector throughput gain; measurements remain host-specific and variable.
- The initial build reported two missing-field initializer warnings for the newly extended metrics structure. Code commit `107396a` explicitly initializes all four fields in both invalid-enumeration snapshots. After that correction, the operator ran a clean production build with `-Wall -Wextra -Wpedantic`; the complete build log contained no warnings. `make test` returned 0 (the root-only IPC integration correctly skipped without privileges), and `sudo make test` returned 0 with IPC socket permissions and client/server round trip passing. This closes the implementation and regression-validation portion of the experiment. No thresholds, event weights, ring semantics, log format, production configuration or PF behavior changed.


### 11.8.8 Source spray metrics reuse experiment (operator-validated)

- Code commit `eeda9e5` removes the pre-insertion `get_spray_metrics()` traversal. The detector appends the bounded observation, calculates source-scoped spray metrics once, and reuses that result for both source/account brute-force and source password-spray decisions.
- The current event's represented weight is subtracted from the post-insertion target-account and source totals to recover the pre-event values. The prior distinct-account count is the post-event count minus one only when the target account's post-event weight equals the current event weight, meaning no earlier observation for that account existed in the active ring. A qualifying post-event per-account maximum is necessarily within the same cap before insertion because adding an observation cannot decrease that maximum. Ring capacity and expiry are applied before insertion and before aggregation, preserving the existing active-window boundary and eviction behavior.
- Regression commit `3304e43` adds a follow-up source/account spray event after the rule has already crossed threshold and asserts that no duplicate finding is emitted. Existing tests also cover the exact spray threshold, weighted summaries, per-account concentration caps, brute-force/spray separation and window expiry.
- Operator validation on FreeBSD 15.1: clean production build with `-Wall -Wextra -Wpedantic` and no warnings; `make test` and `sudo make test` both passed, including root-only IPC.
- Three five-scenario benchmark invocations retained the expected counters: zero findings for mixed-normal and username-less workloads; exactly one finding for source/account brute force, single-source spray and distributed spray. Per-run medians (ns/event) were: mixed normal 193/198/209; source/account brute force 353744/387219/344853; single-source spray 400655/375525/314478; distributed spray 290698/286596/377903; full-ring missing-username 333/332/346. The median-of-medians versus the immediately preceding baseline is 199→198 (-0.5%), 435335→353744 (-18.7%), 392592→375525 (-4.3%), 332275→290698 (-12.5%), and 312→333 (+6.7%), respectively.
- The measurements support a workload-specific improvement in source/account brute force and distributed spraying, with a modest change in single-source spraying and a small regression in the username-less full-ring path. The third distributed-spray run was notably slower than the first two, so retain the variability caveat. These synthetic host-specific measurements are not a production capacity guarantee or evidence of a universal throughput gain.
- This change removes one full-ring aggregation traversal from each named-user failed-password event. It does not alter thresholds, weights, ring semantics, log format, production configuration or PF behavior. The broader R6 performance audit remains open.

### 11.8.9 Invalid-account enumeration post-event aggregation (operator-validated)

- Code commit `a1ab128` removes the pre-insertion `get_invalid_user_metrics()` ring traversal. The post-insertion metrics include the current invalid-user event's weighted contribution to the target account, so the pre-event total-attempt count is reconstructed by subtracting the event weight. The pre-event distinct-account count is decremented only when the target account's post-event weighted count equals the current event weight, meaning no earlier active-ring observation for that account existed.
- The per-account maximum is monotonic under insertion. Therefore, if the post-event maximum remains within the invalid-enumeration cap, the pre-event maximum necessarily did too. The detector emits only when the post-event predicate is true and the reconstructed pre-event predicate was false.
- Regression commit `0654e46` adds a later distinct invalid username after the threshold crossing and asserts that no duplicate finding is emitted. Operator validation on FreeBSD 15.1 after `faaaa19`: warning-free clean production build, `make test`, and `sudo make test` passed, including root-only IPC.
- A dedicated synthetic `invalid_account_enumeration` workload was added in `e9aaa9f` and corrected in `1797f37`. Operator executed it on FreeBSD 15.1 after `ef3ee30`; all three runs reported the expected `source_spray=1` and `invalid_enum=1` findings, `active=4096`, and `evictions=12500`. Per-run medians were 388520, 492490 and 502557 ns/event (median-of-medians 492490); within-run spread was 2.4%, 34.1% and 31.8%. The high variability and absence of a same-workload pre-optimization baseline mean this validates scenario correctness and telemetry, not a measured speedup. A controlled A/B benchmark remains necessary before making a performance claim.
- No threshold, event-weight, ring-capacity, expiry, logging-format, production-configuration or PF behavior changed.


#### Controlled A/B benchmark follow-up

The operator ran five alternating baseline/optimized benchmark pairs on FreeBSD 15.1. Each invocation reports the median of five measured samples. The median of the five invocation medians (ns/event) was:

| Scenario | Baseline | Optimized | Change |
|---|---:|---:|---:|
| Mixed normal | 196 | 200 | +2.0% |
| Source/account brute force | 362715 | 349599 | -3.6% |
| Single-source password spray | 312371 | 395996 | +26.8% |
| Distributed password spray | 304841 | 297956 | -2.3% |
| Invalid-account enumeration | 455985 | 447134 | -1.9% |
| Full-ring missing username | 344 | 356 | +3.5% |

All targeted invalid-enumeration runs retained the exact expected counters: one source-spray finding, one invalid-enumeration finding, 4096 active ring entries and 12500 evictions. However, the workload necessarily also exercises source-spray detection, so it does not isolate invalid-enumeration aggregation cost. Within-invocation spreads were high for this workload (12.6–35.8% baseline; 25.5–31.6% optimized across the five pairs). The 1.9% median difference is therefore not persuasive evidence of a speedup. Other workloads show mixed changes, including a noisy single-source spray regression. This A/B experiment validates the benchmark path and its counters but demonstrates neither a reliable invalid-enumeration-specific improvement nor a general throughput gain. The post-event aggregation reuse remains a code-path simplification with regression coverage; do not make a performance claim. The broader R6 performance audit remains open. Synthetic TEST-NET data only; no production logs, PF state, network connections, daemon or configuration were touched.


## 11.9 Initial labelled scenario evaluator (not yet validated)

`make eval-ssh-detection` builds and runs `tests/eval_ssh_detection.c` as an opt-in tool. It replays 12 deterministic synthetic scenarios through the same `ssh_detection_process_at()` entry point used by detector tests: six attack-pattern scenarios and six benign/negative scenarios. It reports per-rule scenario-level TP/FP/TN/FN, precision, recall and false-positive rate for all six implemented rules. The labels describe the authored scenario intent; they are not labels inferred from production telemetry. The corpus currently contains only one positive scenario per rule and a small set of deliberately low-volume negative cases. It is a harness smoke test, not a statistically meaningful estimate of detection accuracy. It does not parse raw auth.log records, model every legitimate automation/NAT pattern, or evaluate event-level deduplication. The target is excluded from `make test` and the production binary. FreeBSD 15.1 operator compilation and execution, plus review of expected/observed masks, remain pending. Expand the corpus before using any reported rate to tune thresholds or make release claims.


### 11.9.1 FreeBSD operator validation

The operator pulled the evaluator and ran `make eval-ssh-detection` on FreeBSD 15.1. Clang compiled it without warnings and all 12 authored scenario masks matched (`MATCH`). Scenario-level results were: source/account brute force TP=1 FP=0 TN=11 FN=0; source password spray TP=2 FP=0 TN=10 FN=0; distributed brute force TP=1 FP=0 TN=11 FN=0; distributed password spray TP=1 FP=0 TN=11 FN=0; invalid-account enumeration TP=1 FP=0 TN=11 FN=0; success-after-failures TP=1 FP=0 TN=11 FN=0. The source-spray rule has two positive scenarios because the invalid-account enumeration sequence also satisfies the implemented source-spray predicate. The printed precision/recall/FPR values are all 1.000/1.000/0.000 for this corpus only. Since each rule has only one or two positive scenarios and a handful of deliberately low-volume negatives, these values must not be interpreted as measured real-world accuracy or as evidence that production false positives are absent. The run validates evaluator compilation, scenario replay and expected-mask agreement; corpus expansion and validation against representative benign/attack traffic remain open.


### 11.9.2 Expanded threshold and boundary corpus — implementation pending validation

Commit `9cf682b` expands the opt-in evaluator from 12 to 22 synthetic scenarios. Added cases cover seven versus eight same-account failures, a source-spray candidate rejected by the per-account concentration cap, a distributed brute-force candidate rejected by the per-source cap, repeated invalid-user failures against one name, invalid-account enumeration at its exact threshold, shared-egress activity one event below the distributed threshold, distributed brute force at its exact threshold, and success correlation at exactly 300 seconds versus 300 seconds plus one nanosecond. Expected labels are encoded at scenario level, including the deliberate overlap between invalid-account enumeration and source-password-spray. These cases are implementation only: operator compilation and confirmation that every expected mask matches are pending. They are deterministic boundary probes, not a representative traffic corpus or statistical accuracy study.


### 11.9.3 Invalid-account repeated-name scenario label correction

The first FreeBSD 15.1 run of the 22-case evaluator reported one mismatch: `benign_invalid_user_repeated_name` observed the source/account brute-force bit (`0x01`). Inspection confirmed that the generic source/account rule intentionally counts all explicit `SSH_EVENT_FAILED_PASSWORD` observations for a source/account tuple; `invalid_user` is additionally consumed by the invalid-account enumeration rule, not used to exempt that event from generic brute-force detection. Eight repeated failures against one invalid account from one source are attack-shaped repeated-account brute-force traffic, not a benign negative. Commit `2cedbed` corrects only the scenario label and expected mask to `attack_repeated_invalid_account_bruteforce` / `RULE_BRUTE_FORCE`. No detector logic or thresholds changed. The corrected evaluator must be rerun by the operator; until then the updated 22-case corpus is not yet validated end-to-end.


### 11.9.4 Corrected 22-case evaluation pass and repetition-summary tranche

The operator reran the corrected evaluator on FreeBSD 15.1 after commit `e2ed438`: all 22 scenarios reported `MATCH`. The six scenario-level matrices had no false positives or false negatives in this authored corpus: source/account brute force TP=3/TN=19; source password spray TP=3/TN=19; distributed account brute force TP=2/TN=20; distributed password spray TP=1/TN=21; invalid-account enumeration TP=2/TN=20; success-after-failures TP=2/TN=20. Each matrix had FP=0 and FN=0. These counts are scenario-level and are not estimates of real-world rates.

Commit `36b0a40` adds four synthetic scenarios, increasing the evaluator to 26: a repetition summary representing seven failures (expected below the brute-force threshold), a summary representing exactly eight failures (expected to trigger brute force), repeated failures without a parsed username, and repeated failures without a source address. The latter two verify that incomplete identities do not key a detection rule. This four-case extension is implementation only; FreeBSD operator compilation and expected-mask confirmation remain pending.


### 11.9.5 Operator validation of 26 scenarios and weighted enumeration boundary

The operator ran `make eval-ssh-detection` on FreeBSD 15.1 after commit `240a788`; all 26 scenarios reported `MATCH`. Scenario-level confusion matrices had FP=0 and FN=0: source/account brute force TP=4/TN=22; source password spray TP=3/TN=23; distributed account brute force TP=2/TN=24; distributed password spray TP=1/TN=25; invalid-account enumeration TP=2/TN=24; success-after-failures TP=2/TN=24. These are authored synthetic scenarios, not a representative sample or production-rate estimate.

Commit `f207115` adds a 27th case for weighted summaries across five distinct invalid usernames: each summary represents two failures, giving ten represented attempts while respecting the per-account maximum of two. Expected behavior is to cross source password-spray and invalid-account-enumeration thresholds together. This case is implementation only and awaits FreeBSD operator validation.


### 11.9.6 Operator validation of 27 scenarios and weighted invalid-enumeration case

The operator ran `make eval-ssh-detection` on FreeBSD 15.1 after pulling through `992decb`; all 27 scenarios reported `MATCH`. Scenario-level confusion matrices had FP=0 and FN=0 for every rule: source/account brute force TP=4/TN=23; source password spray TP=4/TN=23; distributed account brute force TP=2/TN=25; distributed password spray TP=1/TN=26; invalid-account enumeration TP=3/TN=24; success-after-failures TP=2/TN=25. The new weighted case uses five distinct invalid usernames with two represented failures each and correctly activates both source password-spray and invalid-account-enumeration. These are results on a small authored synthetic corpus, not representative traffic or estimates of real-world precision, recall or false-positive rates. No detector thresholds or production logic changed.


### 11.9.7 Temporal expiry and incomplete-success identity extension — implementation pending validation

Commit `c90a88b` expands the opt-in evaluator from 27 to 30 synthetic scenarios. The new negative cases verify that seven source/account failures expire before a later eighth attempt; an accepted-password event missing either PID or username cannot complete success-after-failures correlation; and a stats read that advances the monotonic expiry watermark prevents a later event with an older timestamp from reviving expired evidence. These cases reuse the detector's deterministic monotonic-time entry points and TEST-NET identities. They do not change detector logic or thresholds. FreeBSD 15.1 operator compilation and expected-mask confirmation remain pending.

### 11.9.8 Operator validation of all 30 labelled synthetic scenarios

The operator pulled through `8267eb7` on FreeBSD 15.1 and ran `make eval-ssh-detection`; compilation completed without warnings in the supplied output, and all 30 scenarios reported `MATCH`. The three temporal/identity negatives behaved as expected: observations expired before the eighth failure did not trigger brute force; an accepted event missing PID and username did not complete success-after-failures correlation; and an older event timestamp could not revive observations after the stats-read expiry watermark advanced. Scenario-level matrices reported FP=0 and FN=0 for all six rules: source/account brute force TP=4/TN=26; source password spray TP=4/TN=26; distributed account brute force TP=2/TN=28; distributed password spray TP=1/TN=29; invalid-account enumeration TP=3/TN=27; success-after-failures TP=2/TN=28. These are counts over 30 authored synthetic scenarios, not event-level metrics or estimates of production precision, recall or false-positive rates. The evaluator remains opt-in and excluded from `make test` and the production binary. No detector thresholds, production logic, service, configuration or PF state changed.


### 11.9.9 Candidate-benign ambiguity probes — implementation pending validation

Commit `2b51de9` extends the opt-in evaluator from 30 to 34 synthetic scenarios. Four new candidate-benign cases deliberately test heuristic ambiguity: (1) a repetition summary representing eight failures for one stale automation credential; (2) eight failures across five accounts behind one shared SSH jump-host address; (3) eight failures against one account across five fleet egress addresses; and (4) three failed password attempts followed by a successful password authentication on the same tuple. Each expects no finding because the described operator intent is benign. The current detector rules are based on event counts and identity concentration, not operator intent or allowlisted automation context, so any observed finding must be recorded as a candidate false positive and investigated rather than silently changing the expected label. These cases are authored probes, not verified observations from a real environment. FreeBSD 15.1 operator compilation and expected-mask review are pending. No detector code, thresholds, production configuration or PF behavior changed.

### 11.9.10 Operator results: four candidate-benign mismatches in the 34-case corpus

On FreeBSD 15.1 the operator pulled through `e4548d6` and ran `make eval-ssh-detection`; compilation completed and all 34 scenarios executed. The original 30 cases continued to match. All four new candidate-benign cases produced a finding rather than the expected empty mask:

- Eight failures represented by one stale automation-credential repetition summary triggered `RULE_BRUTE_FORCE`.
- Eight failures across five accounts sharing one jump-host address triggered `RULE_SOURCE_SPRAY`.
- Eight failures for one account across five fleet egress addresses triggered `RULE_DISTRIBUTED_BRUTE_FORCE`.
- Three same-tuple failed-password events followed by accepted password authentication triggered `RULE_SUCCESS_AFTER_FAILURE`.

The resulting scenario-level matrices are source/account brute force TP=4 FP=1 TN=29 FN=0 (precision 0.800, FPR 0.033); source password spray TP=4 FP=1 TN=29 FN=0 (0.800, 0.033); distributed account brute force TP=2 FP=1 TN=31 FN=0 (0.667, 0.031); distributed password spray TP=1 FP=0 TN=33 FN=0 (1.000, 0.000); invalid-account enumeration TP=3 FP=0 TN=31 FN=0 (1.000, 0.000); success-after-failures TP=2 FP=1 TN=31 FN=0 (0.667, 0.031). These figures are scenario-level counts over 34 authored examples. The four expected-benign labels express plausible operator intent, not verified production ground truth; the current detector receives authentication observations and has no knowledge that a credential is stale automation, that a source is a shared jump host, or that multiple addresses belong to one fleet. Similarly, the success-after-failures rule detects a same-connection pattern and cannot infer whether the failures were typos or password guessing. Treat these as candidate false-positive exposures and a signal-semantics/context design task, not as evidence to weaken thresholds or relabel cases. No production detector logic, thresholds, configuration, service or PF state changed.

### 11.9.11 Evaluator correction: syslog repeat summaries include additional copies only

Review of `ssh_parse_record()` and `unwrap_repetition_summary()` confirmed that the syslog form `message repeated N times: [ ... ]` stores N as the number of additional copies; the original matching record is a separate earlier log event. The detector correctly weights the summary by N, but several synthetic evaluator cases had submitted a summary without first submitting its original record. Corrected cases 22/23 to model one original plus six/seven additional copies (seven/eight total attempts), corrected the weighted invalid-user case to use one original plus one repeated copy per account, and corrected candidate-benign case 30 to model one original plus seven repeats. No detector thresholds or production logic changed. Re-run the 34-case evaluator on FreeBSD before using these corrected cases in further threshold analysis.

### 11.9.12 Operator validation of corrected 34-case corpus

The operator reran `make eval-ssh-detection` on FreeBSD 15.1 after pulling through `a2dcbef`. The target compiled successfully. All 30 established scenarios matched; the four candidate-benign scenarios still produced findings:

- `candidate_benign_stale_automation_credential_summary`: `RULE_BRUTE_FORCE` (`0x01`). The fixture now models one original failed-password event plus seven additional repetitions.
- `candidate_benign_shared_jump_host_account_rotation`: `RULE_SOURCE_SPRAY` (`0x02`). Eight attempts across five account names share one observed source address.
- `candidate_benign_fleet_automation_shared_account`: `RULE_DISTRIBUTED_BRUTE_FORCE` (`0x04`). Eight attempts for one account span five observed source addresses.
- `candidate_benign_admin_typos_then_success`: `RULE_SUCCESS_AFTER_FAILURE` (`0x20`). Three failed-password events and an accepted event share the same connection tuple.

The corrected scenario-level matrices are source/account brute force TP=4 FP=1 TN=29 FN=0 (precision 0.800, FPR 0.033); source password spray TP=4 FP=1 TN=29 FN=0 (0.800, 0.033); distributed account brute force TP=2 FP=1 TN=31 FN=0 (0.667, 0.031); distributed password spray TP=1 FP=0 TN=33 FN=0 (1.000, 0.000); invalid-account enumeration TP=3 FP=0 TN=31 FN=0 (1.000, 0.000); success-after-failures TP=2 FP=1 TN=31 FN=0 (0.667, 0.031). The repeat-summary fixtures now correctly represent the parser stream: the original event is processed separately and `repetition_count` is the number of additional copies. The four expected-benign labels remain candidate operator-intent labels, not observed production ground truth. These patterns are observationally indistinguishable from attack-shaped activity using the currently available event fields: the detector does not know automation identity, shared jump-host role, fleet membership or whether failures were typos. Accordingly, the results expose semantic ambiguity in heuristic findings, not proof of four production false positives. Do not lower thresholds or add broad allowlists to make the corpus green. A design review should decide whether the rules are behavioral indicators with calibrated evidence/confidence rather than compromise verdicts, and what authenticated environmental context could be added safely. No detector thresholds, production logic, service, configuration or PF state changed.

### 11.9.13 Separate detection evidence from telemetry visibility

The four candidate-benign probes show that the current event fields describe attack-shaped authentication behavior but do not encode operator intent or infrastructure role. Therefore, a matching rule is a **behavioral indicator**, not a verdict that an account or host is compromised. In particular, `success_after_failures` means failed-password records and an accepted authentication share the parser's connection tuple within the configured window; it does not prove that the accepted authentication was caused by the preceding failures or that the account was compromised.

The initial source review found that all six rule messages used `confidence=moderate|reduced`, selected solely from `detection_stats.partial_visibility`. This tracked possible observation loss after ring-capacity eviction; it did not measure maliciousness, rule specificity or statistical confidence. The resulting schema conflated telemetry visibility with evidence strength.

The implemented correction is recorded in §11.9.14. Evidence-strength tiers, numeric probabilities and any claim of confirmed compromise remain out of scope until supported by independent corroboration and representative calibration data. Any future automation, jump-host or fleet context must be explicit, narrowly scoped, auditable operator configuration or authenticated inventory metadata. Do not infer roles from IP patterns or add broad allowlists; unavailable context must not silently suppress findings.

### 11.9.14 Implemented log classification and visibility separation

Commit `596e3bd` updates all six SSH finding messages in `src/ssh/ssh_detection.c`:

- `classification=behavioral_indicator` identifies the output as a rule-based behavior finding, not a confirmed compromise verdict.
- `visibility=capacity_degraded` is emitted while the detector's bounded observation ring is within the post-eviction degradation window.
- `visibility=no_known_capacity_loss` is emitted when no ring-capacity eviction is currently recorded. This deliberately does **not** claim complete end-to-end log visibility; reader, parser, upstream syslog and other loss modes are not all represented by this flag.
- The old `confidence=moderate|reduced` field is removed because it represented only ring-capacity visibility, not evidence strength or calibrated probability.

The rule names, thresholds, counters, matching logic and existing evidence fields are unchanged. `tests/test_ssh_detection.c` adds a log-schema regression that requires all six rule types to emit the classification, rejects any remaining `confidence=` field, and exercises both visibility states including a finding after ring-capacity eviction (`e37ac1d`, `5c2c7ce`). Operator validation passed on FreeBSD 15.1 after pulling through `7572d2d`: `make clean`, warning-free production `make`, `make test` and `sudo make test` all passed. The unprivileged suite had only the expected root-required IPC/STATUS skips; the privileged suite passed both integrations. The schema regression observed all six rule IDs, required the behavioral-indicator classification, rejected legacy confidence output, and exercised both visibility values including a post-eviction finding. This validates the tested code paths, not end-to-end log-pipeline completeness or calibrated evidence strength. No daemon/service, production config, PF state or authentication log was touched.

### 11.9.15 Evidence-token regression

The existing per-rule `evidence` field is now covered by the same finding-log schema test. The regression maps each of the six rule IDs to its expected evidence token:

- Source/account brute force, source password spray, distributed brute force and distributed password spray: `evidence=failed_password_records`.
- Invalid-account enumeration: `evidence=failed_password_invalid_user_records`.
- Same-connection success after failures: `evidence=same_connection_failed_password_then_accepted`.

This is a schema/semantics guard, not a confidence score or proof that the underlying log source is complete. It intentionally changes no detection thresholds or matching behavior. Implementation commit: `5df8f67`. FreeBSD 15.1 operator validation passed after pulling through `76b9d93`: `make clean`, warning-free `make`, `make test` and `sudo make test` all passed. The unprivileged suite had only the expected root-required IPC/STATUS skips; the privileged suite passed both. This confirms the evidence-token assertions execute successfully for all six finding types, alongside the existing classification and visibility checks. It does not validate production log-pipeline completeness or detection accuracy against real-world ground truth.
 
### 11.9.16 Cross-method failed-authentication accounting (operator validation pending)

Target-host FreeBSD evidence on 2026-11-30 showed that explicit `Failed keyboard-interactive/pam` records were parsed and emitted by the daemon, but the detection telemetry remained at zero. The detector's admission gate accepted only `SSH_EVENT_FAILED_PASSWORD`, despite the parser already assigning `SSH_AUTH_RESULT_FAILED` to keyboard-interactive/PAM, public-key, GSSAPI and hostbased failures. The admission gate now uses the explicit failed outcome, preserving the exclusion of postponed/partial results, standalone invalid-user diagnostics, PAM summaries and transport errors. Finding evidence tokens are now method-neutral (`failed_authentication_records`, `failed_authentication_invalid_user_records`, and `same_connection_failed_authentication_then_accepted`). A deterministic keyboard-interactive threshold regression was added. This is a semantics correction, not a threshold change; FreeBSD build and test validation is pending.


## Runtime configuration of detection thresholds

The six implemented correlation patterns read their thresholds, caps and independent rolling windows from `airbotz.conf`. Each per-pattern window accepts 1–86400 seconds; thresholds and caps accept 1–1000. Distinct-account/source minimums must be at least 2. The legacy `ssh_detection_window_seconds` value is a fallback applied only to per-pattern windows that are not explicitly configured. The shipped starting windows are 300 seconds for source/account brute force, 600 for source spraying, 900 for distributed brute force, 1800 for distributed spraying, 600 for invalid-account enumeration, and 300 for success-after-failures. These are configurable operational starting points, not statistically calibrated values.

- `ssh_bruteforce_window_seconds` and `ssh_bruteforce_threshold`: source/account brute force.
- `ssh_spray_window_seconds` and `ssh_spray_*`: source password spraying.
- `ssh_distributed_bruteforce_window_seconds` and `ssh_distributed_bruteforce_*`: distributed brute force.
- `ssh_distributed_spray_window_seconds` and `ssh_distributed_spray_*`: distributed password spraying.
- `ssh_invalid_account_window_seconds` and `ssh_invalid_account_*`: invalid-account enumeration.
- `ssh_success_after_failures_window_seconds` and `ssh_success_after_failures_threshold`: successful authentication following failures on the exact connection tuple.

All six correlation findings remain observe-only; distributed findings and success-after-failures are never attributed to one source for blocking. The separate legacy automatic-blocking path counts explicit failed-authentication events per source and, if explicitly enabled, uses `ssh_block_threshold`/`ssh_block_window_seconds` followed by temporary levels (`ssh_block_temp_seconds`, `ssh_block_temp_level2_seconds`, `ssh_block_temp_level3_seconds`) and permanent promotion after `ssh_block_permanent_after` recurrences within `ssh_block_promotion_window_seconds`. That escalation is not yet driven by individual detection-rule findings. PF and automatic blocking remain opt-in and are not enabled by these detection settings.
