# Offline SSH log audit

## Purpose

`tests/audit_ssh_log` is an opt-in, read-only utility for measuring how the current AirBotz SSH parser classifies a stable local log snapshot. It is not linked into the AirBotz daemon and does not change the live reader, detection rules, PF, service state or configuration.

The report contains aggregate counts only. It never prints log lines, usernames, addresses, hostnames, PIDs or extracted message fields.

## Build and run

Build the helper as the normal user:

```sh
cd ~/Projects/airbotz
make tests/audit_ssh_log
make test-ssh-log-audit
```

The focused regression uses only a disposable synthetic fixture; it is not part of the full `make test` suite. Run it after building the helper and before using a local reference file.

Run it against a stable local snapshot or rotated log file:

```sh
sudo ./tests/audit_ssh_log /path/to/local/auth.log.snapshot
```

Use a path readable by the invoking user where possible; `sudo` is needed only if local file permissions require it. The tool opens the final path with `O_NOFOLLOW`, verifies that the opened object is a regular file, and reads it without modifying it. It reports whether size/mtime/ctime changed during the scan; discard and rerun any report with `file_changed_during_scan=yes`.

Do not upload or commit the source log, a copy of it, or any raw authentication records. Share only the aggregate report if needed. The report is intentionally free of identity fields, but its counts may still reveal operational activity.

## Counter semantics

- `completed_records`: non-empty newline-terminated records plus oversized newline-terminated records, matching the reader's completed-record boundary.
- `parsed_records`: records accepted by `ssh_parse_record_n()`, including valid sshd envelopes with an unknown event type.
- `classified_records` and `unknown_records`: the parsed records split by event type.
- `malformed_records`: completed records rejected by the parser, including embedded NUL bytes.
- `oversized_records`: records longer than the reader's 4096-byte buffer, discarded through newline.
- `blank_lines`: empty newline-delimited lines; the live reader does not count these as records.
- `trailing_partial_bytes`: bytes after the final newline. The live reader retains a partial final record until a later newline, rotation or shutdown, so these bytes are excluded from `completed_records`.
- `event.*.records`: physical parser records for each event type.
- `unknown.process.*.records` and `unknown.severity.*.records`: aggregate process-kind and syslog-severity context for unclassified SSH records only.
- `unknown.shape.<fingerprint>.records`: aggregate structural fingerprints for unclassified messages. The fingerprint hashes only token classes (alphabetic/numeric runs), coarse run-length buckets, collapsed whitespace and punctuation; it does not hash or emit token contents. It is a grouping aid, not a cryptographic identifier or proof that two messages have identical semantics. At most 32 distinct shapes are retained; `unknown_shape_overflow_records` reports records omitted after that bound. The report never includes message text, hostnames, PIDs, usernames, addresses or extracted identity fields.
- `weighted_events`: event count represented by the record: one for an ordinary event, or exactly `repetition_count` for a summary. The original event is a separate preceding record; the summary contributes only its additional copies.
- `repetition_summary_records` and `represented_additional_events`: repetition-summary records and their additional represented events.

The helper scans a whole file snapshot from its beginning. This is **not** directly interchangeable with daemon STATUS counters: `ssh_init()` starts at EOF, and live counters cover only records consumed since that point. To reconcile a particular interval, the input must represent that same interval, and rotation, partial-record boundaries and collection timing must be accounted for separately.

This tool cannot measure live `read_errors`, inode `rotations`, missing/recovery transitions, `last_read_time` or `last_record_time`. Those are reader-lifecycle telemetry and remain covered by the deterministic rotation tests plus a future controlled local observation.

## Interpretation

Use the report to identify parser acceptance/classification gaps in a real local reference sample, not to infer attack prevalence or detection accuracy. Unknown and malformed records should be sampled and reviewed locally by the operator; never paste raw records into a ticket or commit them without sanitization and permission. A high unknown count may reflect non-sshd auth.log content, unsupported OpenSSH message families or a different syslog envelope, not necessarily a parser defect.
