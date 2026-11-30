#!/bin/sh
set -eu

audit_bin=${1:-./tests/audit_ssh_log}
tmpdir=$(mktemp -d /tmp/airbotz-ssh-audit-test.XXXXXX)
trap 'rm -rf "$tmpdir"' EXIT HUP INT TERM
fixture="$tmpdir/auth.log"
report="$tmpdir/report"

cat > "$fixture" <<'EOF'
Nov 30 12:00:00 audit-host sshd[1001]: Failed password for root from 192.0.2.10 port 22 ssh2
Nov 30 12:00:01 audit-host sshd[1001]: message repeated 2 times: [Failed password for root from 192.0.2.10 port 22 ssh2]
Nov 30 12:00:02 audit-host sshd[1002]: vendor diagnostic outside the current event catalogue
not a syslog record
Nov 30 12:00:02 audit-host sudo[1004]: pam_unix(sudo:session): session opened for user root by audit(uid=0)
Nov 30 12:00:03 audit-host sshd[1005]: srclimit_penalise: ipv4: new 192.0.2.0/24 deferred penalty of 5 seconds for penalty: failed authentication
Nov 30 12:00:04 audit-host sshd[1006]: srclimit_penalise: 2001:db8::/64: activating ipv6 penalty of 20 seconds for penalty: exceeded LoginGraceTime
EOF

awk 'BEGIN { for (i = 0; i < 4100; i++) printf "X"; printf "\n" }' >> "$fixture"
printf '%s' 'Nov 30 12:00:03 audit-host sshd[1003]: Failed password for trailing from 192.0.2.11 port 22 ssh2' >> "$fixture"

"$audit_bin" "$fixture" > "$report"

grep -q '^completed_records=8
grep -q '^parsed_records=5
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=4
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^event.persource_penalty_deferred.records=1 weighted_events=1
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^event.persource_penalty_activated.records=1 weighted_events=1
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^ignored_records=1$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^unknown.process.sshd.records=1$' "$report"
grep -q '^unknown.severity.unknown.records=1$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"

if grep -Eq 'root|192\.0\.2\.|event\.\(null\)' "$report"; then
    echo "FAIL: audit report exposed identity data or an unnamed event" >&2
    exit 1
fi

echo "PASS: offline SSH log audit tri-state accounting, event names, unknown context, repetition weighting, oversized and partial records"
