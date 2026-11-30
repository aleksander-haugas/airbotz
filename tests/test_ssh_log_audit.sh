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
EOF
awk 'BEGIN { for (i = 0; i < 4100; i++) printf "X"; printf "\n" }' >> "$fixture"
printf '%s' 'Nov 30 12:00:03 audit-host sshd[1003]: Failed password for trailing from 192.0.2.11 port 22 ssh2' >> "$fixture"

"$audit_bin" "$fixture" > "$report"

grep -q '^completed_records=6
grep -q '^parsed_records=3
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"
if grep -Eq 'root|192\.0\.2\.' "$report"; then
    echo "FAIL: audit report exposed an identity field" >&2
    exit 1
fi

echo "PASS: offline SSH log audit aggregate counts, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"
if grep -Eq 'root|192\.0\.2\.' "$report"; then
    echo "FAIL: audit report exposed an identity field" >&2
    exit 1
fi

echo "PASS: offline SSH log audit aggregate counts, repetition weighting, oversized and partial records"
 "$report"\ngrep -q '^ignored_records=1
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"
if grep -Eq 'root|192\.0\.2\.' "$report"; then
    echo "FAIL: audit report exposed an identity field" >&2
    exit 1
fi

echo "PASS: offline SSH log audit aggregate counts, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"
if grep -Eq 'root|192\.0\.2\.' "$report"; then
    echo "FAIL: audit report exposed an identity field" >&2
    exit 1
fi

echo "PASS: offline SSH log audit aggregate counts, repetition weighting, oversized and partial records"
 "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"
if grep -Eq 'root|192\.0\.2\.' "$report"; then
    echo "FAIL: audit report exposed an identity field" >&2
    exit 1
fi

echo "PASS: offline SSH log audit aggregate counts, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"
if grep -Eq 'root|192\.0\.2\.' "$report"; then
    echo "FAIL: audit report exposed an identity field" >&2
    exit 1
fi

echo "PASS: offline SSH log audit aggregate counts, repetition weighting, oversized and partial records"
 "$report"\nif grep -q 'event.(null)' "$report"; then echo 'FAIL: missing event name' >&2; exit 1; fi
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"
if grep -Eq 'root|192\.0\.2\.' "$report"; then
    echo "FAIL: audit report exposed an identity field" >&2
    exit 1
fi

echo "PASS: offline SSH log audit aggregate counts, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"
if grep -Eq 'root|192\.0\.2\.' "$report"; then
    echo "FAIL: audit report exposed an identity field" >&2
    exit 1
fi

echo "PASS: offline SSH log audit aggregate counts, repetition weighting, oversized and partial records"
 "$report"\ngrep -q '^ignored_records=1
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"
if grep -Eq 'root|192\.0\.2\.' "$report"; then
    echo "FAIL: audit report exposed an identity field" >&2
    exit 1
fi

echo "PASS: offline SSH log audit aggregate counts, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"
if grep -Eq 'root|192\.0\.2\.' "$report"; then
    echo "FAIL: audit report exposed an identity field" >&2
    exit 1
fi

echo "PASS: offline SSH log audit aggregate counts, repetition weighting, oversized and partial records"
 "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"
if grep -Eq 'root|192\.0\.2\.' "$report"; then
    echo "FAIL: audit report exposed an identity field" >&2
    exit 1
fi

echo "PASS: offline SSH log audit aggregate counts, repetition weighting, oversized and partial records"
 "$report"
grep -q '^parsed_records=3$' "$report"
grep -q '^classified_records=2$' "$report"
grep -q '^unknown_records=1$' "$report"
grep -q '^malformed_records=1$' "$report"
grep -q '^oversized_records=1$' "$report"
grep -q '^repetition_summary_records=1$' "$report"
grep -q '^represented_additional_events=2$' "$report"
grep -q '^event.failed_password.records=2 weighted_events=3$' "$report"
grep -q '^file_changed_during_scan=no$' "$report"
grep -Eq '^trailing_partial_bytes=[1-9][0-9]*$' "$report"
grep -q '^raw_records_or_fields_emitted=no$' "$report"
if grep -Eq 'root|192\.0\.2\.' "$report"; then
    echo "FAIL: audit report exposed an identity field" >&2
    exit 1
fi

echo "PASS: offline SSH log audit aggregate counts, repetition weighting, oversized and partial records"
