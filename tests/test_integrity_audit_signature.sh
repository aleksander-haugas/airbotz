#!/bin/sh
set -eu

tool=${1:-./airbotz-integrity-sign}
test_bin=${2:-./tests/test_integrity_audit_signature}

if [ "$(id -u)" -ne 0 ]; then
    echo "Run this integration test as root: sudo make test-integrity-audit-signature" >&2
    exit 1
fi

tmp=$(mktemp -d /tmp/airbotz-audit-sign.XXXXXX)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
chmod 700 "$tmp"

"$tool" keygen "$tmp/private.pem" "$tmp/public.pem"
printf 'not a valid AirBotz integrity database\n' > "$tmp/system-baseline.db"
chmod 600 "$tmp/system-baseline.db"
"$tool" sign "$tmp/system-baseline.db" "$tmp/private.pem" "$tmp/system-baseline.db.sig"

"$test_bin" "$tmp" "$tmp/public.pem" valid-signature

printf 'tampered\n' >> "$tmp/system-baseline.db"
"$test_bin" "$tmp" "$tmp/public.pem" tampered-manifest

printf 'not a valid AirBotz integrity database\n' > "$tmp/system-baseline.db"
chmod 600 "$tmp/system-baseline.db"
rm -f "$tmp/system-baseline.db.sig"
"$test_bin" "$tmp" "$tmp/public.pem" missing-signature

rm -f "$tmp/system-baseline.db"
"$test_bin" "$tmp" "$tmp/public.pem" missing-manifest

echo "PASS: SYS-INTEGRITY-001 enforces valid, tampered, missing-signature and missing-manifest cases"
