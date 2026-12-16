#!/bin/sh
set -eu
tool=${1:-./airbotz-integrity-sign}
verifier=${2:-./tests/test_integrity_signature_verify}
tmp=$(mktemp -d /tmp/airbotz-sign-test.XXXXXX)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
printf 'AirBotz integrity manifest test\n' > "$tmp/manifest.db"
chmod 600 "$tmp/manifest.db"
"$tool" keygen "$tmp/private.pem" "$tmp/public.pem"
test "$(stat -f '%Lp' "$tmp/private.pem")" = 600
"$tool" sign "$tmp/manifest.db" "$tmp/private.pem" "$tmp/signature.bin"
"$tool" verify "$tmp/manifest.db" "$tmp/public.pem" "$tmp/signature.bin"
cp "$tmp/manifest.db" "$tmp/tampered.db"
printf 'tampered\n' >> "$tmp/tampered.db"
chmod 600 "$tmp/tampered.db"
ln -s "$tmp" "$tmp/link"
"$verifier" "$tmp" "$tmp/public.pem" "$tmp/link/public.pem"
if "$tool" verify "$tmp/tampered.db" "$tmp/public.pem" "$tmp/signature.bin"; then
    echo "FAIL: modified manifest accepted" >&2
    exit 1
fi
echo "PASS: Ed25519 key generation, detached signing, verification and tamper rejection"
