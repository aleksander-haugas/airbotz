#!/bin/sh
set -e

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "usage: $0 path-to-test-binary [path-to-acquisition-test-binary]" >&2
    exit 2
fi

test_binary=$1
acquisition_test_binary=${2-}
tmpdir=$(mktemp -d /tmp/airbotz-feed-https.XXXXXX) || exit 1
server_pid=

cleanup()
{
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    rm -rf "$tmpdir"
}
trap cleanup EXIT HUP INT TERM

openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$tmpdir/server.key" \
    -out "$tmpdir/server.crt" \
    -days 1 -subj "/CN=127.0.0.1" \
    -addext "subjectAltName=IP:127.0.0.1" \
    -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1

: > "$tmpdir/ready"
python3 tests/feed_https_test_server.py "$tmpdir/ready" \
    "$tmpdir/server.crt" "$tmpdir/server.key" &
server_pid=$!

attempt=0
while [ ! -s "$tmpdir/ready" ] && [ "$attempt" -lt 50 ]; do
    sleep 0.1
    attempt=$((attempt + 1))
done

if [ ! -s "$tmpdir/ready" ]; then
    echo "FAIL: local HTTPS fixture did not start" >&2
    exit 1
fi

port=$(cat "$tmpdir/ready")
base="https://127.0.0.1:$port"

AIRBOTZ_TEST_HTTPS_BASE="$base" \
AIRBOTZ_TEST_CAINFO="$tmpdir/server.crt" \
    "$test_binary"

if [ -n "$acquisition_test_binary" ]; then
    AIRBOTZ_TEST_HTTPS_BASE="$base" \
    AIRBOTZ_TEST_CAINFO="$tmpdir/server.crt" \
        "$acquisition_test_binary"
fi

: > "$tmpdir/untrusted-ca.pem"
AIRBOTZ_TEST_HTTPS_BASE="$base" \
AIRBOTZ_TEST_TLS_REJECT=1 \
AIRBOTZ_TEST_CAINFO="$tmpdir/untrusted-ca.pem" \
    "$test_binary"

echo "PASS: local HTTPS fixture lifecycle and TLS trust enforcement"
