#!/bin/sh
set -eu

frontend=tools/airbotz-notify.sh
sender=./tests/test_notify_integration
tmpdir=$(mktemp -d /tmp/airbotz-notify-integration.XXXXXX)
fifo="$tmpdir/airbotz-notify.fifo"
output="$tmpdir/frontend.out"
errors="$tmpdir/frontend.err"
reader_pid=

cleanup()
{
    if [ -n "$reader_pid" ]; then
        kill "$reader_pid" 2>/dev/null || true
        wait "$reader_pid" 2>/dev/null || true
    fi
    rm -rf "$tmpdir"
}
trap cleanup EXIT HUP INT TERM

chmod 700 "$tmpdir"
mkfifo -m 600 "$fifo"

# Exercise the exact parser/renderer used by the desktop agent, without DBus.
sh "$frontend" --stdin --dry-run < "$fifo" > "$output" 2> "$errors" &
reader_pid=$!

"$sender" "$fifo"
wait "$reader_pid"
reader_pid=

grep -Fq 'TITLE=Posible escaneo detectado' "$output"
grep -Fq 'Origen: 198.51.100.10' "$output"
grep -Fq 'Destino: 192.0.2.20' "$output"
grep -Fq 'Protocolo/puerto: tcp/2222' "$output"
grep -Fq 'Acción: solo observación; sin bloqueo.' "$output"

echo "PASS: publisher-to-frontend FIFO integration (dry-run)"
