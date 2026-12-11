#!/bin/sh
set -eu
script=tools/airbotz-notify.sh

valid='SCAN_ALERT|tcp_syn_vertical_scan|medium|10.26.48.19|10.26.48.64|2222|tcp|wlan0'
output=$(printf '%s\n' "$valid" | sh "$script" --stdin --dry-run)
printf '%s\n' "$output" | grep -q '^TITLE=Posible escaneo detectado$'
printf '%s\n' "$output" | grep -q 'Origen: 10.26.48.19'
printf '%s\n' "$output" | grep -q 'Destino: 10.26.48.64'
printf '%s\n' "$output" | grep -q 'Acción: solo observación; sin bloqueo.'

invalid='SCAN_ALERT|tcp_syn_vertical_scan|critical|10.26.48.19|10.26.48.64|2222|tcp|wlan0'
output=$(printf '%s\n' "$invalid" | sh "$script" --stdin --dry-run 2>/dev/null)
[ -z "$output" ]

extra='SCAN_ALERT|tcp_syn_vertical_scan|medium|10.26.48.19|10.26.48.64|2222|tcp|wlan0|unexpected'
output=$(printf '%s\n' "$extra" | sh "$script" --stdin --dry-run 2>/dev/null)
[ -z "$output" ]

bad_port='SCAN_ALERT|tcp_syn_vertical_scan|medium|10.26.48.19|10.26.48.64|99999|tcp|wlan0'
output=$(printf '%s\n' "$bad_port" | sh "$script" --stdin --dry-run 2>/dev/null)
[ -z "$output" ]


# --listen creates a private FIFO and removes only the FIFO it created.
runtime=$(mktemp -d /tmp/airbotz-notify-test.XXXXXX)
chmod 700 "$runtime"
XDG_RUNTIME_DIR=$runtime sh "$script" --listen >"$runtime/listener.log" 2>&1 &
listener_pid=$!
tries=0
while ! grep -q 'escuchando notificaciones' "$runtime/listener.log" 2>/dev/null && [ "$tries" -lt 5 ]; do
    sleep 1
    tries=$((tries + 1))
done
grep -q 'escuchando notificaciones' "$runtime/listener.log"
[ -p "$runtime/airbotz-notify.fifo" ]
[ "$(stat -f '%Lp' "$runtime/airbotz-notify.fifo")" = 600 ]
kill -TERM "$listener_pid"
wait "$listener_pid" || :
[ ! -e "$runtime/airbotz-notify.fifo" ]

# A pre-existing valid FIFO is reused and is not removed on exit.
mkfifo -m 600 "$runtime/airbotz-notify.fifo"
XDG_RUNTIME_DIR=$runtime sh "$script" --listen >"$runtime/listener.log" 2>&1 &
listener_pid=$!
tries=0
while ! grep -q 'escuchando notificaciones' "$runtime/listener.log" 2>/dev/null && [ "$tries" -lt 5 ]; do
    sleep 1
    tries=$((tries + 1))
done
grep -q 'escuchando notificaciones' "$runtime/listener.log"
kill -TERM "$listener_pid"
wait "$listener_pid" || :
[ -p "$runtime/airbotz-notify.fifo" ]

# A symlink to a FIFO must not be accepted as the notification channel.
mkfifo -m 600 "$runtime/target.fifo"
rm -f "$runtime/airbotz-notify.fifo"
ln -s "$runtime/target.fifo" "$runtime/airbotz-notify.fifo"
if XDG_RUNTIME_DIR=$runtime sh "$script" --listen >/dev/null 2>&1; then
    echo "FAIL: --listen accepted a symlink to a FIFO" >&2
    exit 1
fi
rm -rf "$runtime"

echo "PASS: notification listener FIFO creation, reuse, cleanup and symlink rejection"

echo "PASS: KDE notification frontend validation"
