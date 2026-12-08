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

echo "PASS: KDE notification frontend validation"
