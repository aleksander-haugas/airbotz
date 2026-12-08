#!/bin/sh
#
# Unprivileged KDE Plasma notification frontend.
#
# Input protocol (one bounded record per line):
# SCAN_ALERT|rule|severity|source|destination|port|protocol|interface
#
# This program has no privileged operations. Its future event source must be
# a separately permissioned, read-only AirBotz notification channel.

PATH=/bin:/usr/bin:/usr/local/bin
export PATH
LC_ALL=C
export LC_ALL

usage()
{
    echo "Usage: $0 --test | --stdin [--dry-run]" >&2
    exit 2
}

valid_token()
{
    case "$1" in
        ""|*[!A-Za-z0-9_.-]*) return 1 ;;
        *) return 0 ;;
    esac
}

valid_address_token()
{
    case "$1" in
        ""|*[!A-Fa-f0-9:.]*) return 1 ;;
        *) return 0 ;;
    esac
}

emit_notification()
{
    title=$1
    body=$2

    if [ "$dry_run" -eq 1 ]; then
        printf 'TITLE=%s\n%s\n' "$title" "$body"
        return 0
    fi

    [ -x /usr/local/bin/notify-send ] || {
        echo "AirBotz: notify-send no está disponible" >&2
        return 1
    }

    /usr/local/bin/notify-send \
        --app-name="AirBotz" \
        --icon="security-high" \
        --urgency=normal \
        --expire-time=8000 \
        "$title" "$body"
}

handle_record()
{
    record=$1
    [ "${#record}" -le 512 ] || return 1

    old_ifs=$IFS
    IFS='|'
    # The ninth field detects unexpected trailing fields.
    set -- $record
    IFS=$old_ifs

    [ "$#" -eq 8 ] || return 1
    event=$1
    rule=$2
    severity=$3
    source=$4
    destination=$5
    port=$6
    protocol=$7
    interface=$8

    [ "$event" = "SCAN_ALERT" ] || return 1
    valid_token "$rule" || return 1
    case "$severity" in medium|high) ;; *) return 1 ;; esac
    valid_address_token "$source" || [ "$source" = "unknown" ] || return 1
    valid_address_token "$destination" || [ "$destination" = "unknown" ] || return 1
    case "$port" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ "${#port}" -le 5 ] || return 1
    [ "$port" -le 65535 ] || return 1
    case "$protocol" in tcp|udp|icmp|icmp6) ;; *) return 1 ;; esac
    valid_token "$interface" || return 1

    title="Posible escaneo detectado"
    body="Regla: $rule
Severidad heurística: $severity
Origen: $source
Destino: $destination
Protocolo/puerto: $protocol/$port
Interfaz: $interface
Acción: solo observación; sin bloqueo."

    emit_notification "$title" "$body"
}

dry_run=0
case "$#" in
    1)
        [ "$1" = "--test" ] || usage
        emit_notification "AirBotz — Notificaciones activas" \
            "Prueba local de KDE Plasma. No se ha detectado ni generado tráfico."
        exit $?
        ;;
    2)
        [ "$1" = "--stdin" ] && [ "$2" = "--dry-run" ] || usage
        dry_run=1
        ;;
    1)
        [ "$1" = "--stdin" ] || usage
        ;;
    *)
        usage
        ;;
esac

while IFS= read -r line; do
    if ! handle_record "$line"; then
        echo "AirBotz: registro de notificación rechazado" >&2
    fi
done
exit 0
