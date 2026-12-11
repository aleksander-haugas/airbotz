#!/bin/sh
#
# Unprivileged KDE Plasma notification frontend.
#
# Input protocol (one bounded record per line):
# SCAN_ALERT|rule|severity|source|destination|port|protocol|interface
#
# --listen creates a private FIFO in the current user's XDG_RUNTIME_DIR.
# The daemon-side writer is a separate, read-only, nonblocking publisher.

PATH=/bin:/usr/bin:/usr/local/bin
export PATH
LC_ALL=C
export LC_ALL
set -f

usage()
{
    echo "Usage: $0 --test | --stdin [--dry-run] | --listen" >&2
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

fifo_created=0

cleanup_fifo()
{
    if [ "$fifo_created" -eq 1 ] && [ -n "$fifo" ] && [ -p "$fifo" ]; then
        fifo_owner=$(stat -f '%u' "$fifo" 2>/dev/null || echo invalid)
        if [ "$fifo_owner" = "$uid" ]; then
            rm -f "$fifo"
        fi
    fi
}

dry_run=0
fifo=
uid=$(id -u)

case "$1" in
    --test)
        [ "$#" -eq 1 ] || usage
        emit_notification "AirBotz — Notificaciones activas" \
            "Prueba local de KDE Plasma. No se ha detectado ni generado tráfico."
        exit $?
        ;;
    --stdin)
        case "$#" in
            1) ;;
            2) [ "$2" = "--dry-run" ] || usage; dry_run=1 ;;
            *) usage ;;
        esac
        ;;
    --listen)
        [ "$#" -eq 1 ] || usage
        [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -d "$XDG_RUNTIME_DIR" ] || {
            echo "AirBotz: XDG_RUNTIME_DIR no está disponible" >&2
            exit 1
        }
        runtime_owner=$(stat -f '%u' "$XDG_RUNTIME_DIR" 2>/dev/null || echo invalid)
        runtime_mode=$(stat -f '%Lp' "$XDG_RUNTIME_DIR" 2>/dev/null || echo invalid)
        [ "$runtime_owner" = "$uid" ] && [ "$runtime_mode" = "700" ] || {
            echo "AirBotz: directorio de sesión con propietario o permisos inesperados" >&2
            exit 1
        }
        fifo="$XDG_RUNTIME_DIR/airbotz-notify.fifo"
        if [ -e "$fifo" ] || [ -L "$fifo" ]; then
            [ -p "$fifo" ] && [ ! -L "$fifo" ] || {
                echo "AirBotz: el canal existente no es un FIFO" >&2
                exit 1
            }
            fifo_owner=$(stat -f '%u' "$fifo" 2>/dev/null || echo invalid)
            fifo_mode=$(stat -f '%Lp' "$fifo" 2>/dev/null || echo invalid)
            [ "$fifo_owner" = "$uid" ] && [ "$fifo_mode" = "600" ] || {
                echo "AirBotz: FIFO existente con propietario o permisos inesperados" >&2
                exit 1
            }
        else
            mkfifo -m 600 "$fifo" || exit 1
            fifo_created=1
        fi
        trap cleanup_fifo EXIT
        trap 'exit 0' HUP INT TERM
        # Keep a read/write descriptor open so short daemon writes do not
        # terminate the reader at EOF between separate notification events.
        exec 3<> "$fifo" || exit 1
        echo "AirBotz: escuchando notificaciones en $fifo"
        while IFS= read -r line <&3; do
            if ! handle_record "$line"; then
                echo "AirBotz: registro de notificación rechazado" >&2
            fi
        done
        exit 0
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
