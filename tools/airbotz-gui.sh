#!/bin/sh
# Unprivileged KDE notification agent; not the future full graphical dashboard.
PATH=/bin:/usr/bin:/usr/local/bin
export PATH
NOTIFY_FRONTEND="@PREFIX@/libexec/airbotz/airbotz-notify.sh"

if [ "$(id -u)" -eq 0 ]; then
    echo "airbotz-gui: run this command from the logged-in desktop user, not as root" >&2
    exit 1
fi

case "$#" in
    0) mode=--listen ;;
    1)
        case "$1" in
            --listen|--test) mode=$1 ;;
            *) echo "Usage: airbotz-gui [--listen|--test]" >&2; exit 2 ;;
        esac
        ;;
    *) echo "Usage: airbotz-gui [--listen|--test]" >&2; exit 2 ;;
esac

if [ ! -x "$NOTIFY_FRONTEND" ]; then
    echo "airbotz-gui: notification frontend not found: $NOTIFY_FRONTEND" >&2
    exit 1
fi

exec "$NOTIFY_FRONTEND" "$mode"
