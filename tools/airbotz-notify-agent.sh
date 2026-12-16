#!/bin/sh
# Unprivileged KDE notification listener, separate from the Qt dashboard.
PATH=/bin:/usr/bin:/usr/local/bin
export PATH
NOTIFY_FRONTEND="@PREFIX@/libexec/airbotz/airbotz-notify.sh"
if [ "$(id -u)" -eq 0 ]; then
    echo "airbotz-notify-agent: run from the logged-in desktop user, not as root" >&2
    exit 1
fi
case "$#" in
    0) mode=--listen ;;
    1)
        case "$1" in
            --listen|--test) mode=$1 ;;
            *) echo "Usage: airbotz-notify-agent [--listen|--test]" >&2; exit 2 ;;
        esac
        ;;
    *) echo "Usage: airbotz-notify-agent [--listen|--test]" >&2; exit 2 ;;
esac
if [ ! -x "$NOTIFY_FRONTEND" ]; then
    echo "airbotz-notify-agent: notification frontend not found: $NOTIFY_FRONTEND" >&2
    exit 1
fi
exec "$NOTIFY_FRONTEND" "$mode"
