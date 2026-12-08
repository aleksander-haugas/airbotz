#!/bin/sh
# Unprivileged Qt 6 dashboard launcher.
PATH=/bin:/usr/bin:/usr/local/bin
export PATH
DASHBOARD="@PREFIX@/libexec/airbotz/airbotz-dashboard"
if [ "$(id -u)" -eq 0 ]; then
    echo "airbotz-gui: ejecuta la interfaz desde el usuario de escritorio, no como root" >&2
    exit 1
fi
if [ "$#" -ne 0 ]; then
    echo "Usage: airbotz-gui" >&2
    exit 2
fi
if [ ! -x "$DASHBOARD" ]; then
    echo "airbotz-gui: dashboard no instalado; compila con make gui e instala con make install-gui" >&2
    exit 1
fi
exec "$DASHBOARD"
