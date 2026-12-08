# AirBotz Qt 6 desktop dashboard

The dashboard is a separate, unprivileged Qt 6 Widgets application. It is optional and is not part of the daemon or CLI build.

## Build

On FreeBSD, install the Qt 6 development package using the system's normal package workflow, then verify that pkg-config --modversion Qt6Widgets succeeds.

    make gui

The target uses pkg-config and the C++ compiler. The default make and make test targets do not require Qt 6.

## Install separately

    make install-gui

This installs the dashboard under $(PREFIX)/libexec/airbotz/airbotz-dashboard and the unprivileged launcher as $(BINDIR)/airbotz-gui.

Run it from the logged-in desktop user:

    airbotz-gui

Do not run the dashboard as root.

## Current implementation boundary

The first Qt 6 milestone establishes the native window, navigation and page layout for overview, alerts, network, audit, integrity and configuration. It deliberately displays "not queried" states instead of inventing live daemon data.

The existing administrative Unix socket remains root-only. The dashboard does not connect to it, reuse CLI commands through privilege escalation, or change its peer-credential policy. A separate read-only IPC contract and daemon endpoint must be designed and tested before live status is shown.

The notification listener remains an independent process and is launched with airbotz-notify-agent. The GUI can therefore be closed or omitted without stopping the daemon, CLI or notification agent.
