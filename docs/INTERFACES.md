# AirBotz Interfaces

AirBotz has three independent runtime components:

1. **Core daemon** (managed by the FreeBSD rc.d service): packet observation,
   SSH monitoring, audit jobs, persistence and configured PF response. It
   does not require either interface to be open.
2. **Terminal CLI** (`airbotz-cli`): an explicit wrapper for the existing
   administrative command interface. It exits with usage information when
   invoked without a command; it never starts a foreground daemon by accident.
3. **Desktop session agent** (`airbotz-gui`): runs as the logged-in,
   unprivileged KDE user. At this stage it provides desktop scan notifications
   only. It is not yet the full graphical dashboard.

## Independent operation

- Run `airbotz-cli status` or another supported CLI command without launching
  the desktop agent.
- Run `airbotz-gui` from a KDE terminal to listen for notifications.
- Run `airbotz-gui --test` to test notification presentation.
- The daemon continues when the CLI exits or the desktop agent is closed.
- The CLI remains usable when KDE is not running.

The existing `airbotz` executable and root-only administrative IPC socket
retain their current behavior. The GUI agent does not access that socket, does
not receive PF permissions, and cannot issue administrative commands. Its
private FIFO is one-way and accepts only validated notification records.

## Installation layout

- `PREFIX/sbin/airbotz`: daemon and existing CLI command implementation.
- `BINDIR/airbotz-cli`: terminal-only entry point.
- `BINDIR/airbotz-gui`: unprivileged KDE notification-agent entry point.
- `LIBEXECDIR/airbotz-notify.sh`: notification frontend.

The Makefile install target stages these files; uninstall removes only these
managed launchers and frontend. It does not alter live configuration, daemon
state, PF rules, or the running service.

## Future GUI

The full dashboard will be a separate user process and will consume a
purpose-built, read-only status/event interface. It will not reuse or weaken
the root-only administrative IPC channel. The terminal CLI and daemon remain
fully usable without that dashboard.
