# Desktop notification publisher

The daemon-side publisher is a best-effort, one-way event writer. It never
starts a desktop process and never waits for a GUI reader.

The publisher accepts only bounded printable `SCAN_ALERT|` records with exactly eight fields, validated severity, address characters, protocol, interface token, and a numeric port in range. It opens
the configured FIFO relative to a validated parent directory, requires the
parent to be owned by the configured desktop UID with mode 0700, and requires
the FIFO to be owned by that UID with mode 0600. It uses nonblocking,
no-follow opens and verifies the opened FIFO inode against the inspected
entry before writing one newline-terminated record no larger than PIPE_BUF.

An unavailable listener, missing FIFO, permission mismatch, or full FIFO
causes the event to be dropped rather than delaying packet processing. Exact
duplicate records are suppressed for 30 seconds in a bounded in-memory cache.
The publisher has no read path and cannot receive commands.

## Enablement

Notifications are disabled by default. To enable them, add these settings to
the root-owned AirBotz configuration. Replace the path and UID with the values
for the unprivileged desktop account:

```ini
desktop_notifications_enabled=true
notification_fifo_path=/var/run/xdg/USER/airbotz-notify.fifo
notification_uid=1001
```

The feature requires network capture and scan detection to be enabled as well.
The desktop agent must be running as that user with the FIFO inside their
0700-owned runtime directory. The configured FIFO basename must be
`airbotz-notify.fifo`, matching the listener.

If the FIFO is absent, its permissions are unexpected, or the desktop session
is closed, notifications are dropped and packet detection continues normally.
Port 0 means the detector did not provide one destination port (for example,
a multi-port IPv6 UDP campaign).

Notifications are informational only. The channel never changes PF policy,
blocks traffic, or treats LAN membership, RFC1918 addresses, or known MAC
addresses as proof of trust. Packet source and destination addresses come
from each observed event; no DHCP address is hardcoded.

## Integration test

Run `make test-notify-integration` to exercise the daemon-side publisher and
the frontend parser over a disposable FIFO. The frontend runs in dry-run mode:
the test validates the rendered notification text without invoking DBus,
showing a desktop popup, changing configuration, or contacting the running
AirBotz daemon.
