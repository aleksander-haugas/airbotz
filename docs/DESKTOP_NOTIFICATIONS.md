# Desktop notification channel

AirBotz provides a one-way, best-effort notification path from the privileged
monitoring daemon to an unprivileged KDE Plasma session. The daemon never
starts a desktop process, never sends commands to the session, and never waits
for a GUI reader.

## Security and delivery model

The daemon accepts only bounded printable `SCAN_ALERT|` records with exactly
eight fields. Severity, address characters, protocol, interface token and
numeric port are validated. The publisher requires the FIFO's parent directory
to be owned by the configured desktop UID with mode 0700, and the FIFO to be
owned by that UID with mode 0600. It uses nonblocking, no-follow opens and
checks that the opened FIFO is the same inode that was inspected.

An unavailable listener, missing FIFO, permission mismatch or full FIFO
causes the notification to be dropped rather than delaying packet processing.
Exact duplicate records are suppressed for 30 seconds in a bounded in-memory
cache. The publisher has no read path and cannot receive commands.

The desktop agent runs as the logged-in user, not root. The root daemon writes
only to the explicitly configured FIFO. The FIFO is created inside that
user's private runtime directory and is removed when the listener exits.

## Enablement procedure

Notifications are disabled by default. They require all three features:
passive network capture, scan detection and desktop notifications. They do not
enable packet capture or scan detection implicitly.

1. In the KDE session, run these commands as the normal desktop user:

   ```sh
   printf 'UID=%s\\n' "$(id -u)"
   printf 'XDG_RUNTIME_DIR=%s\\n' "$XDG_RUNTIME_DIR"
   test -n "$XDG_RUNTIME_DIR" && test -d "$XDG_RUNTIME_DIR"
   stat -f 'owner=%u mode=%Lp type=%HT' "$XDG_RUNTIME_DIR"
   ```

   Record the numeric UID and exact runtime directory. The directory must be
   owned by that UID and have mode 0700. Do not assume the path or UID; do not
   copy values from another account or another login session.

2. Start the user agent in a terminal in that KDE session:

   ```sh
   airbotz-gui --listen
   ```

   This launcher is installed by `make install`. For a source-tree-only test,
   use `sh tools/airbotz-notify.sh --listen`. Do not run either command with
   `sudo`. Keep it running; it creates
   `$XDG_RUNTIME_DIR/airbotz-notify.fifo`.

3. Before changing the daemon configuration, confirm that the FIFO exists
   and has the expected ownership and mode:

   ```sh
   stat -f 'owner=%u mode=%Lp type=%HT' "$XDG_RUNTIME_DIR/airbotz-notify.fifo"
   ```

   Expected: owner equals the desktop UID, mode is 600, type is FIFO.

4. In the root-owned AirBotz configuration, set the three notification
   options using the values obtained above. Also ensure that the two existing
   prerequisites are enabled and correctly configured:

   ```ini
   network_capture_enabled=true
   network_interfaces=wlan0
   network_capture_buffer_bytes=1048576
   network_scan_detection_enabled=true
   desktop_notifications_enabled=true
   notification_fifo_path=/var/run/xdg/USERNAME/airbotz-notify.fifo
   notification_uid=1001
   ```

   Replace the example interface, runtime path and UID with the actual values.
   The sample above is illustrative, not a ready-made configuration. The FIFO
   basename must remain exactly `airbotz-notify.fifo`.

5. Validate the configuration and the daemon build before any deployment or
   restart. A configuration change takes effect only after the daemon loads
   it. Do not restart a production daemon until the operator has reviewed the
   full active configuration and explicitly approved that change.

The user's runtime directory may be created anew on login. If its path changes,
the configured FIFO path must be updated before enabling notifications. DHCP
address changes do not require configuration changes: source and destination
addresses are taken from each observed packet.

## Operational behavior

If the FIFO is absent, its permissions are unexpected, or the desktop session
is closed, notifications are dropped and packet detection continues normally.
Port 0 means the detector did not provide one destination port (for example,
a multi-port IPv6 UDP campaign).

Notifications are informational only. The channel never changes PF policy,
blocks traffic, or treats LAN membership, RFC1918 addresses or known MAC
addresses as proof of trust. It does not notify for every packet; it forwards
scan findings at the points where the detection engine records them.

The GUI agent is currently a notification frontend, not a dashboard. The CLI
and GUI launchers are separate, and the daemon can operate without the GUI.

## Tests

- `make test-notify-publisher`: validates bounded records, FIFO ownership and
  mode checks, nonblocking delivery, duplicate suppression, and the no-reader
  case (a failed delivery must not suppress a later successful delivery).
- `make test-notify-integration`: exercises the daemon-side publisher and
  frontend parser over a disposable FIFO. The frontend runs in dry-run mode;
  this validates rendered text without invoking DBus or contacting the live
  daemon.
- `make test-config`: validates configuration defaults and enablement
  prerequisites.

These tests do not generate live network traffic, show a KDE popup, change the
active configuration, install files or restart the daemon.
