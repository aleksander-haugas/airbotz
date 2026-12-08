# Desktop notification publisher

The daemon-side publisher is a best-effort, one-way event writer. It never
starts a desktop process and never waits for a GUI reader.

The publisher accepts only bounded printable `SCAN_ALERT|` records. It opens
the configured FIFO relative to a validated parent directory, requires the
parent to be owned by the configured desktop UID with mode 0700, and requires
the FIFO to be owned by that UID with mode 0600. It uses nonblocking,
no-follow opens and verifies the opened FIFO inode against the inspected
entry before writing one newline-terminated record no larger than PIPE_BUF.

An unavailable listener, missing FIFO, permission mismatch, or full FIFO
causes the event to be dropped rather than delaying packet processing. Exact
duplicate records are suppressed for 30 seconds in a bounded in-memory cache.
The publisher has no read path and cannot receive commands.

This change provides the tested publisher primitive only. It is not enabled
by default and is not yet wired to scan detection call sites; no configuration
or running-service behavior changes until that integration is separately
implemented and validated.
