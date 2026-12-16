# AirBotz log rotation behaviour

AirBotz writes its own operational log to the configured `log_file` (default `/var/log/airbotz.log`). Rotation is performed by the host's normal log-management tooling; AirBotz does not rename, compress, schedule or delete log files itself.

## Runtime handling

Before each emitted log record, the logger flushes its current stream and compares the open file descriptor with the configured pathname:

- **Rename/create rotation:** when the pathname identifies a different regular file, AirBotz safely opens the replacement through the shared path-security layer, verifies the opened descriptor, enforces owner-only mode 0600, and switches subsequent records to it. The previous descriptor is closed only after the replacement is ready.
- **Copy-truncate rotation:** when the pathname still identifies the same file but its size is smaller than the current stream offset, the logger clears stream error state and seeks to the new end before appending.
- **Path temporarily absent:** the logger retains and writes to its already-open descriptor. Once the configured pathname reappears as a valid regular file, a subsequent log record detects the new inode and switches to it.
- **Unsafe or invalid replacement:** symlinks, non-regular files, untrusted ownership, unsafe parent paths or open failures are not followed. The logger retains its previous descriptor rather than switching to an untrusted target.

Rotation detection is event-driven by log writes, not by a separate thread or timer. An idle daemon therefore notices rotation on its next emitted record. The logger flushes each record, so the descriptor position used for copy-truncate detection reflects completed writes.

## Operational guidance and limits

- Prefer rename/create rotation: rename the current log, then create a new file at the configured path with root ownership and restrictive permissions. AirBotz enforces mode 0600 when it opens the replacement.
- Copy-truncate is supported as a fallback, but rename/create is preferred because copy-truncate can lose records during the external copy/truncate window.
- As with any size-based copy-truncate detection, if the file is truncated and then grows beyond the old offset before AirBotz next emits a record, the size comparison cannot identify that intermediate truncation.
- If the configured path is absent, records continue to the old open descriptor (which may now refer to the rotated file). AirBotz does not create a replacement until the configured path is absent no longer and a later log record triggers a refresh.
- If an unsafe replacement is present, AirBotz deliberately does not follow it. Operators must restore a regular file at the configured path with trusted ownership and parent permissions.
- No live configuration change, second daemon, or service restart is required for normal rename/create rotation.

## Implementation and validation

Implementation is in `src/logger.c`; focused regression coverage is in `tests/test_logger.c` and the existing `make test` target. The test covers regular-file append and permissions, rename/create switching, copy-truncate resynchronization, final-component symlink rejection and non-regular-file rejection. FreeBSD 15.1 operator validation completed: `make tests/test_logger && ./tests/test_logger` passed, reporting append, rename/copy-truncate rotation, symlink rejection and non-regular-file rejection.
