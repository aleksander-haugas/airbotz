# Daemon process and resource review

Target: FreeBSD 15.1, current `rebuild/minimal-pf-ssh` branch.

This is a source review, not a claim of stress-test or failure-injection validation.

## Process and child lifecycle

- AirBotz has one long-running daemon process. The rc.d service starts it through FreeBSD `daemon(8) -f -p`; daemon(8) writes the child PID file and rc.subr uses that PID file with the configured executable as procname.
- The service script validates the PID path before start: absolute path, no dot components or symlinked directories, trusted directory ownership, non-writable final parent, and a regular existing PID file with an accepted owner.
- PF commands are the only production child processes found in the reviewed runtime sources. They are started with `fork()` + `execv("/sbin/pfctl", argv)`; no shell is invoked. Both normal and table-snapshot paths call `waitpid()`, retrying on EINTR, so normally exited children are reaped.
- PF command execution and table snapshots now share a 15-second `CLOCK_MONOTONIC` deadline. Snapshot collection polls its output pipe while checking that deadline, rather than blocking on `read()` until EOF. On timeout, AirBotz sends SIGKILL to the direct `pfctl` child and reaps it with `waitpid()`; the operation fails and logs an explicit timeout. The same deadline bounds the post-EOF child wait. A timeout during a PF mutation can leave the operation's external outcome uncertain, so callers must treat the returned failure conservatively and the existing PF/storage drift and recovery procedures remain authoritative. This does not claim to terminate hypothetical descendants of `pfctl`.
- No other fork/exec, worker process, pthread or detached child path was found in the reviewed production sources.

## Descriptor ceilings and ownership

- The daemon opens a bounded set of long-lived descriptors: configured SSH log, logger, storage directory descriptor, Unix control listener, and up to the configured network-capture interface count of BPF descriptors; ARP gateway polling uses a short-lived UDP socket.
- IPC accepts and services one client synchronously. The listener is nonblocking; each accepted client has a monotonic absolute request/response deadline and is closed on every reviewed rejection/error path. Listen backlog is 8.
- PF snapshot output is capped at 256 KiB and 4096 parsed entries. IPC request and response buffers are fixed-size. SSH records and detector observations are bounded by their respective compile-time/configuration limits. Persistent managed address lists are capped at 4096 entries.
- No explicit `getrlimit()/setrlimit()` descriptor ceiling is installed by AirBotz. The design relies on the host's process limits and the bounded descriptor topology. This is a documented limitation, not a measured guarantee under an unusually low per-process descriptor limit.

## Memory ceilings

- The reviewed runtime uses fixed-size request/response and parser buffers, bounded detector/ring and network inventory capacities, bounded PF snapshots, and configured interface limits.
- OpenSSL certificate/CRL parsing and PEM loading allocate dynamically, but input files are size-bounded by the implementation's path/file checks and parser limits. There is no process-wide `RLIMIT_AS`/data limit configured.
- A hard process memory ceiling is therefore not currently enforced. This must not be described as a hard memory cap.

## Shutdown

- SIGINT/SIGTERM handlers only set the stop flag; cleanup runs in normal process context.
- The main loop checks the stop flag between its work phases and during the 100 ms packet-capture cadence. Cleanup closes capture, gateway, IPC, SSH, PF and storage resources, then closes the logger and restores prior signal handlers.
- PF command execution is bounded by the 15-second monotonic deadline. A signal received during a PF operation is handled after that operation returns or is terminated at the deadline; a child stuck in an uninterruptible kernel state remains an OS-level limitation.

## Review conclusion

The service PID ownership/recovery path, single-client IPC model, fixed/bounded buffers and normal PF child reaping are present. This review does **not** close the P2 process/resource item: PF child execution is now bounded and covered by focused timeout cases in `tests/test_pf.c`, but host execution has not yet been confirmed, and explicit policy for descriptor/memory ceilings remains unresolved. No host limits, service state or active configuration were changed by this review.
