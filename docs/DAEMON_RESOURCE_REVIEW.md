# Daemon process and resource review

Target: FreeBSD 15.1, current `rebuild/minimal-pf-ssh` branch.

This combines source review with the operator's reported FreeBSD 15.1 runtime observations and focused isolated test results. It does not claim stress-test or live PF failure-injection validation.

## Process and child lifecycle

- AirBotz has one long-running daemon process. The rc.d service starts it through FreeBSD `daemon(8) -f -p`; daemon(8) writes the child PID file and rc.subr uses that PID file with the configured executable as procname.
- The service script validates the PID path before start: absolute path, no dot components or symlinked directories, trusted directory ownership, non-writable final parent, and a regular existing PID file with an accepted owner.
- Focused operator validation, FreeBSD 15.1: `make test-rcd` passed. Its isolated fixture recovered from a stale PID file and exercised rc.d start/status/stop plus PID/config path validation; it did not invoke or restart the installed AirBotz service.
- PF commands are the only production child processes found in the reviewed runtime sources. They are started with `fork()` + `execv("/sbin/pfctl", argv)`; no shell is invoked. Both normal and table-snapshot paths call `waitpid()`, retrying on EINTR, so normally exited children are reaped.
- Focused operator validation, FreeBSD 15.1: `make tests/test_pf && ./tests/test_pf` compiled and ran successfully (exit status 0). This exercises the controlled child-command and table-snapshot timeout paths using test fixtures; it does not hang or alter the host's real `/sbin/pfctl`.
- PF command execution and table snapshots now share a 15-second `CLOCK_MONOTONIC` deadline. Snapshot collection polls its output pipe while checking that deadline, rather than blocking on `read()` until EOF. On timeout, AirBotz sends SIGKILL to the direct `pfctl` child and reaps it with `waitpid()`; the operation fails and logs an explicit timeout. The same deadline bounds the post-EOF child wait. A timeout during a PF mutation can leave the operation's external outcome uncertain, so callers must treat the returned failure conservatively and the existing PF/storage drift and recovery procedures remain authoritative. This does not claim to terminate hypothetical descendants of `pfctl`.
- No other fork/exec, worker process, pthread or detached child path was found in the reviewed production sources.

## Descriptor ceilings and ownership

- The daemon opens a bounded set of long-lived descriptors: configured SSH log, logger, storage directory descriptor, Unix control listener, and up to the configured network-capture interface count of BPF descriptors; ARP gateway polling uses a short-lived UDP socket.
- IPC accepts and services one client synchronously. The listener is nonblocking; each accepted client has a monotonic absolute request/response deadline and is closed on every reviewed rejection/error path. Listen backlog is 8.
- PF snapshot output is capped at 256 KiB and 4096 parsed entries. IPC request and response buffers are fixed-size. SSH records and detector observations are bounded by their respective compile-time/configuration limits. Persistent managed address lists are capped at 4096 entries.
- Before daemon initialization, AirBotz enforces `RLIMIT_NOFILE` at the lower of 128 and the inherited hard limit, and refuses startup if that ceiling is below 64. This leaves headroom above the maximum configured 16 BPF descriptors plus SSH, logger, storage, IPC, PF pipes and transient sockets. It never raises the inherited hard limit.
- **Operator validation, FreeBSD 15.1:** after installing and restarting the single `airbotz` service, `procstat -l 2057` reported `openfiles` soft/hard = 128/128. This confirms the configured descriptor ceiling on the running daemon.

## Memory ceilings

- The reviewed runtime uses fixed-size request/response and parser buffers, bounded detector/ring and network inventory capacities, bounded PF snapshots, and configured interface limits.
- OpenSSL certificate/CRL parsing and PEM loading allocate dynamically, but input files are size-bounded by the implementation's path/file checks and parser limits.
- Before daemon initialization, AirBotz enforces `RLIMIT_DATA` at the lower of 512 MiB and the inherited hard limit, and refuses startup if the available hard ceiling is below 128 MiB. This bounds the traditional data/heap segment. It is not a total RSS or virtual-address-space cap; mmap-backed allocations may be outside it, so do not describe it as a complete process-memory ceiling.
- **Operator validation, FreeBSD 15.1:** the same `procstat -l 2057` output reported `datasize` soft/hard = 524288/524288 KB. `memoryuse` and `vmemoryuse` remained `infinity`, consistent with the documented limitation; this is not a total-memory cap.

## Shutdown

- SIGINT/SIGTERM handlers only set the stop flag; cleanup runs in normal process context.
- Focused operator validation, FreeBSD 15.1: `make tests/test_core_lifecycle && ./tests/test_core_lifecycle` passed. The test forces `core_init()` to fail and confirms that the process's prior SIGINT/SIGTERM handlers are restored rather than left partially replaced. This covers failed-initialization signal-state cleanup; it is not a stress test of every shutdown failure point.
- The main loop checks the stop flag between its work phases and during the 100 ms packet-capture cadence. Cleanup closes capture, gateway, IPC, SSH, PF and storage resources, then closes the logger and restores prior signal handlers.
- PF command execution is bounded by the 15-second monotonic deadline. A signal received during a PF operation is handled after that operation returns or is terminated at the deadline; a child stuck in an uninterruptible kernel state remains an OS-level limitation.

## Review conclusion

The service PID ownership checks, single-client IPC model, fixed/bounded buffers and normal PF child reaping are present. On the operator's FreeBSD 15.1 host, the updated daemon started successfully, survived a `service airbotz restart`, and `procstat -l` confirmed `openfiles=128` and `datasize=524288 KB` soft/hard limits. The isolated PF timeout tests and rc.d stale-PID/start/status/stop test also passed. The dedicated `tests/test_core_lifecycle` failed-initialization cleanup test also passed, confirming restoration of prior SIGINT/SIGTERM dispositions on initialization failure. The process/resource review is complete for the scoped behaviors listed above. No stress test, live PF failure injection, or guarantee against an OS process stuck in uninterruptible kernel state is claimed.
