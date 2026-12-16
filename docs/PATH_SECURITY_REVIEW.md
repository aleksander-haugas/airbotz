# Runtime path-security review

Target: FreeBSD 15.1, `rebuild/minimal-pf-ssh`.

This review covers the configured SSH source, AirBotz log, configuration and SEND trust-store files, persistent storage, local control socket, service executable and rc.d PID file. It records source-level controls; the updated rc.d integration test still requires operator execution on the supported FreeBSD host.

## Shared file-path handling

- `path_open_file()` opens an absolute path by walking each parent directory with `openat()`, directory descriptors and `O_NOFOLLOW`. The final component is opened with `O_NOFOLLOW | O_CLOEXEC`.
- The filesystem root is now explicitly checked as a root-owned directory with no group/other write bits. Every traversed parent must be a directory owned by root or the daemon effective UID. Group/other-writable parents are rejected except root-owned sticky ancestors such as `/tmp`.
- Callers validate the opened descriptor with `fstat()`; they do not rely on a separate pathname `stat()` for the final file. This avoids following a final symlink and avoids a pathname-stat/open substitution race.
- These checks assume the operating system's root account and trusted root-owned directories are not maliciously controlled.

## Configured files

- Configuration: `config_load()` opens through `path_open_file()`; the descriptor must identify a regular file owned by the daemon effective UID and not writable by group/other. Group-read access is allowed for the normal 0640 installed configuration.
- SSH authentication source: `ssh.c` uses the same descriptor-based open. The source must be a regular file owned by the daemon effective UID and not writable by group/other. The usual root-owned 0640 `/var/log/auth.log` is supported when AirBotz runs as root.
- AirBotz log: `logger_init()` uses the same safe parent walk and final-component no-follow open. The descriptor must be a regular file owned by the daemon effective UID; it is forced to mode 0600. New files are created with mode 0600.
- Optional SEND trust bundle: the configured absolute path is opened through `path_open_file()`; the descriptor must be a regular file owned by root or the daemon effective UID, not group/other writable, non-empty and no larger than 1 MiB.
- No caller in this group accepts a final symlink. The active configuration is not rewritten by these checks.

## Persistent storage

- `storage_init()` accepts only an absolute, bounded path. It opens the filesystem root with `O_NOFOLLOW`, verifies that root is root-owned and not group/other writable, and walks each component with `openat()` plus `O_NOFOLLOW`.
- Ancestors must be root- or daemon-owned directories; writable ancestors are accepted only when root-owned and sticky. The final storage directory must be owned by the daemon effective UID and is forced to mode 0700. A shared sticky directory cannot itself be used as the database directory.
- Every state file is opened relative to the retained storage-directory descriptor with `O_NOFOLLOW`; it must be a regular file owned by the daemon effective UID and is forced to mode 0600.
- Atomic state replacement creates a random same-directory temporary file with `O_CREAT | O_EXCL | O_NOFOLLOW`, writes and synchronizes it, then renames it relative to the pinned directory descriptor. Persistent filenames are fixed by the implementation, not taken from configuration or IPC input.

## Local control socket

- The socket parent is walked component-by-component using directory descriptors and `O_NOFOLLOW`. The filesystem root is explicitly checked; traversed directories must be root-owned and not group/other writable, except root-owned sticky ancestors.
- The final socket parent must not be group/other writable. This deliberately prevents placing the privileged control socket directly in a shared writable directory such as `/tmp`.
- The instance lock is opened relative to the retained parent descriptor with `O_NOFOLLOW`; it must be a root-owned regular file with one link, is forced to mode 0600, and is held with nonblocking `flock()`.
- A pre-existing socket path is inspected with `fstatat(..., AT_SYMLINK_NOFOLLOW)`; only a root-owned socket may be probed and removed as stale. The socket is created under umask 0177, and accepted clients must have peer UID 0.
- AF_UNIX bind/connect still use the configured pathname because the platform API is pathname-based; parent inspection, lock operations, stale-socket removal and shutdown cleanup are anchored to the retained parent descriptor. The trusted final parent prevents unprivileged replacement of that directory entry.

## Service executable and PID file

- Before invoking `daemon(8)`, rc.d now validates the executable path independently of the PID path: every parent component must be a real directory, not a symlink, owned by root or the invoking service UID, and not group/other writable. Root-owned sticky ancestors are allowed, but the final executable directory must not be writable or sticky. When the service runs as root, the ownership rule therefore requires root ownership throughout.
- The executable itself must be a regular, non-symlink file, owned by root or the invoking UID, executable and not group/other writable. When launched as the intended root service, only a root-owned executable is accepted. This closes the previous gap where rc.d checked only `-x` before launching a root service.
- The existing PID-path validator rejects dot components and symlinks, checks each parent directory's owner and permissions, rejects a writable/sticky final parent, and validates any existing PID file as a regular non-symlink file with a trusted owner.
- The rc.conf-selected configuration path is checked again by the daemon's descriptor-based `config_load()`; rc.d's `-f` check is only an early diagnostic.
- `/usr/sbin/daemon` and `/sbin/pfctl` are fixed FreeBSD system paths and remain part of the trusted operating-system installation boundary.

## Validation scope

- Existing source review confirms the configured runtime paths use the controls described above.
- The rc.d integration fixture has been extended to reject a symlinked executable parent and a group/other-writable executable, while retaining its isolated stale-PID/start/status/stop checks.
- The C path walkers now explicitly validate the filesystem root. The storage and socket walkers also reject non-absolute storage paths and shared-writable final socket parents, respectively.
- Operator validation completed on FreeBSD 15.1: `make clean && make` compiled the updated daemon without warnings/errors, and `make test-rcd` passed. The isolated fixture exercised stale-PID recovery, start/status/stop, rejection of a symlinked executable parent and rejection of a group/other-writable executable. The operator separately confirmed the installed daemon remained running and `airbotz audit` returned `status=ok` for daemon IPC, PF, network capture, SSH log and storage. No service restart or active configuration change was performed for this path-security validation.
