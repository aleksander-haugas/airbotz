# BSM audit configuration inventory

## Control

`SYS-AUDIT-001` is a read-only FreeBSD audit-engine control. It inventories:

- The `auditd_enable` boot setting, queried with fixed `sysrc` arguments.
- The live kernel audit condition through `auditon(A_GETCOND)`: `auditing`, `noaudit`, or `disabled`. This is a read-only query; it does not change the audit condition.
- Metadata for `/etc/security/audit_control` and optional `/etc/security/audit_user`.
- A bounded, 16 KiB inventory of recognized `audit_control` keys. Event-selection values and custom directory paths are not emitted.
- Metadata for `/var/audit` only when that exact conventional directory is configured.

The control rejects embedded NUL data and reports duplicate recognized keys, malformed lines, unknown fields and unsafe metadata. If `auditd_enable=NO` and the kernel condition is not `auditing`, the result remains INFO when no separate inconsistency exists, but the summary explicitly identifies BSM as not enabled and recommends reviewing whether the host role requires it. This is informational and does not enable the service. It does not interpret BSM selection expressions or make assumptions that a particular event class is mandatory for every host role.

## Safety and privacy

The check does not enable, start, stop, reload or reconfigure `auditd`. It does not create directories, inspect audit trail files, emit event records or open `/dev/auditpipe`. Custom paths found in configuration are not traversed. File contents, configured event-selection expressions and directory names are not included in evidence.

## Limitations

The live kernel condition is not proof that the `auditd` process is running or successfully writing trails. The control does not query the daemon process, inspect trail freshness or rotation, measure storage capacity, check whether the `audit` group has delegated trail access, or determine whether selected classes cover the events relevant to the host. A boot setting, configuration file and `auditing` kernel condition do not prove end-to-end audit delivery or completeness.

The FreeBSD Handbook notes that event coverage has limitations and that detailed audit policies can generate substantial trail volume. Event selection, retention, storage sizing, live auditpipe collection and privilege boundaries require separate design and operator validation.

## Reference

- [FreeBSD Handbook — Chapter 20: Security Event Auditing](https://docs.freebsd.org/en/books/handbook/audit/)
- [FreeBSD `auditon(2)` — `A_GETCOND` runtime condition query](https://man.freebsd.org/cgi/man.cgi?query=auditon&sektion=2)


## Runtime and trail metadata inventory

`SYS-AUDIT-002` complements the configuration check with a read-only runtime snapshot:

- Queries the kernel audit condition with `auditon(A_GETCOND)`.
- Uses fixed `/usr/bin/procstat -b -a` arguments and bounded command capture to count processes whose executable path is exactly `/usr/sbin/auditd`. PIDs, process arguments and names are not emitted.
- Reads the bounded `dir:` entries from the conventional `/etc/security/audit_control` only to determine whether `/var/audit` is configured. Custom paths are counted but never opened or disclosed.
- When `/var/audit` is configured, enumerates at most 4096 directory entries using descriptor-relative `fstatat(..., AT_SYMLINK_NOFOLLOW)`. It reports separate counts for regular files, subdirectories, symlinks and other special entries, plus aggregate bytes and newest trail age. The aggregate `trail_nonregular_entries` remains the sum of the three non-regular categories. Trail names and contents are never disclosed or read.
- Checks root ownership and group/other write exposure for the conventional trail directory and regular trail files. Symlinks are not followed and are counted as unsafe; subdirectories and other special entries are classified separately without treating their mere presence as a warning.

A warning indicates a process/kernel-state mismatch, missing conventional trail directory, absent regular trail files while auditing is active, or unsafe metadata. When the kernel condition is not `auditing` and no `auditd` process is present, the check remains INFO if there is no separate inconsistency, but its summary explicitly says that BSM auditing is not active and its recommendation asks the operator to decide whether the host role requires it. This is an observation, not an instruction to enable BSM; the check never changes host configuration. An INFO result is only an inventory snapshot: it does not prove that every required event is selected, that records are complete, or that custom audit destinations are healthy. Trail age is reported as context and is not independently treated as a failure because quiet systems may legitimately produce no new records.

The control is read-only. It does not start, stop, signal or reconfigure `auditd`; it does not rotate, delete, copy, parse or open trail contents; and it does not open `/dev/auditpipe`. BSM auditpipe collection and event-stream correlation remain future work.
