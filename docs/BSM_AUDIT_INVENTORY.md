# BSM audit configuration inventory

## Control

`SYS-AUDIT-001` is a read-only FreeBSD audit-engine control. It inventories:

- The `auditd_enable` boot setting, queried with fixed `sysrc` arguments.
- The live kernel audit condition through `auditon(A_GETCOND)`: `auditing`, `noaudit`, or `disabled`. This is a read-only query; it does not change the audit condition.
- Metadata for `/etc/security/audit_control` and optional `/etc/security/audit_user`.
- A bounded, 16 KiB inventory of recognized `audit_control` keys. Event-selection values and custom directory paths are not emitted.
- Metadata for `/var/audit` only when that exact conventional directory is configured.

The control rejects embedded NUL data and reports duplicate recognized keys, malformed lines, unknown fields and unsafe metadata. It does not interpret BSM selection expressions or make assumptions that a particular event class is mandatory for every host role.

## Safety and privacy

The check does not enable, start, stop, reload or reconfigure `auditd`. It does not create directories, inspect audit trail files, emit event records or open `/dev/auditpipe`. Custom paths found in configuration are not traversed. File contents, configured event-selection expressions and directory names are not included in evidence.

## Limitations

The live kernel condition is not proof that the `auditd` process is running or successfully writing trails. The control does not query the daemon process, inspect trail freshness or rotation, measure storage capacity, check whether the `audit` group has delegated trail access, or determine whether selected classes cover the events relevant to the host. A boot setting, configuration file and `auditing` kernel condition do not prove end-to-end audit delivery or completeness.

The FreeBSD Handbook notes that event coverage has limitations and that detailed audit policies can generate substantial trail volume. Event selection, retention, storage sizing, live auditpipe collection and privilege boundaries require separate design and operator validation.

## Reference

- [FreeBSD Handbook — Chapter 20: Security Event Auditing](https://docs.freebsd.org/en/books/handbook/audit/)
- [FreeBSD `auditon(2)` — `A_GETCOND` runtime condition query](https://man.freebsd.org/cgi/man.cgi?query=auditon&sektion=2)
