# FreeBSD Service and Capability Inventory

Status: partial, read-only inventory exposed through `airbotz audit` as `SYS-SERVICES-001`.

## What is collected

The check combines three independent system views:

1. Executable regular files in `/etc/rc.d` and `/usr/local/etc/rc.d` are counted as base-system and optional-package service scripts. Symlinks and non-regular files are not followed or counted.
2. `/usr/sbin/service -e` is used to count rc scripts selected as enabled by FreeBSD's service/rcorder configuration processing. It is not replaced with a hand-written parser for the shell-based rc configuration language.
3. `/usr/bin/sockstat -46l` is used to count current IPv4/IPv6 listening socket rows.

Both command executions use fixed absolute paths and argument vectors passed directly with execve (no command-string or user-controlled shell interpretation), a minimal environment, a 3-second deadline and a bounded 32 KiB output buffer. Script enumeration is capped at 512 entries per directory; enabled script output is capped at 512 rows and listener output at 2048 rows. The check is observational and does not start, stop, enable, disable, signal or reconfigure services.

## Interpretation and limitations

- An installed rc script is evidence that a service integration script is present, not proof that its package is healthy or that the service can start.
- An enabled rc script is boot/service configuration state, not proof that the service is currently running.
- A listening socket is a current network endpoint, not a complete service inventory. Some running services do not listen; some sockets are owned by shared supervisors or unnamed processes.
- The check deliberately does **not** infer that every non-listening service is stopped. General running-state attribution needs a separate, trustworthy process-to-service mapping; calling arbitrary third-party rc status methods as root is not part of this first implementation.
- Optional package capability coverage is limited to package-provided rc scripts. Packages without rc scripts and non-service capabilities are not enumerated.
- No service names, command lines, addresses or port numbers are emitted in the audit evidence; only bounded aggregate counts are reported.
- If a required directory or either inventory command cannot be read, executed, completed within its deadline or parsed within its bounds, the check reports ERROR rather than presenting partial counts as complete.
- The result is a snapshot. It is not a continuous monitor and is not exposed through STATUS.

## Validation

The audit catalog test checks the new stable ID and its evidence contract. On FreeBSD, run the focused audit-engine test and then inspect the read-only result:

```sh
make tests/test_audit_engine
sudo ./tests/test_audit_engine
```

The focused test exercises the compiled audit engine directly. To query the live daemon with `sudo /usr/local/sbin/airbotz audit --check SYS-SERVICES-001`, first build and install the updated binary using the project's controlled upgrade procedure, then restart the single `airbotz` service. The check itself does not change service state.
