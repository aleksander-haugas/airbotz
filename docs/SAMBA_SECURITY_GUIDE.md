# Samba — host security assessment and hardening guide

Status: read-only host capability discovery (`SVC-SAMBA-001`), configuration-file metadata assessment (`SVC-SAMBA-002`), listener-process attribution (`SVC-SAMBA-003`) and selected effective global policy assessment (`SVC-SAMBA-004`) implemented; share-level and filesystem-boundary policy assessment remains planned.

## Scope

- Inspect the local FreeBSD host only.
- Do not enter, enumerate or execute commands inside jails.
- Do not treat `libsmbclient`, KDE KIO, GVFS or other SMB client dependencies as evidence that an SMB server is installed or running.
- Distinguish client libraries, server package/binaries, rc.d integration, configured startup state, runtime process and listening sockets.
- Never start, stop, enable, disable, reload or restart Samba during an audit.
- Never edit `smb4.conf`, share permissions, PF or account settings.
- Do not expose passwords, password hashes, private material, share contents, usernames beyond what is necessary for a finding, or raw configuration secrets.

## Audit workflow

The adapter follows the normal AirBotz audit contract:

1. Discover local server capability and available evidence (`SVC-SAMBA-001` checks only conventional host executable, rc.d script and configuration-file presence).
2. Inspect the conventional host configuration file's object type, owner and permission bits without reading its contents (`SVC-SAMBA-002`). The file must be a regular file owned by root and not writable by group or other; group/other read access is reported as a low-severity warning.
3. Inspect configuration-file and share-path ownership, permissions and ACL metadata without traversing share contents.
4. Query selected effective global parameters individually through the fixed local `testparm` utility; do not dump the full configuration or expose unrelated values.
5. Correlate local server processes and listening sockets without invoking arbitrary rc.d status hooks.
6. Evaluate each policy independently and return structured status, severity, evidence, expected state and a concrete recommendation.
7. Mark unavailable or inapplicable evidence as SKIP/INFO/ERROR; never interpret missing evidence as PASS.
8. Re-run the audit after operator-applied changes to verify the result.

The audit is observational. Recommendations describe fixes for the operator; AirBotz does not apply them.

## Evidence and detection boundaries

- `SVC-SAMBA-001` checks fixed conventional host paths for the server executable, rc.d script and configuration file. Package ownership and runtime state are not yet assessed. Client libraries alone are never server evidence.
- `SVC-SAMBA-002` uses `lstat` on `/usr/local/etc/smb4.conf`; it does not follow a final-component symlink, open or parse the file, or expose its contents. It reports unexpected object types, non-root ownership, group/other write access and group/other read access separately.
- `SVC-SAMBA-003` uses fixed-argument, bounded `sockstat -46l` and `procstat -b -a` captures. It correlates only listener rows whose command is `smbd` with the exact `/usr/local/sbin/smbd` executable path; it records counts, not PIDs, addresses or command lines. Missing attribution is a warning; capture/parse failures are errors. No service status hook is executed.
- `SVC-SAMBA-004` invokes `/usr/local/bin/testparm` with `--parameter-name` separately for the global protocol floor, SMB encryption, NTLM, LANMAN, guest mapping and anonymous-access controls. It records only those six effective values; it never dumps the complete configuration or reads secrets into audit evidence. A failed query is ERROR, not PASS. `ntlmv2-only` is the only NTLM value treated as PASS; the MSCHAPv2 exception is WARN because it still permits a constrained NTLMv1 path, while unrestricted NTLMv1 is FAIL.
- rc.d script presence and startup configuration are separate from runtime state.
- A matching local process and a local listening socket are runtime evidence; neither alone proves that the service is safely configured.
- Do not call `service samba_server status` or arbitrary third-party status commands as root. Samba's status path can invoke daemon iteration through rc.subr and is not accepted as a generic read-only probe.
- Use bounded, fixed-path, fixed-argument, timeout-limited commands and descriptor-based filesystem inspection consistent with the existing audit engine.
- Do not infer a service is stopped solely because no listener was observed.
- Do not inspect jail paths or jail process namespaces in this version.

## Security policy areas

When applicable and supported by the installed Samba version, assess:

- Protocol floor: SMB1 must not be accepted; evaluate whether SMB2 can be disabled in favor of SMB3 without breaking declared clients.
- Transport and exposure: TCP listener scope, interface binding, NetBIOS transports, IPv4/IPv6 exposure and independent PF policy evidence.
- Authentication: standalone/domain mode, guest mapping, anonymous access, NTLM/LANMAN policy and account requirements. Do not recommend disabling NTLMv2 for a standalone server without a compatible authentication design.
- Integrity and confidentiality: SMB encryption requirement and signing policy. Account for the protection already provided by mandatory SMB encryption to avoid redundant or misleading findings.
- Share authorization: guest access, valid/invalid users, read-only/write lists and administrative users.
- Filesystem boundary: share path existence, ownership, mode and ACLs; parent-directory traversal permissions; symbolic-link and wide-link behavior.
- Unnecessary capabilities: printing, spoolss, usershares, WINS/NetBIOS and other features not required by the host role.
- Configuration trust: configuration path type, owner, mode, symlink handling, parser success and effective values.

A policy is evaluated only when the corresponding evidence is available and the directive is supported by the installed Samba version. Defaults must be obtained from the version-matched effective configuration tool, not guessed from a different release.

## Result semantics

- PASS: the inspected policy meets the documented criterion.
- WARN/FAIL: evidence demonstrates a policy deviation or concrete exposure; the result includes the affected setting and a practical fix recommendation.
- INFO: capability or state is discovered without a security verdict.
- SKIP: Samba server capability/configuration is absent or the check is not applicable.
- ERROR: required evidence could not be collected, parsed or trusted. An ERROR is never a clean bill of health.

Severity reflects the assessed risk and host exposure, not merely whether a setting differs from a preferred value.

## Validation requirements

- Unit tests cover Samba capability, configuration metadata, listener attribution and effective-policy control registration/execution. Parser fixture coverage, share-path metadata and share-level policy evaluation remain planned.
- Tests use synthetic fixtures only; no production Samba configuration, credentials or logs are committed.
- FreeBSD operator validation must confirm that a host with only SMB client libraries is not reported as running a server.
- A host with an installed but disabled server, a running server, a missing configuration and an unsafe share path must each produce distinct, accurate findings.
- Verify that every audit path is read-only and does not invoke Samba start/stop/reload or arbitrary rc.d status actions.
