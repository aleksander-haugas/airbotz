# AirBotz

**FreeBSD-first host security monitoring, auditing and controlled response.**

AirBotz is a modular security project for FreeBSD. The current branch contains a working core for PF state management, SSH authentication-log collection and parsing, bounded SSH detections, persistent address state, and a root-only local control interface. Broader network telemetry, service adapters and host-integrity auditing remain roadmap work.

This repository distinguishes implemented behavior from planned capabilities. A feature is not considered production-ready merely because it compiles or has unit tests.

## Documentation map

- [SSH 1.0 production-readiness gates](docs/SSH_PRODUCTION_READINESS.md): scope, acceptance criteria, deployment stages and rollback requirements.
- [Project architecture and roadmap](docs/AIRBOTZ_PROJECT_PLAN.md): long-term product architecture and platform policy.
- [SSH detection design](docs/SSHD_DETECTION_DESIGN.md): current detection semantics, thresholds, limits and response boundary.
- [SSH parser research log](docs/SSHD_PARSER_RESEARCH.md): parser grammar research, observed message families and regression history.
- [Active security audit checklist](AUDIT_TODO.md): one current status per task and the remaining SSH 1.0 work.
- [PF operator contract](docs/PF_OPERATOR_CONTRACT.md): table declarations, dual-stack rule examples, ordering and verification boundaries.
- [Audit history](docs/AUDIT_HISTORY.md): archived implementation notes, intermediate findings, validation outputs and commit references; historical statuses are not current task status.
- [Configuration upgrade and rollback](docs/CONFIG_UPGRADE_ROLLBACK.md): backup, safe installation, manual config merge and full persistent-state restoration.
- [Operator manual](docs/OPERATOR_MANUAL.md): service operation, status interpretation, manual IP management, SSH exemptions, ban durations and emergency recovery.

## Current implemented core

- PF status inspection and explicit operations on separate temporary and permanent tables.
- SSH authentication-log reader with partial-record handling, oversized-record discard, rename rotation, copytruncate and missing-source recovery.
- Length-aware, bounded SSH/syslog parser with IPv4/IPv6 validation and conservative handling of malformed or unknown records.
- Six bounded, observe-only SSH detection rules:
  1. source/account brute force;
  2. source password spraying;
  3. distributed brute force;
  4. distributed password spraying;
  5. invalid-account enumeration;
  6. successful authentication after correlated failures.
- SSH reader and detection counters exposed through STATUS.
- Persistent permanent and expiring temporary IP lists, with transactional address-management behavior and rollback handling.
- Root-only local Unix socket control interface.
- Configuration, logging, signal handling and foreground daemon lifecycle.

The six SSH detections are implemented and have passed the operator-reported FreeBSD 15.1 test suite. Their thresholds and false-positive rates are **not yet validated against a sufficiently labelled benign/attack corpus**. They report observations; they do not prove compromise and do not trigger PF actions.

## Current release boundary

The immediate release target is **SSH 1.0 monitor-only**:

- collect and classify configured SSH authentication logs;
- report bounded detection findings and reader health;
- expose local status through the protected control socket;
- preserve existing PF and sshd policy without automatic changes.

Automatic SSH blocking is not part of this release. PF reconciliation that could remove entries remains blocked until AirBotz can prove ownership or use a safe atomic ownership mechanism. See the [SSH production-readiness gates](docs/SSH_PRODUCTION_READINESS.md).

## Platform and dependencies

- Initial target: FreeBSD 15.x; supported patch releases and future major/minor releases require an explicit compatibility matrix.
- Core: C and FreeBSD/POSIX facilities; no mandatory Nmap, Samba, CUPS or web-server dependency.
- Packet metadata: tcpdump/libpcap capability must be checked on the actual host before a future collector uses it.
- Nmap: optional external package for explicitly authorized active audits; never a core daemon dependency.
- Samba, CUPS, DNS, HTTP, mail and other service adapters are conditional future modules.
- BSM/auditpipe availability, policy, permissions and event coverage must be verified per host.
- `pkg audit` is an optional package-vulnerability capability, not a substitute for base-system security advisories or integrity verification.
- A local file-integrity baseline is available through the explicit root-only `integrity init`, `integrity verify` and `integrity update --confirm` commands. It records SHA-256 and filesystem metadata for the fixed initial FreeBSD profile; it is not an atomic filesystem snapshot or a rootkit signature engine.

AirBotz does not silently install packages, enable services, change firewall policy, rewrite service configuration or scan networks. Optional integrations require explicit operator configuration.

## Build and test

On the supported FreeBSD development host:

```sh
make clean
make
make test
sudo make test
```

The root-only IPC integration test reports SKIP when run without privileges; run `sudo make test` to exercise it. Optional fuzzing and benchmarks are separate targets and must be recorded independently:

```sh
make fuzz-ssh
make bench-ssh-detection
```

Do not treat a successful build or a single fuzz campaign as proof of correctness or production capacity. Record the FreeBSD release, compiler, exact commit, test output and any sanitizer findings.

Run the daemon in the foreground during development:

```sh
sudo ./airbotz -c config/airbotz.conf
sudo ./airbotz status
sudo ./airbotz integrity init
sudo ./airbotz integrity verify
sudo ./airbotz ip list
```

When using a non-default configuration, pass the same file to the CLI:

```sh
sudo ./airbotz -c /usr/local/etc/airbotz/airbotz.conf status
sudo ./airbotz -c /usr/local/etc/airbotz/airbotz.conf ip list
```

The control socket defaults to `/var/run/airbotz.sock`, is created with root-only permissions (0600), and checks connecting process credentials. The CLI sends requests to the daemon; it does not modify PF or persistence directly. STATUS reports persisted managed-IP counts, live PF enabled/disabled state, and actual entry counts in configured PF tables. Drift requires investigation; unknown PF entries must not be deleted automatically.

## Install as a FreeBSD service

The project provides a FreeBSD rc.d integration. Installation and service activation are separate operator decisions.

```sh
sudo make install
```

Review the installed sample configuration and create the active configuration only after checking every path, PF table name, log source and permission:

```sh
sudo cp /usr/local/etc/airbotz/airbotz.conf.sample /usr/local/etc/airbotz/airbotz.conf
sudo ee /usr/local/etc/airbotz/airbotz.conf
```

**Keep automatic startup disabled during development and the monitor-only pilot:**

```sh
sudo sysrc airbotz_enable="NO"
```

Do not start, enable or restart the production service as part of a code audit. Service activation requires the SSH 1.0 readiness review and explicit operator approval. The rc.d integration uses FreeBSD's `daemon(8)`; AirBotz itself stays in the foreground. The service normally requires root to read protected authentication logs and administer PF.

## Configuration and safety

- The SSH log default is `/var/log/auth.log`; production log files must remain local and must not be committed or uploaded.
- PF table names in the sample configuration are `airbotz_temp` and `airbotz_perm`. AirBotz does not enable PF or change firewall policy.
- The control socket defaults to `/var/run/airbotz.sock`.
- Persistence defaults to `/var/db/airbotz`; the directory is owner-only (0700), and list files are owner read/write (0600).
- Storage updates use temporary files, fsync and atomic rename.
- Startup restore reapplies persisted permanent and unexpired temporary entries. Partial restore is retriable; automatic deletion of unknown PF entries is prohibited.
- SSH events do not trigger PF changes. Automatic blocking remains disabled.

## Design principles

- Collection, parsing, correlation, risk assessment, policy and enforcement remain separate.
- Parsers are bounded, deterministic and conservative; unknown input is not silently treated as malicious.
- Findings explain their evidence and distinguish confidence from severity.
- Resource limits, timeouts, source-health telemetry and failure behavior are security requirements.
- Host audits are read-only by default and depend on trusted baselines.
- Raw production logs, credentials, private keys and sensitive host data never belong in Git.
- A detection indicator is not proof of compromise.
