# AirBotz operator manual

This manual covers the installed FreeBSD service, status interpretation, manual IP operations, SSH blocking exemptions and escalation durations, restart behaviour, and emergency recovery. The installed service is the single daemon managed by FreeBSD rc.d; do not launch a second copy.

## 1. Service and configuration

Installed paths:

- Binary: `/usr/local/sbin/airbotz`
- Active configuration: `/usr/local/etc/airbotz/airbotz.conf`
- Example configuration: `/usr/local/etc/airbotz/airbotz.conf.sample`
- rc.d script: `/usr/local/etc/rc.d/airbotz`
- Default persistent state: `/var/db/airbotz` (actual path is the active `storage_dir`)
- Default control socket: `/var/run/airbotz.sock`

Service commands (run as root):

```sh
sudo service airbotz status
sudo service airbotz start
sudo service airbotz stop
sudo service airbotz restart
```

The service is not enabled at boot by default. To enable or disable it explicitly:

```sh
sudo sysrc airbotz_enable="YES"
sudo sysrc airbotz_enable="NO"
```

Do not enable it until the host's SSH/PF policy, exemptions and recovery access have been reviewed. The rc.d service uses FreeBSD `daemon(8)`; AirBotz itself runs in the foreground under that supervisor.

## 2. Read status and audit results

Use the installed CLI, which sends a request to the running daemon through its protected local socket:

```sh
sudo airbotz status
sudo airbotz audit
sudo airbotz ip list
```

Interpret the principal STATUS fields:

| Field | Meaning |
|---|---|
| `OK running` | The daemon answered the local control request. |
| `permanent=N`, `temporary=N` | Number of addresses in AirBotz's persisted permanent and temporary lists. |
| `overlap=N` | Addresses present in both lists. Permanent membership takes precedence; temporary expiry does not remove a permanent entry. |
| `pf=enabled/disabled/unavailable` | Live PF state, not proof that the ruleset uses the AirBotz tables correctly. |
| `pf_temp_entries`, `pf_perm_entries` | Actual entries read from the configured PF tables; `unavailable` means the snapshot could not be obtained. |
| `pf_temp_drift`, `pf_perm_drift` | `missing:N` counts persisted managed addresses absent from PF; `unmanaged:N` counts PF entries absent from the corresponding AirBotz list. `unavailable` is not zero drift. |
| `ssh_source` | Whether the configured SSH log source is currently available. |
| `ssh_seen`, `ssh_parsed`, `ssh_classified` | Reader progress: records observed, parsed and converted to classified events. |
| `ssh_unknown`, `ssh_ignored`, `ssh_malformed`, `ssh_oversized`, `ssh_read_errors` | Records or read operations that could not be used as ordinary classified events. Investigate sustained increases in errors. |
| `ssh_rotations`, `ssh_missing`, `ssh_recovered` | SSH log rename/copy-truncate rotations, missing-source transitions and recoveries. |
| `ssh_auth_failures`, `ssh_auth_failures_represented` | Observed failed-authentication records and their represented attempts, including syslog repetition summaries. |
| `ssh_*_findings` | Counts of the six behavioural SSH detection patterns. They are indicators, not proof of compromise, and are not themselves a PF block command. |
| `ssh_detection_active`, `ssh_detection_evictions`, `ssh_detection_partial` | Active observations, capacity evictions and whether retained evidence has partial visibility. |
| `network_capture=disabled/active/degraded/unavailable` | State of optional BPF capture. Disabled is expected when capture is not configured. Degraded/unavailable needs interface/permission investigation if capture was intended. |

Use `audit` for the fuller read-only health report. The `SYS-SERVICES-001` check provides aggregate rc-script, boot-enabled service and listening-socket counts; see [FreeBSD Service Discovery](SERVICE_DISCOVERY.md) for its interpretation and limitations. A successful STATUS or AUDIT response does not prove that PF rules block the intended traffic. For PF rule ownership, ordering, drift and verification limits, follow [the PF operator contract](PF_OPERATOR_CONTRACT.md).

Do not treat a zero counter as proof that no activity occurred: the relevant source may be unavailable, the feature disabled, or evidence may have expired/been evicted.

## 3. Manual IP operations

The CLI supports explicit permanent and temporary address operations. Use a single IPv4 or IPv6 address; CIDR ranges are not accepted.

List the current managed addresses:

```sh
sudo airbotz ip list
```

Add a permanent address:

```sh
sudo airbotz ip add 192.0.2.25 permanent
```

Add a temporary address for a duration in seconds:

```sh
sudo airbotz ip add 192.0.2.25 temporary 3600
```

Remove an address from the selected list:

```sh
sudo airbotz ip remove 192.0.2.25 temporary
sudo airbotz ip remove 192.0.2.25 permanent
```

Replace the example address with the exact authorized address. The temporary duration must be a positive number of seconds. These operations are sent to the running daemon, which updates persistent state and, when PF integration is enabled, the corresponding configured PF table.

Permanent membership dominates temporary membership for the same address. Adding a temporary copy of a permanent address does not create or renew a temporary entry. Removing a permanent entry does not implicitly remove a separate temporary entry; inspect `ip list` and STATUS afterwards.

Never edit files under `storage_dir` or change the PF tables manually while the daemon is running. AirBotz may rewrite its persistent files and restore managed entries at startup.

## 4. SSH automatic blocking, exemptions and durations

SSH detection findings and SSH automatic blocking are separate mechanisms. The six correlation findings reported in STATUS are behavioural indicators; the legacy per-source blocking path is separately controlled by the active configuration.

Before enabling automatic blocking, protect management and recovery paths. The only SSH blocking exemption mechanism is `ssh_block_exempt_addresses`: an explicit comma-separated list of up to 16 exact IPv4/IPv6 addresses. It does not accept CIDR ranges, hostnames, subnets or inferred identities. An empty or omitted list exempts nobody, including the administrator's current SSH source.

Example active configuration entries (choose the values deliberately):

```ini
enable_pf=true
automatic_blocking=false
ssh_block_exempt_addresses=192.0.2.10,2001:db8::10
ssh_block_threshold=8
ssh_block_window_seconds=300
ssh_block_temp_seconds=600
ssh_block_temp_level2_seconds=3600
ssh_block_temp_level3_seconds=86400
ssh_block_promotion_window_seconds=604800
ssh_block_permanent_after=4
```

The durations and thresholds mean:

- `ssh_block_threshold` failed-authentication events from one source within `ssh_block_window_seconds` trigger an escalation. The sample values are 8 events in 300 seconds.
- First escalation: `ssh_block_temp_seconds` (sample: 600 seconds / 10 minutes).
- Second escalation level: `ssh_block_temp_level2_seconds` (sample: 3,600 seconds / 1 hour).
- Third and later non-permanent escalation levels: `ssh_block_temp_level3_seconds` (sample: 86,400 seconds / 24 hours).
- After `ssh_block_permanent_after` escalation crossings within `ssh_block_promotion_window_seconds`, the source is promoted to the permanent list. Sample values: 4 crossings within 604,800 seconds / 7 days.

These are configured operational thresholds, not calibrated predictions of malicious intent. The blocking path acts on explicit failed-authentication events per source; it is not driven by every named SSH detection finding. Exemptions prevent the blocking path from acting on the exact listed source addresses, but do not hide or relabel their detection evidence.

**Do not turn `automatic_blocking=true` on merely because PF is enabled.** First confirm that `enable_pf=true`, the exact management/recovery source addresses are exempted, the PF tables and rules are correct, and console/out-of-band recovery is available. If those conditions are not met, keep automatic blocking false. The feature is opt-in and can block the administrator if exemptions are incomplete.

After changing configuration, restart the service for the new settings to take effect:

```sh
sudo service airbotz restart
sudo airbotz status
```

## 5. Restart and persistence behaviour

A normal service restart stops and starts the same rc.d-managed daemon. It does not intentionally clear AirBotz's persistent IP lists.

At startup AirBotz loads its permanent and temporary lists, removes expired temporary entries, and reapplies persisted permanent and still-unexpired temporary addresses to the configured PF tables when PF integration is enabled. SSH blocking recurrence state is also persisted and restored within its configured promotion window. In-memory detector correlation windows and packet-observation state are runtime state; do not assume they survive a restart.

A restart is not a PF ruleset reload and does not enable PF. AirBotz manages entries in its configured tables; the host ruleset must already declare and reference those tables. See [the PF operator contract](PF_OPERATOR_CONTRACT.md).

Do not change `storage_dir` during an ordinary upgrade or restart. For binary/configuration upgrades and full-state rollback, use [the controlled upgrade procedure](CONFIG_UPGRADE_ROLLBACK.md).

## 6. Emergency recovery

If an administrator or required management source is blocked:

1. Use console or independent out-of-band access. Do not rely on the SSH path that may be blocked.
2. Inspect the active configuration and STATUS. Confirm the configured PF table names and the address that needs release.
3. If the daemon is responsive, remove only the exact affected address from the list that owns it:
   ```sh
   sudo airbotz ip list
   sudo airbotz ip remove <exact-address> temporary
   sudo airbotz ip remove <exact-address> permanent
   sudo airbotz status
   ```
   The two removal commands are alternatives; use only the list in which the address is present. Recheck STATUS and verify the corresponding PF table.
4. If the daemon/control socket is unavailable, stop the service before any manual recovery:
   ```sh
   sudo service airbotz stop
   ```
   Preserve a root-only backup of the complete configured `storage_dir` before further intervention. Do not delete or rewrite state files by guesswork. Use the documented [PF/storage recovery procedure](PF_OPERATOR_CONTRACT.md#8-recuperacion-ante-divergencias-pfalmacenamiento) to inspect and reconcile the exact address without flushing a table or deleting unknown entries.
5. Keep automatic blocking disabled until the exemption list and recovery path have been corrected and reviewed. Restart the single service only after the persistent state and PF table contents agree with the intended policy.

If PF rules themselves have cut off connectivity, restore the previous known-good host ruleset using the host's administrative recovery procedure and console access. AirBotz does not own the complete PF ruleset and must not be used as a substitute for its recovery process.

## 7. Operational safeguards

- Keep the live configuration and persistent storage backed up with root-only permissions.
- Keep the administrator's current and alternate management addresses in the exact-address exemption list before any automatic blocking trial.
- Do not use shared NAT or jump-host addresses as blanket exemptions unless the operational impact is understood; an exemption applies to every user appearing behind that address.
- Do not flush PF tables to resolve drift. Investigate each missing/unmanaged entry.
- Do not upload or share raw authentication logs; provide sanitized status fields or carefully redacted excerpts when requesting help.
- Do not interpret synthetic detector evaluations as production ground truth.
