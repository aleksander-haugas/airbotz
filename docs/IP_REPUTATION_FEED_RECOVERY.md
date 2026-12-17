# IP reputation feed startup recovery

## Status

The recovery coordinator is implemented and connected to daemon startup and
maintenance in:

- `include/ip_reputation_feed_recovery.h`
- `src/ip_reputation_feed_recovery.c`
- `tests/test_ip_reputation_feed_recovery.c`

The daemon restores the approved policy, cycle state and eligible snapshots
during `core_init()`. Its maintenance loop invokes the bounded durable refresh
batch periodically. A missing approval store leaves feed processing inactive;
corrupt or inaccessible approval/cycle state fails closed. The built-in
candidate catalogue remains inactive by default.

Recovery itself does not download feeds, execute callbacks, change PF, or alter
host configuration. The explicit batch wrapper performs only the approved
HTTPS acquisition and private snapshot/cycle-state persistence paths.

## Recovery order

`ip_rep_feed_recovery_restore()` restores state in a fixed order:

1. Restore and validate the durable approval policy. The candidate catalogue is not an approval source.
2. Build the batch entries from approved source IDs.
3. Restore cycle state keyed by stable source ID, not array position.
4. For each download-approved source, inspect its persisted snapshot using the approval-gated optional loader.
5. Restore prefixes into the in-memory reputation store only when the source also has reputation approval.

The recovery result owns its metadata, approval records, cycle states and reputation store. Initialize it with `ip_rep_feed_recovery_init()` before the first restore and release it with `ip_rep_feed_recovery_destroy()`. Serialize access to the underlying storage while recovery is running.

## Return values and per-source outcomes

The top-level restore function returns:

| Return | Meaning |
|---|---|
| `0` | Approval policy and cycle state restored; per-source snapshot outcomes are available in the result. |
| `1` | Approval policy file is absent (first-run state); no source is activated. |
| `-1` | Approval policy or cycle state is corrupt, inaccessible, or invalid. The caller's previous recovery result is preserved. |

Snapshot outcomes are recorded separately for each source:

- `NOT_AUTHORIZED`: the source is not permitted to download.
- `SNAPSHOT_ABSENT`: no snapshot exists. The scheduler may later classify this approved source as due; recovery itself does not fetch it.
- `SNAPSHOT_VALID`: the snapshot passed approval, provenance, digest, expiry and parser checks.
- `SNAPSHOT_INVALID`: the snapshot is corrupt, expired, incompatible, inaccessible or otherwise rejected. It is not treated as a first-run absence.

A valid snapshot is restored into the reputation store only for a reputation-approved source. A download-only approval never contributes prefixes to reputation results.

For scheduler integration, an absent snapshot is represented as `snapshot_present=0`. An invalid snapshot remains present but has no valid metadata, so it cannot be silently reclassified as a first-run download. This prevents corruption from triggering an automatic fetch.

## Failure behavior

- Invalid or inaccessible approval policy stops recovery.
- Corrupt or inaccessible cycle state stops recovery; it is not silently reset.
- Approval and cycle-store failures do not replace the caller's existing recovery result.
- Invalid snapshots are reported per source and do not activate prefixes.
- A source not currently reputation-approved is not loaded into the reputation store, even if a persisted snapshot exists.
- Recovery performs no network access and never promotes approval state.
- The durable batch wrapper persists each cycle outcome before dispatching the next source. A cycle-state persistence failure stops the batch; a successful snapshot write remains independently recoverable after a crash.

## Explicit durable batch wrapper

After successful recovery, `ip_rep_feed_recovery_run_batch_durable()` connects
the restored approval records, cycle states and snapshot metadata to the
approved acquisition executor. It uses the existing fair batch planner and
durable cycle runner. Each outcome is persisted through the cycle-store adapter
before the next source is dispatched. On successful acquisition and snapshot
persistence, the in-memory metadata and snapshot-present state are updated.

The daemon calls this API only after successful recovery and only when a
persisted, valid approval policy exists. The maintenance tick is bounded to one
feed dispatch per 60-second interval, with retry backoff. The persisted
operator approval remains the gate; successful download does not grant
reputation permission.

## Validation

The dedicated recovery test covers ordered restoration, source-ID cycle-state mapping, reputation-approval gating, absent versus invalid snapshots, scheduler treatment of those states, corrupt approval/cycle files, preservation of the prior result on top-level failure, and ownership of internal pointers after transfer.

The acquisition integration test additionally exercises explicit approval persistence, recovery, a local HTTPS acquisition, snapshot persistence, durable cycle outcome persistence, and refreshed in-memory snapshot metadata.

Run:

```sh
make tests/test_ip_reputation_feed_recovery
./tests/test_ip_reputation_feed_recovery
make tests/test_ip_reputation_feed_acquire
make test
```

The tests are included in the ordinary `make test` target. Root-only integration tests may still report `SKIP` when the suite is run without root.

## Integration boundary

Daemon startup recovery, maintenance scheduling, read-only feed status IPC,
and the advanced GUI feed administration workflow are integrated. The ordinary
Reputation IP view displays feed status and offers a selected-source
**Actualizar ahora** action through the same dedicated peer-UID-validated
admin socket. It bypasses interval/terminal-cycle suppression for that one
source while retaining current download-approval, HTTPS, validation and
durable-persistence gates. Approval and transition actions remain in the
separate advanced-administration modal. The catalogue still has no default
approvals.
No feed operation changes PF rules, blocks addresses, or modifies service
configuration.
