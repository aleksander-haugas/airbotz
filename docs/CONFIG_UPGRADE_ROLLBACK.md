# Controlled configuration upgrade and rollback

This procedure applies to the FreeBSD rc.d installation under `/usr/local`. It preserves the operator's active configuration and the complete persistent storage directory, including permanent and temporary IP state, SSH blocking state and network inventories.

## What installation changes

`sudo make install` replaces only these package-managed files:

- `/usr/local/sbin/airbotz` — daemon/CLI binary;
- `/usr/local/etc/airbotz/airbotz.conf.sample` — new sample configuration;
- `/usr/local/etc/rc.d/airbotz` — service script.

It does **not** create, replace or merge the live `/usr/local/etc/airbotz/airbotz.conf`, and it does not touch the configured `storage_dir`. The staged install regression test checks that both a live configuration and a persistent IP-state file survive install and uninstall.

The sample file is an example for comparison. Never copy it over the live configuration as part of an upgrade.

## Before upgrading

1. Read the release notes and inspect configuration changes in the new `config/airbotz.conf`. Merge only required new settings into the live file; preserve operator-specific values, exemptions, PF table names, log paths and capture settings.
2. Keep `storage_dir` unchanged during a routine binary/configuration upgrade. A storage-directory migration is a separate operation and must preserve both source and destination trees.
3. Build and run the project's tests before touching the installed service.
4. Stop the single installed service. Do not run a second daemon or edit persistent files while it is active.

Example commands (adjust `STORAGE_DIR` to the exact active `storage_dir` value in the live configuration):

```sh
cd ~/Projects/airbotz || exit 1
make clean && make && make test

sudo service airbotz stop
sudo service airbotz status

STORAGE_DIR=/var/db/airbotz
STORAGE_PARENT=/var/db
STORAGE_NAME=airbotz
BACKUP=/var/backups/airbotz/$(date -u +%Y%m%dT%H%M%SZ)
sudo install -d -o root -g wheel -m 0700 "$BACKUP"

sudo cp -p /usr/local/sbin/airbotz "$BACKUP/airbotz.bin"
sudo cp -p /usr/local/etc/airbotz/airbotz.conf "$BACKUP/airbotz.conf"
sudo cp -p /usr/local/etc/airbotz/airbotz.conf.sample "$BACKUP/airbotz.conf.sample"
sudo cp -p /usr/local/etc/rc.d/airbotz "$BACKUP/airbotz.rc"
sudo tar -cpf "$BACKUP/storage.tar" -C "$STORAGE_PARENT" "$STORAGE_NAME"

sudo tar -tf "$BACKUP/storage.tar"
sudo sha256 "$BACKUP/airbotz.bin" "$BACKUP/airbotz.conf" "$BACKUP/storage.tar"
```

Confirm that `service airbotz status` reports the service stopped before making the backup. The archive must contain the complete configured storage directory, not only `permanent.list` and `temporary.list`; new state files added by later versions must be included automatically.

## Upgrade

After the backup is complete:

```sh
sudo make install
```

Compare the previous and new sample configurations:

```sh
diff -u "$BACKUP/airbotz.conf.sample" /usr/local/etc/airbotz/airbotz.conf.sample
```

Manually merge only settings required by the new version into `/usr/local/etc/airbotz/airbotz.conf`. Do not replace the live file with the sample. Keep the existing `storage_dir` and all persisted state unchanged.

Start the same service and check its actual status:

```sh
sudo service airbotz start
sudo service airbotz status
sudo airbotz status
sudo airbotz audit
```

If startup fails, the service does not remain running, or status/audit indicates a storage or PF-state problem, stop and use the rollback procedure. Do not delete unknown PF entries or manually edit the state files.

## Rollback

Use the same `BACKUP`, `STORAGE_DIR`, `STORAGE_PARENT` and `STORAGE_NAME` shell variables from the backup session. If starting a new shell, set them again to the exact backup directory and configured storage path. Stop the service before restoring anything.

```sh
sudo service airbotz stop

sudo cp -p "$BACKUP/airbotz.bin" /usr/local/sbin/airbotz
sudo cp -p "$BACKUP/airbotz.conf" /usr/local/etc/airbotz/airbotz.conf
sudo cp -p "$BACKUP/airbotz.conf.sample" /usr/local/etc/airbotz/airbotz.conf.sample
sudo cp -p "$BACKUP/airbotz.rc" /usr/local/etc/rc.d/airbotz

stamp=$(date -u +%Y%m%dT%H%M%SZ)
sudo mv "$STORAGE_DIR" "${STORAGE_DIR}.post-upgrade-${stamp}"
sudo tar -xpf "$BACKUP/storage.tar" -C "$STORAGE_PARENT"

sudo service airbotz start
sudo service airbotz status
sudo airbotz status
sudo airbotz audit
```

The renamed post-upgrade storage directory is deliberately retained until the restored service and IP state have been verified. Do not delete it as part of the immediate rollback. If extraction fails, leave the renamed directory intact and resolve the restore before starting AirBotz.

## Boundaries and recovery notes

- The storage archive preserves the **entire** configured persistence directory, not just IP lists. This includes permanent/temporary addresses, SSH blocking state, ARP baseline/trust, device inventories, labels, and network findings currently stored there.
- Stop the daemon before backing up or restoring storage. The files are individually atomically replaced, but a directory-wide archive taken while the daemon is active is not a consistent point-in-time snapshot.
- This procedure does not back up or restore the live PF ruleset or kernel PF table contents. On startup AirBotz restores its persisted managed entries; inspect STATUS/AUDIT and follow `docs/PF_OPERATOR_CONTRACT.md` if PF drift is reported. Never flush tables as a rollback shortcut.
- Preserve the backup directory with root-only access. It contains operational configuration and security state.
- Keep the pre-upgrade backup until the upgraded release has been accepted. Do not uninstall AirBotz as an upgrade method; uninstall removes package-managed files but intentionally preserves operator configuration and data.
