# Backup and restore

You can create, list, verify, prune and restore backups from the command line
or dashboard. Use the dashboard to download a backup and the command line
to import one. Backups contain private administrator data, including monitoring history,
watch state, account records, the configuration file and client data from
managed inventories, archives and Web assets. Backups are larger when that
managed data is present. Keep the backup directory writable only by the service
account and trusted administrators. Use one backup store per installation.
Keep it outside `inventories/`, `web-assets/`, `web-inventory/` and
`restore-kept/`. Two installations sharing a directory have independent locks.

## Moving to a new server or starting again after a loss

Keep the original untouched. Use only a trusted copy on the same operating system.
Install [CVEBeacon 0.6.0 or later](UPGRADING.md) for `backup import`.
On both servers, stop the dashboard, timers, updater and all other writers.

1. **Start empty.** Use a new private folder as the service account. Skip setup, first runs and administrator creation.
   In [Docker](CONTAINERS.md), use `/config` and writable configuration, key and state folders in a one-off container.
2. **Copy the whole ID folder elsewhere**, including `secrets/` if present, or unpack
   a trusted tar or tar.gz into an empty folder. Use private local copies owned by the
   service account (Linux folders 700, files 600, Windows owner-only ACLs).
3. **Find the folder containing `manifest.json`.** Replace `BACKUP_ID` with its original
   name (like `20261119T120000Z`) and `COPY` with its full path, quoted if needed. Extra
   databases (`"role": null`) need the original folder and [paths](#command-line) omitted from downloads.
4. **Prepare the configuration.** Copy `config.toml` to the new folder as `cvebeacon.toml`.
   Edit only this new file. Check `database` under `[state]` and `[watch]`. Under `[backup]`,
   set `directory` to an empty folder. Relative paths start beside `cvebeacon.toml`. Check
   report, input and key paths. Keep rule and channel names. For managed inventory alone,
   set `managed = true` under `[inventory]`. Restore environment values and put
   [separate files](#files-to-copy-separately) outside managed folders.
5. **Supply keys before running any command.** In `manifest.json`, match each `secrets`
   entry's `file` to its `references`. For `watch.channels.hook.url`, copy the numbered
   file unchanged to the new `url_file` for `hook`. Recover or reissue omitted keys.

Import saves **your edited configuration**. Allow [extra space](#compress-scan-history). Stop on errors or missing files.

```console
cvebeacon backup import COPY
cvebeacon backup verify BACKUP_ID
```

After `verified`, stop if paths, database count, date or keys are wrong. With `managed data not included`
(all backups through 0.3.0), find the matching folder copies first. Otherwise expect `managed data included`.
Confirm with `y` and wait for `restored` and, if included, `Managed files restored`.

```console
cvebeacon backup restore BACKUP_ID
```

If managed data was omitted, put back `inventories/`, `web-assets/` and `web-inventory/` beside the
state database. Keep hidden files and owner-only permissions. Skip checks for features you never used.

```console
cvebeacon doctor --allow-watch-only --local-state
cvebeacon inventory validate
cvebeacon users list
cvebeacon watch rules check
cvebeacon watch status
cvebeacon watch events --pending
cvebeacon doctor
```

Run the [archive check](#unfinished-inventory-changes). Expect `complete` for each archived client.
Check for `ok`, expected assets, users, rules, stored CVEs and the last NVD cursor.
Start the [dashboard](DEPLOY.md) privately. Sign in with a saved account. Check access,
clients and findings. Review waiting and unsure deliveries with recipients. Alerts sent
after the backup can repeat. Run `cvebeacon scan`, then `cvebeacon watch run` once if used.
Check results before retrying. Avoid a new baseline or full evaluation. Rebuild the
[updater](UPGRADING.md#supported-updater-installations) if used. [Restore schedules](DEPLOY.md)
last. Check account, paths, times and time zone. Keep paused jobs off.

## What a backup contains

One backup is a private directory named after its UTC creation time:

```text
<backup directory>/20261119T120000Z/
  manifest.json
  config.toml
  0.db
  1.db
  ...
  m000001.bin        # managed data, copied as flat private files
  ...
  secrets/0          # only when secret files were included
```

The backup contains:

- every configured state database: monitoring/inventory state, the watch
  database, the account database and the dashboard job history;
- other SQLite databases discovered in the data directory that the application
  owns;
- the configuration file;
- managed data by default: managed inventory files (current inventories,
  inventory history, client profiles, Web sync state and complete archives
  of removed clients in the hidden `.archive/` directory), `web-assets/` data and
  `web-inventory/` snapshots and their review metadata, reporting marks and
  removal markers;
- referenced secret files only when **include secret files** is selected (or
  `--include-secrets` is passed).

The Shodan account key follows the same rule as the VulnCheck token file.
Keep a separate private copy if you omit secrets. After a restore, review
the key and approve the chosen source again for each client.

`web-exposure/`, lock files, temporary files and secret files are never
included as managed data. An entry with an unrecognized name in the managed
folders is skipped and counted in the manifest's `excluded` count; when that
count is not zero, create, list and the Backups page show it with the reminder
to copy the configured inventory file, CA files, `web-fingerprints/` and custom
snapshot files separately. A recognized managed file that is a link, has several
links, is not private, is not readable or is over its size limit is refused as
managed data with a reason that says what to fix. The three managed folders must
be real folders owned by the CVEBeacon service account with owner-only access
(mode 700 for folders and 600 for files on POSIX, or owner-only ACLs on Windows).
Links, shared or unreadable managed files and folders are refused with that
advice. A read error says the files could not be read rather than saying they
changed.

Managed data is part of every new backup, including backups taken by existing
scheduled commands with no command change. To leave it out, pass `--no-managed`
to `backup create` or tick **Leave out managed inventories, Web assets data and
archived clients** on the dashboard create form. An uncompressed backup without
managed data keeps the version 1 manifest. Backups without managed data can
still count toward the minimum number of usable backups.

If managed data cannot be captured, for example because an inventory change is
unfinished, a client archive is unfinished or invalid, or a managed file changed
during the copy, the backup still saves the databases and configuration. Its
manifest records `"managed": {"status": "failed", "reason": ...}`, the command
prints a clear reason naming the saved backup and `--no-managed`, and the process
exits with status 1 so a job or schedule shows a failure. A backup never resolves
an inventory change or changes live files; see
[Unfinished inventory changes](#unfinished-inventory-changes).

### Compress scan history

Run `cvebeacon backup create --compress-state` or select **Compress scan history
for this backup** on **Backups**. Only this copy of the monitoring database
uses gzip. The live database, other files and future backups stay as they were.
If there is no scan history database, the backup uses the ordinary format.
Compression is off by default. Safety copies before restore always stay uncompressed.

**Keep a verified uncompressed backup for CVEBeacon 0.5.0 or earlier.** Those
versions cannot read compressed backups. Save the whole backup folder outside
the store so pruning cannot remove your fallback. See [returning to a previous
release](UPGRADING.md#return-to-the-previous-release).

Check **Backups → Status** or the `space` result from inventory `doctor`.
Growth compares the original sizes of scan history. The list shows stored sizes.

- Creation temporarily needs both the uncompressed snapshot and the gzip file
  on the backup disk. Allow just over twice the history size, plus other files.
  Some data compresses very little.
- Import expands the compressed file temporarily beside the new state database.
  The source disk needs no extra space. The new store needs room for the copy.
- Verification, including checks during pruning and download, needs temporary
  room for the original history size on the backup disk. A download also needs
  space for the archive in temporary storage.
- Restore expands once beside the live database. Allow room there for the full
  replacement and SQLite journals, plus the other databases, managed files
  and any folders kept during restore. The backup disk also needs room for
  a full uncompressed safety copy. Undo can need space to stage databases and
  keys that exist only in that safety copy. Add these amounts on a shared disk.

SQLite can log several changes to the same page. The space check counts each
page once for the snapshot. Plain and compressed restores check space for
both restore and undo. All staged databases need room at once, but SQLite
normally reuses journal space between writes. An open reader can keep both
the restore and undo writes in the write-ahead log (WAL). Close database
readers before restoring on a small disk. Never delete a WAL by hand.
Undo removes the staged replacements before staging the safety copy.
Restore checks again after copying local files into the new folders, before
replacing live files.

If a check fails, free space on the named disk. If the new managed folders
would take too much room, retry with `backup restore ID --no-managed` or
**Skip managed files**. This leaves the current folders in place. You still
need room for the safety copy and database writes. Leave extra room for
filesystem and journal overhead. The check cannot reserve space or predict
new readers and writers.

After a forced stop, keep any restore marker and follow
[the recovery steps](#finishing-an-interrupted-restore).
Folders without a published manifest stay out of the list. Inspect them and
any private `.backup-db-*` files after recovery and before removing them.

### Unfinished inventory changes

If a save of several client lists stopped partway through, use 0.6.0 or later
to finish recovery. Older releases cannot read the `.inventory-pending` folder.
Leave it in place with all its contents.

Check first that managed inventory is on and that the matching account database
is in use, especially if the account database was replaced or restored. Then run
`cvebeacon inventory validate` without an input path or open the dashboard's
Inventory page; passing a file path does not resolve a pending change. The next
backup shows managed data `included` when the change is complete. If it keeps saying `failed`, keep the inventory files, staged files and
matching account database unchanged and investigate before relying on the backup.

Run `cvebeacon inventory archives` to check live client archives only. This
cannot verify or repair a backup. If a saved archive is damaged, find another
verified managed copy. For each live archive the command lists whether it is
complete, unfinished or invalid, and `cvebeacon inventory restore-client ARCHIVE`
restores an unfinished one. The command checks recognized archive folders and
their listed members only: an unexpected entry can still make the backup reject
an archive it calls complete, and an unrecognized folder is not listed. Invalid
archive entries need investigation before copying.

State that optional automation keeps outside the core data directory is not
discovered automatically; back it up with the automation guide's procedure.
Directories that are themselves backup stores are never discovered as owned
databases, even after `backup.directory` changes.

### Files to copy separately

A new backup includes the managed `inventories/` directory (including hidden
archive folders), `web-assets/` and `web-inventory/` by default. It does not
contain everything the installation may use. For a complete copy, pause all
writes while taking the backup and copying the remaining files alongside a
backup taken at the same point in time, keeping their owner-only permissions.

- the configured inventory file named by `[inventory].path`, wherever it is
  stored, including inside the managed `inventories/` directory;
- any Web allowlist CA bundle file, wherever it is stored, including inside the
  managed folders;
- the `web-fingerprints/` directory beside the state database, if you use local
  Wappalyzer-format fingerprints;
- custom snapshot files and their manifests, wherever they are stored, including
  inside `web-inventory/` (generated client snapshots are already included when
  they have recognized names).
- omitted keys, environment files and values, including any shared dashboard
  password hash, and access to a saved administrator account.
- schedule commands, units, tasks, time zone, pauses and `schedule.json` beside
  the state database. Without this file, `run --if-due` uses 07:00 and 19:00 local time.
- the deployed version, service and proxy settings, certificates, container mounts,
  updater policy and trusted signing keys. Rebuild installed code from trusted releases.
  Keep any reports, job logs and configuration editor history you need separately.

Passwords and roles return to their saved values. Reapply later changes, including
disabled accounts, before opening access. In Docker, restore read-only mounts for
configuration and keys before restarting normal services. On Windows, check that
the new service account owns private copies and is the only account with access.

Always copy these by hand, even when they sit inside a managed folder. Verify
checks every file recorded in the manifest, including managed data, so it does
not check these separate copies. A separate configured inventory file, custom
snapshot files and external fingerprint or CA files still need their own
protected copies.

The `web-exposure/` directory holds informational host-exposure results and the
restore generation, not monitoring or inventory data. It does not need to be
copied for a complete backup and scans, findings and alerts do not use it. If
you want to keep the stored results and last-run times, copy only its
`<client-key>.json` (InternetDB) and `<client-key>.account.json` (Shodan account)
files. To keep earlier approvals inactive, do not copy or restore `restore-generation` or
`consent.lock` (see the restore note below).

Restore writes to the database paths recorded in the backup and refuses
targets outside the configured state. Restore with the configuration that
names those same paths on the original operating system. For new paths,
[import a copy first](#moving-to-a-new-server-or-starting-again-after-a-loss). If only the managed
folders have moved, `--no-managed` skips them but does not translate database
paths between Windows and POSIX systems.
Restore replaces only the databases recorded as present in the backup, the
configuration, included password and key files and any included managed data.
In a dashboard restore, the live account database and job-history database
remain active so the running job can report its outcome.

The private account database includes finding dismissals and their explanations,
even with `--no-managed`. Both restore routes clear the scan history used to
validate dismissals in the staged monitoring database. This reopens findings
even if the dashboard keeps its current accounts. The saved alert history
and people's decisions remain in their respective databases. Run a fresh
scan and make a new decision to dismiss a finding again. An automatic
rollback preserves the previous work lists.

[Client contacts](DASHBOARD.md#client-contacts) are off by default. They show
who contacted each client about a CVE. Entries travel with the account database,
including in compressed and imported backups. Dashboard restore keeps live
entries. Command-line restore can replace them with the saved copy and lose
newer entries. Keep the safety backup. After restoring scan history, run a
new scan. Earlier contacts stay in Audit and do not become current again.
Restoring an archived client also requires a fresh scan.

Keep a verified backup before switching versions. Remove `client_contacts`
from `[dashboard]` before using 0.5.0 or older, even when it is `false`.
Version 0.5.0 preserves entries and lists them as **Other recorded action**
in Audit. When you upgrade and enable client contacts again, Findings
checks the latest matches.

### What happens to managed files

The restore command and the Backups page replace the private `inventories/` directory
and both Web folders (`web-assets/` and `web-inventory/`) when the managed
copy is included. This includes client archives and history. A folder recorded
as absent moves aside without a replacement. For a folder being replaced,
other regular files such as local CA bundles and custom snapshots are copied
forward. If only the live configuration names an input inside a managed folder,
move it out and update its setting before restoring. If the **saved** configuration
also names an input there, changing the live setting alone cannot resolve the
conflict. Use `--no-managed`, then return the separately saved input to the
path in the restored configuration or reapply its new path. Validate the
inventory before resuming work. Clients present only in the live folders are kept aside and are no
longer active. Review the count and names before confirming. Restored web
inventory rows need manual decisions even after a new complete detection.
Auto can still add new products. To let Auto manage restored web rows, run a
complete detection, open **Changes** and confirm the matching rows under
**Manually managed rows**. Each confirmation covers up to 100 rows.

Use `cvebeacon backup restore ID --no-managed` or **Skip managed files** to
keep the current managed folders active. This also lets you restore the rest
when only the managed payload is damaged. The manifest and every file being
restored must still verify. If managed data was left out or marked **Failed**,
restore replaces only the databases, configuration and included keys.

Restore makes a `pre-restore` safety backup. It also keeps the old folders
under `restore-kept/<safety ID>/` beside the state database. A failed managed
copy in the safety backup is reported and does not prevent the swap. Check
the restored inventory, clients and Web files before removing kept folders by
hand. Pruning never removes these private folders. Allow space for the safety
backup and the new trees.

Keep the live inventory directory matched to the account database when
resolving unfinished inventory edits. The old folder holds any pending change.
If managed files are skipped, restore copies pending parts to the kept folder
before replacing accounts. Retain them with the matching safety backup.
The administrator updater takes its own snapshots of the managed inventory.

Host-exposure consent is inactive after a restore that starts, including a dashboard
restore that keeps the live account database and a failed restore after the
restore generation is written; a restore refused before it starts leaves consent
unchanged. Review the disclosure and enable a client again
only if you choose to. You cannot restore a download directly. Restore uses
the configured `[backup].directory` or the default `backups` directory beside
the state database. Keep a verified ID folder off the server.

Each SQLite file is copied with SQLite's online backup API, integrity-checked,
and hashed. A normal file copy is not sufficient while a database is using WAL.

`manifest.json` records the manifest format version, the backup identifier,
`created_by`, creation time, every file's name, size and SHA-256 digest, each
database's original path and logical content digest, and the detected schema
versions. Format version 2 adds a `managed` section with the included roots,
each managed file's role, archive, original basename, blob name, size and
SHA-256 digest, and the count of excluded entries, or a failed status and a
fixed reason. Managed blobs count in `files` and `total_size` with unique names
across all roles. Format 1 omits the `managed` section. Format 2 requires it.

Format 3 stores one numbered `.db.gz` file for scan history. Its database row
and file list record the stored size and SHA-256. The row also records the
uncompressed size and SHA-256. The same managed section is present unless you
chose to leave managed data out. Verification checks the stored file first,
limits expansion to the recorded size and rejects incomplete or extra gzip
data. It checks the uncompressed file, database schema and contents before restore.

Verification ties every database, configuration, secret and managed row to its
file-list entry, checks every size and hash, re-runs SQLite integrity checks and
compares the stored logical content digests. Verification also checks the
managed section, its exact blob membership and client archive membership. Web
snapshot and manifest files are hashed and copied like any other managed file.

Ordinary backups with managed data use format version 2. Releases before
0.4.0 cannot read these backups and may remove them as expired. Keep a
verified copy elsewhere before going back. See [upgrading](UPGRADING.md).

Hashes detect corruption; they are not a signature. An attacker who can rewrite
a backup directory can also rewrite its manifest. Treat copied or downloaded
backups as untrusted input and keep them on protected storage.

Verification performs a full logical read of every database, so large watch
databases make `verify`, `create` and dashboard downloads noticeably slower.

The directory, its subdirectories and its files are created owner-only: `0700`
directories and `0600` files on POSIX.

### Secret files

Referenced secret files are excluded by default. This keeps webhook tokens,
SMTP passwords, API keys and similar material out of routine backups. Enable
inclusion only when the backup location is at least as protected as the live
secret directory, and remember to protect and dispose of those copies with the
same care as the originals.

The files named by `sources.nvd_api_key_file`, `sources.vulncheck_api_key_file`
and `sources.shodan_api_key_file` are copied under `secrets/` only when
secret inclusion is selected.
Configuration backups and rollback diffs contain only the file references, not
the token or key contents.

Included secret files are restored with the databases. An external key can be
restored if either the current or the saved configuration names it. On Windows,
close programs writing to the configuration or key files and clear any read-only
attributes on those targets before restoring.

Restore must first load the current configuration. If a missing key prevents
that, put back your separate copy of the key. If the key is in the backup
instead, stop writers and keep a private copy of the current configuration.
Temporarily use a valid configuration at the same path without the missing
key reference. Keep the same database and backup paths. Restore the backup
and check the saved configuration and key before restarting.

## Settings

Backups work without any new configuration. An optional `[backup]` section
changes the defaults:

```toml
[backup]
# directory = "backups"    # disabled: default is <state database parent>/backups
retention_days = 7
keep_min = 3
compress = true            # applies to dashboard downloads only
```

- `directory` is administrator-only, like other filesystem paths in the
  configuration editor. A relative value resolves from the configuration file's
  directory; when the key is absent the default is the `backups` directory
  beside the state database. A configuration file outside the data directory
  therefore needs an explicit, service-writable location if the default is not
  wanted.
- `retention_days` must be from 1 to 3650.
- `keep_min` must be from 0 to 1000. A usable backup has at least one database,
  passes verification without managed files and has supported database versions.
  Pruning keeps the newest `keep_min` usable backups, plus the latest usable
  copy of each database and the latest verified managed files, even in a backup
  with no databases. An empty set of folders cannot displace the last saved files.
  A stray SQLite database under the data directory can keep an old backup
  indefinitely, one per distinct extra path. Review these files before backup.
  If fewer than `keep_min` can be verified, nothing is deleted. Setting it to
  zero turns off these minimums.
- Prune uses the state database path in the manifest to identify this installation.
  Backups from other installations, unreadable manifests and future dates do
  not count and stay on disk. A matching `restore-kept/<ID>/` protects its
  safety backup even with a zero minimum. Keep both until recovery is confirmed.
  If verification fails, check owner-only permissions on the saved files and
  directories before assuming data is damaged.
- `compress` selects gzip for the download archive only. A compressed scan
  history file stays compressed inside either kind of archive.

Old configurations without a `[backup]` section keep working with these
defaults.

## Command line

```console
cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup create
cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup create --compress-state
cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup create --no-managed
cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup create --include-secrets
cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup list
cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup verify 20261119T120000Z
cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup restore 20261119T120000Z
cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup restore 20261119T120000Z --yes
cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup prune
```

`restore` asks for confirmation unless `--yes` is supplied and mentions included
password and key files when the backup contains them. `list` shows the
identifier, creation time, stored size, any scan history compression, database count, creator, schema versions,
managed-data status (`included`, `not included` or `failed` with its reason),
the count of skipped entries with a reminder to copy separate inputs when it is
not zero, and whether the manifest is structurally valid. `verify` checks every
hash, prints the managed status and returns a non-zero exit code when a file is
missing or changed. `create` prints the skipped entry count when it is not zero
and exits 1 when the backup was saved but managed data failed. A restore reports
when its safety copy lacks managed data and still succeeds.

Create, import, verify, restore, prune and dashboard download take the shared run
locks. Restore is refused while another run or a dashboard job is active, and
says what to stop or wait for.

`backup import` keeps the original ID and date. It checks all saved files,
including the original configuration. The new copy uses the current configuration,
matches databases by role (state, Watch, accounts and jobs) and checks that included
keys match their new files. It leaves live databases alone. Check the printed
store, configuration and data folder before restoring. Recover any omitted keys,
managed folders or skipped files separately. A safety backup can also list
`restore-target` beside a key's setting. Only the setting identifies its new path.
A key with only `restore-target` needs the original paths.

After an interrupted import, run `backup list` and verify the ID if listed.
An unfinished folder without a manifest stays out of the list. If the ID already
exists, keep that folder intact and retry in a separate empty store. Keep the
original outside the store so pruning cannot remove it. See
[moving to a new server](#moving-to-a-new-server-or-starting-again-after-a-loss).

`restore` first checks the saved state database path. It refuses a change of
data folder even with `--no-managed`, because that would hide the recovery
record of an interrupted restore. For new paths, [import a copy first](#moving-to-a-new-server-or-starting-again-after-a-loss).
To restore at the original paths, use a configuration file with the original file name. Set
`[state] database` to the path named in the message and `[backup] directory` to
the folder that holds the backup, then restore again.
If it then refuses the managed files, restore with `--no-managed` first, set
`[backup] directory` again and repeat the restore for the managed files.
Under the shared run lock, it verifies the selected backup contents and
validates the backed-up configuration with the running loader. It refuses a
configuration that this version cannot load and a backup whose state or watch
schema is newer than the running code. It then keeps an automatic `pre-restore`
safety backup and stages every replacement in a private temporary file beside
its target with fsync. Databases are copied into the live files with SQLite's
own backup API, so open SQLite connections are tolerated and each database is
replaced atomically; configuration and secret files use bounded atomic file
replacement. The safety backup includes the live account, job-history and other
state databases, the current configuration and every secret file that the
restore will overwrite, including secret files that are no longer referenced by
the current configuration. If any replacement or migration step fails, the
previous files are restored automatically from that safety backup and the
safety identifier is reported. If automatic rollback itself fails, the error
names the safety backup for manual recovery.

If restore stops with `DatabaseError` and names no safety backup, a live database
may be damaged and could not be copied first. Stop all writers. Move that database
and its `-wal` and `-shm` files to a private folder outside the data folder, then
restore again. The new safety backup does not contain the moved files. Keep them
until you have checked the result.

After validation and before replacing live files, restore writes a new
host-exposure restore generation
in the data directory. That private file is not part of any backup, so a
restore or rollback cannot bring an older generation back. Do not restore a
separately copied `web-exposure/restore-generation` file over it. Every
host-exposure consent recorded before the restore is inactive afterwards,
including one restored from the backup or from the safety rollback, and it
stays inactive if the restore fails. Review the disclosure and enable the
client again only if you choose to.

Absent records are not destructive: if the backup recorded a database or secret
as absent and live data now exists at that path, restore leaves it in place and
reports it as preserved. Use a matching backup or move the live data aside
first if removal is intended.

Restore prepares and verifies the new folders, writes a private marker, swaps
the folders and then restores databases, keys and finally the configuration.
Removing the marker completes the restore. Before then, an error or Ctrl+C
rolls back databases, keys and configuration first, then the folders.
A later cleanup error leaves the restored data in place.
If rollback fails, check the reported safety ID and folder locations.
### Finishing an interrupted restore

After a forced stop or power loss, leave writers stopped and wait for any
standalone Web detector to finish. While `.restore-pending` exists beside the
state database, commands that change or evaluate state refuse to start.
`backup list`, `backup verify`, `backup restore`, `doctor`, `serve` and
read-only commands that need no inventory recovery remain available. The
dashboard shows a warning and allows sign-in, sign-out and starting a restore.
Background maintenance and inventory journal recovery wait. Inventory pages
can be unavailable until the accounts and folders match again.

Run the command shown to administrators, keeping any `--config` and
`--no-managed` options. The first step always verifies the safety copy and
locates every original folder. Undo restores the original databases, keys and
configuration, removes files that were absent before the attempt, puts the
folders back and clears the marker. If interrupted again, repeat that step.
Undo removes recorded staging files only when their identities still match.
Finish recovery before changing versions and inspect older `.backup-*` files
and validation folders for leftover keys.

Undo also puts returned web inventory rows under manual control. After Undo
finishes, run a complete detection before handing any matching rows back to
Auto on **Changes**.

**Choose the safety backup ID for undo only.** Any other ID starts a fresh
restore with its own checks and safety copy after undo finishes. A refusal at
that point leaves the original state in place.

If automatic undo cannot identify the originals, use the paths in the error.
Return a moved backup store or kept folder to its recorded location. Move
replacements aside and return the original folders to their live paths.
For an unreadable marker, confirm the matching safety ID and paths from the
restore log and the kept folders before proceeding. If any original is
unaccounted for, leave the marker in place. Only after the folders are back,
remove the named marker by hand and restore that safety ID with `--no-managed`.
Check that the configured store contains that ID before running the command.

From the dashboard, the
running job preserves its own live account database and job-history database so
the restore can report its outcome; the backup still contains both for a
command-line restore with the service stopped. Undo honors the interrupted
job's exclusions even on the command line. A new command-line restore can
replace accounts and job history. Restart or reload the dashboard
after a restore that changes the configuration.

An administrator updater snapshot does not include a recognized backup store,
including one under the data directory. During an upgrade from 0.2.9 the
installed updater still runs its older helper, which can rewrite backups stored
inside the data directory during a rollback; such a backup then fails `backup
verify` although its contents are intact. Before upgrading, keep a verified copy
of the pre-upgrade backup outside the data directory.

## Dashboard

**Backups → Status** estimates monthly growth from the oldest matching backup in the last 30 days and today’s scan history. Keep two backups at least seven days apart after a restore. The database log (WAL) is shown separately. A full backup needs room for at least the history, plus the other files. Check the warning before you start.

The **Backups** page is available to signed-in users with `view`. It shows the
retained count and the last backup time. Administrators can create a backup
(leave **Leave out managed inventories, Web assets data and archived clients**
unticked to include managed files
and optionally include secrets), verify one, download it, prune
expired backups, and choose **Restore** to review one backup above the table
before typing its identifier. The actions are next to the backup ID. Expand
**Details** under the ID to see database versions. The table
also shows the managed-data status of each backup. Check the date, replacement scope, included
keys and live-only clients before confirming. Only administrators see backup
and restore job output, including restore warnings.

After an interrupted restore, an administrator can use **Finish restore** in
the warning to open the matching backup. Type its identifier and choose
**Restore** to finish. While recovery is pending, **Create backup**, **Verify**,
**Download** and **Delete expired backups** are hidden.

Creation, verification and restore run as ordinary dashboard jobs, share the
run locks, and appear in the job history. Every action is audited under the
signed-in administrator. A failed job retains its log and outcome.
Before downloading, check for extra databases and keep separate copies of
schedules, environment settings and omitted keys. Follow
[moving to a new server](#moving-to-a-new-server-or-starting-again-after-a-loss)
to import an unpacked download. Downloads are assembled from the verified backup on request and streamed from
a temporary file; no archive is retained on disk. The archived manifest uses
relative backup names instead of local filesystem paths. The configuration file
itself is included verbatim, including any legacy inline endpoint values, so
protect downloaded archives accordingly.

Pruning checks the copies on disk before deleting expired backups.
The same `keep_min` rules apply on the dashboard and the command line.

## Scheduling

Backups do not need a new scheduler. Use the existing cron or systemd timer
mechanism with the service account. For example, a daily cron entry:

```cron
17 3 * * * /opt/cvebeacon/.venv/bin/cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup create
17 4 * * * /opt/cvebeacon/.venv/bin/cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup prune
```

Or systemd services and a timer for a native Linux install:

```ini
# /etc/systemd/system/cvebeacon-backup.service
[Unit]
Description=CVEBeacon local backup

[Service]
Type=oneshot
User=cvebeacon
UMask=0077
ExecStart=/opt/cvebeacon/.venv/bin/cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup create

# /etc/systemd/system/cvebeacon-backup-prune.service
[Unit]
Description=CVEBeacon local backup cleanup

[Service]
Type=oneshot
User=cvebeacon
UMask=0077
ExecStart=/opt/cvebeacon/.venv/bin/cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup prune
```

```ini
# /etc/systemd/system/cvebeacon-backup.timer
[Unit]
Description=Daily CVEBeacon backup

[Timer]
OnCalendar=*-*-* 03:17:00
Persistent=true

[Install]
WantedBy=timers.target
```

```ini
# /etc/systemd/system/cvebeacon-backup-prune.timer
[Unit]
Description=Daily CVEBeacon backup cleanup

[Timer]
OnCalendar=*-*-* 04:17:00
Persistent=true

[Install]
WantedBy=timers.target
```

`backup prune` runs on its own schedule in the examples above, so a partial
backup from a failed `backup create` does not skip pruning. Repeated partial
backups can fill the disk.

Enable the timers with
`sudo systemctl enable --now cvebeacon-backup.timer cvebeacon-backup-prune.timer`.
Adjust paths and times for the installation. Keep backups on storage with the
same access controls as the live data, and copy them off the host only with an
equally protected transport.

## Verification and recovery checks

After creating a backup, verify it once and periodically:

```console
cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml backup verify 20261119T120000Z
```

A restore replaces state with the backup contents. Compare a known watch,
inventory or account observation afterwards and run:

```console
cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml doctor --allow-watch-only --local-state
```

See [upgrading](UPGRADING.md) for schema compatibility, and
[deployment](DEPLOY.md) for service ownership and directory permissions.
