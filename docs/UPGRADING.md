# Upgrading CVEBeacon

Configuration files remain valid except for the settings described in each
section below; correct those before upgrading. The optional `[update]` section
defaults to disabled and the optional `[backup]` section uses owner-only local
defaults. Database changes run locally and preserve existing records. If you
skip releases, follow the applicable sections below in version order. Back up
before upgrading with `cvebeacon backup create`; see
[backup and restore](BACKUP.md). Do not run an older executable against newer
state unless the section below for your release says it can stay.

## Upgrading from 0.5.x to 0.6.0

Stop external jobs and let active and queued jobs finish. Keep a
[verified backup](BACKUP.md) with managed data and separate copies of
schedules and external inputs. No configuration edits or database conversions are needed.

Upgrade Core and any installed Extensions and Automation together (`>=0.6.0,<0.7`).
The native updater does this and stops its timers and dashboard for you.
For a [manual upgrade](#manual-upgrades), keep all schedules off through
the health and version checks.

**Exit codes.** If another run holds the lock, `run --if-due` now exits
`0` without recording a start. The next check tries again. The new
[`client-reports` command](USER_GUIDE.md#monthly-client-workbooks) exits
`0` for a written ZIP, `4` for nothing to compare (no ZIP) and `2` for an error.

**What looks different**

- The technology report counts **Detections**, one per product per site.
- **First stored in Watch** dates the Watch record. A scan may have found the CVE earlier.
- On a client page, **Last successful scan** shows that scan's findings.
  **Include older findings** adds retained results.
- **Nothing changed** leaves the settings file intact, with no backup or
  save entry in the audit log. Saving still loads edits made directly in the file.

### Going back to 0.5.0

Stop scheduled jobs and all writers. You can keep the databases, configuration and inventory.
For a paused dashboard-controlled timer, stop the systemd timer and run
`cvebeacon --config CONFIG schedule resume` with 0.6.0. This removes
`paused_at` from `schedule.json`, which 0.5.0 otherwise rejects.
Paused cron entries stay commented and the Windows task stays disabled.
Remove any separate `client-reports` job. Install matching 0.5.0 packages,
run `cvebeacon --config CONFIG doctor` and check the schedule before restarting jobs.

## Upgrading from 0.4.x to 0.5.0

Stop scheduled jobs and standalone detectors. For a manual upgrade, save the
schedule first as described in [step 1](#manual-upgrades). Wait for running and queued
jobs to finish. [Check free disk space](#space-needed-for-a-native-update)
yourself. The installed 0.4.0 updater skips that check.

Use the service account and replace `CONFIG` with your configuration file.
Run `cvebeacon --config CONFIG doctor --local-state --allow-watch-only`.
Back up before repairs. Fix problems and repeat the check until it exits
`0` without inventory warnings. In 0.4.0 a skipped web snapshot can produce a
warning and exit `0`. Run detection again for that client. If the 0.4.0 check fails during
rollback, the dashboard stays off and scans stay blocked. Keep the update
journal and backup. Recovery restores its own snapshot on each attempt.

With writers idle, run `cvebeacon --config CONFIG backup create --include-secrets`, then
`cvebeacon --config CONFIG backup verify BACKUP_ID` with the ID it prints.
Check for **managed data included**. Copy the whole ID directory from the
backup store (by default `backups/` beside the monitoring database) to a
private location outside the data directory. Keep the configuration,
`inventories/*.web-sync`, schedules and external inputs such as the configured
inventory, secrets and separate Automation database with it. If you repair
anything later, repeat the backup, verification and copies.

Install matching versions of Core and any companion packages you use. Extensions
requires `cvebeacon>=0.5.0,<0.6`, and Automation also requires
`cvebeacon-extensions>=0.5.0,<0.6`. The native updater installs them together.
For a [manual upgrade](#manual-upgrades), install the matching packages in
one command in a fresh environment. Run `python -m pip check` and
`cvebeacon --config CONFIG doctor` with the service’s notification environment
before restarting jobs. `doctor` exits `2` for incompatible companions.

The default HTTP User-Agent changes from `CVEBeacon/0.1` to
`CVEBeacon/0.5.0`. An explicit `user_agent` under `[http]` stays in effect.

**Run an inventory scan before the first dismissal.** Only administrators can dismiss
findings initially. Other roles need both **View** (`view`) and
**Dismiss findings** (`dismiss_findings`). See
[Dismiss or reopen a finding](DASHBOARD.md#dismiss-or-reopen-a-finding) for
the findings that qualify.

A scan succeeds when the whole inventory was read and every enabled required
source answered its requests. Missing versions, unidentified products, empty
searches and disabled sources can still leave assets without a conclusive
result. Check that count on Home, Clients and Client progress. The coverage
count and exit code `4` are unchanged, so `4` can mean a successful scan with
warnings or an incomplete one. Check **Latest attempt** on Home. If a
required source fails or part of the inventory cannot be read, Clients
and Client progress stay on the last successful scan. Home and Findings
can show partial results. A failed delivery still fails the attempt even
when the scan results were saved.

With `web_snapshots = true`, a saved detection that cannot be read now makes the
scan incomplete. Earlier releases left its assets out. Run detection again for
that client. Products missing from a later detection are **Not compared** in
Client progress.

Clients, comparisons, statements, alerts and STIX can now use these scans.
Older failed runs stay failed. Clients can list current assets without
results until a scan succeeds. The 30-day view looks back from the latest
successful scan. If no scan succeeded at least 30 calendar days earlier,
choose **Compare with the oldest scan** after two successes.
For **No results for this client**, choose a date that includes the client.

**Last month** compares the last successful scan before the month with
the last one in it. If there was no earlier success, it uses the first and
last successful scans within the month. For a first monthly report, get
one successful scan now and another near the end of this month (UTC), then
choose **Last month** next month. Check both times and save the report address.
Later scans cannot fill gaps in a finished month.

**Check scheduled `web-detect` commands.** For a removed client, detection
stops with exit code `1`. Restore the client first, or confirm reuse of the
name with `--reuse-archive ARCHIVE` using the archive named in the message.
Reuse leaves the archive intact. Detection writes a new `.web-sync` file
that blocks a later restore. Stop detection and move that file aside before
retrying the restore.

**Products** now counts all saved products and shows up to 500 rows per page.
Check each batch of up to 2,000 ready products before saving it. When direct
evidence identifies a product but gives no version, choose **Add without
a version** where available. Possible matches need review. Inference alone
cannot be added. See [Web assets](DASHBOARD.md#client-web-technology-detection)
for the matching rules.

**Affected findings** and **Findings needing review** on Home count retained findings
when the asset matches the client, site, product and version in the latest
scan. Counts can drop after the upgrade. Older results stay in **Findings**.

The KEV columns say **Not listed** where 0.4.0 said **No**. This only describes
the lists named beside it. Another source can still report active exploitation.

The Technology report now counts each ID once per site in **Total current
CVEs**, even across products. Detail exports identify the inventory versions
behind each finding. A blank release appears as **Version not disclosed**.

Web rows from 0.3.x or 0.4.0 without a record of who last wrote them
start under manual control, including rows added by Auto. Accepting a
version update leaves a manual row under your control.

To let Auto handle future changes, run a complete detection for the client.
In Review or Auto mode, open **Changes** and check **Manually managed rows**.
Select up to 100 rows per page, choose **Let Auto manage the selected rows**
and confirm the count. The product and site must still match. The detected
version can differ. Repeat for the remaining rows you want to hand over.
Confirmation leaves the mode and versions unchanged. On the next complete
detection in Auto mode, Auto may update the versions and, if automatic
removal is enabled, remove missing rows after the grace period. Restoring a
backup puts the restored rows under manual control again.

### Going back to 0.4.0

1. Stop scheduled jobs and standalone detectors, turn off Auto and finish
   any pending restore with the current release. Stop all writers.
2. Move the newer data aside. Restoring the old copies loses dismissals
   and later edits. Alerts sent since those copies were made can be sent again.
3. Put back matching 0.4.0 packages, the configuration and external inputs
   at their original paths. Return the copied backup ID directory to its
   original backup store. As the service account, use the 0.4.0 command line to run
   `cvebeacon --config CONFIG backup verify BACKUP_ID` and
   `cvebeacon --config CONFIG backup restore BACKUP_ID`. A dashboard restore
   keeps the live accounts and job history. Put back the original
   `*.web-sync` copies before detection. The 0.4.0 reader
   rejects newer sync entries. Do not strip the row digests.
4. Run `cvebeacon --config CONFIG doctor` with the service’s notification
   environment. Check the restored Auto settings
   before running detection or restarting jobs. The older release can
   change imported rows automatically. Review the inventory and reconcile
   later edits before enabling Auto again.
5. Restore the schedule last. For a systemd timer, put back the saved units,
   drop-ins and `schedule.json` before starting it. A cron schedule is active
   as soon as it is installed.

## Upgrading from 0.3.x to 0.4.0

### Check your settings before stopping CVEBeacon

- If your inventory file, such as `saved.csv`, is inside `inventories/.archive/`,
  move it out of that folder and update `[inventory].path`. This applies to files
  in subfolders and paths that reach the archive through a symbolic link. The
  error includes `inventory.path ... must not be inside the client archive ...`.
- Write switches as `true` or `false` without quotes. For example, change
  `shodan_internetdb_enabled = "off"` in `[sources]` to
  `shodan_internetdb_enabled = false`. Version 0.3.0 ignored this key. Version
  0.4.0 rejects any non-boolean value, including strings and numbers, with
  `sources.shodan_internetdb_enabled must be true or false`. Leaving the key out
  keeps InternetDB off.

With either error, `migrate`, `inventory validate` and `doctor --local-state`
exit 2 before changing any data. Correct the setting before continuing.

### Before the upgrade

1. **Send waiting alerts first** if you can. With 0.3.x, `cvebeacon run` sends
   scan and watch alerts, and `cvebeacon-auto notify run` those of the extra
   channels. Each Automation run makes at most 32 delivery attempts across
   all channels. Repeat `cvebeacon-auto notify run` until
   `cvebeacon-auto notify status` shows nothing pending. Check for failed
   deliveries too. If you go back to the copies taken here, alerts that were
   still waiting in them are sent again.
2. **Copy what a 0.3.x backup leaves out.** It holds only the databases, the
   configuration file and selected secret files. Also copy the configured
   inventory file, the whole `inventories/` directory including hidden entries
   and `*.web-sync` files, `web-inventory/`, `web-assets/`, `web-fingerprints/`
   and any allowlist CA bundle stored outside them. If you use extra notification
   channels, also copy the Automation ledger. Take all copies at the same point
   in time with the writers stopped, and keep a verified copy outside the data
   directory.
3. **Check space in the Automation ledger** if many alerts are waiting. See
   [notification extensions](NOTIFICATION_EXTENSIONS.md).

Install the core, extensions and automation packages at the same version. The
companion packages now require `cvebeacon>=0.4.0,<0.5`, and Automation also
requires `cvebeacon-extensions>=0.4.0,<0.5`. The native updater installs every
previously installed package at the release version automatically.

No state or watch database migration is needed: their schemas are unchanged
from 0.3.0. Opening an existing account database creates an empty
`cb_exposure_consent` table and keeps existing accounts, roles and audit
records. `migrate` and `doctor` still check the integrity of the state, watch
and account databases. With large databases this takes a while and prints
nothing until it is done.

### After the upgrade

- **Run detection again for each client that uses automatic inventory
  changes.** Automatic inventory changes need one new detection per client after
  upgrading. Results saved by 0.3.0 are shown but not applied, because they are
  not tied to the current settings.
- **Expect more than one message for alerts that were waiting.** The built-in
  scan channels can each send up to five messages per run. Possible matches of
  a product without a version are grouped by client and product. **History**
  still lists every finding.
- **Check who can manage inventories.** Accounts with `view` and
  `manage_inventory` can now archive clients.
- **Host exposure lookups are off.** They need the setting above and an
  acknowledgement for each client.
- **Check scripts that read the technology report.** `coverage` can also be
  `awaiting_scan`, `coverage_unknown`, `version_change_pending` or `unavailable`.
  Known findings and positive KEV results still count when coverage is
  incomplete. Unknown counts and KEV values are `null` in JSON and blank in
  XLSX. Each technology has an `inventory_versions` field in JSON. For an
  advisory without a CVE, the CVE ID field contains its advisory ID.
- **Check statement templates.** Fields for the exploitation lists can now be
  `Unknown` as well as `yes` and `no`.
- **CVEDB alerts wait.** If Shodan CVEDB is off, Automation keeps alerts that
  depend on it until the source is on again.
- **Excel reports** omit VulnCheck and Shodan CVEDB from the Uncertainty sheet
  when those sources are off.

### Backup format version 2

New backups include managed inventories, Web assets data and archived clients by
default, so they hold client data and are larger. Leaving managed data out with
`backup create --no-managed` or the dashboard checkbox keeps the version 1
format. Earlier CVEBeacon versions cannot read version 2 backups and may remove them as
expired, so keep a verified copy elsewhere before going back to an older
version. In particular, 0.3.0 can delete **every** expired version 2 backup
during prune, including the last copy. Use a separate store for each installation.
A version 2 backup can be verified, listed, downloaded and pruned by
this version. Restore now replaces included managed folders by default. Use
`backup restore ID --no-managed` to skip them. Check the private copies in
`restore-kept/<safety ID>/` before removing them manually. In 0.4.0, automatic
changes wait for a new complete detection. Check that a backup shows managed
data `included`. Format 2 alone does not prove it.

### Going back to 0.3.0

If a native update fails after taking its snapshot, the updater attempts to
restore the previous release and data, including the earlier `*.web-sync`
files. If recovery is incomplete, see [when an update is
refused](#when-an-update-is-refused). Use the steps below to go back by hand.

Finish any pending restore with 0.4.0 first, because 0.3.0 does not honor the
restore marker. Keep CVEBeacon stopped throughout, including scheduled runs and
standalone detectors. Move `restore-kept/` and old backup stores out of the data
directory: the older updater can mistake their contents for live databases or
refuse linked files. Then restore the matching state, watch and account databases, the configuration file, the
configured inventory file, and the matching `inventories/`, `web-assets/`,
`web-inventory/`, `web-fingerprints/` and allowlist CA bundle copies from the
same point in time, together with the Automation ledger if you use it. Move the
live data folders aside rather than overlaying them, as in the 0.2.x section
below. Changes made after those copies are lost. Alerts that were waiting in
the copies are sent again, even if 0.4.0 already delivered them.

A 0.3.0 executable accepts the other data written by 0.4.0:

- `sources.shodan_internetdb_enabled` in `[sources]` is ignored by 0.3.0; it
  does not reject the key.
- The extra account table `cb_exposure_consent` and its rows are ignored; 0.3.0
  account commands and audit verification continue to work.
- A `web-exposure/` folder and its files are ignored; `doctor`, `migrate`,
  `inventory validate` and `backup create` succeed and leave the folder intact.
- A client archive in `inventories/.archive/` is ignored. Archived clients are
  not visible as live inventory to 0.3.0, and 0.3.0 cannot restore them; use
  `cvebeacon inventory restore-client ARCHIVE` with 0.4.0 before rolling back if
  the client should be live.
- An unfinished inventory change is settled by the next 0.3.0 run that loads
  the inventory, for example `cvebeacon inventory validate`. It publishes the
  change if its audit entry was already saved and discards it otherwise. Open
  the dashboard with 0.4.0 before going back and check that the change is there.
- Saved results of a detection run by 0.4.0 Extensions are readable by 0.3.0
  and can be inspected and saved in its older state format.

Web sync state is the exception. 0.4.0 adds a `binding` field to
`inventories/<client-key>.<web-client-key>.web-sync`, including when it is
empty; 0.3.0 rejects the whole file with
`Web inventory sync state could not be read. No sync changes were made.` (the
`web-detect` command reports the generic
`Web inventory sync could not finish. Check storage and try again.` and exits
2). Before running 0.3.0, move the affected `*.web-sync` state files aside or
restore their pre-upgrade copies. Moving them aside works: 0.3.0 starts from
empty sync state, reads saved detection results, and writes a state file in its
own format; keep the moved files if you later upgrade again, because old Keep
and Ignore decisions and miss counts are lost while they are out of place.

## Upgrading from 0.2.x to 0.3.0

No database migration is needed: the state and watch schemas are unchanged from
0.2.x. Existing configuration stays valid, with two exceptions. A configured
`[inventory].path` that names a reserved file directly inside the managed
`inventories` folder must be moved as described below. The four optional
`[sources]` keys `vulncheck_enabled`, `vulncheck_api_key_env`,
`vulncheck_api_key_file` and `shodan_cvedb_enabled` were ignored by 0.2.9 and
are validated by 0.3.0. If your file already contains one, its value must be
valid; in particular, `vulncheck_api_key_file` must name an existing, readable,
owner-only file. Remove the key or correct its value before upgrading.

Before upgrading, move `inventories/unassigned.json` out of the managed folder
if it exists. 0.2.9 never creates that file; 0.3.0 reads it as the No client
inventory.

Install the core, extensions and automation packages at the same version. The
companion packages now require `cvebeacon>=0.3.0,<0.4`, and Automation also
requires the matching Extensions package. The native updater installs every
previously installed package at the release version automatically.

Back up first, including the inventory, Web assets and fingerprint files and
folders that a backup does not contain. Always copy by hand the configured inventory file from
`[inventory].path`, the private `inventories/` directory beside the state
database, the `web-inventory/` directory of saved Web snapshots, the `web-assets/`
directory of client allowlists and Web assets settings, the `web-fingerprints/`
directory beside the state database, any Web allowlist CA bundle, and custom
snapshot files, wherever they are stored, including inside the managed folders.
Backups made by a version with format 2 already include the managed folders.
Check that a backup shows managed data `included`; format 2 alone does not prove
it. Keep a verified copy of the pre-upgrade backup
outside the data directory: the installed 0.2.9 updater can rewrite backups
stored inside it during a rollback, and they then fail
`cvebeacon backup verify` although their contents are intact. See
[backup and restore](BACKUP.md) for more detail.

To roll back to 0.2.9 later, stop every writer. Move the live inventory, Web
assets and data folders aside and put back the complete pre-upgrade copies
taken from the same point in time. Do not overlay them: leftover 0.3.0
inventory journals or No client files can make 0.2.9 reject validation or keep
unreadable state. Restore the matching state, watch and account databases, the
configuration file and the configured inventory file from that same point in
time.

## Inventory files in the managed folder

The `inventories` folder beside the state database belongs to managed inventory
storage. A configured inventory file directly inside it must use an ordinary
name such as `stock.json`. The following names are reserved, compared without
regard to ASCII case, and rejected:

- Client current inventory: `<client-key>.json`
- Client history: `<client-key>.<timestamp>.json`
- Client profile: `<client-key>.client`
- No-client inventory: `unassigned.json`
- No-client history: `unassigned.<timestamp>.json`
- Web sync state: `<client-key>.web-sync` and
  `<client-key>.<web-client-key>.web-sync`
- Journal files: `.inventory-pending`, `.inventory-pending-current`,
  `.inventory-pending-profile`, `.inventory-pending-archive` and
  `.inventory-pending-sync`

The `inventories/.archive/` directory holds archives of removed clients. Managed
storage ignores it when loading inventories, and a configured `[inventory].path`
inside it is rejected. Remove an archive folder by hand only after checking that its client
does not need restoring.

Before upgrading, check `[inventory].path`. If it points to one of those names
in the managed folder or resolves inside `inventories/.archive/`:

1. Move a file in `.archive/` out of that directory. For a reserved filename,
   move the file outside managed storage or give it an ordinary name directly
   inside `inventories/`.
2. Update `[inventory].path` to the new location.
3. Run `cvebeacon --config CONFIG inventory validate` and confirm that it
   reports a valid inventory.
4. Continue with the upgrade steps in this guide.

## Watch schema 9 to 10

The first watch write applies any pending steps in order from schema 7 to 8
to 9 to 10, in one transaction. Schema 10 preserves the Teams bot conversations,
frozen batches and delivery records introduced in schema 9.

The 9-to-10 step fills in CISA Vulnrichment SSVC exploitation from stored
CVE List payloads. Explicit `none` is stored for display and
filtering. Only recovered `poc` and `active` statuses enter the evaluation queue
as initial evidence. Existing matches absorb the recovered status into their
baseline without creating an `exploitation_active` event. New matches use the
initial digest, including for rules with `old_cves = "alert"`. Rules with
`old_cves = "ignore"` record the match without sending it. Subsequent live
exploitation changes use the normal alert rules.

The migration builds narrow CVSS and exploitation indexes from the stored
evidence. The database needs space for those indexes and the SQLite journal
during the first write. Records, events, delivery history, source cursors and
report history are preserved. Read-only explorer requests can use the stored
records before that write. The benchmark below measures a database upgrading
from schema 7 through the current schema.

Scalar CVSS conditions retain their matching behavior and rule identity. The
optional version-qualified form is available through the same rule and editor
interfaces. Version 2 webhook documents gain the complete score list and
exploitation details alongside the original CVSS field.

## Watch schema 7 to 8

Existing NVD rows and EUVD items remain in place, including extra legacy
columns. The migration adds empty provider, origin, source-check, scoped EUVD and
initial-evaluation tables, plus provider search storage. It does not copy or parse existing
NVD/EUVD records, backfill descriptions, rebuild `watch_cve`, or index the full
historical database. Reserved CVE List state lives in its provider record;
legacy identity placeholders do not require replacing the old status constraint.

The FTS index contains only new provider descriptions. Existing NVD descriptions
stay in their original table and retain the original FTS5 keyword semantics
through an in-memory candidate matcher (literal LIKE when FTS5 is unavailable). Thus
initial migration work is independent of the number of CVEs. A small amount of
space for new table/index pages and the SQLite journal is still required; disk
or injected failures roll back the schema and added tables together. To measure
the full upgrade from a synthetic schema-7 database to the current schema, run:

```console
python tools/cve_migration_benchmark.py --rows 430000
```

A malformed historical record does not block this migration. Reading that CVE
fails closed with its identifier in the error. Restore a known-good backup or
use `cvebeacon watch refresh CVE-2026-12345` to replace the malformed source row
from a valid targeted response; failed source lookups leave the old evidence
untouched. No row is silently skipped or described as unaffected.

Adding `cve_list` to an existing installation starts its independent baseline,
even if `watch.initial` still says `full` or `backfill`. The first sync stores
the newest archive boundary without importing history. After that, the initial
mode is not consulted again: every archive imports records at or after the
cursor normally, including records with no usable date. Importing source history
requires an explicit confirmed command; see [watch](WATCH.md).
Its pending or failed initialization is degraded source coverage and does not
hold the existing NVD/EUVD initial window open.

## Pre-release schema 8 and older provenance

The unreleased provider-copy layout has a separate transactional recovery path,
gated by its missing sparse-storage marker. It restores original NVD fields,
removes redundant NVD copies, and rebuilds only new-provider search rows. Unlike
the released schema-7 upgrade, this path scans and parses provider copies and may
need additional time/journal space. Stop writers and keep a backup first. Invalid
provider JSON rolls back the recovery and names the CVE; repair that provider
copy or restore the backup before retrying. It is not silently quarantined.

The oldest schema-1 rows may contain deprecated EUVD/EPSS columns without source
provenance. Those columns remain intact. They cannot establish whether NVD also
supplied the row, so rows lacking explicit provenance retain the legacy NVD/base
classification; it must not be interpreted as verified NVD origin. A normal
source sync or targeted refresh supplies current attributed evidence. No origin
is guessed from a missing description or score.

The CVE List cursor records the last complete archive boundary. No delta-log
queue or per-CVE repair table exists in schema 8. Read-only pages still do not
migrate or take write locks.

## Optional Teams bot channel (schema 8 to 9)

Back up the watch database before upgrading. The schema 8 to 9 step runs
after provider storage is ready and before the schema 10 backfill, preserving existing event, delivery and
reporting history. The new tables store Teams bot conversation references,
frozen message batches and per-recipient results. The schema-8 provider, search
and CVE List storage is unchanged. Bot migration checks actual tables and
columns even if an earlier build already wrote the version number. Read-only
views do not migrate an existing database.

Existing Teams Workflow webhook configuration remains unchanged. A pre-release
`teams_bot` configuration with a custom HTTPS `service_url` outside the allowed
Microsoft origin now fails validation. Replace the channel and conversation
reference URLs with documented public-cloud service URLs, or remove the channel
before upgrading. The allowlist checks the HTTPS origin and port; approved
regional paths remain intact, rather than being limited to `/teams/`.

The new `teams_bot` channel is opt-in and requires the Azure registration
and Teams app installation described in [Teams bot setup](TEAMS.md). No schedules
or notifications are created by the upgrade itself.

## Supported updater installations

Applying updates is supported on native Linux systemd installations with
administrator-owned code, a separate service-owned data directory, and a
running loopback dashboard. Releases contain a signed binary wheelhouse for
CPython 3.11–3.14 on Linux x86_64 and aarch64 (manylinux). Other Python versions,
musl systems and missing binary dependencies fail closed during offline install.
The old installation is restored on failure. No source builds are allowed.

Containers, Kubernetes, the Windows executable and Windows source installations
are check-only. Upgrade their images or native files using [deployment](DEPLOY.md),
[containers](CONTAINERS.md), [Kubernetes](KUBERNETES.md) and [packaging](PACKAGING.md).
Never run the privileged updater inside a container.

## Manual upgrades

### Release signing key

The release signing key is an ED25519 key with fingerprint
`SHA256:Pe4UwQlazZWtwypCbAKnaoewMnTalXe1n+LceV/xdbE`. This fingerprint is
published here and in the release notes so it can be checked independently of
the downloaded files.

### Authenticate the signer before downloading

For a manual upgrade, `SIGNERS_FILE` must be the same trusted allowed-signers
file selected by the updater's `Policy.signers`: the packaged file by default,
or the administrator's root-owned override when one is configured. Before
downloading, compare its key fingerprint with the published fingerprint above.
A checksum file downloaded beside the artifacts proves their consistency, but
is not enough to authenticate the signer. For a first install or recovery
without a trusted installed signer file, obtain the allowed-signers entry from
the repository on GitHub at the release tag, independently of the release
download. Check its fingerprint against the published fingerprint above, then
use it as `SIGNERS_FILE`. Do not use a signer file from an unverified release
archive.

Run the preflight with the Python interpreter from the current CVEBeacon
environment, and keep this shell session open for the verification steps below.
The command selects the packaged file by default; if the updater policy has a
root-owned `signers` override, set `SIGNERS_FILE` to that same file. For a first
install or recovery, set it to the allowed-signers entry obtained from the
GitHub repository at the release tag instead:

```console
# Default for a normal install; use the configured override or GitHub tag entry when applicable.
SIGNERS_FILE=$(python -c 'from pathlib import Path; import cvebeacon.updater; print(Path(cvebeacon.updater.__file__).with_name("release-allowed-signers"))')
TRUSTED_FINGERPRINT='SHA256:Pe4UwQlazZWtwypCbAKnaoewMnTalXe1n+LceV/xdbE'
verify_signer_preflight() {
  if [ -z "${SIGNERS_FILE:-}" ] || [ ! -r "$SIGNERS_FILE" ]; then
    printf 'The selected release signer file is not readable.\n' >&2
    return 1
  fi
  if ! awk '$1 !~ /^#/ { print $(NF-1), $NF }' "$SIGNERS_FILE" > release-signing-public-key.pub; then
    printf 'Could not read a key from the selected release signer file.\n' >&2
    return 1
  fi
  if [ ! -s release-signing-public-key.pub ]; then
    printf 'The selected release signer file contains no key.\n' >&2
    return 1
  fi
  if ! FINGERPRINT_OUTPUT=$(ssh-keygen -lf release-signing-public-key.pub); then
    printf 'Could not read the selected release signing key.\n' >&2
    return 1
  fi
  ACTUAL_FINGERPRINT=$(printf '%s\n' "$FINGERPRINT_OUTPUT" | awk '{print $2}')
  if [ "$ACTUAL_FINGERPRINT" != "$TRUSTED_FINGERPRINT" ]; then
    printf 'The selected signer file does not match the published fingerprint.\n' >&2
    return 1
  fi
  return 0
}
SIGNER_PREFLIGHT_OK=0
if verify_signer_preflight; then
  SIGNER_PREFLIGHT_OK=1
else
  printf 'Preflight failed; do not continue.\n' >&2
fi
```

Read the section for your installed version above before you start. If your
inventory is a YAML file, replace aliases and merge keys with the values
themselves. The inventory loader refuses them.

1. Save the schedule you use, then turn it off:

   - **Cron:** as the account that owns the schedule, save the output of
     `cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml schedule status`. Then run
     `cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml schedule remove --yes`.
   - **Systemd:** stop the systemd timer. Copy its unit files and drop-ins, and
     `schedule.json` beside the state database if that file exists. Backups leave
     them out.

   Then wait for every running CVEBeacon process and
   queued dashboard job to finish; do not terminate a sync or start a new job:

   ```console
   sudo pgrep -u cvebeacon -af '[c]vebeacon' | grep -F '/opt/cvebeacon' | grep -vE '(^| )serve( |$)' || true
   ```

   The command must print nothing before you continue. Change `/opt/cvebeacon`
   and the `-u` service account if the checkout or account differ.

   With the timer stopped, run `systemctl list-jobs --no-legend cvebeacon.service`
   and then `systemctl is-active cvebeacon.service`. Continue only when the first
   command succeeds with no jobs listed and the second reports `inactive`.
   If a job is queued or running, let it finish and repeat both checks.

   Stop the dashboard and other data writers once work finishes.
   Keep them stopped throughout the update.
2. Complete the checks, backup and copies in the section for your installed
   version. Use the [backup command](BACKUP.md) (`cvebeacon --config CONFIG backup
   create --include-secrets`) for SQLite's online backup of the core state
   databases, including watch, account, monitoring, dashboard job and other
   discovered stores under the data directory, plus the configuration. If
   automation keeps a separate state directory or ledger, back it up with its
   own documented procedure. Keep backups and configuration copies private.
   SQLite files may have live WAL contents: a simple file copy is insufficient.
   Record all paths and ownership.

   **For backups from 0.3.0 or earlier, or with managed data omitted**

   A backup contains only the databases, the configuration file and, when
   selected, referenced secret files; it does not contain inventory or Web
   assets data. Also copy by hand the configured inventory file from `[inventory].path`,
   the private `inventories/` directory beside the monitoring database, the
   `web-inventory/` directory of saved Web snapshots, the `web-assets/` directory of client
   allowlists and Web assets settings, the `web-fingerprints/`
   directory beside the state database, any Web allowlist CA bundle, and custom
   snapshot files, wherever they are stored, including inside the managed folders.

   **For a backup with managed data included**

   The backup already contains the managed folders. Still copy the configured
   inventory file, local fingerprints, any Web allowlist CA bundle and custom
   snapshots separately, even if they are inside those folders.

   **For every backup**

   Preserve owner-only permissions and keep the inventory directory with the
   matching account database. Check the managed data status before relying on
   the copy. A version 2 backup can record a failed attempt to save those files.
3. Obtain the release from the configured GitHub repository. Verify
   `SHA256SUMS.sig` with the same trusted `SIGNERS_FILE`, then verify every
   artifact against `SHA256SUMS`. Run this block in the same shell as the
   preflight above:

   ```console
   if [ "${SIGNER_PREFLIGHT_OK:-0}" = 1 ]; then
     if ssh-keygen -Y verify -f "$SIGNERS_FILE" \
       -I cvebeacon-release -n cvebeacon-release \
       -s SHA256SUMS.sig < SHA256SUMS; then
       sha256sum --check SHA256SUMS
     else
       printf 'Signature verification failed; do not continue.\n' >&2
     fi
   else
     printf 'Signer preflight did not succeed; release verification was skipped.\n' >&2
   fi
   ```

4. Create a fresh venv and install the verified wheels with
   `python -m pip --isolated install --no-index --only-binary=:all: --find-links /path/to/verified-wheels cvebeacon==VERSION`.
   Include `cvebeacon-extensions==VERSION` and `cvebeacon-automation==VERSION`
   when those distributions were installed before. No PyPI or git pull is part
   of the updater. Never mix unverified files into the wheel directory.
   Then run `python -m pip check` in the new venv and stop if it reports a problem.
5. As the service account, run the new `cvebeacon --config CONFIG migrate`
   and `cvebeacon --config CONFIG doctor --allow-watch-only --local-state`.
   They migrate and check local databases without contacting sources.
   `doctor` also validates an inventory when configured.
6. With scheduling still off, run the new `cvebeacon --config CONFIG doctor`
   in the service’s notification environment. This full check also finds missing
   notification settings, which the local check in step 5 skips.
7. Select the new installation and restart the dashboard. Verify the version at
   the loopback `/healthz` endpoint, then re-enable scheduling. For cron, use
   the new version to install the saved times and job type. The saved entry
   itself can still point to the old installation.

If a check in steps 5 to 7 fails, leave scheduling off and stop writers. Follow
**Going back** in the section for your installed version. If it has none, restore
all copies with their original ownership and run the old version's `doctor`
before restarting the previous release. Restore the schedule last.

A watch-only schedule or service that invokes `watch run` continues to run watch
jobs only after an upload. For a dashboard-managed schedule, choose **Both** on
the **Install or update** form when watch mode is enabled and managed inventory
is on or an inventory source is configured; a monitoring timer's editor changes
timing only. Alternatively, update the managed service command to
`cvebeacon --config CONFIG run`. The combined command runs watch jobs before the
first upload and includes scans once an inventory is available.

## Adopt an existing single-venv install

First bootstrap a **fresh administrator-owned venv from verified release wheels**,
using the manual procedure above and an independently authenticated public key.
Never invoke a privileged updater from a potentially compromised service-writable
venv. Changing ownership is not proof of provenance: after any possible service
compromise, replace the code and venv from verified artifacts before adoption.
Do not carry editable installs, unverified `.pth` files or an unverified packaged
signer pin into the bootstrap. The old single-venv path must be `/opt/cvebeacon/.venv`, installed normally rather than
editable. Preserve all state under `/var/lib/cvebeacon`, including state in
subdirectories, and keep the runtime config directly there. Every writer of
these directories must be trusted with the stored data.

Remove any existing cron schedule before enabling systemd timers. The updater
refuses a remaining service-account managed crontab and coordinates systemd
units and the shared run locks; it does not rewrite cron or external schedules. Add every installed monitoring timer/service to `units` in
the administrator policy. Persistent external data writers must be stopped
before invoking updates.

Use the service account's **primary** group for the fresh bootstrap code tree. Its
layout below is root ownership, service-group ownership, `0750` directories,
`0640` non-executable files and `0750` executable files. This allows the service
to read/traverse/execute, while denying it code writes. Supplementary groups are
cleared by the updater and must not be needed for access.

Apply these commands only to the fresh code tree **before** adoption, not to an
already running versioned prefix containing service-owned snapshots:

```console
sudo chown -hR root:cvebeacon /opt/cvebeacon
sudo find -P /opt/cvebeacon -type d -exec chmod 0750 {} +
sudo find -P /opt/cvebeacon -type f ! -perm /111 -exec chmod 0640 {} +
sudo find -P /opt/cvebeacon -type f -perm /111 -exec chmod 0750 {} +
sudo install -d -m 0755 /etc/cvebeacon
sudo install -o root -g root -m 0600 deploy/systemd/update-policy.example /etc/cvebeacon/update.toml
```

Keep runtime config readable by the service (`0600` service-owned, or `0640`
owned by root and the service primary group). A root-owned `0600` systemd
environment file can remain private in the data directory: state discovery
skips unreadable unrelated files. It does not loosen their permissions. Adoption
and apply execute a read/execute/config preflight under the actual service UID,
primary GID and no supplementary groups before changing layout or stopping units.
They also create/remove a temporary file in each data/lock directory and probe
the config and run locks, so inaccessible storage is refused before quiescence.
Inventory inspection also runs without root privileges.

Review that policy, set `enabled = true`, and pin the signing key (see below).
Then run:

```console
sudo /opt/cvebeacon/.venv/bin/cvebeacon update adopt
```

Adoption records its completed result in the root-only
`/opt/cvebeacon/update-result.json` and prints a JSON result. To confirm a prior
adoption without running it again, inspect that file and check that `result` is
`adopted` and `version` is the expected release. Check the launcher separately
by running it through the selected release link:

```console
sudo cat /opt/cvebeacon/update-result.json
sudo /opt/cvebeacon/current/.venv/bin/cvebeacon --help
```

The second command exercises the selected command launcher independently of the
adoption result check.

Adoption creates `releases/VERSION/.venv` pointing to the original venv and
atomically creates `current`. Keeping the original venv in place preserves its
absolute script shebangs. Do not delete it while that release is used or needed
for rollback. Newly installed releases get their own real venv directories.
Generated `releases`, version and `transactions` directories are root-owned
`0755`, explicitly set regardless of the administrator's umask. New venvs use
root ownership and umask `022` (normally `0755` directories/executables and
`0644` non-executable files). The outer root:service `0750` prefix still limits
traversal to that group. The release/version directories are checked under
service credentials for read/traversal and denied write access before migration
or adoption completes; `transactions` is checked during archival. The `backups`
container is root-owned `0711`, giving the service traversal-only access, while
each snapshot is service-owned `0700`. Adoption also executes through
`current/.venv` before completing. No recursive permission or ownership change
is applied to existing snapshots.

Use the reference units in `deploy/systemd/`: their executable path is
`/opt/cvebeacon/current/.venv/bin/cvebeacon`, and the monitoring service runs
`run --if-due`. `run` also supports watch-only configurations: it runs watch
when enabled and includes scans when an inventory is available. Install the
units locally, reload systemd and restart the dashboard once. No database
migration or monitor interruption happens during adoption itself. The updater
never installs units or enables schedules automatically.

After copying the reviewed units to `/etc/systemd/system`, reload systemd and
explicitly enable the dashboard unit to start at boot. Keep the reference
`ExecStartPre=... update guard` startup fence in every configured writer unit,
including additional automation/ingest units; the dashboard uses `--role serve`.
Keep `StartLimitIntervalSec=0` in fenced units so boot-time refusals cannot
temporarily prevent the updater's recovery restart.
Manual Core invocations enforce the same fence. Enable
`cvebeacon-update.path` only when requests should be processed, and the
monitoring timer only when its schedule is wanted.

### Enable dashboard control for an existing timer

Existing installs can keep their base timer and service units and add dashboard
schedule editing through two drop-ins. Use the loaded service's executable and
configuration path. On an installation with the administrator update policy:

```console
sudo /opt/cvebeacon/current/.venv/bin/cvebeacon \
  --config /var/lib/cvebeacon/cvebeacon.toml schedule timer-control enable
sudo /opt/cvebeacon/current/.venv/bin/cvebeacon schedule timer-control status
```

For a standalone install, add `--data-dir /var/lib/cvebeacon` after `enable`
and specify the directory that directly contains the configured state
database. Updater-managed installations use the policy's data directory and
service account. The switch reads the loaded command and validates the runtime
configuration as the service account.

Conversion preserves supported daily minute times and midnight-based hour
steps as described in [scheduling](SCHEDULING.md#systemd-timer-schedule-control).
Other calendars start with `07:00` and `19:00`. The drop-ins switch the timer to
a 15-minute check, and the dashboard uses the private `schedule.json` to decide
when monitoring is due. Run `schedule timer-control disable` as root to remove
the drop-ins and restore the installed base unit configuration.

## Enable checking and applying

The packaged `release-allowed-signers` pins the release public key. Compare its
fingerprint with the published fingerprint in the **Release signing key**
section above.
The packaged file is the default, or set `signers` in the administrator policy
to a root-owned override with this format:

```text
cvebeacon-release namespaces="cvebeacon-release" ssh-ed25519 PUBLIC_KEY
```

Keep `/etc/cvebeacon/update.toml`, its ancestors, the code tree and the override
owned by root without group/other write access. The runtime config can remain
service-owned for the dashboard editor. It cannot select privileged paths,
commands, units or signing keys. The policy's repository and pre-release choice
are authoritative when applying; match them to the optional runtime settings:

```toml
[update]
enabled = true
repository = "NovaSecOps/CVEBeacon"
daily = false
allow_prereleases = false
```

Check for releases without installing one.

```console
cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml update check
```

Only when ready to install, choose one of these commands.

```console
sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply
sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply --version VERSION
```

**Upgrading from 0.2.0.** Start the upgrade as an administrator with
`sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply`. Replace
`/opt/cvebeacon` with your installation prefix if needed. In 0.2.0, the
dashboard request cannot read the service account's crontab inside the update
service. Dashboard-triggered upgrades work from 0.2.1 onward.

A check makes one bounded, anonymous HTTPS request to the GitHub releases API;
it sends no token, inventory, configuration, user, host or local paths. Checking
lists at most 30 recent releases. The administrator can select an explicit
version if it is outside that window. Drafts, unsigned releases, downgrades and
unapproved pre-releases are refused. Checks show an advertised candidate;
authenticity is established during apply, before stopping any service.

Optional daily checks use `update check --daily`: this exits without network
access unless both `enabled` and `daily` are true, and skips checks within 24
hours of the last successful check. Schedule that command as the service user
if wanted. Checking and applying are never scheduled by default.

The dashboard **Updates** page is visible with `view` permission. Only an
administrator account can check or request an update. Release notes are shown
as escaped plain text with HTML comments removed. Choose **Request update**
and review the version. **Confirm update request** saves the request and
records it in the account audit. The **Updates** page shows **Update request
for VERSION is waiting** until the updater picks it up. Only after that
version is installed can a new confirmation replace the old request.
If the available version or your session changes, review the new
version and confirm again. The dashboard itself
never installs anything. Install
`cvebeacon-update.path` and its one-shot service, and
explicitly enable the path unit to process requests. The privileged process
ignores the supplied identity and time, consumes the request, checks the version
again, downloads the release again and verifies every artifact itself. Invalid
requests are atomically renamed to a unique claimed name before reading, so
consuming one request cannot unlink a later replacement. Invalid files are
consumed, while malformed directories remain quarantined under their claimed
name. A request arriving during a manual apply is consumed with an explicit
`busy` audit/status result and can be submitted again. The request service exits
cleanly for refusals and has no start-rate limit; contention cannot disable the
path unit. PathExists is checked again after a triggered service exits.

### Space needed for a native update

**The installed version runs the updater.** Check space manually for this
upgrade. Starting with the next update, it checks before download and again
after verification, before writing the journal or stopping services.
Recovery skips both checks.

| Storage | Additional space |
| --- | --- |
| Temporary files | 2 MiB for staging, plus advertised downloads on the first check if sizes are valid. |
| Releases | 125% of the larger of allocated environment space and unpacked compatible wheels (largest per package). |
| Snapshots | All databases with full write-ahead logs (WAL), managed files and config, rounded up per copy to whole blocks, plus 8 MiB. |
| Data | Twice the migrated databases, the largest other database (both include WAL), the largest managed file and config. |

Add **100 MiB or 10%, whichever is larger**, once per file system. A 20 MiB
download, 69 MiB environment and 5 MiB database on one disk need about
**232 MiB** free. Once an updater running 0.5.0 or later records the counts,
Updates and `cvebeacon update check` show the last counts of snapshots with
manifests and release directories with environments, including partial
installations. Retention is unchanged.

### When an update is refused

Check the updater log for details. If a disk or quota filled, free space first.
Run `cvebeacon update recover` only after the updater stops with an unfinished
transaction. Recovery can restore state or finish a committed update.
The updater may already have picked up an unconfirmed request. Wait for a
result on **Updates** or check the updater log before retrying.

**"The release check failed" on 0.2.6 and older.** Those versions refuse a
release list larger than 512 KiB. GitHub lists every artifact of each release, so
the list outgrew that limit once 0.2.6 was published, and every check from the
Updates page or the daily timer fails. Version 0.2.7 reads larger lists. Update
once from the command line when ready to install version 0.2.7.

```sh
sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply --version 0.2.7
```

Replace `/opt/cvebeacon` with your installation prefix if needed. After this
update, the Updates page works again.

| Reason code | Meaning |
| --- | --- |
| `space-low` | The named storage needs more space. The message rounds required MiB up and available MiB down. On shared storage the largest contributor is named and the amounts cover the whole file system. Free space there and retry. |
| `space-unknown` | The updater could not read a size or available space. Check mounts, file access and service account permissions, then retry. |
| `update-busy` | Another updater holds the update lock. Wait for it to finish and check its result before retrying. |
| `config-busy` | A configuration change holds the editor lock. Let it finish and retry. |
| `run-busy` | A scan or another writer holds a run lock. Check Operations and retry when it finishes. |
| `release-exists` | This version’s directory exists. Finish any pending recovery before inspecting it. Remove only a confirmed failed staging directory. |
| `preflight-crontab-unreadable` | The crontab could not be read inside the update service. |
| `preflight-managed-crontab` | A managed schedule must be removed before updating. |
| `preflight-unfinished-client-archive` | An unfinished client delete or restore must be finished with `cvebeacon inventory restore-client` before updating. |
| `preflight-invalid-client-archive` | The folder with client lists or its archive could not be checked. Ask an administrator to inspect it. |
| `preflight-doctor` | The installed version did not pass its health check. Nothing was stopped or changed. Run `cvebeacon doctor`. |
| `preflight-failed` | An access or storage preflight check failed. |
| `check-network` | The release service could not be reached. |
| `check-failed` | The release response could not be checked. |
| `verify-signature` | The release signature could not be verified. |
| `verify-artifact` | A release artifact failed a download, checksum, or metadata check. |
| `quiesce-failed` | Timers could not be stopped or an active monitoring service did not finish. |
| `lock-failed` | A required update or storage lock could not be acquired. |
| `freeze-failed` | The dashboard could not be stopped for the update. |
| `backup-failed` | The pre-update backup could not be created. |
| `backup-database-busy` | A database stayed busy during the bounded backup wait. |
| `install-failed` | The verified release could not be installed. |
| `migrate-failed` | The state migration did not complete. |
| `switch-failed` | The new release could not be selected. |
| `start-failed` | The dashboard could not be started after the update. |
| `doctor-failed` | Local health checks did not pass after the update. |
| `probe-unhealthy` | The dashboard did not pass its health probe after starting. |
| `recovery-incomplete` | Automatic restoration or its health check did not finish. |
| `request-invalid` | The claimed dashboard request was malformed. |
| `request-claim-failed` | The updater could not claim the dashboard request. |
| `policy-invalid` | The administrator policy could not be loaded. |
| `version-invalid` | The manual target was not a canonical release version. |
| `adopt-failed` | Recovery could not finish a pending adoption. |
| `finalize-timers-failed` | Timer restart failed after commit. Run `cvebeacon update recover`. |
| `finalize-archive-failed` | Archival failed after commit. Run `cvebeacon update recover`. |
| `finalize-cleanup-failed` | Temporary-file cleanup after commit needs administrator review. |
| `update-failed` | The updater could not classify a failure more specifically. |

## Transaction and rollback

The updater takes a separate exclusive update lock. It checks for busy config
and run locks before downloading and again before starting the transaction.
After signature and checksum verification and the second check it stops
configured timers, waits for current oneshot services and any newly acquired
run locks without killing syncs, then stops the dashboard. SQLite's online
backup captures every database under the data directory, including WAL contents.
The snapshot also captures the config and recognized managed inventory files,
including profiles, version history and Web sync files. Rollback verifies and restores those
files alongside the corresponding account database. Snapshots made before
managed inventory backup was added contain only the database and config
copies. Symlinks and linked/non-regular data files are refused. All core
state paths must stay inside that directory. The snapshot helper runs as the
service account with the previous release's Python and snapshot helper. Backups
live under the protected code prefix. The dashboard stop releases its SQLite
locks before backup begins. If another process holds a SQLite lock, the current
snapshot helper retries continuous contention for up to 30 seconds per
operation. Copy progress resets that wait.
The configuration writer lock stays held while discovering and waiting for run
locks, so the dashboard cannot move storage paths during that wait. The updater
waits for dashboard jobs holding the relevant writer locks before stopping the
dashboard unit. If a running monitoring service or a writer lock prevents
recovery from quiescing, the dashboard keeps running with the transaction fence
in place. Failed recovery stops a dashboard it tried to start while it still
holds the writer locks.
The updater's `doctor` uses `--local-state --allow-watch-only`: it checks the
configuration, inventory when present, and local databases. Notification
environment variables are loaded by the restarted service units and are not
passed through the privileged updater. This health check sends no test alerts.
It lists client lists and saved web detections that cannot be read, but they do not
stop an update, or a rollback to 0.5.0 or later. Scans stay incomplete until you
repair them. A missing configured inventory, an inventory without a valid record,
a folder that cannot be read or duplicate asset IDs do stop it. From 0.5.0 on, the
updater runs this check once before it stops anything and refuses the update with
`preflight-doctor`, or with another `preflight` reason for an unreadable folder. A
`doctor` that you run yourself also lists the damaged files and ends with code `2`.

`dashboard_unit` explicitly names the persistent web unit and must be included
in `units`; it can have a custom name. Its ExecStart must use `current`. Health
requires that unit to be active, its MainPID to own the listening socket, and
`/healthz` to report that PID and the expected running package version. The
updater retries within a 120-second budget and confirms the process start time
and listener again after a successful response. The endpoint caches the running
version at process startup rather than rereading a switched metadata path.
Listener ownership must match the probe's exact address family and address;
a wildcard bind is accepted only within that same address family.

The verified wheelhouse installs offline into `releases/VERSION/.venv`, retaining
the optional extensions/automation distributions already present. The existing
verified interpreter creates the new venv, preserving supported side-by-side
Python installations instead of selecting a possibly older system default. The
installed regular files, directories and the containing `releases` directory
are fsynced before migration; adoption also syncs its original code tree. The
new executable migrates state as the service account. The updater atomically replaces
`current`, restarts the dashboard, runs `doctor`
and probes loopback `/healthz`. Only after durable completion and releasing
resource locks does it resume previously active timers, allowing immediate
persistent-timer catch-up. A migration, installation or health failure
switches back, restores the snapshot (also removes newly created databases),
restarts and records failure. A second concurrent updater is refused.

For repeatable local acceptance, prepare a binary dependency wheelhouse and run
`.venv/bin/python tools/updater_smoke.py --wheelhouse /path/to/wheelhouse`.
It builds three local versions, generates a scratch signing key, serves a fake
release API on loopback, adopts a temporary prefix, applies an update and forces
an abrupt process exit between migration and switching, verifies blocked writers
and recovery, then forces a later health failure to verify rollback. Only the
administrator-owned path guard is relaxed for this rootless scratch check; no systemd unit is started or installed and no
external release endpoint is contacted.
For a separate real-credential check, run
`sudo .venv/bin/python tools/updater_permissions_smoke.py --wheelhouse /path/to/wheelhouse`.
That wheelhouse must include Core `0.1.0` and `0.1.1` wheels and their binary
dependencies, built locally for this disposable check.
It tests adoption under administrator umasks `077` and `027`, all created
release/transaction modes, interrupted-adoption retry, matching-version release
read-only execution, completion guard barriers, traversal-only backups, cleared
groups, read-only data and private config refusal entirely in a disposable prefix. It does not create
accounts or inspect or install schedules.

Before stopping anything, the updater writes and fsyncs one active
`/opt/cvebeacon/update-journal.json` record with the old/new releases, snapshot
name, unit state and phase. Every subsequent phase is durable **before** its
state change. Snapshot databases, config, completion manifest and directory
entries are synced before migration is permitted. Audit and dashboard status
publication are best effort and cannot skip recovery.

An active record fences normal CLI and unit writer startup and dashboard writes.
Only the recorded version may start for migration or the updater's health
phase. A `complete` record permits ordinary writers only for the verified
selected version after the writer guard successfully fsyncs the journal's
directory. Visibility of the completed replacement alone is insufficient: a
failed completion barrier keeps writes fenced, including dashboard mutations.
A guard may itself complete that durability barrier before the updater's
fsync returns; an admitted write then follows a persisted completion which
recovery finalizes without restoring older data.
A subsequent apply recovers the pending transaction first, without
checking another release or replacing the record. Once the updater has stopped,
use this command to recover an unfinished transaction.

```console
sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update recover
```

Restore is idempotent and has no generic command timeout; neither do backup,
local database verification and migration. It can be retried after interruption.
The restored config hash, every snapshot hash, SQLite integrity and logical
contents, absence of newly introduced databases, actual selected symlink, old
`doctor`, old dashboard version and listener ownership must pass before a
rollback is reported successful. Snapshot config bytes are checked before
replacing the live config, including a check of the copied temporary file;
recovery installs that config as service-owned `0600`. Timers restart only after
state and health verification, durable completion and resource-lock release.
If the journal or storage cannot be made durable, state restoration is still attempted
using the last durable record and writers remain fenced until recovery succeeds.
A completed-but-not-finalized record is finalized without restoring older data.

Verified completed records are copied and fsynced into
`/opt/cvebeacon/transactions/` while the active record remains. Only after timer
restart and durable archival is the active name removed and its parent synced.
A finalization failure retains a completed recovery entry and reports the
committed outcome with a warning; recovery retries without restoring old data.
Retention and advisory publication failures cannot change that outcome.
The active record is never replaced by a fresh
apply. An unrecognized legacy journal lacks recovery coordinates and is refused:
an administrator must verify code/state and retained snapshots before archiving
that legacy record. Do not delete an active record to bypass recovery.

`update-audit.jsonl` records events. `update-result.json` mirrors the
authoritative completed transaction. The native updater creates
`update-status/` inside the policy's data directory with service-account
ownership and mode `0750`. Keep application data and configured paths outside
that directory. Earlier status files remain readable for upgrade and rollback
compatibility.

If a request stays on **Updates**, check `systemctl status cvebeacon-update.path`
and the log for `cvebeacon-update.service`. Leave a damaged `update-request.json`
beside the runtime config. Starting the service can install a valid pending request.
When no updater is running, an administrator can run
`sudo systemctl start cvebeacon-update.service` to process it.
Check the result before requesting again. Run
`cvebeacon update recover` only when the updater has stopped and left an unfinished update.

For a custom installation,
point the path unit and the update service's absolute `--config` at the
policy's data directory and config. If the policy is invalid or the updater
cannot claim a request, the system journal records “waiting for administrator”
and the updater stops `cvebeacon-update.path`. Inspect and repair the policy or
request location. Starting the watcher can install a valid pending request.
Rearm it when ready to install.

```sh
sudo systemctl reset-failed cvebeacon-update.service cvebeacon-update.path
sudo systemctl start cvebeacon-update.path
```

The reference update service limits starts if the watcher cannot be stopped.
Existing installations need to install the revised
`cvebeacon-update.service` and run `sudo systemctl daemon-reload` to get that
backstop. A request consumed while another update holds the lock leaves the
watcher armed.

Unprivileged checks with a read-only config mount can cache release information
in `update-status/` beside the watch database. Root `update check` prints the
result without writing a cache.

Backups are private, retain the most recent seven snapshots by default, and
include password hashes. The policy's `retention` overrides that count. A pending
transaction's snapshot is never pruned. Retained venvs are not deleted
automatically. A new apply refuses an existing staging release directory;
recover and inspect it before removing only that failed staging directory.
For a deliberate later rollback, stop every writer. For 0.6.0 to 0.5.0, follow
[Going back to 0.5.0](#going-back-to-050). For older releases, move the live inventory, Web
assets and data folders aside and put back the complete pre-upgrade copies
taken from the same point in time. Do not overlay them: 0.3.0 cannot read
`*.web-sync` files written by 0.4.0, and leftover 0.3.0 inventory journals or No
client files can make 0.2.9 reject validation or keep unreadable state. Restore
the matching state, watch and account databases, the configuration file and the
configured inventory file from that same point in time, then select the matching code release. For a release predating
`run --if-due`, also restore compatible timer and service settings before
restarting the monitoring timer.
