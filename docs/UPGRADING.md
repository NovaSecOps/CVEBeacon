# Upgrading CVEBeacon

If you are starting with a backup on an empty server, follow
[Moving to a new server or starting again after a loss](BACKUP.md#moving-to-a-new-server-or-starting-again-after-a-loss).

Find the executable and config in the actual job or service. Record their paths.
From 0.4.0 check that executable with `cvebeacon --version` (for example `cvebeacon 0.9.0`).
On Windows use `.\cvebeacon.exe --version`. For Compose run `docker compose run --rm run --version`
beside the deployed `compose.yml`. First confirm that the local image matches
the one used by the running services. A reused tag can point to another release.

0.2.x and 0.3.0 have no top-level `--version`. Match the executable to your verified release records.
If you use the dashboard, also check its version and PID on the host. In PowerShell run
`Invoke-RestMethod http://127.0.0.1:8787/healthz`. Resolve any mismatch before continuing.

From 0.2.6 onward you can go straight to 0.10.0. **Before downtime**, read
from your installed version through each later row, working up the table.
Plan changes now. Follow the upgrade steps below before editing files.
Skip the “Going back” sections unless you are returning to an older release.

**Shodan host lookups after 0.9.0.** Existing InternetDB approvals stay
keyless. [Account lookups](USER_GUIDE.md#optional-shodan-host-exposure) start
off and need separate approval. To return to 0.9.0, disable account lookups
for each client first. Stop writers and keep a private copy of the key.
Use the matching 0.9.0 configuration and backup. Leave out
`shodan_account_enabled`, `shodan_api_key_file` and `*.account.json` files.
Review and approve InternetDB again after a restore.

| Installed version | Start here |
| --- | --- |
| 0.9.x | [Missing versions, client contacts and reports](#upgrading-from-09x-to-0100) |
| 0.8.x | [Client lists, CVE evidence and alert text](#upgrading-from-08x-to-090) |
| 0.7.x | [Backups, schedules and account audit](#upgrading-from-07x-to-080) |
| 0.6.x | [Watch output and schedule checks](#upgrading-from-06x-to-070) |
| 0.5.x | [0.6.0 changes and paused schedules](#upgrading-from-05x-to-060) |
| 0.4.x | [Inventory checks and disk space](#upgrading-from-04x-to-050) |
| 0.3.x | [Settings, waiting alerts and extra copies](#upgrading-from-03x-to-040) |
| 0.2.x or earlier | [Reserved names and older updaters](#upgrading-from-02x-to-030) and [Watch migrations](#watch-schema-7-to-8) |

**Choose one path.** Replace `CONFIG` with your absolute configuration path.
Run data commands as the service account with its usual environment.
Stop at the first unexpected result. Keep schedules off until all checks pass.
Keep Core and any installed Extensions and Automation at the same release.

- [Native updater](#native-updater) for Linux systemd with `current` and an enabled policy.
- [Manual upgrades](#manual-upgrades) for other Python installations.
- [Docker](#docker) for containers.
- [Windows](#windows) for the executable or a Windows Python environment.

**Before installing**, keep the old code. Follow your path's shutdown and backup steps.
Never run older code on newer data unless your [return instructions](#return-to-the-previous-release) allow it.
If an update already started, [check recovery](#transaction-and-rollback) first.

## Native updater

1. Check [support and space](#supported-updater-installations), the [signing key](#release-signing-key)
   and the [policy and runtime settings](#enable-checking-and-applying). Read only for now.
   Hold new requests. Do not start the path unit yet. Check for pending requests,
   an active updater or an unfinished transaction. Resolve these before proceeding.
   With runtime `[update] enabled = true` run `cvebeacon --config CONFIG update check`.
   With checks off the result can be cached. Look for `"available": "0.10.0"`.
   Stop if the target differs. An advertised version still needs signature verification.
   If the release list is too large on 0.2.6, use the [single-release check](#upgrading-from-02x-to-030) instead.
2. [Stop jobs](#stop-jobs) and [back up](#back-up). Restart only the old dashboard
   for apply. Keep it idle and leave timers and external jobs stopped.
3. Run `sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply --version 0.10.0`.
   Alternatively request **0.10.0** once through [Updates](#enable-checking-and-applying)
   with the watcher running. The updater verifies the release, stops configured timers
   and the dashboard, takes a snapshot, installs, migrates and checks health.
   Previously active timers can catch up immediately on success.
4. Expect CLI JSON with `"result": "updated"` and `"version": "0.10.0"`.
   In **Updates**, wait for the result. A waiting request is still pending.
   For [refusals](#when-an-update-is-refused), failures or finalization warnings,
   [check recovery](#transaction-and-rollback) before doing anything else.
   On success [check the release](#check-the-release) before restarting jobs.
   To undo a successful update, [return by hand](#return-to-the-previous-release). The updater refuses downgrades.

## Manual upgrades

1. [Check the signer](#release-signing-key) before downloading. [Verify the release](#verify-the-release)
   before using any file. Keep the current environment intact.
2. [Stop jobs](#stop-jobs), then [back up](#back-up). Keep writers stopped throughout the update.
3. [Install the wheels](#install-the-wheels) in a fresh environment. Expect `No broken requirements found.`
4. [Migrate and check](#check-the-release). Expect `cvebeacon 0.10.0` and healthy local state.
   If a step fails, keep scheduling off and [return to the previous release](#return-to-the-previous-release).

## Docker

1. Keep the deployed Compose file, environment and old image. Record its digest or
   tag the installed image ID with a unique rollback tag before replacing a local tag.
   Get the new digest from trusted release notes. Never run the privileged updater inside a container.
   On [Kubernetes](KUBERNETES.md) suspend the CronJob, finish active Jobs and preserve the PVC.
2. [Stop jobs](#stop-jobs) and [back up](#back-up) with the old image. For the
   [Compose example](CONTAINERS.md), work beside `compose.yml`. Replace `cvebeacon --config CONFIG`
   in data commands with `docker compose run --rm run --config /config/cvebeacon.toml`.
   Keep the same project, mounts, secrets, UID and GID on upgrade and return.
3. Replace `DIGEST` with the published hex value. Run
   `docker pull ghcr.io/novasecops/cvebeacon@sha256:DIGEST`. Check the printed digest.
   Set each Core `image` to that reference. For local builds use a trusted checkout
   and a fresh tag. Check the build context before building from a copied Compose file.
4. Run `docker compose run --rm run --version`. Expect `cvebeacon 0.10.0`.
   Follow [Check the release](#check-the-release) with the same prefix. At the dashboard step, start it
   with `docker compose up -d --no-build dashboard` if used. Check health inside the container
   because the endpoint accepts only loopback requests. Use this in place of `curl`.

   ```sh
   docker compose exec dashboard python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8787/healthz').read())"
   ```

   Check the returned version and status before resuming the host schedule.
   On failure [return](#return-to-the-previous-release) with the saved Compose file,
   rollback image on every service and matching data. Use the same dashboard commands.

## Windows

1. Keep the same Windows account, [private data directory](DEPLOY.md#windows-data-directory-acls)
   and configuration. Use `.\cvebeacon.exe` in the selected folder in place of `cvebeacon`.
   [Stop jobs](#stop-jobs) and [back up](#back-up) with the old executable.
2. Use a trusted shell with OpenSSH, awk and sha256sum for the [key check](#release-signing-key)
   and [release verification](#verify-the-release). Without installed signers use the independent tag entry.
   Transfer verified files securely. For the executable, check the ZIP on the Windows
   host with `Get-FileHash .\cvebeacon-windows-x64.zip -Algorithm SHA256` against
   the authenticated list before extraction.
3. In PowerShell, extract into a new directory with
   `Expand-Archive .\cvebeacon-windows-x64.zip -DestinationPath .\release-0.10.0`.
   From the new folder run `.\cvebeacon.exe --help`
   and `.\cvebeacon.exe --version`. Expect command help and `cvebeacon 0.10.0`.
   For Python, skip ZIP extraction and [install the wheels](#install-the-wheels)
   with trusted Windows dependencies. Skip shell activation and use
   `.\.venv\Scripts\python.exe -m pip` for both pip commands. Use
   `.\.venv\Scripts\cvebeacon.exe` for the checks. Release dependency wheels target Linux.
4. [Migrate and check](#check-the-release). Point the disabled task at the new executable
   and absolute config path before enabling it. Check the account and working directory.
   If a check fails, [return](#return-to-the-previous-release) with the previous folder and task.

## Stop jobs

Check each YAML file for inventory aliases and merge keys. Replace them with their
values only after backup. Save schedules, commands, enabled states and pauses.
Suspend external jobs, standalone detectors and Automation. Prevent new dashboard jobs.

- **Cron** — as its owner, save `cvebeacon --config CONFIG schedule status`.
  Check the account's crontab separately. On 0.7.0 a matching systemd timer
  can hide an active cron block from this command.
  Check that the managed block belongs to this installation. Removal applies to the
  owner's block even if you pass another config. If it matches, run
  `cvebeacon --config CONFIG schedule remove --yes`. Expect `removed` or `not installed`.
- **Systemd** — stop the systemd timer with `sudo systemctl stop cvebeacon.timer`.
  Copy units, drop-ins and any `schedule.json` beside the state database. Backups omit them.
  Keep a stopped timer off across reboots. Repeat for other writers.
- **Windows** — save the task definition and disable **CVEBeacon Monitor** in Task Scheduler.
- **Containers** — suspend the host scheduler and wait for running jobs to exit.

Check Operations and the scheduler. Drain running and queued jobs. Never kill a sync.
On Linux this must print nothing. Check other launchers and paths separately.
An empty pipeline also occurs on errors. Check any diagnostics.
Change `/opt/cvebeacon` and the `-u` service account to match your installation.

```console
sudo pgrep -u cvebeacon -af '[c]vebeacon' | grep -F '/opt/cvebeacon' | grep -vE '(^| )serve( |$)'
```

With systemd, `systemctl list-jobs --no-legend cvebeacon.service` must succeed with no jobs.
`systemctl is-active cvebeacon.service` must print `inactive` (nonzero exit). Wait and repeat both if busy.
Investigate a failed service before continuing. On upgrade, if you may restore
managed folders by hand, record Auto defaults and overrides and switch clients
to Review or Off before shutdown. That keeps the saved copy from resuming
automatic edits on dashboard startup. On rollback, pause here for the
dashboard review in return step 1.
Stop the dashboard and other data writers after the queue drains. Even an idle dashboard
can apply automatic inventory changes. For Compose use `docker compose stop dashboard`.
For an upgrade from 0.3.x, [review waiting alerts](#before-the-upgrade) before backup.

## Back up

Back up first, including the inventory, Web assets and fingerprint files and folders that a backup does not contain.
Record paths and ownership. Keep all copies private and from the same point in time.
Use [SQLite's online backup](BACKUP.md) for monitoring, Watch, accounts, dashboard jobs
and other discovered databases. Copying a live database alone misses its write-ahead log (WAL).

```console
cvebeacon --config CONFIG backup create --include-secrets
cvebeacon --config CONFIG backup verify BACKUP_ID
```

Replace `BACKUP_ID` with the ID after `created`. Expect `verified` and, from 0.4,
`managed data included` for a complete managed backup. Check for skipped files. Exit `1` on creation can mean
the backup lacks managed data. Resolve warnings and repeat the backup, verification
and copies after repairs. Keep a verified copy of the pre-upgrade backup outside the data directory.
Copy the whole ID directory from the store (default `backups/` beside the state database).
`[backup]` defaults to private local storage.

- **Every release** — save the config, secrets, schedules, configured inventory
  (`[inventory].path`), `inventories/*.web-sync`, local `web-fingerprints/`, any Web allowlist
  CA bundle and custom snapshots with manifests, even inside managed folders.
  Back up any separate Automation state and ledger using its own procedure.
- **0.3.x and earlier, or managed data omitted** — only databases, configuration and
  selected secret files are in the backup. Also copy the whole private `inventories/`
  directory beside the state database, including hidden files and history, `web-inventory/`
  (saved Web snapshots) and `web-assets/` (client allowlists and settings).
  Keep inventory and the matching account database together with owner-only permissions.
- **Managed data included** — the backup covers the managed folders. Check the
  [format and restore limits](#backup-format-version-2) before relying on it.
  If a configured input such as `inventories/stock.json` lies inside a managed
  folder, also copy all three directories as above. Restoring that saved setting
  requires `--no-managed`, which skips all three.

**After backup**, keep the original recovery set intact. Correct incompatible
settings and inventory files now, with writers stopped. On 0.4.0 run the
[installed doctor's checks](#upgrading-from-04x-to-050) even when going straight
to 0.10.0. After repairs stop writers again and take a fresh verified set.
For rollback keep the original set with its matching code and config.

### Compressed backups

Choosing `--compress-state` or **Compress scan history for this backup**
creates a format 3 backup if the scan history database exists. CVEBeacon
0.7.0 and earlier refuse this format. Restore it with 0.8.0 or later.
To stop creating compressed backups, leave the box clear and remove the flag
from any scheduled command. Keep existing copies. See
[backup space and recovery](BACKUP.md#compress-scan-history).

## Release signing key

Before downloading, check the ED25519 release fingerprint `SHA256:Pe4UwQlazZWtwypCbAKnaoewMnTalXe1n+LceV/xdbE`.
Checksums alone cannot identify the signer. Use the updater's `Policy.signers` file.
In a clean private directory, use the trusted current Python to select the packaged default.

```sh
SIGNERS_FILE=$(python -c 'from pathlib import Path; import cvebeacon.updater; print(Path(cvebeacon.updater.__file__).with_name("release-allowed-signers"))')
```

If the policy sets `signers`, use the absolute path to that root-owned override instead.
For first install or recovery without a trusted copy, obtain `src/cvebeacon/release-allowed-signers`
independently from the GitHub repository at the release tag. Set `SIGNERS_FILE` to its absolute path.
Never take it from an unverified archive. Keep this shell open.

```sh
TRUSTED_FINGERPRINT='SHA256:Pe4UwQlazZWtwypCbAKnaoewMnTalXe1n+LceV/xdbE'
verify_signer_preflight() {
  test -r "$SIGNERS_FILE" &&
  awk 'NF && $1 !~ /^#/ {
    if (++keys > 1) exit 1
    if ($2 == "ssh-ed25519") print $2, $3
    else if ($3 == "ssh-ed25519") print $3, $4
    else exit 1
  }' "$SIGNERS_FILE" > release-signing-public-key.pub &&
  test -s release-signing-public-key.pub &&
  FINGERPRINT_OUTPUT=$(ssh-keygen -lf release-signing-public-key.pub) &&
  test "$(printf '%s\n' "$FINGERPRINT_OUTPUT" | awk '{print $2}')" = "$TRUSTED_FINGERPRINT"
}
SIGNER_PREFLIGHT_OK=0
if verify_signer_preflight; then
  SIGNER_PREFLIGHT_OK=1
  printf 'Signer verified\n'
else
  printf 'Signer check failed. Stop here.\n' >&2
fi
```

Continue only after `Signer verified`. The native updater verifies the release itself.

## Verify the release

For manual installs, download all listed artifacts, `SHA256SUMS` and `SHA256SUMS.sig`
from the configured GitHub release into a new private directory. In that directory,
use the same shell and trusted signer file. Stop unless the signature is good and
**every** listed file reports `OK`. Never install unlisted files.

```sh
test "$SIGNER_PREFLIGHT_OK" = 1 &&
  verify_signer_preflight &&
  ssh-keygen -Y verify -f "$SIGNERS_FILE" \
    -I cvebeacon-release -n cvebeacon-release \
    -s SHA256SUMS.sig < SHA256SUMS &&
  sha256sum --check SHA256SUMS
```

## Install the wheels

Keep only verified wheels in `/path/to/verified-wheels`. Omit unused companions. Automation needs Extensions.
As administrator start in a new, empty release directory at its final path.
Never reuse the old `.venv`. Stop on the first error.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip --isolated install --no-index --only-binary=:all: --find-links /path/to/verified-wheels cvebeacon==0.10.0 cvebeacon-extensions==0.10.0 cvebeacon-automation==0.10.0
python -m pip check
```

Stop on errors. Installation needs no PyPI, Git or source build.

## Check the release

Keep jobs off. As the service account use the absolute path to the new executable
for every command below. An administrator's shell activation does not change a service.
For Windows use `.\cvebeacon.exe` from the new folder. For [Docker](#docker) use the
Compose prefix and its version command. Run `cvebeacon --version` first.
Expect `cvebeacon 0.10.0` before opening data. Skip the next two commands after
native apply, which runs them for you.

```console
cvebeacon --config CONFIG migrate
cvebeacon --config CONFIG doctor --allow-watch-only --local-state
```

Look for `"configuration": "ok"`, `"state": "ok"` and exit `0`. A large integrity check
can stay quiet for a while. With the service's notification environment, run the new
`cvebeacon --config CONFIG doctor`. The local check skips notification settings.
Stop on missing settings, inventory warnings or exit `2`, including incompatible companions.
With inventory, `doctor` can pass without checking Watch credentials. Check those
separately in each job's environment.

Update service launch paths, including pre-start checks. Reload changed systemd units
with `sudo systemctl daemon-reload`. Keep Windows tasks disabled while updating their actions.
Select the new installation and restart the dashboard if used and still stopped.
Verify the version at the loopback endpoint with `curl -fsS http://127.0.0.1:8787/healthz`,
`Invoke-RestMethod http://127.0.0.1:8787/healthz` on Windows or the [in-container check](#docker).
Expect `status` `ok`, the running PID and the selected version. Skip this probe without a dashboard.

Review any Auto settings you changed before backup. Re-enable Auto only for
approved clients after checking their inventory and detection results.
Check `cvebeacon --config CONFIG schedule status` for a native schedule and verify
the actual job path, then re-enable scheduling only where previously active.
Reinstall active cron times and job type with the selected version. Keep removed
paused entries off until you intend to resume. Installing cron activates it immediately.

`watch run` stays Watch-only after an upload. Choose **Both** on the **Install or update** form
when watch mode is enabled and managed inventory is on or an inventory source is configured.
A monitoring timer's editor changes timing only. For a managed service use
`cvebeacon --config CONFIG run` to run Watch before the first upload and include scans afterwards.

## Return to the previous release

For an unfinished native update, [recover first](#transaction-and-rollback).
For a deliberate return, prevent new update requests. Stop the update path unit if
installed. Wait for any updater to finish and resolve outstanding requests or journals
before switching releases. For 0.6.0, [check for a waiting first Watch
summary](#going-back-to-060) before stopping jobs.

1. [Stop jobs](#stop-jobs). Once jobs drain, while the newer dashboard is available,
   turn off Auto and review pending inventory changes. For 0.8.0 or earlier,
   [finish any interrupted save](#going-back-to-080). For 0.3.0 also review
   [archives and sync files](#going-back-to-030) now. Then stop the dashboard.
   Finish any pending restore with the current release before switching. Keep a private
   copy of the newer data. Restoring older copies loses edits and can resend alerts.

   **Keep an uncompressed backup for 0.7.0 or earlier.** While the newer
   version is still installed, run `cvebeacon --config CONFIG backup create`
   without `--compress-state`, then `cvebeacon --config CONFIG backup verify BACKUP_ID`.
   Check for missing managed files and copy the whole ID folder to private
   storage outside the backup store. This command leaves out password and key
   files. Save them and the [other separate files](#back-up) from the same
   point in time. Keep the matching pre-upgrade recovery set too. A new copy
   cannot make an older release read a newer database schema.
2. **For 0.9.0 or earlier**, remove `client_contacts` from `[dashboard]` in
   the configuration you will use, even when it is `false`. Check this before
   starting the older program. Use a matching pre-upgrade config for a restore.

   **0.9.0** — [Check contacts, reports and update requests](#going-back-to-090).
   Keep the current data and skip the backup restore.

   **0.8.0** — [Check client lists and scripts](#going-back-to-080). Keep the current data and skip the backup restore.

   **0.7.0** — [Check backup formats and scripts](#going-back-to-070). Keep the current data and skip the backup restore.

   **0.6.0** — Keep the current data and skip the backup restore.

   **0.5.0** — [clear any timer pause](#going-back-to-050) before switching.
   Keep the compatible data and skip the backup restore.

   **0.4.0 or earlier** — Move the live inventory, Web assets and data folders aside.
   Do not overlay them. Restore the matching state, watch and account databases,
   config, inventory, Web folders, secrets, external inputs and Automation ledger
   from the same pre-upgrade point, with original paths and ownership. Use the
   following order. Recreate private directories and put back the old config,
   required inputs and complete backup ID directory in the configured store.
   Keep newer backup stores separate. Use only the matching old CLI for the restore
   in step 3. For [0.2.x](#upgrading-from-02x-to-030) check its extra precautions.
3. Select the saved matching code and companions, image or Windows folder.
   For Python restore service paths, reload changed units and use the saved executable. For Compose
   restore the old image references and use the [Docker commands](#docker).
   For Windows restore the old task action while disabled. Verify the retained
   release as at the [start of this guide](#upgrading-cvebeacon). Restore
   [0.4.0](#going-back-to-040), [0.3.0](#going-back-to-030) or [0.2.x](#going-back-to-02x) data now if applicable.
   Keep every other writer stopped.

For a native updater installation, verify the saved release before switching.
This example returns to 0.9.0.
Substitute the release you are returning to in both commands.
From 0.4.0 check that `/opt/cvebeacon/releases/0.9.0/.venv/bin/cvebeacon --version`
reports the expected release. For earlier versions use the verified release records.
Use an unused temporary link name.

```sh
sudo ln -sT releases/0.9.0 /opt/cvebeacon/previous-link &&
  sudo mv -Tf /opt/cvebeacon/previous-link /opt/cvebeacon/current
```

Confirm the selected version again (`cvebeacon --version` from 0.4.0).
Run `cvebeacon --config CONFIG doctor` in the service environment. Expect exit `0`
without warnings. With inventory look for `"state": "ok"`. For Watch alone check
the directory, database and channel results. Stop if a restore is pending.
Check the restored Auto defaults and client overrides before restarting the old dashboard. Verify `/healthz` from loopback for `ok`, the old
version and its PID. Skip the dashboard check if unused. Restore the schedule last.
Put back compatible units, drop-ins and `schedule.json` before starting a timer,
especially for versions before `run --if-due`. Keep paused schedules off.
Installing cron activates it immediately. Rearm the update watcher only after
checking for pending requests and deciding to allow updates again.

## Upgrading from 0.9.x to 0.10.0

Upgrade Core and any installed Extensions and Automation together (`>=0.10.0,<0.11`).
Follow the [steps for your installation](#upgrading-cvebeacon). Keep your
settings and databases. The database schemas and backup formats are unchanged.

**Check products without a version.** After the first web detection, Review
proposes each eligible new product found directly without a version, once
per site. Four such products on 1,000 sites can mean **Review 4000 inventory changes**.
Review waits for your approval. Off and Auto leave these additions
to you. Auto still adds eligible products with a version. Inferred products
alone never qualify.

On **Products**, preview the additions together before saving. Each site
can add hundreds of possible matches. Scan again and check **Version unknown**
in the client's inventory. It lists up to three advisories per product,
with known exploited flaws first. Ask for the installed version
before deciding whether a flaw applies. [See how Ignore works](USER_GUIDE.md#products-without-a-version).

**Coordinate calls and emails.** [Client contacts](DASHBOARD.md#client-contacts)
are off by default. An administrator can enable **Client contacts on Findings**
under **Configuration → Dashboard and sign-in**. Saving signs everyone out.
Record who will contact a client about a CVE and who has done so.
CVEBeacon sends nothing when you record a contact.

**Check scripts and reports.** Existing commands keep their exit codes.

- After writing a ZIP, `client-reports` replaces one combined line with
  `Incomplete comparisons:` followed by `Shortened lists:`. Each can say
  `None`. A client can appear on both. Exit `4` still means no comparison
  and no ZIP. **Client progress** offers individual Excel files for finished months.
  The **Advisories** sheet can now start its data with **Version unknown**.
  Its three columns then show **Product in later scan**, **Sites and possible matches**
  and **Check first**. Look for section headings instead of fixed row numbers.
- Technology reports give counts when results are cut short. Read the
  optional JSON `notices`, Excel **Notices** or CSV response header
  `X-CVEBeacon-Report-Notices`. An export that hits the CVE limit can now
  include `notices` where it was absent. The columns and field names stay the same.
  Reaching the findings limit exactly no longer triggers a truncation warning.
- When scan completion times tie, `source-status` uses the last recorded run.
  Its JSON fields and asset and source order stay the same. Automation
  notifications can count more than 10,000 discovery changes.
- If you filter HTTP requests, allow `CVEBeacon-Automation/0.10.0`.
  The default Automation User-Agent now follows the installed version.
  Earlier releases sent `CVEBeacon-Automation/0.1`.
- On the CVE page, ticket text puts the client selection, scan time and
  matching assets before evidence. Follow a client to **Findings**, then
  its profile. **Home** groups repeated changes of the same kind for one
  advisory within a scan. Expand a group for the individual changes.
- Audit exports keep their columns and JSON fields. Allow the new action
  prefixes `contact_taken:`, `contact_recorded:`, `contact_cleared:` and
  `remove_version:`. Contact details can include client names and CVE IDs.

**Manage installed versions.** On native Linux installations, `cvebeacon update versions`
prints JSON with `versions` and `notice`. Rows list `version`, `date`, `bytes`
and `role`, highest version first. Check `notice` even on exit `0`.
An administrator can [review and remove an older version](#remove-an-old-version)
on **Updates**. The service can now return `"result": "removed"` with the
removed `version`. Current and Previous stay. Removal cannot be undone.
Point your own cron entries and scripts at `current` first.

### Going back to 0.9.0

Follow [Return to the previous release](#return-to-the-previous-release).
Before starting 0.9.0 or older, remove `client_contacts` from `[dashboard]`.
Even `client_contacts = false` stops the older release from loading the file.
Switching contacts off in the dashboard can leave that line in place.
If you need to restore a backup with that setting, use 0.10.0 for the
restore and remove the line before starting 0.9.0.

Keep the account database, scan history, Watch, inventories and `*.web-sync`
files. Contact entries stay in Audit as **Other recorded action** in 0.9.0.
Saved rows and ignored proposals without a version can stay. Review stops
offering new additions without a version. Finish outstanding requests before
switching. If the 0.9.0 update service receives a removal request, it rejects
and clears the request without removing the version.

Use the earlier report layout and combined `client-reports` line again.
The `update versions` command is unavailable in 0.9.0.

## Upgrading from 0.8.x to 0.9.0

Upgrade Core and any installed Extensions and Automation together (`>=0.9.0,<0.10`).
Follow the [steps for your installation](#upgrading-cvebeacon). Settings, database
schemas and backup formats are unchanged. Keep the existing databases so waiting
alerts stay queued and sent alerts stay sent.

**Save several client lists together.** In **Add inventory**, leave **No client**
selected. Match **Client** to the column with the names. With two or more
distinct names, choose **Save rows under the clients named in the file** or
**Save all rows under No client**. Check blank names and confirm new clients in the preview.
When saving by client, blank names go to **No client**. **Add** needs unique
asset IDs. **Replace** changes only the lists in the file. Each list keeps its
own history. [Check the upload steps](USER_GUIDE.md#inventory-and-clients).
Behind a proxy set up from an older sample, files above 6 MB need
[the larger limit at `/inventory/upload`](HTTPS.md#common-mistakes).

**Check the evidence on a CVE page.** Each source links to its record.
Missing or uncertain dates show as **date not given**. CVSS scores have no
date. An older check of one CVE no longer hides a later sync failure.
**Plain text for a ticket** includes public links
and up to 20 matching assets. Check client names and asset IDs before sharing.
Client filters from Alerts and CVE explorer limit the ticket's asset list.
The rest of the page still covers all clients.

**Check scripts and templates.**

- `inventory validate` can print a `Note:` line after `valid` or `partial`
  and before `--identities` output. It counts rows to check and shows up to
  three asset IDs and versions. Blank or unknown versions such as `latest`
  may need review. `4.x` is literal text. The note leaves data and exit
  status unchanged. If the lists changed during validation, retry after the save.
- Watch messages and [webhook version 2](WATCH.md#webhook-document) credit
  only sources that support the reported status. If EUVD reports active
  exploitation and NVD reports only proof of concept, `view.exploitation.sources`
  contains only `EUVD`. Use that field for attribution. The event's `reasons`
  can still name both sources. The CVE page shows both assessments.
- A KEV listing can appear in messages without an addition date. In
  `view.kev.cisa` and `view.kev.eu`, accept an object with `added` set to
  `null`. A missing listing still gives `null` for the whole object.
  KEV rules still require an addition date.
- The built-in [client statement](STATEMENTS.md) replaces “Known exploited”
  with “Listed in CISA or EU KEV”. Your own templates keep their wording.
  Even without a date, a listing now gives `yes` for `kev` and an EU listing
  also gives `yes` for `eu_kev`. A missing listing cannot rule out exploitation.

### Going back to 0.8.0

**0.8.0 and older refuse to start while a save of several client lists is
unfinished.** In [return step 1](#return-to-the-previous-release), keep writers
stopped. With 0.9.0 or later, managed inventory enabled and the matching account database,
open **Inventory** or run `cvebeacon --config CONFIG inventory validate` once
without a file name. Check all affected lists. If `inventories/.inventory-pending`
remains, [resolve the unfinished change](BACKUP.md#unfinished-inventory-changes)
before switching. Never delete the pending files.

Keep the current scan history, Watch, accounts, jobs, client lists and their
history, `*.web-sync` files and configuration. A paused `schedule.json` can
stay paused. Select matching 0.8.0 packages. Both versions read ordinary
and compressed backups. Restoring an older snapshot can lose waiting alerts
or resend ones already delivered.

Use one upload per client again. Expect the old statement label and source
credits, no version note and no KEV entry in the webhook for an undated listing.

## Upgrading from 0.7.x to 0.8.0

Upgrade Core and any installed Extensions and Automation together (`>=0.8.0,<0.9`).
Settings and database schemas are unchanged. Follow the [steps for your installation](#upgrading-cvebeacon).
**Keep a verified uncompressed backup outside the store** for the way back.

**Backups.** Compression is off by default. Choose `--compress-state` on
`backup create` or tick **Compress scan history for this backup**. Only the
saved scan history uses gzip. The `[backup]` setting `compress` still controls
dashboard downloads. Allow room for both copies during creation. Restore now
checks space for the safety copy, replacement files and undo, even without
compression. If it stops, [free space on the named disk](BACKUP.md#compress-scan-history).

**Check scripts that read command output or dashboard pages.**

- Inventory errors now explain how to fix file paths, column mappings and
  CSV encoding. Missing headings that look like credentials are hidden.
  Use exit codes instead of matching error text.
- `backup list` adds `compressed state` to compressed entries. An empty list
  names the store and suggests `backup import`. Folders without a manifest
  are left out. If the ID already exists, retry in a separate empty store.
- On a [new server](BACKUP.md#moving-to-a-new-server-or-starting-again-after-a-loss),
  use `backup import` with the copied ID folder or an unpacked download.
  It saves a copy with the new configuration and paths, leaving live databases
  alone. Check the printed paths, database count, managed data and missing
  keys. Run the suggested `backup verify` command before restoring.
  Extra databases need the original folder and paths.
- On Linux, `schedule status` shows the matching systemd timer's state and
  whether it starts at boot. It also shows active managed cron entries for
  the same account, program and configuration. If the timer is off and
  disabled at boot, only cron is shown. Check for duplicate runs on **Home**,
  **Operations** and **Schedule**. Pausing the timer leaves cron running.
  On Windows, task paths use the console encoding. The missing-task code
  works in any language. Check account, service and permission errors separately.
- On phones, wide lists show labelled fields together. On the desktop,
  form controls line up. **Alerts** groups times by UTC day. **CVE detail**
  shows shorter dates. Hover over a date in **Summary** for the stored value.
  **Configuration** summarizes the settings you can edit.
- **Audit** shows the newest actions first, up to 100 per page. Expand
  **Details** under an action to read more. With `view_audit`, export a period across all pages.
  The command line offers [`users export`](USER_GUIDE.md#export-the-account-audit).
  Both dates include the whole UTC day. Use CSV for a spreadsheet or JSON
  to check the records without CVEBeacon. Each export adds an audit entry.

### Going back to 0.7.0

Follow [Return to the previous release](#return-to-the-previous-release).
With writers stopped, keep the current scan history, Watch, accounts, job
history, inventory, `*.web-sync` files and configuration. A paused
`schedule.json` can stay paused. Select matching 0.7.0 packages.
Check cron separately even if the old dashboard shows a paused timer.

Remove `--compress-state` from scheduled commands. Revert scripts that use
the new output, `backup import` or `users export`. Version 0.7.0 can restore
ordinary backups, including a copy already imported at its new paths.
It refuses compressed scan history (format 3) with
`invalid backup manifest version or identity`. If you see this message,
check the backup with 0.8.0. Use a verified uncompressed backup for 0.7.0.
Never edit the manifest to change its version.

## Upgrading from 0.6.x to 0.7.0

Upgrade Core and any installed Extensions and Automation together (`>=0.7.0,<0.8`).
Settings, database schemas and stored file formats are unchanged. Follow the
[upgrade steps for your installation](#upgrading-cvebeacon), including the backup.

**Watch during an NVD outage.** After a baseline or a completed NVD import,
Watch still checks the enabled KEV lists, EUVD and EPSS. It saves the failure
and resumes NVD from the last saved window on the next sync. Individual NVD
lookups wait. A failed first NVD import still stops the sync. The first
backfill or full history summary waits for NVD to recover.

Check scripts that read `watch status`. **Stored CVEs** replaces `rows` and
includes CVEs that match no rule. **Stored CVEs in KEV** replaces `watched CVEs in KEV`.
A list that is off or has never synced can show **Unknown**. **Waiting** replaces
`pending`. **Unsure** replaces `ambiguous`. Check the destination before retrying.
Each enabled source shows `OK`, `failed`, `no request` or `not checked` for the last sync.

**Exit codes stay the same.** An NVD feed failure returns `2` on `watch sync`
and `watch run`. A failure limited to optional sources returns `4`.
`watch sync` leaves changes queued. `watch run` checks rules and tries deliveries
even after an NVD outage starts. A delivery failure takes priority there and
returns `3`. Combined `run` takes the first applicable result from its parts
in order `2`, `3`, `4`, `1`, `0`. See [Watch exit codes](WATCH.md#failure-behavior).

**Schedules.** If a cron block or Windows task uses another configuration
or an old program path, Operations and the client inventory show **Unknown**.
The Home checklist says **Could not check**. The old job can still run.
Check `cvebeacon --config CONFIG schedule status` as its owner.
If a manual upgrade moved the program, reinstall its schedule with the new
executable, saved times and command after the checks pass. Installation starts
the schedule. Leave paused jobs off until you want them to run again.

Preview with `schedule install --dry-run` and your saved options. If the paths
differ, `schedule install` asks whether to replace that schedule. Decline if
it belongs to another installation. With `--yes` it warns and replaces without
asking. On **Schedule**, check the path and tick the box before **Replace schedule**.

**Interrupted scans.** The next `scan` or `run` that takes the inventory lock
marks unfinished attempts as `failed` with a “Scan interrupted” message.
Home shows **Interrupted** and when CVEBeacon detected it. Saved results remain.
If a scan is dated in the future, check the clock and scan again at or after
the time shown.

**Disk space.** **Backups → Status** shows the size and monthly growth of the scan history
and the free space. With an inventory, `doctor` has the same figures under `space`.
A warning there does not change its exit code.

**EPSS during an outage.** When a scan keeps an earlier finding because NVD failed,
a newer EPSS score replaces the old one. This alone sends no alert.

### Going back to 0.6.0

0.6.0 stops the sync on an NVD feed failure. It can send a queued first summary
that a newer release held back. Check **Watch overview → First load**. If the first
alert check is pending during an NVD outage, let NVD recover and finish
`watch run` on the newer release before stopping jobs.

Follow [Return to the previous release](#return-to-the-previous-release).
With writers stopped, keep the current databases, configuration, inventory,
`*.web-sync` files and backups. A paused `schedule.json` can stay paused.
Select matching 0.6.0 packages and check the job paths before restarting.
Revert any scripts that expect the new `watch status` labels.

## Upgrading from 0.5.x to 0.6.0

No configuration edits or database conversions are needed. Upgrade all installed
packages together (`>=0.6.0,<0.7`).

On lock contention `run --if-due` exits `0` without recording a start and retries next check.
The [`client-reports` command](USER_GUIDE.md#monthly-client-workbooks) exits
`0` for a written ZIP, `4` for nothing to compare (no ZIP) and `2` for an error.

- The technology report counts **Detections**, one per product per site.
- **First stored in Watch** dates the Watch record. A scan may have found the CVE earlier.
- On a client page, **Last successful scan** shows that scan's findings.
  **Include older findings** adds retained results.
- **Nothing changed** leaves the settings file intact, with no backup or
  save entry in the audit log. Saving still loads edits made directly in the file.

### Going back to 0.5.0

With writers stopped, keep the databases, configuration and inventory.
Remove any separate `client-reports` job. For a paused dashboard-controlled timer,
keep the systemd timer stopped. With 0.6.0 or later run `cvebeacon --config CONFIG schedule status`.
Only if you see both `Paused since` and `run --if-due`, run
`cvebeacon --config CONFIG schedule resume`. Confirm and expect `resumed`.
This removes `paused_at` from `schedule.json`.
0.5.0 rejects that field. Do not copy the paused file back.
If the stopped timer is also disabled at boot, status can show cron instead.
In that case do not resume a cron job.
Use the saved unpaused 0.5.0 `schedule.json` instead, with the timer stopped.
If a timer was paused and neither option works, stop before switching. To keep a pause, leave
the timer stopped and disabled, removed cron entries absent and the Windows task disabled.
Continue with step 3 of the return procedure.

## Upgrading from 0.4.x to 0.5.0

Check [free space](#space-needed-for-a-native-update) yourself. The installed 0.4.0 updater skips this.
After backup, with 0.4.0 still installed, run `cvebeacon --config CONFIG doctor --local-state --allow-watch-only`.
Fix issues and repeat until exit `0` **without inventory warnings**. A skipped Web snapshot
can still exit `0` in 0.4.0. Run detection again for that client. Repeat the backup after repairs.
If the old check fails during rollback, the dashboard stays off and scans stay blocked.
Keep the journal and backup. Each recovery attempt restores its own snapshot.

Extensions requires `cvebeacon>=0.5.0,<0.6`. Automation also requires `cvebeacon-extensions>=0.5.0,<0.6`.
The default HTTP User-Agent changed from `CVEBeacon/0.1` to `CVEBeacon/0.5.0` in 0.5.0.
It follows the release unless you set `[http] user_agent`.

**Run an inventory scan before the first dismissal.** Only administrators can dismiss
findings initially. Other roles need both **View** (`view`) and
**Dismiss findings** (`dismiss_findings`). See
[Dismiss or reopen a finding](DASHBOARD.md#dismiss-or-reopen-a-finding) for
the findings that qualify.

**Scan results.** Success requires a readable inventory and responses from all enabled required sources.
Missing versions, unidentified products, empty searches or disabled sources can still leave uncertainty.
Check Home, Clients and Client progress. Coverage and exit code `4` are unchanged.
**Latest attempt** distinguishes warnings from incomplete scans. Failed delivery fails the attempt even after saving results.

- On inventory or source failure, Home and Findings can show partial results. Clients and Client progress keep the last success.
  Current assets can lack results until then. Successful scans with warnings now count for clients, comparisons, statements, alerts and STIX.
  Earlier failures stay failed.
- With `web_snapshots = true`, unreadable detections make scans incomplete. Repeat detection.
  Missing products show as **Not compared**.
- The 30-day view starts from the latest success. Without one at least 30 calendar days earlier,
  choose **Compare with the oldest scan** after two successes. For **No results for this client**, include the client in your dates.
- **Last month** compares the last success before the month with the last inside it.
  Otherwise it uses the first and last successes within that UTC month.
  For your first report scan now and near month end. Next month check both times and save the report address.
  Later scans cannot fill gaps.

**Check scheduled `web-detect` commands.** For a removed client, detection
stops with exit code `1`. Restore the client first, or confirm reuse of the
name with `--reuse-archive ARCHIVE` using the archive named in the message.
Reuse leaves the archive intact. Detection writes a new `.web-sync` file
that blocks a later restore. Stop detection and move that file aside before
retrying the restore.

**Web inventory.** [Products](DASHBOARD.md#client-web-technology-detection) counts all saved products.
Review up to 500 per page and 2,000 ready products per save. Direct evidence may allow
**Add without a version**. Review possible matches. Inference alone cannot be added.

Rows from 0.3.x or 0.4.0 with no recorded writer start under manual control, even if Auto added them.
Accepting a version change keeps manual control. After a complete detection in Review or Auto,
open **Changes → Manually managed rows**. Select up to 100 per page,
choose **Let Auto manage the selected rows** and confirm the count. Repeat as needed.
Product and site must still match. Versions may differ. Confirmation changes neither versions nor mode.
The next complete Auto detection may update versions or remove missing rows after the grace period
if automatic removal is enabled. Restored rows return to manual control.

**Reports.** Home counts retained affected and review findings only for the latest scan's
client, site, product and version. Counts can fall. Older results stay in Findings.
KEV **Not listed** replaces **No** for the named lists only. Other sources may report exploitation.
Technology reports count each ID once per site across products in **Total current CVEs**.
Detail exports identify inventory versions. Blank releases show **Version not disclosed**.

### Going back to 0.4.0

Dismissals and later edits will be lost. Waiting alerts can be sent again.
At return step 3, use the 0.4.0 CLI as the service account. A dashboard restore
keeps live accounts and job history. Verify the pre-upgrade ID first.

```console
cvebeacon --config CONFIG backup verify BACKUP_ID
```

After `verified`, choose **one** restore command. Check the ID and confirm.
Wait for `restored` and check warnings before proceeding.

- **Managed data included, no overlap** — run `cvebeacon --config CONFIG backup restore BACKUP_ID`.
  Leave the restored `*.web-sync` copies in place. The restore clears their Auto
  authorization. Copying originals over them can authorize old changes again.
- **Configured input in a managed folder, or managed data omitted** — run
  `cvebeacon --config CONFIG backup restore BACKUP_ID --no-managed`. Put back all three
  separately saved directories with their original hidden files and permissions.

0.4.0 rejects newer sync entries. Never strip row digests. Run
`cvebeacon --config CONFIG doctor` in the service environment. Check restored Auto settings
(`[web] inventory_sync` and per-client `.sync-mode` files) before dashboard startup.
Leave Auto off until you reconcile edits and run a fresh detection. The old release
can change imported rows automatically. Finish the return checks. Restore the schedule last.

## Upgrading from 0.3.x to 0.4.0

### Check your settings before stopping CVEBeacon

After shutdown and backup, move configured inventory out of `inventories/.archive/` (including subfolders and symlink targets)
and update `[inventory].path`. Otherwise expect `inventory.path ... must not be inside the client archive ...`.
Use unquoted booleans. Under `[sources]` change `shodan_internetdb_enabled = "off"` to
`shodan_internetdb_enabled = false` or omit it. 0.3.0 ignored it. Strings and numbers now give
`sources.shodan_internetdb_enabled must be true or false`. With either error,
`migrate`, `inventory validate` and `doctor --local-state` exit 2 before changing data.

### Before the upgrade

Once all other writers stop, decide whether to send waiting alerts. The old
`cvebeacon --config CONFIG run` can scan, sync and send real messages.
Use `.\cvebeacon.exe --config CONFIG run` for the Windows executable.
For separate Automation installations check [ledger space](NOTIFICATION_EXTENSIONS.md).
Each Automation run makes at most 32 delivery attempts across channels.
Use the directory containing `cvebeacon-automation.toml` or put
`--config AUTOMATION_CONFIG` before `notify`. Check failures and respect retry times.
Repeat `cvebeacon-auto notify run` until `cvebeacon-auto notify status` shows nothing pending.
If the queue stalls, investigate failures before retrying. A return to these copies can resend waiting alerts.
Wait for completion before taking the extra copies for 0.3.x.

Extensions requires `cvebeacon>=0.4.0,<0.5`. Automation also requires `cvebeacon-extensions>=0.4.0,<0.5`.
State and Watch schemas are unchanged from 0.3.0. Opening accounts adds an empty
`cb_exposure_consent` table and keeps roles, users and audit records.

### After the upgrade

- Automatic inventory changes need one new detection per client. Old results remain visible
  but lack a link to the current settings. Host exposure needs the switch and each client's acknowledgement.
- Each built-in scan channel can send five messages per run. Possible matches without versions
  group by client and product. History keeps each finding. Accounts with `view` and
  `manage_inventory` can archive clients.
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

New backups include managed inventories, Web assets data and archived clients by default.
They contain client data and need more space. For uncompressed backups,
`backup create --no-managed` or the dashboard opt-out keeps format 1.
Check that a backup shows managed data `included`. Format 2 alone
does not prove it. You can list, verify, download and prune these backups.

Earlier CVEBeacon versions cannot read version 2 backups and may remove them as expired.
Use separate stores and keep a verified copy elsewhere before going back to an older version.
0.3.0 can prune even the last expired copy. Restore replaces included managed folders unless
you use `backup restore ID --no-managed`. Review `restore-kept/<safety ID>/` before manual removal.
Automatic changes wait for a new complete detection.

### Going back to 0.3.0

Before dashboard shutdown in return step 1, check pending inventory changes and
archives in the newer dashboard. If a client must be live, use the installed newer
`cvebeacon --config CONFIG inventory restore-client ARCHIVE` and preserve the result
separately. Reconcile it manually after rollback. The backup predates those changes.
0.3.0 does not honor the restore marker and ignores archives.
On inventory load it publishes
audited changes and discards unaudited ones.

At step 3 keep `restore-kept/` and old backup stores outside the data directory.
Only the private store containing the chosen 0.3.0 copy belongs at its configured path.
The old updater can mistake them for databases or refuse linked files. With the
0.3.0 executable and original config, verify the saved version 1 backup. Only after
`verified`, run the second command, confirm the ID and wait for `restored`.

```powershell
.\cvebeacon.exe --config CONFIG backup verify BACKUP_ID
.\cvebeacon.exe --config CONFIG backup restore BACKUP_ID
```

On Linux substitute the old `cvebeacon`. Put back the separate `inventories/`,
`web-inventory/` and `web-assets/` copies with their original permissions.
0.3.0 ignores the new InternetDB switch, consent table and `web-exposure/`. Account commands
and audit verification still work. Saved 0.4.0 detections remain readable.

Use the earlier `inventories/<client-key>.<web-client-key>.web-sync` files before starting jobs.
0.3.0 rejects even an empty `binding` with `Web inventory sync state could not be read. No sync changes were made.`
`web-detect` exits 2 with `Web inventory sync could not finish. Check storage and try again.`
Moving those files aside starts empty sync state in the old format. Keep the originals.
Keep and Ignore decisions and miss counts are unavailable without them. Finish the return checks.

## Upgrading from 0.2.x to 0.3.0

For this step the state and watch schemas are unchanged from 0.2.x.
Extensions requires `cvebeacon>=0.3.0,<0.4`. Automation also requires the matching Extensions package.
Check [reserved filenames](#inventory-files-in-the-managed-folder). Move any `inventories/unassigned.json`
out first. 0.2.9 never creates that file. 0.3.0 reads it as the No client inventory.
Remove or correct four `[sources]` keys that 0.2.6 and 0.2.9 ignored.
Use unquoted booleans for `vulncheck_enabled` and `shodan_cvedb_enabled`.
If set, `vulncheck_api_key_env` cannot be blank.
`vulncheck_api_key_file` must name an existing, readable, owner-only file.

Keep the [backup](#back-up) outside the data directory because the installed 0.2.9 updater can rewrite backups
stored inside it during a rollback. This also affects 0.2.6. If you see
`backup file checksum differs`, check [recovery](#transaction-and-rollback) first.
Move the affected backup aside. Put the complete saved ID directory back in the store
and run `cvebeacon --config CONFIG backup verify BACKUP_ID` with the old release.

On 0.2.6, 0.2.9 and 0.3.0, `update failed; previous release and state restored`
can hide a settings error. If `update-result.json` says `migrate-failed`, check
the paths and keys above and the [InternetDB setting](#check-your-settings-before-stopping-cvebeacon)
before retrying. On return, leftover journals and No client files from newer
versions can break validation or leave unreadable state.

**Upgrading from 0.2.0.** After the native preparation steps, run
`sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply` as administrator.
The update service cannot read the service account's crontab in 0.2.0.
Dashboard-triggered upgrades work from 0.2.1 onward.

On releases before 0.2.6, lists over 512 KiB can also break daily checks and Updates.
After native preparation, `sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply --version 0.2.7`
installs the larger-list reader. Verify before continuing.

**0.2.6 release list limit.** If `update check` exits `2` with
`release response exceeds the size limit`, the list exceeded 512 KiB.
Confirm the target version independently from the trusted release notes.
Complete [native preparation and backup](#native-updater) through step 2.
In step 3 use `sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply --version 0.10.0`.
This requests just that release and still verifies its signature. If that reply
is also too large, check recovery before using the [manual upgrade](#manual-upgrades).

### Going back to 0.2.x

At [return step 3](#return-to-the-previous-release), use the matching old CLI.
Run the first command and wait for `verified`. Then run the second, check the
ID, confirm and wait for `restored`.

```console
cvebeacon --config CONFIG backup verify BACKUP_ID
cvebeacon --config CONFIG backup restore BACKUP_ID
```

Put back the separate `inventories/`, `web-inventory/` and `web-assets/` copies,
including hidden files, with their original permissions. Check the asset count
with `cvebeacon --config CONFIG inventory validate`. If used, check the accounts
with `cvebeacon --config CONFIG users list` and alerts with
`cvebeacon --config CONFIG watch status`. Stop if anything is missing.
`doctor` can succeed with empty databases. Finish the return checks before restarting jobs.

## Inventory files in the managed folder

The `inventories/` directory beside the state database reserves these names directly
inside it, ignoring ASCII case.

- Client current inventory: `<client-key>.json`
- Client history: `<client-key>.<timestamp>.json`
- Client profile: `<client-key>.client`
- No-client inventory: `unassigned.json`
- No-client history: `unassigned.<timestamp>.json`
- Web sync state: `<client-key>.web-sync` and
  `<client-key>.<web-client-key>.web-sync`
- Journal files: `.inventory-pending`, `.inventory-pending-current`,
  `.inventory-pending-profile`, `.inventory-pending-archive` and
  `.inventory-pending-sync`. During a save of several lists, `.inventory-pending`
  is a folder with a separate journal for each list.

Move a configured file with a reserved name outside the folder or rename it to `stock.json`.
Move it out of `inventories/.archive/` even in a subfolder or via a symlink.
Update `[inventory].path` and run `cvebeacon --config CONFIG inventory validate`.
Continue only with a valid inventory. Archived clients stay out of live inventory.
Delete an archive manually only if the client no longer needs restoring.

## Watch schema 7 to 8

Back up Watch and stop writers before the first write. It upgrades 7 → 8 → 9 → 10
in one transaction, preserving records, events, deliveries, cursors and reports.
Allow space for tables, indexes and the SQLite journal. Read-only views neither migrate nor lock writers.
For a synthetic benchmark run `python tools/cve_migration_benchmark.py --rows 430000`.

Schema 8 adds empty provider, origin, source check, scoped EUVD and initial evaluation tables
and sparse search storage. It leaves NVD and EUVD rows, extra columns and the old status constraint
in place. No historical copy, parse, description index or `watch_cve` rebuild is needed for this step.
See [Watch storage](WATCH.md#storage-model) for search and provenance.
Malformed historical records fail on read with the CVE ID. Restore a good backup or run
`cvebeacon watch refresh CVE-2026-12345`. Failed lookups retain earlier evidence.
Adding [CVE List](WATCH.md#cve-list-and-the-explorer) to an existing installation starts its own baseline.

### Pre-release schema 8 and older provenance

Without the sparse-storage marker, recovery parses provider copies, restores NVD fields,
removes duplicate NVD copies and rebuilds new-provider search. Allow extra time and journal space.
Invalid JSON rolls back recovery and names the CVE. Repair that copy or restore before retrying.
Old schema 1 EUVD/EPSS columns lack provenance. The legacy NVD/base label cannot prove origin.
Sync or refresh for attribution. Missing scores or descriptions cannot establish it.

### Optional Teams bot channel (schema 8 to 9)

Check pre-release `teams_bot` settings before upgrading. Replace custom HTTPS `service_url`
and conversation URLs outside the approved Microsoft origin and port or remove the channel.
Approved regional paths need not start with `/teams/`. Existing Teams Workflow webhooks still work.
The optional [Teams bot](TEAMS.md) requires Azure registration and app installation.
Migration checks actual tables and columns even with a pre-existing version marker.
It adds conversation references, frozen batches and recipient results without changing provider storage.
Upgrading creates no schedules and sends no notifications.

### Watch schema 9 to 10

Allow space for CVSS and exploitation indexes. Stored CVE List payloads supply CISA Vulnrichment SSVC.
`none` is available for display and filters. Recovered `poc` and `active` enter initial evaluation.
Existing matches absorb the baseline without an `exploitation_active` event. New matches use the
initial digest even for `old_cves = "alert"`. `"ignore"` records matches silently.
Live changes follow normal rules. Scalar CVSS matching and rule identity stay intact.
[Qualified scores](WATCH.md#rules) and [version 2 webhook fields](WATCH.md#webhook-document) are available.

## Supported updater installations

Apply requires native Linux systemd, administrator-owned code, separate service-owned
data and a running loopback dashboard. Signed binary wheels cover CPython 3.11–3.14
on manylinux x86_64 and aarch64. Unsupported interpreters, musl or missing binaries
can fail offline installation and trigger rollback. Other deployments are check-only.
See [deployment](DEPLOY.md) and [packaging](PACKAGING.md).

### Space needed for a native update

The **installed** updater runs the checks. From 0.5.0 it checks before download and
after verification, before the journal or service stops. Recovery skips both checks.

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

## Remove an old version

On Linux, open **Updates → Installed versions** or run the current program
as the service account. Listing needs no administrator policy or network access.

```console
cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml update versions
```

The list shows the update date in UTC (folder date if unavailable) and estimated
disk use in bytes. Shared storage and open files can change how much space
you get back. **Previous** comes from the successful update to **Current**.
If that record is absent, the updater protects the next lower installed
version. If a version was installed twice, its latest update counts.
Unreadable history blocks removal.
The counts under **Current status** describe the last update.

Updates never remove old versions automatically. Removal cannot be undone.
With updates enabled and the request
service installed, an account administrator can choose **Review removal**
for one **Older** version. Check the folder and size before confirming.
Point your own cron entries, services and scripts to `/opt/cvebeacon/current` first.
Those that name the removed folder stop working, and CVEBeacon does not look for them.
`schedule install` writes the version folder into cron. Run it again after an update.
The service checks the installation again under the update lock. An older
service refuses the request. Check **Updates** and the service log for the result.

Installations from earlier updaters can qualify. The version folder must
contain only a real `.venv` directory with a matching CVEBeacon package.
The updater removes links inside it without following them. It keeps adopted
environments, mounted folders, special files, hard links and folders with
unsafe ownership or permissions. If the folder changes after review, review
it again. Wait for any pending request or [recovery](#transaction-and-rollback)
to finish.

Removal leaves regular backups, client data and update snapshots alone.
A snapshot contains data, not the program. Before a [manual return](#return-to-the-previous-release),
reinstall the matching verified release if you removed it.

If removal stops, the original version is intact or its folder has moved
under `releases/.removing-VERSION`. Wait for the service to stop. Have an
administrator inspect that private folder and the log. It may be incomplete.
Never start it or move it back. Further removals wait for administrator review.

## Adopt an existing single-venv install

Start with a **fresh administrator-owned** `/opt/cvebeacon/.venv` from [verified wheels](#verify-the-release).
Never run a privileged command from service-writable code. Changing ownership cannot establish trust.
After possible compromise replace code and environment, including `.pth` files and signer pin,
using an independently authenticated key. No editable installs. Keep runtime config directly
in `/var/lib/cvebeacon` and all Core state there or below it. Trust only authorized writers.

Remove managed cron before enabling systemd timers. The updater refuses service-account
managed cron and cannot manage external schedules. Stop external writers.
Use the service's **primary** group. Apply these modes **only to the fresh code tree**
before adoption. Never apply them recursively to an existing prefix with snapshots.

```console
sudo chown -hR root:cvebeacon /opt/cvebeacon
sudo find -P /opt/cvebeacon -type d -exec chmod 0750 {} +
sudo find -P /opt/cvebeacon -type f ! -perm /111 -exec chmod 0640 {} +
sudo find -P /opt/cvebeacon -type f -perm /111 -exec chmod 0750 {} +
sudo install -d -m 0755 /etc/cvebeacon
sudo install -o root -g root -m 0600 deploy/systemd/update-policy.example /etc/cvebeacon/update.toml
```

Use service-owned `0600` config or root and primary group `0640`. An unrelated root-only
`0600` environment file can stay in data. Discovery skips it. Before adoption or stopping units,
the updater checks code, config, package access, temporary writes in data and lock directories,
and config and run locks as the service UID and primary GID without supplementary groups.

Review [policy and key](#enable-checking-and-applying) and enable the policy first.
Run `sudo /opt/cvebeacon/.venv/bin/cvebeacon update adopt`. Expect JSON with `result`
`adopted` and the installed `version`. To confirm without repeating adoption, check
`sudo cat /opt/cvebeacon/update-result.json` and `sudo /opt/cvebeacon/current/.venv/bin/cvebeacon --help`.

Adoption syncs the code, links `releases/VERSION/.venv` to the original, atomically creates
`current` and tests its launcher. Keep the original for script paths and rollback.
Generated `releases`, version and `transactions` directories are root-owned `0755` regardless of umask.
New real environments use root and umask `022` (normally `0755` directories and executables,
`0644` other files). The outer `0750` still restricts access. Service checks require read
and traversal without writes, including during archival. Root-owned `backups` uses `0711`
for traversal-only access. Each service-owned snapshot uses `0700`.

Use the reference units in `deploy/systemd/`. Adoption does not migrate, stop monitoring,
install units or enable jobs. Copy reviewed units to `/etc/systemd/system`, run
`sudo systemctl daemon-reload`, enable the dashboard at boot and restart it once.
Use `/opt/cvebeacon/current/.venv/bin/cvebeacon` and `run --if-due` for monitoring.
Keep `ExecStartPre=... update guard` and `StartLimitIntervalSec=0` in every writer unit,
including Automation and ingest, so recovery can restart after boot refusals.
The dashboard uses `--role serve`. Manual Core writes also check the journal.
Enable the monitoring timer only when wanted.

### Enable dashboard control for an existing timer

Use the loaded executable and config. Two drop-ins keep the base units intact.

```console
sudo /opt/cvebeacon/current/.venv/bin/cvebeacon \
  --config /var/lib/cvebeacon/cvebeacon.toml schedule timer-control enable
sudo /opt/cvebeacon/current/.venv/bin/cvebeacon schedule timer-control status
```

Without updater policy add `--data-dir /var/lib/cvebeacon` after `enable`, naming the
state database's direct parent. Otherwise policy supplies data and account.
The switch checks the loaded command and config as the service account.
Supported [daily times and midnight-based hour steps](SCHEDULING.md#systemd-timer-schedule-control)
survive. Other calendars start at `07:00` and `19:00`. Every 15 minutes a check reads
private `schedule.json`. As root, `schedule timer-control disable` restores base units.
Services using `--if-due` still honor saved times and pauses.

## Enable checking and applying

Keep `/etc/cvebeacon/update.toml`, ancestors, code and signer override root-owned
without group or other writes. Pin the [release key](#release-signing-key) via packaged
`release-allowed-signers` or a policy `signers` file with this entry pattern.

```text
cvebeacon-release namespaces="cvebeacon-release" ssh-ed25519 PUBLIC_KEY
```

Set `enabled = true` in the policy. List every timer and service in `units` including
`dashboard_unit`, whose `ExecStart` must use `current`. The dashboard name may vary.
Runtime config may remain service-owned for editing. It cannot choose privileged paths,
commands, units or keys. Match it to policy, which controls repository and pre-releases.
Checks default off. To opt in, use these runtime settings.

```toml
[update]
enabled = true
repository = "NovaSecOps/CVEBeacon"
daily = false
allow_prereleases = false
```

With runtime checks enabled, `cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml update check` makes one bounded anonymous
GitHub HTTPS request for up to **10** recent releases. It sends no token, inventory, config,
user, host or paths. Use `update apply --version VERSION` for a permitted target outside the list.
Drafts, unsigned releases and unapproved pre-releases are refused.
Schedule `update check --daily` as the service user only if wanted. It needs both switches
and skips network access within 24 hours of the last successful check. Neither action runs on a default schedule.

**Updates** requires `view`. Only administrators can check or request. Notes display as escaped text
without HTML comments. A running path unit can act immediately. Only after
stopping jobs and verifying the backup, choose **Request update**, review the version, then **Confirm update request**.
This saves and audits the request. **Update request for VERSION is waiting** lasts until pickup.
An existing pending request can be replaced after its version is installed.
Review again if the session or version changes.

Install the one-shot service and enable `cvebeacon-update.path` only when ready.
The dashboard never installs code. The privileged service claims requests by unique rename,
ignores identity and time, rechecks the release and verifies fresh downloads.
It consumes invalid files, quarantines malformed directories and leaves replacements intact.
A request during manual apply can return `busy`. Check the result before resubmitting.
Refusals exit cleanly and the path is checked again. The reference service limits starts
to three per 60 seconds if the watcher cannot stop. Install the revised unit and reload systemd.

### When an update is refused

Check **Updates** and the updater log before retrying. An unconfirmed request may already
be in progress. Free disk space or quota first. Keep the journal and snapshot.

| Reason | Check |
| --- | --- |
| `space-low` | Free space on the named volume. Required MiB round up, free MiB down. Shared totals name the largest contributor. |
| `space-unknown` | Check mounts, sizes and service access. |
| `update-busy`, `config-busy`, `run-busy` | Wait for the updater, editor or writer respectively. Check the result or Operations. |
| `release-exists` | Recover first. Inspect the release directory. Remove only confirmed failed staging. |
| `preflight-crontab-unreadable`, `preflight-managed-crontab` | Check service crontab access or remove managed cron. |
| `preflight-unfinished-client-archive` | Finish deletion or restore with `cvebeacon inventory restore-client ARCHIVE`. |
| `preflight-invalid-client-archive` | Have an administrator inspect client folders and archives. |
| `preflight-doctor`, `preflight-failed` | Run the installed `cvebeacon doctor` or check storage access before shutdown. |
| `check-network`, `check-failed` | Check release service connectivity or response. |
| `verify-signature`, `verify-artifact` | Stop. Check the signer or artifact download, checksum and metadata. |
| `quiesce-failed`, `lock-failed`, `freeze-failed` | Check timers and active jobs, locks or dashboard shutdown respectively. |
| `backup-failed`, `backup-database-busy` | Check snapshot storage or persistent database contention. |
| `install-failed`, `migrate-failed`, `switch-failed` | Check installation, migration or release selection. |
| `start-failed`, `doctor-failed`, `probe-unhealthy` | Check dashboard startup, local health or listener. |
| `recovery-incomplete`, `adopt-failed` | Recovery or adoption did not finish. |
| `request-invalid`, `request-claim-failed` | Malformed request or failed claim. |
| `policy-invalid`, `version-invalid` | Check administrator policy or canonical target version. |
| `finalize-timers-failed`, `finalize-archive-failed` | Committed. Recover to restart timers or archive. |
| `finalize-cleanup-failed` | Administrator must review temporary files after commit. |
| `update-failed` | Check logs for an unclassified error. |

For a waiting request check `systemctl status cvebeacon-update.path` and the
`cvebeacon-update.service` log. Leave damaged `update-request.json` beside the config.
**Starting either unit can install a valid pending request.** Only with no updater running
and when ready, use `sudo systemctl start cvebeacon-update.service` to process it.
For “waiting for administrator”, the watcher stops on policy or claim failure.
Fix policy or request location. Match the path unit and service's absolute `--config`
to policy data and config. Rearm only when ready.

```sh
sudo systemctl reset-failed cvebeacon-update.service cvebeacon-update.path
sudo systemctl start cvebeacon-update.path
```

## Transaction and rollback

**Only after the updater stops with an unfinished transaction**, run
`sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update recover`. A later apply also
recovers first without checking another release. Never delete an active journal.
For an unrecognized legacy journal, verify code, state and snapshots before archiving it.
Recovery can be repeated. A completed transaction only needs finalization.
For a deliberate downgrade use [return](#return-to-the-previous-release).

| Phase | What to expect |
| --- | --- |
| Preflight | One updater holds the lock. It checks config and run locks before download and again before shutdown. From 0.5.0 it checks installed health first. Unreadable folders, missing or invalid configured inventory and duplicate asset IDs can block installation. |
| Shutdown | The updater syncs `/opt/cvebeacon/update-journal.json` (versions, snapshot, units, phase) before each change. It stops timers, waits for oneshot jobs and holds the config lock while locating and waiting for run locks. Dashboard jobs finish before shutdown releases SQLite locks. |
| Snapshot | The old helper runs as the service account. It saves databases with WAL, config and recognized inventories, profiles, history and Web sync. Older snapshots may lack managed files. Linked or non-regular data files fail. SQLite retries contention for 30 seconds per operation, restarting on progress. |
| Installation | The verified interpreter creates `releases/VERSION/.venv` offline with existing companions. Code, directories, snapshot and manifest sync before service-account migration. The updater switches `current` atomically and restarts the dashboard. |
| Health | Units load their notification environment. Local `doctor` gets none and sends nothing. Individual unreadable client lists and detections warn during update or rollback to 0.5.0 or later. Scans stay incomplete until repaired. Standalone `doctor` exits `2`. |
| Probe | Within 120 seconds the active unit's MainPID must own the listener (exact address or same-family wildcard) and match `/healthz` PID and startup version. Start time and listener are rechecked. |

Install, migration or health failure triggers rollback. Recovery verifies hashes including
temporary config before replacement, restores service-owned `0600` config, removes new databases
and checks SQLite integrity and contents, managed files, release link, old doctor and dashboard.
Backup, verification, migration and restore have no overall timeout.
A busy writer can leave the dashboard running with writes blocked. Failed recovery stops
any dashboard it restarted while holding locks. Storage errors still allow a restore attempt
from the last durable record.

Only designated migration and health commands may start until `complete`.
A writer must match the selected release and sync the journal directory before writing,
even if it completes that sync first. Recovery preserves those writes.
After lock release and timer restart the updater syncs a copy in `/opt/cvebeacon/transactions/`,
removes the active record and syncs its parent. Finalization failure preserves the completed
record and warns. Retention and status errors cannot reverse the outcome.

`update-audit.jsonl` records events. Root-only `update-result.json` mirrors completion.
Keep application paths outside service-owned `update-status/` (`0750`) under policy data.
Older status files remain readable. With read-only config, service checks can cache beside
Watch. Root checks print results without caching. Private snapshots contain password hashes.
Policy `retention` defaults to seven. Pending snapshots are protected. Program folders remain until you
[request removal](#remove-an-old-version).

**Disposable checks.** With binary dependencies run
`.venv/bin/python tools/updater_smoke.py --wheelhouse /path/to/wheelhouse`.
Three local builds, a temporary key and loopback releases test adoption, interrupted migration,
blocked writers, recovery and health rollback. Only the root path check is relaxed. No units run.
For permissions add Core 0.1.0 and 0.1.1 wheels before running
`sudo .venv/bin/python tools/updater_permissions_smoke.py --wheelhouse /path/to/wheelhouse`.
It checks umasks `077` and `027`, modes, adoption retry, read-only execution, completion checks,
backup traversal, cleared groups and inaccessible data or config without creating users or touching schedules.
