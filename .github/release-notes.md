# CVEBeacon {{VERSION}}

Released {{DATE}}.

## What's new in 0.5.0

### See how each client is doing

- **Client progress.** Compare two successful scans for one client or all clients. See which advisories are new, still found, no longer found or could not be compared, and how many are on the CISA or EU list of exploited flaws. Look back 7, 30 or 90 days, choose a date or print the last calendar month. A finished month keeps the same two scans. Only assets with a client are included.
- **Complete scans can have gaps.** Previously, even one empty search could make a scan count as failed. Now a scan can succeed when the whole inventory was read and every required source answered. Check how many assets have no conclusive result. If a required source fails, Clients and Client progress keep the last successful scan. Home and Findings can show partial results.
- **Clearer counts.** Home and Findings separate what the latest scan confirmed from older and incomplete results. Open a finding count to see the entries behind it.

### Work through findings

- **Dismiss findings.** Dismiss an eligible finding with a reason, an explanation and an end date. You can reopen it earlier. A scan can also reopen it, for example when it finds a higher CVSS score, a new KEV listing or a different version. Alerts, totals, reports and exports still include dismissed findings.
- **Fewer false "changed" alerts.** When a source is down, known scores and CISA or EU listings are kept, so the outage itself no longer looks like a change. A confirmed new listing or a higher score can still send an alert.
- **Manual query.** Check any product, package, PURL or CPE, with or without a version, also without an inventory file.
- **One unreadable stored finding no longer stops a scan.** The scan warns instead, and reports incomplete coverage when it matters for the result.

### Inventories, clients and web assets

- **Restore removed clients in the dashboard,** under **Clients > Removed clients**. Using the name of a removed client again now asks first.
- **Easier imports.** An import can take the client from the file and asks before it saves rows under a new name. Saving the same preview twice cannot add it twice.
- **Auto keeps your edits.** Auto now changes only web inventory rows that it added itself or that you handed over to it. This removes the limit described for 0.4.0.
- **Web products without a version** can be added when a site hides it. Their matches need review.
- **Unreadable web detections are no longer left out silently.** With `web_snapshots` on, a saved detection that cannot be read makes the scan incomplete, so its assets cannot look removed.

### Updates

- **Updates** shows when the updater has not picked up a request, why an update was refused and what to do next.
- **Safer updates from 0.5.0 on.** The updater checks free space and runs the installed version’s health check before it stops the dashboard.
- **`cvebeacon doctor`** now stops when Extensions or Automation do not fit the installed Core version.

## Before you upgrade from 0.4.0

1. **Stop scheduled jobs and standalone detectors.** Wait for active jobs to finish. Check [free disk space](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#space-needed-for-a-native-update) yourself. The installed 0.4.0 updater skips that check.
2. **Check the installation.** As the service account, run `cvebeacon --config CONFIG doctor --local-state --allow-watch-only` where `CONFIG` is your configuration file. Back up before repairs. Fix problems and repeat until it exits `0` without inventory warnings. If the update fails, 0.4.0 can only be started again when this check passes.
3. **Back up the working installation.** Follow the [upgrade guide](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-04x-to-050). Keep the verified backup with managed data, configuration, `*.web-sync` files, schedules and external inputs together outside the data directory. Repeat after any repair.
4. **Update all installed packages together.** Extensions and Automation require core `>=0.5.0,<0.6`. The native updater does this for you. After a manual upgrade, run `python -m pip check` and `cvebeacon --config CONFIG doctor` before restarting jobs.

After the upgrade:

- **Run an inventory scan** before you dismiss findings. **Client progress** needs two successful scans. For a first monthly report, get one successful scan now and another near the end of this month (UTC), then choose **Last month** next month.
- **Permissions.** Only administrators can dismiss findings at first. Grant **View** and **Dismiss findings** to other roles that need them.
- **Exit codes stay the same.** A scan with coverage warnings can succeed and still return code `4`. Check **Latest attempt** on Home.
- **Numbers can change.** Home counts a finding only when its asset has the same client, site, product and version in the latest scan. Client progress counts each advisory once per client, dismissed ones included.
- **Auto.** Existing web rows start under manual control. Hand them over under **Web assets > Changes**.
- **Scheduled `web-detect`** for the name of a removed client stops with exit code 1 until you restore the client or run it once with `--reuse-archive ARCHIVE`.
- **Dismissals end** when you restore a backup or the client they belong to.

**Going back to 0.4.0** needs the copies from before the upgrade. Dismissals are lost, and alerts sent since those copies were made may be sent again. Follow the [upgrade guide](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-04x-to-050).

## Artifacts

| File | Contents |
| --- | --- |
| `cvebeacon-{{VERSION}}-py3-none-any.whl` | Core Python wheel |
| `cvebeacon_extensions-{{VERSION}}-py3-none-any.whl` | Optional extensions wheel |
| `cvebeacon_automation-{{VERSION}}-py3-none-any.whl` | Optional automation wheel |
| `cvebeacon-{{VERSION}}.tar.gz` | Core source distribution |
| `cvebeacon-windows-x64.zip` | Windows x86-64 one-folder bundle, one-file executable, `LICENSE` and `NOTICE` |
| Runtime wheelhouse (`*.whl`) | Additional binary dependency wheels for CPython 3.11–3.14 on Linux x86-64 and aarch64 |
| `SHA256SUMS` | SHA-256 checksums for the Python distributions, runtime wheels and Windows bundle |
| `SHA256SUMS.sig` | SSH signature over `SHA256SUMS` |

The core, extensions and automation wheels and the source distribution require
Python 3.11 or newer. The runtime wheelhouse covers CPython 3.11–3.14 on Linux
x86-64 and aarch64. Install the extensions and automation wheels only if you use
those features (or already have them installed). Extract the Windows archive
and run `cvebeacon.exe --help` before replacing an existing installation.
GitHub also attaches the source archives for the tag.

## Release signing key

The release signing key is an ED25519 key with fingerprint
`SHA256:Pe4UwQlazZWtwypCbAKnaoewMnTalXe1n+LceV/xdbE`. For manual verification,
`SIGNERS_FILE` must be the same trusted allowed-signers file selected by the
updater's `Policy.signers`: the packaged file by default, or the administrator's
root-owned override when one is configured. Check its fingerprint against the
published fingerprint above before verifying the release. Set `SIGNERS_FILE`
in your shell to that file's path. A checksum file without its SSH signature is
insufficient.

For a first install or recovery without a trusted installed signer file, obtain
the allowed-signers entry from the repository on GitHub at this release's tag,
independently of the release download. Check its fingerprint against the
published fingerprint above, then use it as `SIGNERS_FILE`. Do not use a signer
file from an unverified release archive.

Verify the signature and checksums from the directory that contains the
downloaded files:

```console
ssh-keygen -Y verify -f "$SIGNERS_FILE" \
  -I cvebeacon-release -n cvebeacon-release \
  -s SHA256SUMS.sig < SHA256SUMS
sha256sum --check SHA256SUMS
```

## Container image

When published, the core image is available from GHCR:

```console
docker pull ghcr.io/novasecops/cvebeacon:{{VERSION}}
```

The image supports `linux/amd64` and `linux/arm64` and runs without root
privileges. Use an external scheduler. The manifest digest is `{{IMAGE_DIGEST}}`.

The `latest` tag follows the highest stable version tag present in the
registry. Publishing runs are serialized across release tags, so an older or
repeated release does not move it backward. Pre-releases publish only their
version tag. The version tag above is immutable; publish a new patch version
instead of replacing it.

## Upgrade notes

- **Upgrading from 0.4.x to 0.5.0.** Follow the
  [0.5.0 upgrade guide](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-04x-to-050)
  and [backup guide](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md),
  and keep a verified backup copy outside the data directory.

- **Upgrading from 0.3.x to 0.4.0.** Follow the
  [0.4.0 upgrade guide](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-03x-to-040)
  and [backup guide](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md),
  and keep a verified backup copy outside the data directory.

- **Upgrading from 0.2.x to 0.3.0.** Follow the
  [0.3.0 upgrade guide](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-02x-to-030)
  and [backup guide](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md),
  and keep a verified backup copy outside the data directory.

- **Upgrading from 0.2.0.** Start the upgrade as an administrator with
  `sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply`. Replace
  `/opt/cvebeacon` with your installation prefix if needed. In 0.2.0, the
  dashboard request cannot read the service account's crontab inside the update
  service. Dashboard-triggered upgrades work from 0.2.1 onward.

- **Installs made from source before `0.1.0`.** Installs made before the first
  published release (`0.1.0`) carry only the fail-closed placeholder signing pin, so
  the updater cannot authenticate an update. Upgrade each such installation
  manually once as described in
  [upgrading](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md);
  after that, the updater verifies and installs later releases normally.
- Stop running scans and back up the SQLite state before upgrading.
- Roll back with the matching release and database backup, not an in-place
  database downgrade.
- Read the [container guide](https://github.com/novasecops/cvebeacon/blob/main/docs/CONTAINERS.md)
  and [user guide](https://github.com/novasecops/cvebeacon/blob/main/docs/USER_GUIDE.md)
  for configuration changes.
