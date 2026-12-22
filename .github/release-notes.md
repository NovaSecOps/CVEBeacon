# CVEBeacon {{VERSION}}

Released {{DATE}}.

## What's new in 0.4.0

### Daily work

- **Home, Findings and Alerts.** Home starts with the last successful scan and what needs attention. A count that cannot be confirmed says "Not known" instead of zero. Findings shows totals for every page of the current filters. Alerts shows whether each alert was sent and the highest CVSS score.
- **One line per product without a version.** Such a product can match hundreds of CVEs, and each one used to send its own alert. Now each product and client gets one summary with the number of possible and known exploited CVEs. Confirmed findings keep their own alerts and are sent first. This applies to email, Teams and all Automation channels.
- **Large findings no longer block alerts.** In 0.3.0, a finding for a product with hundreds of affected versions, such as a router or processor family, could stop every later alert on the Automation channels. After the upgrade, those waiting alerts are sent.
- **Counts open what they count.** A number on Home, Clients or Alerts opens a list with the same entries. New filters cover the exact client, the delivery state and the channel. A finding follows its asset when the asset moves to another client.
- **Unknown is not "No".** When an exploitation list has not been checked, Home, CVE pages and written statements say "Unknown".
- **Client pages.** Findings and dates come first, inventory tasks after them. The upload preview says how many rows a replacement would add, change and remove.
- **Settings.** Settings are grouped by topic and work without JavaScript.
- **Phones.** Long tables stack into labelled rows instead of scrolling sideways.

### Clients, backups and restore

- **Backups include client data.** New backups also hold managed inventories, Web assets data and archived clients, so they are larger and more sensitive. Use `backup create --no-managed` or the checkbox on the Backups page to leave them out.
- **Safer restore.** Restore shows what it will replace, saves a safety backup first and keeps the old folders. If it is interrupted, everything else waits until it is finished or undone.
- **Deleting a client keeps its files.** They move to a private archive. An administrator can list archives with `cvebeacon inventory archives` and bring a client back with `cvebeacon inventory restore-client ARCHIVE`.

### Web assets

- **Looking never changes anything.** Opening or exporting Web assets pages and the Technology report never changes inventory. Automatic changes apply when a detection finishes or while the dashboard is running.
- **Careful automatic removal.** Only complete detections started through CVEBeacon count toward automatic removal. A standalone detector run does not.
- **Honest technology report.** Counts belong to the exact product and version in the inventory. A product that has not been scanned yet says "Awaiting scan". The printed report is readable on A4.
- **Optional host exposure.** Shodan InternetDB lookups are off by default. They need `sources.shodan_internetdb_enabled` and an acknowledgement per client. Only public IP addresses resolved locally from that client's allowlist are sent to `internetdb.shodan.io`. Host names, client names and inventory are not. Results are informational and never create findings or alerts.

### Speed with large inventories

- With 100,000 assets, Home loads in about 3 seconds instead of 20.
- With 100,000 findings, saving a scan takes about 40% less time and an Excel report about a third of the time and a fifth of the memory. STIX export is about 30% faster.
- Processing 200,000 CVEs takes about 30% less time on the first load and about half when every record changed.

These are measurements on one machine with synthetic data.

### Smaller changes

- `cvebeacon --version` shows the installed version.
- Inventory column headings that look like credentials or private links are hidden in Settings.
- Marking a CVE as reported to all clients and requesting an update both ask for confirmation.
- Pasted inventory rows can be edited again after an error, and forms keep what you entered.
- Reviews of configuration changes show unusual line separators, so a changed line cannot be hidden.
- Known exploited counts on Home skip findings without a CVE number.

## Before you upgrade from 0.3.x

1. **Back up and copy the data folders.** A 0.3.x backup does not include managed inventories or Web assets data. The [0.4.0 upgrade guide](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-03x-to-040) lists what to copy.
2. **Check two settings.** An `[inventory].path` inside `inventories/.archive/` must move out, and `sources.shodan_internetdb_enabled` must be `true` or `false` if it is present.
3. **Update all installed packages together.** Extensions and Automation require core `>=0.4.0,<0.5`. The updater does this for you.

After the upgrade:

- **Run one new detection per client** that uses automatic inventory changes. Results saved by 0.3.x are shown but not applied.
- **Waiting alerts** can arrive in up to five messages per channel, because summaries are sent separately.
- **Inventory managers** can now archive clients. Check who has that role.

The state and watch databases need no migration. **Going back to 0.3.0** by hand has extra steps: 0.3.0 cannot read the Web sync files (`*.web-sync`) or new backups that include client data, and it can delete those backups as expired. Follow the [upgrade guide](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-03x-to-040). If an update fails, the updater goes back by itself. Restoring a backup turns host exposure lookups off until an administrator enables them again. See the [backup guide](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md).

## Artifacts

| File | Contents |
| --- | --- |
| `cvebeacon-{{VERSION}}-py3-none-any.whl` | Core Python wheel |
| `cvebeacon_extensions-{{VERSION}}-py3-none-any.whl` | Optional extensions wheel |
| `cvebeacon_automation-{{VERSION}}-py3-none-any.whl` | Optional automation wheel |
| `cvebeacon-{{VERSION}}.tar.gz` | Core source distribution |
| `cvebeacon-windows-x64.zip` | Windows x86-64 one-folder bundle, one-file executable, `LICENSE` and `NOTICE` |
| Runtime wheelhouse (`*.whl`) | Additional binary dependency wheels for CPython 3.11–3.14 on Linux x86-64 and aarch64 |
| `SHA256SUMS` | SHA-256 checksums for every other artifact |
| `SHA256SUMS.sig` | SSH signature over `SHA256SUMS` |

The core, extensions and automation wheels and the source distribution require
Python 3.11 or newer. The runtime wheelhouse covers CPython 3.11–3.14 on Linux
x86-64 and aarch64. Install the extensions and automation wheels only if you use
those features (or already have them installed). The Windows archive is built on
Windows Server 2025 for x86-64; extract it and run `cvebeacon.exe --help` before
replacing an existing installation.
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

Platforms are `linux/amd64` and `linux/arm64` (Raspberry Pi class boards). The
image runs as UID/GID 65532 with no shell and no scheduler. Manifest digest:
`{{IMAGE_DIGEST}}`.

The `latest` tag follows the highest stable version tag present in the
registry. Publishing runs are serialized across release tags, so an older or
repeated release does not move it backward. Pre-releases publish only their
version tag. The version tag above is immutable; publish a new patch version
instead of replacing it.

## Upgrade notes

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
