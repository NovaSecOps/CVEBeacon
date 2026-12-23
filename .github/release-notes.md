# CVEBeacon {{VERSION}}

Released {{DATE}}.

## What's new in 0.4.0

### Daily work

- **Home, Findings and Alerts.** Home starts with the last successful scan and what needs attention. A zero that the last scan could not confirm says "Not known". Findings shows totals for all pages of the current filters. Alerts shows the delivery status and the highest known CVSS score.
- **One summary per product without a version.** Such a product can match hundreds of CVEs, and each one used to send its own alert. When the missing version is the only reason for review, each product and client now gets one summary with the number of possible and known exploited CVEs. Confirmed findings come first, one line each. This applies to email, Teams and all Automation channels. When many alerts are waiting, Automation can send more than one summary for the same product, each with only part of the count.
- **Large findings no longer block alerts.** In 0.3.0, a finding for a product with hundreds of affected versions, such as a router or processor family, could stop every later alert on the Automation channels. After the upgrade, Automation continues with the waiting alerts.
- **Separated advisories no longer stop scans.** In 0.3.0, two linked package advisories that a source later separated could stop this and every later scan for all assets. Scans now finish and keep the known findings, also on an installation where this already happened.
- **Links and filters.** Linked counts on Home and Clients open the entries they count. Alerts can be filtered by exact client, delivery state and channel. Current findings follow an asset when it moves to another client.
- **Unknown is not "No".** When an exploitation catalog has not been checked, CVE pages and written statements say "Unknown".
- **Client pages.** Findings and dates come first, inventory tasks after them. The upload preview says how many rows a replacement would add, change and remove.
- **Settings.** Settings are grouped by topic and work without JavaScript.
- **Phones.** Findings and alert tables stack into labeled rows on narrow screens.

### Clients, backups and restore

- **Backups include client data.** New backups also hold managed inventories, Web assets data and archived clients, so they are larger and more sensitive. Use `backup create --no-managed` or the checkbox on the Backups page to leave them out.
- **Safer restore.** Restore shows what it will replace, makes a safety backup first and keeps the previous client data folders. An interrupted restore blocks changes until it is finished or undone.
- **Client deletion.** Deleting a client moves its managed inventory files into a private archive. An administrator can list archives with `cvebeacon inventory archives` and bring a client back with `cvebeacon inventory restore-client ARCHIVE`.

### Web assets

- **Opening a page never changes inventory.** This covers the Web assets pages, the Technology report and its exports. Automatic changes apply after a detection or during a background check while the dashboard runs.
- **Automatic removal.** Only complete site results from detections run through CVEBeacon count as misses. Automatic removals wait for a complete run.
- **Known limit: edited rows in Auto mode.** As in 0.3.0, Auto can replace or remove a web inventory row that somebody edited by hand. Use Review mode for those clients.
- **Technology report.** Counts belong to the client, site, product and version in the inventory. A product without a result in the latest scan says "Awaiting scan". Known findings still count when a scan is incomplete. The printable report shows one card per technology.
- **Optional host exposure.** Shodan InternetDB lookups are off by default. They need `sources.shodan_internetdb_enabled` and an acknowledgement per client. Only public IP addresses resolved locally from that client's allowlist are sent to `internetdb.shodan.io`. Host names, client names and inventory are not. Results are informational and never create findings or alerts.

### Speed with large inventories

- With 100,000 assets and findings, the first Home load took about 3 seconds instead of 20.
- With 100,000 findings, saving a scan took about 40% less time. An Excel report took about a third of the time and a fifth of the memory. STIX export took about 30% less time.
- Processing 200,000 NVD records takes about 30% less time on the first load and about half as long when every record changes.

These are measurements with synthetic data.

### Smaller changes

- `cvebeacon --version` shows the installed version.
- Inventory column headings that look like credentials or private links are hidden in Settings.
- Marking a CVE as reported to all clients and requesting an update both ask for confirmation.
- Pasted inventory rows can be edited again after an error, and forms keep what you entered.
- Reviews of configuration changes show unusual line separators.
- Known exploited counts on Home skip findings without a CVE number.

## Before you upgrade from 0.3.x

1. **Back up and copy the data folders.** A 0.3.x backup does not include managed inventories or Web assets data. The [0.4.0 upgrade guide](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-03x-to-040) lists what to copy.
2. **Check two settings.** An `[inventory].path` inside `inventories/.archive/` must move out, and `sources.shodan_internetdb_enabled` must be `true` or `false` if it is present.
3. **Update all installed packages together.** Extensions and Automation require core `>=0.4.0,<0.5`. Automation also requires Extensions `>=0.4.0,<0.5`. The native updater updates the installed packages together.

After the upgrade:

- **Run one new detection per client** that uses automatic inventory changes. Results saved by 0.3.x are shown but not applied.
- **Scan alerts** can arrive in up to five messages per run on each built-in scan channel. If more alerts are waiting, the fifth message gives only a number for the ones it does not list. **History** has all of them.
- **Client archives.** Accounts with `view` and `manage_inventory` can now archive clients.

The state and watch databases need no migration. **Going back to 0.3.0** by hand has extra steps. Version 0.3.0 cannot read the new Web sync files (`*.web-sync`) or backups that include client data, and it can delete those backups as expired. Follow the [upgrade guide](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-03x-to-040). The native updater attempts to restore the previous release and data after a failed update. Starting a backup restore resets consent for host exposure lookups. A user with `view` and `manage_web_assets` can enable them again per client. See the [backup guide](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md).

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
