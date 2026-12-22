# CVEBeacon {{VERSION}}

Released {{DATE}}.

## What's new in 0.4.0

- **Deleting a client keeps its files.** Deleting a client moves its managed inventory files to a private archive under `inventories/.archive/`; Web assets data and scan history are kept. An administrator can list archives with `cvebeacon inventory archives` and restore one with `cvebeacon inventory restore-client ARCHIVE`; restore refuses to replace an existing file. See the [user guide](https://github.com/novasecops/cvebeacon/blob/main/docs/USER_GUIDE.md).
- **Optional host exposure per client.** Shodan InternetDB host exposure lookups are off by default. They need the operator switch `sources.shodan_internetdb_enabled` and a per-client acknowledgement on the **Host exposure** page. A lookup sends only the public IP addresses resolved locally from that client's attested web allowlist to `internetdb.shodan.io`; hostnames are resolved locally, and client names and inventory are never sent. Results are informational, unverified, and never create inventory rows, findings or alerts. See the [dashboard guide](https://github.com/novasecops/cvebeacon/blob/main/docs/DASHBOARD.md).
- **Read-only Web assets views and automatic changes.** Opening or exporting Web assets pages never changes inventory. Automatic inventory changes apply when a detection finishes or from a local check while the dashboard is running. Turning Auto off wins over earlier automatic retries and due removals; settings changes and turning Auto back on need a fresh detection.
- **Only CVEBeacon detections count for automatic removal.** Only complete detections started and finished through CVEBeacon count as misses toward automatic removal; a standalone detector run is shown for review but does not count as a miss.
- **Technology report views and exports are read-only.** Opening or exporting the Technology report never changes inventory or creates storage folders, and asks you to retry while an inventory change is pending.
- **Streaming XLSX reports.** XLSX reports now write worksheet rows with bounded buffers, keeping the same sheets, formats and column widths. In one test with a synthetic report of 100,000 findings, export time fell from about 370 s to about 108 s and peak memory from about 5.5 GiB to about 1.0 GiB. Times depend on the machine.
- **Credential-shaped inventory headings are hidden.** Inventory column headings that look like credentials or private links are hidden in Settings, previews and rollback previews. Untouched mappings are preserved.
- **Clearer settings reviews.** Reviews of configuration changes show unusual line separators, so a changed line cannot be hidden.
- **Home known-exploited counts.** Home known-exploited counts skip findings without a CVE number; those findings still count toward severity and review totals.
- **Core version command.** Show the installed Core version with `cvebeacon --version`.
- **Version pairing.** Extensions and Automation now require core `>=0.4.0,<0.5`, and Automation also requires the matching Extensions package. Update all installed packages together, as the updater does.

State and watch database schemas are unchanged from 0.3.0. Opening an existing account database (with `migrate`, `doctor`, an account command or the dashboard) creates the empty `cb_exposure_consent` table and keeps existing accounts, roles and audit records. Configuration files from 0.3.0 stay valid, except a configured `[inventory].path` that points inside `inventories/.archive/`, which must be moved out, and any non-boolean `sources.shodan_internetdb_enabled` value, which must be corrected or removed. Automatic inventory changes need one new detection per client after upgrading.

**Going back to 0.3.0.** If an update fails, the updater restores the previous version and its files by itself. To go back by hand, follow the rollback steps in the [0.4.0 upgrade guide](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-03x-to-040): 0.3.0 cannot read the Web sync files (`*.web-sync`) that 0.4.0 writes.

**Restoring a backup** turns off host exposure lookups for every client until an administrator enables them again. An unfinished client delete or restore blocks updates until it is finished with `cvebeacon inventory restore-client ARCHIVE`.

**Backups do not include everything.** A backup holds the databases and the configuration file. It does not include managed inventories, Web assets data or archived clients. Copy those separately as listed in the [backup guide](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md), and keep a verified backup copy outside the data directory. Host exposure results (`web-exposure/`) are not included either; they are optional to keep, as the guide explains.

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
