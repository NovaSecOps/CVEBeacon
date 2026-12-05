# CVEBeacon {{VERSION}}

Released {{DATE}}.

## What's new in 0.3.0

- **Inventory first; a client is optional.** Add an inventory without creating a client. Assets without a client are shown as **No client** on Assets, CVE and Findings pages, in alerts and in reports (the XLSX findings sheet has a Client column), and can be filtered. The Home checklist step is now **Add inventory**.
- **Web assets section.** Separate **Overview**, **Sites**, **Detection**, **Products**, **Changes** and **Report** pages. Products can be added and scanned without a version.
- **Optional sources.** VulnCheck KEV (needs your API token; off until one is set) and Shodan CVEDB (keyless; sends only CPE names and CVE IDs; off by default).
- **Findings page redesign.**
- **Configuration editor.** Structured controls instead of raw text for watch catalogs, inventory columns and rule score providers; configuration presets; validation errors link to the setting they concern.
- **Home.** Five key numbers (affected findings, needs review, assets with unknown coverage, alerts waiting or uncertain, latest scan), an **Affected findings by severity** chart and a **Coverage warnings by week** chart. When data cannot be read, Home says **Could not check** instead of showing 0.
- **Reliability.** A password-check outage is reported as an outage, not as a wrong password.
- **Version pairing.** Extensions and Automation now require core `>=0.3.0,<0.4`. Update all installed packages together, as the updater does.

No database migration. Configuration files stay valid, with two exceptions: a configured `[inventory].path` that names a reserved file directly inside the managed `inventories` folder, and any of the optional `[sources]` keys `vulncheck_enabled`, `vulncheck_api_key_env`, `vulncheck_api_key_file` and `shodan_cvedb_enabled` that a 0.2.9 file already contains with an invalid value; correct or remove them before upgrading (see the upgrade guide). A backup holds the databases and the configuration file; copy the inventory, Web assets, `web-fingerprints/` and any Web allowlist CA bundle stored outside those folders as listed in the backup guide, and keep a verified backup copy outside the data directory. Extensions and Automation require core `>=0.3.0,<0.4`, and Automation also requires the matching Extensions package; update all installed packages together. See the [0.3.0 upgrade guide](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-02x-to-030) and [backup guide](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md).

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
