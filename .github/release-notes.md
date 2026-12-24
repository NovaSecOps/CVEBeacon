# CVEBeacon {{VERSION}}

Released {{DATE}}.

## What's new in 0.6.0

### Home and schedule

- **Home** shows the latest scan attempt, the last Watch sync and the latest unresolved alert failure on an enabled channel.
- On **Schedule**, choose **Pause** to keep your times and commands during maintenance. You can still scan by hand. Choose **Resume** when ready.
- If another run is in progress, the timer check (`run --if-due`) exits `0`. It tries again at the next check.

### Clients and monthly reports

- **Client progress** warns when the month is still open. For a finished month, download a client's Excel workbook with products and versions from the saved scans.
- **`client-reports`** puts one workbook per named client in a single ZIP. Keep the ZIP private and share only the intended workbook.
- On a client page, **Last successful scan** opens findings from that scan. **Include older findings** adds retained results.
- The technology report now counts **Detections**. One product on four sites counts as four detections.

### Looking up a CVE

- Enter a complete CVE ID in the header to open its Watch record. If Watch has no record, you can still see matching stored findings.
- **First stored in Watch** dates the Watch record. Check the scan date and follow **History** to see whether a scan found the CVE earlier.

### Everyday steps

- Start a scan from a client's inventory or after updating a version in **Web assets**. The scan checks all clients and links to that client's results.
- **Alerts** shows when a delivery last failed. Open **Recent deliveries** to check the channels involved.
- **Nothing changed** means saving settings left the file and its comments intact, without creating another backup.

### Speed

- In our test with 100,000 CVEs, searching for a word in every description took 0.21 seconds, down from 2.34 seconds.
- In our test with 100,000 findings, peak memory fell from 321 to 141 MiB for JSON and from 1,381 to 882 MiB for STIX.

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

- **Upgrading from 0.5.x to 0.6.0.** Update Core and all installed companion packages together. See the
  [0.6.0 upgrade guide](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-05x-to-060)
  before going back with a paused schedule.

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
- Roll back with the matching release and database backup, unless the upgrade
  guide says that the databases can stay.
- Read the [container guide](https://github.com/novasecops/cvebeacon/blob/main/docs/CONTAINERS.md)
  and [user guide](https://github.com/novasecops/cvebeacon/blob/main/docs/USER_GUIDE.md)
  for configuration changes.
