# CVEBeacon {{VERSION}}

Released {{DATE}}.

## What's new in 0.7.0

- **Watch keeps checking other sources during an NVD outage.** After a baseline or a completed NVD import, enabled KEV lists, EUVD and EPSS can still update. Watch can alert on changes to stored CVEs. Home shows which sources failed and which updated. The next sync picks up where NVD stopped. Inventory scans also keep the EPSS scores of known findings current.
- **A wrong server clock no longer holds back alerts.** Alerts and lookups saved while the clock was ahead are due again once it is corrected. If the last check is dated in the future, Watch reports NVD and EUVD as not checked and asks you to check the clock. To clear a future start that blocks scheduled runs, save the schedule again.
- **Dashboard pages use the same labels and counts.** Missing data shows as unknown or unavailable. When you use a keyboard, focus moves to errors and jump targets. Tables and row actions have names a screen reader can announce.
- **See how long your disk space lasts.** **Backups** and `doctor` show the size and monthly growth of the scan history. They warn when the next full backup does not fit. The estimate needs two backups at least seven days apart.
- **The [first scan](https://github.com/novasecops/cvebeacon#quick-start) fits on one page.** The shorter [upgrade](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md) and [Watch](https://github.com/novasecops/cvebeacon/blob/main/docs/WATCH.md) guides start with the steps to follow.

## Upgrading from 0.6.x

Stop jobs, [back up](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md) and upgrade all installed packages together. No settings or database changes are required. Follow the [0.7.0 upgrade and return steps](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-06x-to-070).

- Check scripts that read `watch status`. Look for **Stored CVEs**, **Waiting**, **Unsure** and a result per source. An NVD sync failure still returns `2` even if other sources updated. A delivery failure takes priority on `watch run` and returns `3`.
- If a schedule shows **Unknown**, check its configuration and program path. After moving the program, reinstall its schedule. Review the replacement prompt carefully. `schedule install` with `--yes` replaces the schedule without asking.
- Home identifies interrupted scans and warns if a saved scan is dated in the future.

## Downloads

Python 3.11 or later is required for Core, Extensions and Automation. The release includes wheels, Core source, Linux runtime wheels and a Windows x64 bundle. [Verify the signature and checksums](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#release-signing-key) before installing. The ED25519 fingerprint is `SHA256:Pe4UwQlazZWtwypCbAKnaoewMnTalXe1n+LceV/xdbE`.

[Container](https://github.com/novasecops/cvebeacon/blob/main/docs/CONTAINERS.md) image `ghcr.io/novasecops/cvebeacon:{{VERSION}}` has manifest digest `{{IMAGE_DIGEST}}`.

## Earlier releases

Read each applicable upgrade section in order, starting with your version.
[0.2.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-02x-to-030) · [0.3.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-03x-to-040) · [0.4.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-04x-to-050) · [0.5.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-05x-to-060)

**Upgrading from 0.2.0.** Run `sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply` as administrator, adjusting the path if needed. The update service cannot read the service account's crontab on a dashboard request. Dashboard-triggered upgrades work from 0.2.1 onward.

Source installs from before 0.1.0 require a manual upgrade to establish a trusted signing key.
