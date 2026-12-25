# CVEBeacon {{VERSION}}

Released {{DATE}}.

## What's new in 0.8.0

- **Move to a new server.** Follow the [recovery chapter](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md#moving-to-a-new-server-or-starting-again-after-a-loss) to bring a backup folder or an unpacked dashboard download to new paths on the same operating system. `backup import` makes a local copy with your new configuration. Verify it before restoring.
- **Read wide lists on a phone.** Each entry keeps its labels and values together. Form controls line up on the desktop. The Alerts page groups entries by UTC day.
- **Export account activity.** In **Audit**, choose the first and last UTC days. Use CSV for a spreadsheet or [check the JSON records without CVEBeacon](https://github.com/novasecops/cvebeacon/blob/main/docs/USER_GUIDE.md#export-the-account-audit). Keep exports private.
- **Save backup space.** Choose **Compress scan history for this backup** or use `--compress-state`. Restore checks for enough space to finish and to undo the changes, even for ordinary backups.
- **Start with less guessing.** The [quick start](https://github.com/novasecops/cvebeacon/blob/main/README.md#quick-start) separates dashboard uploads from one shared file. Messages for a wrongly encoded file, missing columns, an unusable proxy address or a busy port say what to do. You can stop using the shared file in the dashboard and keep your uploads without turning on Watch.
- **Check for duplicate runs.** `schedule status` shows active managed cron jobs alongside a matching systemd timer. Pausing the timer leaves cron running. Windows reads task paths in the console encoding and recognizes the missing-task code in any language.

## Upgrading from 0.7.x

Stop jobs, [back up](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md) and upgrade all installed packages together. Settings and database schemas are unchanged. **Keep a verified uncompressed backup outside the store.** Version 0.7.0 and earlier refuse backups with compressed scan history. [Check scripts and see how to go back](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-07x-to-080).

## Downloads

Python 3.11 or later is required for Core, Extensions and Automation. The release includes wheels, Core source, Linux runtime wheels and a Windows x64 bundle. [Verify the signature and checksums](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#release-signing-key) before installing. The ED25519 fingerprint is `SHA256:Pe4UwQlazZWtwypCbAKnaoewMnTalXe1n+LceV/xdbE`.

[Container](https://github.com/novasecops/cvebeacon/blob/main/docs/CONTAINERS.md) image `ghcr.io/novasecops/cvebeacon:{{VERSION}}` has manifest digest `{{IMAGE_DIGEST}}`.

## Earlier releases

Read each applicable upgrade section in order, starting with your version.
[0.2.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-02x-to-030) · [0.3.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-03x-to-040) · [0.4.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-04x-to-050) · [0.5.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-05x-to-060) · [0.6.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-06x-to-070)

**Upgrading from 0.2.0.** Run `sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply` as administrator, adjusting the path if needed. The update service cannot read the service account's crontab on a dashboard request. Dashboard-triggered upgrades work from 0.2.1 onward.

Source installs from before 0.1.0 require a manual upgrade to establish a trusted signing key.
