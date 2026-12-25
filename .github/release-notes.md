# CVEBeacon {{VERSION}}

Released {{DATE}}.

## What's new in 0.9.0

- **Save one file for several clients.** In **Add inventory**, leave **No client** selected and match the **Client** column. Review all lists in one preview, then save each client's rows to its own list. Blank names go to **No client**.
- **Copy evidence from a CVE page.** **Evidence** shows what each source reported, with links and dates where available. Expand **Plain text for a ticket**. Check client names and asset IDs before sharing.
- **Check version labels.** The preview and `inventory validate` flag blank or unknown versions and labels like `4.x`. Enter the installed version if you know it.
- **See who reported exploitation.** Watch credits only sources that support the status shown. The built-in client statement now says “Listed in CISA or EU KEV” instead of “Known exploited”. Your own templates stay unchanged.
- **Spot a failed sync.** An older check of one CVE no longer hides the warning on its page.

## Upgrading from 0.8.x

Stop jobs, [back up](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md) and upgrade all installed packages together. Settings and database schemas are unchanged. [Check scripts and see how to go back](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-08x-to-090).

**0.8.0 and older refuse to start if a save of several client lists is unfinished.** Before going back, run `cvebeacon inventory validate` once with 0.9.0 to finish recovery.

## Downloads

Python 3.11 or later is required for Core, Extensions and Automation. The release includes wheels, Core source, Linux runtime wheels and a Windows x64 bundle. [Verify the signature and checksums](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#release-signing-key) before installing. The ED25519 fingerprint is `SHA256:Pe4UwQlazZWtwypCbAKnaoewMnTalXe1n+LceV/xdbE`.

[Container](https://github.com/novasecops/cvebeacon/blob/main/docs/CONTAINERS.md) image `ghcr.io/novasecops/cvebeacon:{{VERSION}}` has manifest digest `{{IMAGE_DIGEST}}`.

## Earlier releases

Read each applicable upgrade section in order, starting with your version.
[0.2.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-02x-to-030) · [0.3.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-03x-to-040) · [0.4.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-04x-to-050) · [0.5.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-05x-to-060) · [0.6.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-06x-to-070) · [0.7.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-07x-to-080)

**Upgrading from 0.2.0.** Run `sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply` as administrator, adjusting the path if needed. The update service cannot read the service account's crontab on a dashboard request. Dashboard-triggered upgrades work from 0.2.1 onward.

Source installs from before 0.1.0 require a manual upgrade to establish a trusted signing key.
