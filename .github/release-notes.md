# CVEBeacon {{VERSION}}

Released {{DATE}}.

## What's new in 0.10.0

- **Missing versions.** After a scan, client inventory highlights up to three possible matches per product. Known exploited flaws come first. Preview and add products together. After the first detection, Review proposes each eligible product found directly without a version, once per site. With many sites you may see “Review 4000 inventory changes”. Off and Auto leave these additions to you.
- **Client progress** offers Excel downloads per client for finished months. Check **Advisories** for missing versions.
- **Home** groups repeated changes by advisory within a scan. Follow a CVE to a client's **Findings**, then its profile. Tickets show matching assets before evidence.
- Enable **Client contacts on Findings** to record calls or emails. It's off by default.
- **Updates** and `cvebeacon update versions` show versions and sizes with the native Linux updater. Administrators can remove older versions after review. Current and Previous stay. Removal cannot be undone. Point your cron entries and scripts at `current` first.

## Upgrading from 0.9.x

Stop jobs, [back up](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md) and upgrade installed packages together. Check scripts for separate `client-reports` lines, report notices and audit actions. Exit codes stay the same. Automation now sends its version in the User-Agent.

Before returning to **0.9.0 or older**, remove `client_contacts` from `[dashboard]`, even when `false`.

## Downloads

Python 3.11+ for Core, Extensions and Automation. [Verify downloads](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#release-signing-key) with ED25519 fingerprint `SHA256:Pe4UwQlazZWtwypCbAKnaoewMnTalXe1n+LceV/xdbE`.

[Container](https://github.com/novasecops/cvebeacon/blob/main/docs/CONTAINERS.md) `ghcr.io/novasecops/cvebeacon:{{VERSION}}` · digest `{{IMAGE_DIGEST}}`.

## Earlier releases

Read from your version onward for script changes and return steps.
[0.2.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-02x-to-030) · [0.3.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-03x-to-040) · [0.4.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-04x-to-050) · [0.5.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-05x-to-060) · [0.6.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-06x-to-070) · [0.7.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-07x-to-080) · [0.8.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-08x-to-090) · [0.9.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-09x-to-0100)

**Upgrading from 0.2.0.** Run `sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply` as administrator. The update service cannot read the service account's crontab. Dashboard-triggered upgrades work from 0.2.1 onward.

For source installs before 0.1.0, upgrade manually to establish a trusted signing key.
