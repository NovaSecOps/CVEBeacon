# CVEBeacon {{VERSION}}

Released {{DATE}}.

## What's new in 0.7.0

- **Start on Home.** Needs attention shows up to three open findings, with the client, software, severity and next step. Open a finding to see why it matters and what to verify. Dismissed findings stay in the totals.
- **Find software by name.** Assets and Findings show the product, version and system. Search by a saved site hostname or the original ID. History keeps the client and software recorded at the time.
- **Understand an alert.** See what triggered it, which clients matched in the last successful scan and what to do next. A product named in a CVE record alone does not establish exposure. A rejected CVE points you to earlier reports that may need correction.
- **Check client progress.** See up to five clients with known exploitation, new advisories or rising counts across all pages. Open a client to keep the comparison dates. Use **First** and **Last** to jump through long technology reports.
- **Follow an inventory import.** After saving, run a scan for all clients. In the same session, use **Findings for imported rows** when that job produced the latest scan and it completed successfully. The link lasts at most an hour from saving and expires if another scan saves results, even partial ones, or if the imported rows change.
- **Follow native updates.** Once 0.7.0 is installed, [`cvebeacon update status`](https://github.com/NovaSecOps/CVEBeacon/blob/main/docs/UPGRADING.md#follow-an-update-while-the-dashboard-is-offline) shows the last recorded step even while the dashboard is offline. Check the service log for the outcome.

## Upgrading from 0.6.x

[Follow the upgrade guide](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-06x-to-070). Stop jobs, [back up](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md) and upgrade Core and any installed Extensions and Automation together. Keep the current databases, inventory and settings. This release adds no database schema changes.

## Going back to 0.6.0

[Return to the previous release](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#going-back-to-060) with all three packages at matching versions where installed. Keep the current data so recorded contacts and pending deliveries stay intact.

## Upgrading from 0.5.x or earlier

[Review the 0.6.0 changes](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-05x-to-060) first. Check cron and timer schedules and point scripts at `current` before using `update versions` to review old installations. Removing a version cannot be undone. Review can show “Review 4000 inventory changes” for a large site list. Off and Auto leave those additions to you.

Client progress supports Excel reports and `client-reports` exports a private ZIP. The `backup import` command prepares a copied backup on a new server. Before [returning to 0.5.0 or older](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#going-back-to-050), check pending Watch deliveries, remove Jira and Shodan account settings and remove `client_contacts` from `[dashboard]` even when `false`. Keep a verified uncompressed backup.

## Downloads

Python 3.11+ for Core, Extensions and Automation. [Verify downloads](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#release-signing-key) with ED25519 fingerprint `SHA256:Pe4UwQlazZWtwypCbAKnaoewMnTalXe1n+LceV/xdbE`.

[Container](https://github.com/novasecops/cvebeacon/blob/main/docs/CONTAINERS.md) `ghcr.io/novasecops/cvebeacon:{{VERSION}}` · digest `{{IMAGE_DIGEST}}`.

## Earlier releases

Read from your version onward for script changes and return steps.
[0.2.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-02x-to-030) · [0.3.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-03x-to-040) · [0.4.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-04x-to-050)

**Upgrading from 0.2.0.** Run `sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply` as administrator. The update service cannot read the service account's crontab. Dashboard-triggered upgrades work from 0.2.1 onward.

For source installs before 0.1.0, upgrade manually to establish a trusted signing key.
