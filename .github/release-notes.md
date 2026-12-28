# CVEBeacon {{VERSION}}

Released {{DATE}}.

## What's new in 0.6.0

- **Report on client progress.** Choose a finished month in **Client progress** and download one client's Excel workbook. Compare new and recurring findings, see what the later scan no longer found and check for gaps. Run `cvebeacon client-reports --output-dir monthly` for a private ZIP of all clients. Nothing is scheduled or sent automatically.
- **Follow alerts.** Home groups repeated changes to an advisory within a scan. Alerts groups deliveries by UTC day. After the first NVD import or baseline, Watch can keep checking other feeds during an NVD outage. The first history summary waits for recovery. Check the destination before retrying an **Unsure** delivery.
- **Get started and add inventory.** Follow the setup checklist on Home. Paste rows or upload a file, map the client column and preview several client lists together. See which rows need a version and how to fix file or column errors.
- **Check the evidence.** Follow links from a CVE to source records. Copy plain text for a ticket with the selected client's matching assets. Check names and IDs before sharing. Enable **Client contacts on Findings** to record who will call or email a client and who has done so. It's off by default and sends nothing.
- **Check products without a version.** Review proposes direct detections once per site. A large first run can show “Review 4000 inventory changes”. Off and Auto leave these additions to you. Preview them together on Products. After a scan, check up to three possible matches per product, known exploited flaws first. Confirm the installed version.
- **Open Jira tickets from Watch.** Add a Jira channel to a rule to find or create one ticket per CVE in a project. Watch handles up to ten CVEs per channel per run, including older matches. The access check creates no ticket. Jira and follow-up comments are off by default.
- **Use a Shodan account.** Manual host lookups are off by default. They need a key file and separate approval for each client. Existing InternetDB approvals stay keyless.
- **Manage backups and schedules.** Check free space and scan history growth. Compression is off by default. Use `backup import` to prepare a copied backup on a new server. Check for active cron jobs alongside a systemd timer. Pausing the timer leaves cron running.
- **Manage updates.** On native Linux installs, **Updates** and `cvebeacon update versions` show installed versions and sizes. Point scripts and cron at `current` before removing an older version. Current and Previous stay. Removal cannot be undone.
- **Work with large installations.** Home, Findings, client pages and Client progress load faster, especially when many sites share the same products. Export a period from Audit as CSV or JSON.

## Upgrading from 0.5.x

[Check scripts and schedules](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-05x-to-060), stop jobs and [back up](https://github.com/novasecops/cvebeacon/blob/main/docs/BACKUP.md). Upgrade all installed packages together. Keep the databases so waiting alerts stay queued and sent alerts stay sent.

## Going back to 0.5.0

[Follow the return steps](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#going-back-to-050). Finish interrupted saves, disable account lookups and clear timer pauses with the timer stopped. For 0.5.0 or older, remove Jira from rules and channels, the Shodan account settings and `client_contacts` from `[dashboard]`, even when `false`. Keep a verified uncompressed backup.

## Downloads

Python 3.11+ for Core, Extensions and Automation. [Verify downloads](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#release-signing-key) with ED25519 fingerprint `SHA256:Pe4UwQlazZWtwypCbAKnaoewMnTalXe1n+LceV/xdbE`.

[Container](https://github.com/novasecops/cvebeacon/blob/main/docs/CONTAINERS.md) `ghcr.io/novasecops/cvebeacon:{{VERSION}}` · digest `{{IMAGE_DIGEST}}`.

## Earlier releases

Read from your version onward for script changes and return steps.
[0.2.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-02x-to-030) · [0.3.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-03x-to-040) · [0.4.x](https://github.com/novasecops/cvebeacon/blob/main/docs/UPGRADING.md#upgrading-from-04x-to-050)

**Upgrading from 0.2.0.** Run `sudo /opt/cvebeacon/current/.venv/bin/cvebeacon update apply` as administrator. The update service cannot read the service account's crontab. Dashboard-triggered upgrades work from 0.2.1 onward.

For source installs before 0.1.0, upgrade manually to establish a trusted signing key.
