# CVEBeacon user guide

## 1. Purpose and operating model

CVEBeacon reads a supplied component inventory, asks primary vulnerability sources about each distinct product or explicit package identity, preserves the returned evidence, and records material finding changes. The inventory remains the source of truth; the SQLite database is monitoring history, not an asset database.

The tool is deliberately conservative. A missing CPE, empty search result, unsupported version scheme, disagreement, or source outage never becomes an automatic clean result.

## 2. Requirements and installation

A source installation requires Python 3.11 or newer, DNS, and outbound HTTPS access described in [network requirements](NETWORK_REQUIREMENTS.md).

Follow the [quick start](../README.md#quick-start) to install CVEBeacon,
create an administrator and scan a CSV. The commands below assume the same
terminal and data folder. Continue with [alerts, scheduling and backups](SETUP.md).

Show the installed Core version with `cvebeacon --version`.
Use `--verbose` before the command for detailed logging. The short forms
`--v`, `--ve` and `--ver` also enable verbose logging.

A platform-specific standalone executable needs no separate Python installation. Keep the executable, configuration, and inventory in operator-controlled locations. Windows and Linux executables must be built on their respective operating systems; see [packaging](PACKAGING.md).

## 3. Initial configuration

Use the [quick start configuration](../README.md#create-the-administrator)
or the [setup wizard](SETUP.md#setup-wizard). The file
`cvebeacon.example.toml` points to sample data. If you copy it, change
`[inventory] path` to your file before validating.
Save the configuration as UTF-8 without a byte order mark.

Relative inventory, database, and output paths resolve from the configuration file’s directory. Do not use a reserved managed inventory file name for your own inventory file directly inside the `inventories` folder beside the state database. Names are compared without regard to ASCII case: a name such as `stock.json` is fine, but client current inventory and history, client profile, no-client (`unassigned`) inventory and history, Web sync state, and journal names are rejected. See [upgrading](UPGRADING.md#inventory-files-in-the-managed-folder) before upgrading an installation that used one.

### Set up from the dashboard

For a fresh installation follow [dashboard setup](SETUP.md#dashboard-setup).
Already using a shared file? [Start the dashboard](DASHBOARD.md) and check
**Home → Getting started**. Uploading the same rows again duplicates asset IDs.

### Inventory fields

For a product, supply `asset_id`, `vendor` and `product` as text. Use unique IDs
across files and clients, ignoring case. Surrounding spaces are trimmed on read.
Format Excel versions as **Text** before typing to preserve `7.0` or leading zeros.
Quote versions in JSON and YAML. Other cell types are rejected.
See [identity rules](IDENTITY.md) for packages, CPEs and commits.

The preview and `inventory validate` count rows with versions to check and show
up to three examples. The note explains the labels found in the list.
It leaves the data and validation result unchanged.
`4.x` is literal text and does not mean every 4.x release. Labels such as
`latest`, `all` and `n/a` mean the version is unknown. Matches may need review.
Enter the installed version or leave it
blank for an all-version check. Confirm [**No version** findings](#8-applicability-and-coverage-states)
before acting. Exact commits are checked separately.

[Watch](WATCH.md#configuration) can alert without an inventory. Set `enabled = true`
under `[watch]` and omit the inventory path. Add a file or upload later for scans.

For products added from Web assets, `[web]` defines the inventory sync defaults.
Each client can override the mode and automatic removal on the Web assets page.

| Option | Default | Accepted values and effect |
| --- | --- | --- |
| `inventory_sync` | `"off"` | `"off"` flags missing products, `"review"` also proposes additions and version changes, and `"auto"` applies eligible additions and version changes. |
| `inventory_auto_remove` | `false` | `true` allows automatic removal only in `"auto"` mode. Otherwise missing products stay in the inventory until manually removed. |
| `removal_grace_days` | `30` | Integer from `0` to `365`. Days to wait after a product is flagged before automatic removal is allowed. |

Auto can update or remove only unchanged rows it added or that you explicitly
handed over. Choosing **Keep** returns a row to manual control. See
[Web assets inventory sync](DASHBOARD.md#inventory-sync).

A shared file can name a different client on each row. Use the heading `client`
or [map your heading](#xlsx). Names are internal, up to 120 characters, without
control or format characters. IDs must also be unique across uploads and web snapshots.

Source controls, retry/timeouts, output paths, optional exact CPE mappings, and notification settings are illustrated in the example configuration. A configured product CPE must be a complete CPE 2.3 name with a wildcard version; verify it against NVD before use.

Two optional sources extend exploitation and discovery evidence:

- **VulnCheck KEV** is enabled by default but stays off until a token is set. Get a free community token at [vulncheck.com](https://vulncheck.com/) and set `VULNCHECK_API_TOKEN`, another environment variable named by `vulncheck_api_key_env`, or an owner-only file named by `vulncheck_api_key_file`. Without a token, Settings and the Sources view report `off: no token`; scans record no VulnCheck row and continue normally. The token is never displayed, logged, exported, written to state or retained from a response. The token file follows the same backup rule as the NVD key file: excluded by default and copied only when secret inclusion is selected.
- **Shodan CVEDB** is free and needs no key, but is disabled by default. When explicitly enabled it sends product CPE identifiers and CVE IDs to `cvedb.shodan.io`; no client names, hostnames or IP addresses are sent. It adds corroborating evidence and, for a CVE only it reports, a `needs_review` finding with the reason `reported by Shodan CVEDB only; confirm applicability`. It never changes an NVD or OSV applicability decision and is capped at 500 CVE lookups and 500 discovery results per run.

Each scan replaces the previous VulnCheck and Shodan CVEDB answers for a finding.
If a source gives no answer, its status for that finding becomes unknown.

Settings shows each source as `on`, `off: no token` or `off: disabled`. Check Shodan's and VulnCheck's terms of use for your use case. See [vulnerability data sources](SOURCES.md) for endpoints, fields and limits.

## 4. Inventory formats and mapping

The file extension selects XLSX, CSV, JSON, or YAML when `format = "auto"`. A different supported format can be named explicitly.

### XLSX

Save the workbook in the data folder. Use text values, not formulas.
Before creating the configuration, check the sheets and headings.

```console
cvebeacon inventory inspect inventory.xlsx
```

Save this as `cvebeacon.toml` beside the workbook. Replace the quoted names
with yours. Here the **Account** column contains names like East and West.

```toml
[inventory]
path = "inventory.xlsx"
worksheet = "Devices"
header_row = 1

[inventory.columns]
asset_id = "Asset ID"
vendor = "MAKER"
product = "Software"
version = "Release"
client = "Account"
```

For CSV, change the file name and omit `worksheet` and `header_row`.
If a missing column is marked `[redacted]`, check the mapping in the
configuration file. CVEBeacon hides headings that look like credentials.
Continue with [administrator creation](../README.md#create-the-administrator)
at `cvebeacon users add admin --admin`. Keep your mapping.

### CSV

Set the one-character `delimiter`, text `encoding`, and column mapping. The default encoding is `utf-8-sig`. See `cvebeacon.example.toml` and `examples/inventory.csv`.

In Excel, choose **CSV UTF-8** when saving a file for dashboard upload.
For a file read directly from disk, you can instead set `encoding = "cp1252"`
under `[inventory]` for Windows-1252 or `encoding = "utf-16"` for UTF-16.
Remove that setting when you switch back to UTF-8. Run `cvebeacon inventory inspect`
without a file name to use the configured path, encoding and delimiter.
`inventory inspect other.csv` reads from the current folder and ignores the
configuration. Inspection always uses the extension. For a file such as
`stock.tsv` with `format = "csv"`, check the headings in the file itself.

### JSON and YAML

Keep a CVEBeacon JSON snapshot with its matching `.manifest.json` file.
Core checks the file contents against this manifest. If the snapshot
reports omissions, the dashboard and command-line scan record the
available observations and keep the last complete inventory for comparison.
Validation reports a partial inventory and fresh report downloads wait for
a complete snapshot. A plain JSON list has no completeness information.
If you know it is partial, use `cvebeacon scan --partial-inventory`.

The configured record value must be a list of objects. A document-root list needs no `records_path`; a nested list can be selected with a simple dot path such as `assets` or `data.assets`. YAML uses safe loading. See `examples/json.toml` and `examples/yaml.toml`.

Inspect and validate before scanning:

```console
cvebeacon inventory inspect examples/inventory.json
cvebeacon inventory validate --identities
cvebeacon inventory validate path/to/alternate.csv
```

Validation reports source locations for malformed records, missing mapped columns, blank fields, duplicate IDs, invalid structure, and unreadable files. A product or package row without a version is accepted and scanned for every version of the product.

XLSX parts and total expanded data are limited to 32 MiB. A workbook can
contain up to 1,000,000 cells across all sheets. Configured workbooks also
have a 1,000,000-cell limit on the declared range of each sheet. Use a smaller
used range or split larger inventories. For YAML inventories, write each
value directly. Aliases and merge keys are refused.

### Compare client scans

From **Home** or **Clients**, open **Client progress**. For yesterday, enter
yesterday's UTC date and choose **Compare**. Check both times. The earlier
scan is the last successful one on or before that date. The default is 30 days.
Open a client with **New** entries. Check affected versions, known exploitation
and severity before contacting the client. [Dismiss](#keep-a-checked-finding-off-the-work-list)
only after checking the finding. On the command line, match `cvebeacon history`
asset IDs to the **Findings** sheet in the scan workbook.

Choose **Last month** to report on the previous calendar month in UTC.
For another month, select **Report month** or type `YYYY-MM`, then choose
**View month**. This keeps the selected client. **Compare on or before**
instead compares the chosen date with the most recent successful scan.
**Earlier** is the last successful scan before the month began. **Later**
is the last successful scan in the month. If there was no earlier scan,
the report starts with the month's first successful scan. It shows no
comparison if the month has no successful scan or there is only one scan
to use.

Save the address to print the same month again. The month in the address,
such as `?month=2026-12`, stays with client pages and print views.
You can use any past or current month. The current month can still change.
On screen and in print, it shows the last successful scan for the month
and warns if the latest attempt failed or is still running.
Finished months exclude later scans and warnings about the latest attempt.
Monthly reports omit today's inventory labels and links to current Findings.
Both scans use saved history. After a search returns no results, a lower
score or a removed KEV listing is not saved as a change, so the month can
show the earlier value. Missing details, including VulnCheck status, appear as
**not recorded**. Today's VulnCheck and Shodan CVEDB settings still apply.

Each advisory counts once per
client, including dismissed findings. Assets without a client are excluded.
**All clients** can count the same advisory for several clients. Check the
warning above the table before comparing totals if clients joined or left.

In date and day views, **No longer in the inventory** marks a client with no current assets.
Its historical counts stay in the report. An advisory with both **Affected**
and **Needs review** assets counts once as affected. Check the asset IDs
under each status. **Assets needing review** counts distinct assets with a
finding needing review. **Inconclusive assets** counts assets whose scan
coverage is missing, unknown or marked Needs review. **Assets with incomplete checks** counts distinct
assets with gaps in either scan.

**CISA or EU KEV** counts affected advisories on either list. The label
names the lists used, including CISA and EU if enabled in either scan, and
VulnCheck if enabled now. **Not listed** means all those lists answered
negatively. Other sources can still report active exploitation. A list
checked in just one scan can leave the
other scan's answer **not recorded**. A dash replaces the count if no
lists apply.

**New** and **Still found** include advisories awaiting review. A returning
advisory is new again with its original first seen date. **No longer found**
means the later scan stopped reporting it as affected or needing review.
An asset may have moved or been removed. This does not confirm a repair.
Check **Assets with incomplete checks** and **Not compared** before interpreting a
lower count. **No results** means the searches returned nothing. An earlier
finding followed by an empty answer goes under **Not compared**, unless the
product has a new version or commit.
OSV searches all versions of a package. An advisory missing from its answer
stays under **Not compared** even if other advisories return. A returned
withdrawal needs review. The scan must rule out the advisory for the installed
version to count it as **No longer found**.

Products included automatically from a web detection can disappear when a
site blocks a request. Their advisories go under **Not compared**. A product
removed by hand from a client list can count as **No longer found**. When a
site starts answering, its advisories can count as **New**. Expand **How to
read this page** for the column definitions.

Choose **Print this client** or **Printable view · all clients**. The latter
starts with the full table and totals, then gives each client a fresh page.
Use the browser's Print command to print or save as PDF.

### Monthly client workbooks

In **Client progress**, choose a finished month. Select **Excel** beside a
client or **Download Excel** on the client's page. Each file covers one client.
The **Summary** fits on one printed page. **Advisories**
shows up to 100 entries per group and three asset examples per status.
Each example includes the product and installed version when recorded,
as on the page and in print. Earlier-only findings show the earlier software.
**Incomplete checks** appears only for clients with gaps and lists up to
100 assets. The counts include every result. The first seen date follows
the asset. The saved CVSS score and KEV status stay with the advisory
when you assign an asset, rename a client or move the asset. Incomplete
checks belong to the client that had the asset at the time of the scan.

On **Advisories**, **Version unknown** lists up to 100 products without
a version in the later scan. It shows up to three recorded sites per product,
possible matches, the known exploited count when available and up to three
advisories to check first. Rows from web snapshots count as sites but have no site
name here. Ask the client for the installed version. A detection
that never entered a scan does not appear in a monthly workbook.

For all clients, run this from the quick start data folder.

```console
cvebeacon client-reports --output-dir monthly
```

The command reads saved scans for the last finished month in UTC. Add
`--month 2024-12` to choose another finished month. Choose a writable folder
outside the inventory and backups. Relative paths start in the current
working directory. CVEBeacon creates missing folders and leaves existing
folder permissions unchanged. It writes a private file and prints its
full path. If a share cannot keep files private, use a local folder.
The command never replaces an existing ZIP. Choose a different folder to rerun.

**The unencrypted ZIP contains data for all clients.** Keep it and the
command output private. Check the client name inside each workbook before
sharing that file alone. Nothing is sent automatically.

`cvebeacon-clients-YYYY-MM.zip` contains one workbook per named client in
either scan, even with no findings. Check the list against your clients.
Exit `0` means the ZIP was written. Check every workbook for findings before
you send it. **Incomplete comparisons** names clients with incomplete checks,
**Not compared** entries, results in only one scan or a comparison starting
within the month. **Shortened lists** names clients whose advisory, asset
or incomplete check lists were cut short. A client can appear on both lines.
**None** says nothing about exposure.
When the current inventory can be read, the command also names clients
in the ZIP who are no longer in that inventory. Exit `4` means there were too
few successful scans or no named clients, so no ZIP was written. Exit `2` means the command failed.
See [monthly scheduling](SCHEDULING.md#monthly-client-reports).

### Inventory and clients

Open **Clients** to see results from the last successful scan. Each advisory
counts once per client under **Affected advisories** or **Advisories needing
review**. If an advisory affects one asset and needs review on another, it
counts as affected. Select **Assets needing review** to see every version
check still recorded for that client, including the second asset. Each asset
counts once, even if several findings need review. Counts include dismissed
findings. Profiles absent from that scan appear separately.

A successful scan read the whole inventory and got answers from every
enabled required source it queried. It can still exit `4`. Check the number
of assets without a conclusive result alongside each client's findings.
It includes unknown coverage and coverage needing review, even when there
are no findings.

Select a client to see findings, saved assets and version history.
**Last successful scan** opens just that scan's findings. **Include older
findings** also shows retained results. Both links count findings per asset.
The summary links each count to its list and shows the last inventory change, last
successful scan and schedule. **More actions** includes Web assets and the
technology report. **Update inventory** opens automatically for a first upload
or after an upload error. Contact details and notes appear below it. The
contact is for reference and receives no automatic notifications.

1. In the dashboard, open **Clients → Inventory** and choose **Add inventory**.
   **Client** defaults to **No client**. Choose an existing client or enter a
   new client name only when you want the whole list grouped with that client.
   You do not need a client profile to add assets.
2. Select a CSV, XLSX, JSON or YAML file up to 32 MiB, or paste text up to
   100 KB and choose CSV, JSON or YAML in the format selector. **Download a CSV
   template** provides the field headings and an example row. For CSV, use
   UTF-8 and comma-separated columns. Excel uses the first sheet, with column
   names in the first row. Hidden columns and filtered rows are included.
   Unmerge cells and repeat each client name on every row it covers.
   For JSON and YAML, use a list of records or put one
   list under a top-level field such as `assets`. Use text for versions,
   including in Excel.
3. Check the first rows and choose the matching column for each field. For
   example, match **Product** to a column called **Application**. Select
   **Check column mapping** to see which rows are ready and which need a fix.
   A missing column is listed once with a link to its selector. The preview
   flags empty required fields by row.
   Each asset needs a unique Asset ID across all inventories, regardless of
   letter case. The selected client, if any, is assigned to every row.
   If you selected none, the preview checks the **Client** column. It selects
   a client from the list if every row names that client. Choose **Use No client instead**
   to clear this choice. Check **Rows will be saved under**. If all rows name one new client,
   choose **Create client** or **Use No client** before you can save.
   Both return to the save options. You can switch without uploading again.
   For two or more distinct names, leave **No client** selected on **Add inventory**.
   Match **Client** to your heading, such as **Account**, and choose **Check column mapping**.
   Choose **Save rows under the clients named in the file** to keep the lists separate,
   or **Save all rows under No client**. You must choose one before saving.
   When saving by client, check the count of rows without a name. They go to **No client**.
   The preview groups names regardless of case, character width or surrounding spaces.
   Check the replacement totals for each list and confirm new clients.
   A removed name needs separate confirmation
   because reusing it can prevent a restore.
4. **Add rows to the selected lists** keeps existing assets.
   Choose **Replace the selected lists** only if each list in the file is complete.
   For a single list, **Add these assets to the current inventory** is selected
   by default. Choose **Replace this inventory** for a
   no-client list or **Replace this client's inventory** for an assigned list
   only when the file is the full list. Assets missing from it are removed.
   When saving by client, one choice applies to every list in the preview.
   **Replace** leaves clients missing from the file alone. To move an asset,
   include both lists, put its ID only in the new list and choose **Replace**.
   The lists are saved together. If one changed, preview the file again.
   If `inventory validate` says the lists changed during the check, run it again after the save finishes.
   For a single destination, check the replacement totals at the top and beside **Save inventory**.
   These compare all validated rows with the saved list by asset ID, ignoring
   case when matching IDs. If the counts are unavailable, check the saved
   list before replacing it.
   Review the preview, then choose **Save inventory**. Open each saved list on
   the Inventory page to download its JSON, restore one of up to five previous
   versions or remove the list.
5. From a saved list, choose **Run a scan now for all clients** if you have the `run` permission.
   The scan checks the whole inventory. If you started it from a named
   client's page, choose **Results for** that client while the successful
   scan is still the latest.
   Choose **View latest findings** for the whole inventory.

   Scheduled scans pick up saved changes automatically. If your schedule runs only
   watch jobs, use **Operations → Schedule** and choose a schedule that includes
   scans when the **Install or update** form is shown; a monitoring timer's
   editor changes timing only. Every saved inventory is included in normal
   scans, including assets with **No client**. Their findings can trigger alerts
   under the configured watch rules; client impact summaries list named clients
   only.

The Inventory page lists the dashboard-managed **No client** inventory,
client-assigned inventories, the configured shared file and the count of saved
web asset results. **Automatic inclusion off** means saved web results do
not automatically join the scan. **Saved** shows the last save or file modification time
in UTC when available. For web results it shows when the newest file was
written.
Choose **Browse assets** to search the current inventory.
The single no-client list can be added to or replaced like
the other managed lists; open it from its **No client** row to review,
download, restore or remove it. It lives in the same private `inventories/`
directory as client-assigned files. New backups include managed inventory
files, archived clients and Web assets data by default; use
`backup create --no-managed` or the dashboard checkbox to leave them out. Set
`managed = false` under `[inventory]` to exclude dashboard uploads from scans.
Archived versions are used only when restored. The JSON download contains
canonical inventory records and can be uploaded again. Run
`cvebeacon inventory validate` or `cvebeacon doctor` to check the merged
inventory. A malformed configured file stops the inventory from loading and
prevents the scan; a duplicate asset ID across inventories also prevents the
scan. An invalid managed list is skipped with a warning. Restore an unreadable
no-client list from `/inventory/unassigned`, or a client list from that
client's page. Restoring needs a usable saved version and readable storage; if
the storage cannot be read or the page is not available, ask an administrator.

On the client page, choose **Remove client** and type the name. The managed
files move to a private archive. Web assets and scan history stay.
Removing a client also turns off its host exposure lookups. Turn them on
again from the client's exposure page if needed.
Removing and restoring require an account with
`view` and `manage_inventory` and storage that supports hard links.

Open **Clients → Removed clients**. Choose a complete archive by date,
check what it contains and type the name to restore it. The profile, inventory
and saved versions in that archive come back. Restore consumes the archive
and cannot overwrite a recreated client. Restoring the inventory ends the
dismissals for its assets. Run a scan before making new decisions. Confirm a new detection
before using Auto. To resume host exposure lookups, acknowledge them again on
the client's exposure page.

If a move stops, changes to that client are blocked until it finishes. Saves
for other clients can be blocked too. The message names the archive. Use
`cvebeacon inventory archives` to check the archive and
`cvebeacon inventory restore-client ARCHIVE` to finish an interrupted move.
Ask an administrator to inspect invalid archives.

### Restoring a backup

For a new server, different paths or an unpacked dashboard download,
[import the backup first](BACKUP.md#moving-to-a-new-server-or-starting-again-after-a-loss).
Use the command line with the dashboard stopped to restore accounts and job history.

On **Backups**, check the date, included keys and list of clients that will
become inactive, then type the backup identifier to confirm. Restore reopens
all dismissed findings. Scan again before dismissing. Like
`cvebeacon backup restore ID`, this replaces included managed folders. Select
**Skip managed files** or use `--no-managed` to restore only databases,
configuration and included keys. Dashboard restores preserve accounts and job
history. Review warnings and the safety identifier in the job detail. The old
folders remain in `restore-kept/<safety ID>/` beside the state database until
you remove them by hand. Restored web rows stay under manual control. To let
Auto manage them, run a complete Web detection, open **Changes** and confirm
the matching rows under **Manually managed rows**. If a restore did not
finish, run the displayed restore command again. See
[Backup and restore](BACKUP.md) for recovery steps.

### Optional Shodan host exposure

Host exposure lookups are off by default.
An account with `view` and `edit_sources` can enable
`sources.shodan_internetdb_enabled` under **Configuration → Sources**.
The client page then links to **Host exposure** if the client has an allowlist.
An account with `view` and `manage_web_assets` can enable lookups for that
client after acknowledging the current disclosure.

**InternetDB** needs no key. The public IP addresses of the client's allowlisted
web hosts are sent to internetdb.shodan.io (Shodan). Hostnames are resolved
locally; client names and inventory are never sent. Shodan returns open ports,
product CPEs, tags and CVE IDs it has recorded for each IP. Check
[Shodan's terms of use](https://www.shodan.io/terms) for your use case.

**Your Shodan account** is a separate choice. Check that your Shodan plan allows this use.
In **Configuration → Sources**, keep host exposure on, turn on
`shodan_account_enabled` and set `shodan_api_key_file` to an owner-only file.
Use **New secret value** to save the key. Never put it in the path field.
Environment variables can appear in process listings, so this key uses a file only.

On **Host exposure**, read and accept the account disclosure. This replaces
InternetDB approval for that client. Choose **Run lookup with your Shodan account**
each time. Only public IP addresses and the key go to `api.shodan.io`. No names
are sent. The lookup uses the key's account. CVEBeacon does not check your
plan or estimate credits. To go back, disable lookups and approve InternetDB again.

Lookups use only the client's currently attested web allowlist and send only
public unicast addresses. Private, loopback, link-local, multicast, reserved,
carrier-grade NAT, documentation and unique-local addresses are refused, as are
scoped IPv6 literals, Teredo, NAT64, IPv4-mapped and IPv4-compatible forms,
site-local space and 6to4 addresses embedding a nonpublic IPv4 address. A run
checks at most 32 hosts and 64 addresses, with at most four addresses per host,
starts at most one request per second and caches successful answers and
missing records for 24 hours per source. Only InternetDB retries a request, at most once.
Each request uses the normal HTTP client connect and read timeouts; there is no
separate run deadline. With up to 64 addresses at one request per second, a full
run usually takes about a minute or more.

Shodan data can be weeks old and is not verified. Only public addresses of
allowlisted hosts are checked, up to 64 per run. Hosts behind a CDN or shared
hosting show the provider's servers, not yours.

Starting a lookup creates a background job. The page shows
**Lookup running** while it is queued or running and the stored result with its
time afterwards. Only one lookup per client can be active. The same lookup can
be started from the command line with:

```console
cvebeacon --config CONFIG web exposure-lookup --client=CLIENT
```

Add `--shodan-account` for an approved account lookup. A different approval
stops the command before any lookup. Only InternetDB can run after web detection.
Normal inventory scans do not run host lookups.

Consent is stored in the dashboard account database, in the same transaction as
its audit row; the cached results file cannot grant consent. The operator switch
and consent are re-read before every DNS lookup and every HTTP attempt, including
retries. A backup restore resets consent by writing a new restore generation
before it changes anything; a missing generation file grants no consent, and
consent given before a restore stays inactive even
if the restore fails or rolls back, and the page asks you to review the
disclosure and consent again. Turning either off, or changing the
disclosure version, stops the run
before the next request with status `cancelled` (shown as "stopped: switched
off"). Turning the operator switch off stops
scheduled lookups even if clients remain opted in, and leaves the stored results
and last-run time visible. A 404 means Shodan has no record for that address.
Both sources show ports, tags, hostnames and CVE IDs. Only InternetDB shows
CPEs. CVE IDs link to the local CVE page when available. Account results can
also show **Last seen by Shodan**, the date Shodan last observed the address.
The lookup time tells you when CVEBeacon received the result. **Not supplied**
means a field was missing or unusable. **None reported** means the list was
empty after excluding IDs marked as not vulnerable. Neither confirms that a
host is safe. Results are unverified and never enter inventory, findings,
alerts or exports.

For account lookups, a refused key
(401 or 403, which can also mean your plan does not allow this use), plan restriction (402) or limit (429) stops the run. Finished
rows keep their times. **Not queried** marks skipped addresses. Check the
message before starting another run. There is no switch to InternetDB.
Enabling, disabling and each run are recorded in the chained audit log with the
client, actor, time, disclosure version and counts, including the number of
addresses actually queried, never with IP addresses or hostnames. A run-start
row is written before any DNS or HTTP request; if it cannot be written, nothing
is sent. Malformed stored results are shown as unreadable.

## 5. First scan

Run a complete monitoring scan and create an XLSX report:

```console
cvebeacon --config cvebeacon.toml scan --report xlsx
```

The run shares discovery for identical software targets. Each asset keeps its own history, so two assets with the same package and version can need different alias checks. Completed findings, source health, events, and pending notification work are committed together. A run that fails before commit does not appear as successful state. Notification attempts occur after this commit so failures can retry safely.

The first scan may be slow without an NVD API key because the default respects NVD’s public-client pacing guidance. Set the configured API-key environment variable to use a key; never put the key in TOML.

The scan summary counts assets without a conclusive result and names failed or
incomplete sources separately. An optional source can fail even when every
asset has a result.

Exit codes are `0` for a successful operation, `1` for a cancelled operation, a refused confirmation or a backup saved without its managed data, `2` for validation/operational failure, `3` for notification failure, and `4` for a scan with uncertain coverage or degraded sources. A completed scan can contain useful findings and still exit `4`; review its report and `source-status`. Notification failure takes precedence if both occur. `cvebeacon run` uses the same codes across its parts: any part failing gives `2`, otherwise a notification or delivery failure gives `3`, otherwise coverage warnings or degraded sources give `4`.

If another run holds the lock, the timer check (`run --if-due`) exits `0`
without starting work. For [monthly client workbooks](#monthly-client-workbooks),
`4` means there was nothing to compare and no ZIP was written.

If a stored finding cannot be read, the scan continues with the other findings.
It warns and reports incomplete coverage if the advisory appears again or
coverage for that asset is uncertain. Check the monitoring database.

Package/PURL identities, category and system grouping work in all four input formats; `examples/general.toml` demonstrates a mixed inventory. An optional `client` label assigns an asset to a client for alert and dashboard reporting; it never affects applicability or source queries. Assets with no client stay in scans and findings and can trigger alerts under the configured rules. No accounts or credentials are needed for core scans.

## 6. Queries and assets

`cvebeacon query` can check one component with just a state configuration.
To use **Manual query** without an inventory file, start the dashboard with
watch enabled or managed inventory set up (`managed = true` under `[inventory]`
works even when empty). In Product mode the dashboard normalizes names like
an inventory upload and shows the name it checked, while the command line
keeps your spelling.

```console
cvebeacon query --vendor "Example Vendor" --product "Example Product" --version "1.0.0"
cvebeacon query --ecosystem npm --product example
cvebeacon query --purl "pkg:npm/example@1.0.0"
cvebeacon query --cpe "cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*"
```

The version is optional. A PURL or CPE can include it. Without a version,
enabled sources check supported identities across versions within their limits.
Compare the installed version with each advisory.
Exit code `0` means the query ran. Check coverage and source status even if
the list is empty. A manual query saves no scan or history and never reads
or changes dismissals. A missing answer from an enabled exploitation list
leaves the status unknown unless another answer confirms a listing.
To save the product in the dashboard, choose **Add to inventory**, select a
client or keep **No client**, then preview the row.

Query a current inventory asset by ID:

```console
cvebeacon asset asset-001
```

These commands print JSON and do not mutate scheduled finding fingerprints or notification delivery state. Manual investigation therefore cannot suppress a later monitoring alert.

### Coordinate client contacts

[Client contacts](DASHBOARD.md#client-contacts) are off by default. Enable them
to see who is contacting each client on **Findings**. Choose **Client contacted**
once the client has been told by phone or email. You can record it later.
For each CVE, **Contacted** covers one client and **Reported** covers all clients.
A contact does not confirm a fix. It leaves alerts, work lists, risk totals,
ticket text and client reports unchanged.

### Keep a checked finding off the work list

On **Findings**, select **Dismiss**. Give a reason, explain it in one line
and choose a date. Confirm, then use **Open work** to hide dismissed findings.
**All**, exposure totals, alerts, reports and exports still include them.
Without a known version or exact commit, you can dismiss a finding for up to
seven days. This also applies to products detected on websites.

A listing on CISA, EU, VulnCheck or Shodan CVEDB KEV prevents dismissal,
as does ransomware use reported by VulnCheck or Shodan CVEDB. Every enabled
list must have answered **Not listed**. SSVC alone does not block dismissal.

The finding returns at midnight UTC on the chosen date. A scan ends the
dismissal sooner for a new KEV listing, ransomware evidence, a first or higher
CVSS score, rejection or a changed or disputed assessment. A conclusive
**Not affected** result also ends it. The comparison uses the previous
stored observation. Open the decision details to see why and when it ended.
For a new KEV listing or ransomware report, the reason names the source.
**Cannot dismiss** names the source too. Older reasons keep their original wording.
To end it yourself, choose **Reopen finding**.

If a scan sees a different version or identity, the old dismissal ends
even if that scan found no matching advisory. A backup restore reopens all
findings. Restoring a removed client reopens findings for the assets in its
restored inventory. Scan again before making a new decision.

A changed asset or product mapping also puts the finding on Open work, as do
eight days without confirmation. If an enabled KEV list had no answer
for the finding when it was last confirmed, it returns to Open work at once.
If EUVD has no record of a product, its findings can reopen after eight days.
Package advisories without a CVE cannot be dismissed while an enabled list
requires a CVE.
Use a named account with View and Dismiss findings. Keep explanations free
of secrets. See [permissions and date limits](DASHBOARD.md#dismiss-or-reopen-a-finding).

## 7. History and reports

Show material events, optionally filtered:

```console
cvebeacon history
cvebeacon history --asset-id asset-001
cvebeacon history --cve-id CVE-2024-0001 --limit 25
```

Run a fresh non-committing query and generate a report:

```console
cvebeacon export --format xlsx
cvebeacon export --format json --output report.json
```

XLSX reports contain Summary, Findings, Uncertainty, Evidence, Source Health, Identities, and Advisory Details sheets. They are generated on demand rather than maintained as a vulnerability mirror.
Each sheet records its row and column counts for read-only readers, including
`inventory inspect`. Row counts include the header.

JSON reports write one asset at a time to a temporary file. The finished
report replaces the previous file only after all assets have been written.

A missing or invalid CVSS score is unknown, even with a CVSS version or vector.
If the score was already unknown, this alone does not trigger a new alert.
Zero is a valid score. JSON reports use `null` for unknown scores. XLSX leaves
the cell blank.

An optional STIX 2.1 export is also available for OpenCTI, a SIEM or a data lake. It reads findings without changing them; its created-timestamp ledger is the only state write:

```console
cvebeacon export stix --output findings.json
```

It exports only affected or needs-review findings from the latest successful inventory scan, keeps client labels out by default, and uses deterministic UUIDv5 identifiers. See the [STIX export guide](STIX.md) for the mapping, `--client`, `--include-clients`, `--since`, and the limits of the bundle.

## 8. Applicability and coverage states

- `affected`: affirmative exact-version evidence supports applicability.
- `not_affected`: affirmative authoritative evidence explicitly excludes the version.
- `needs_review`: relevant evidence exists but version semantics are unsupported, incomplete, rejected, or conflicting.
- `coverage_unknown`: exact product identity or authoritative coverage could not be established.

`not_affected` is never inferred from zero search results. Human-oriented or custom version ranges are preserved but not forced through a generic comparator. A known-exploitation catalog entry is prioritization evidence; it does not by itself prove product-version applicability. EPSS is predictive and remains distinct from known exploitation.

A product or package row without a version cannot produce `affected` or `not_affected`. Using the commit identity is different: when the advisory's GIT ranges and membership evidence match the exact repository and commit, CVEBeacon can record `affected` without a release version. For a version-less product or package, CVEBeacon scans for every known CVE of the product and each finding is `needs_review` with the reason "version unknown: may be affected depending on the version". The NVD lookup uses the product's CPE with `*` in the version field, OSV uses the package identity without a version, and other enabled sources search by product as usual. A product-wide NVD response is capped at 2,000 CVEs per asset; when the cap is reached, source health reports the limit and coverage stays unknown rather than appearing complete. These findings still count on Findings and Assets, and they follow the same event and notification path as other `needs_review` findings.

SemVer and Python version ranges use their respective ordering rules. Generic product schemes and partial-version wildcards without a supported comparator require review. Package-native ranges additionally support declared ecosystem ordering; see [supported semantics](IDENTITY.md). Product punctuation is significant; automatic CPE resolution allows CPE underscores to represent spaces, but does not guess vendor aliases. Configure a verified mapping when names differ. Configured edition, update, and platform fields are retained. NVD AND/negated/environment-dependent configurations and CVE platform-scoped claims require review when the inventory cannot establish those conditions. A CPE API search hit alone does not prove the full configuration applies.

## 9. Material changes

Notifications are created for a new finding or a meaningful change to applicability, affected evidence, rejection/withdrawal state, CVSS, CISA KEV membership, EU KEV membership, or a comparable remediation-relevant claim. VulnCheck KEV is evidence and a badge only; enabling it does not create a material change. Upstream modification timestamps and ordinary EPSS movement are stored when available but do not independently trigger alerts.

Any change in the selected CVSS score/vector/version is material. When sources provide different scores, the highest reported base score and its associated vector/version are displayed together; the conflict and original metrics remain in the evidence. Reordering equivalent evidence does not create an alert. Schema 3 preserves legacy fingerprints and alias-only changes do not produce an upgrade alert storm. Changed source claims still produce material events.

Watch alerts, initial digests, `watch events` output, webhook documents and statements show which named clients are affected. A client is affected when the latest successful inventory scan recorded an `affected` or `needs_review` finding for the CVE on one of that client's assets. Needs-review clients carry a `(review)` marker. Assets with **No client** remain part of scans and alert-rule evaluation, while client impact summaries include only named clients. Alerts add a separate count line for matching assets with no client, and the statement variable `${unassigned_assets}` carries those counts without asset IDs. Client names are never sent to public sources.

## 10. Degraded sources and diagnostics

On **Home**, check the last successful scan and the latest attempt first.
Follow **Latest attempt** to investigate a failure. Check the last Watch
sync and any unresolved alert delivery failure on an enabled channel. For a systemd
timer, compare the [scheduled times and results](DASHBOARD.md#home).
If the scan is old or the latest attempt failed or is unfinished, Home shows
a warning and the last known counts. A zero says **Not known**, including
in the severity breakdown. Asset coverage warnings alone do not hide zeros.

If a scan stops unexpectedly, the next inventory run or timer check that
gets the scan lock marks the attempt as interrupted. A saved result stays
in the scan history.

If a stored scan is dated in the future, **Home**, `scan` and `run` show
its time in UTC. Check the server clock and run a new scan. Current results
follow the order scans were saved. Reports for specific dates and months
use the recorded times, so a scan can appear in the wrong period.

**Home** and **Findings** count one finding per asset and advisory. The same
advisory on two assets counts twice. Open **Affected findings** or **Findings
needing review** on Home to see matching findings for the current inventory,
including retained results. In **Findings**, totals cover every page matching
your filters. On a zero count, **Switch to CISA KEV** replaces the
applicability filter. Switching to **Needs review** or another applicability
list clears the CISA KEV filter. Both keep your work list and other filters.
Coverage links count assets without a conclusive result, including new assets
that have yet to be scanned.

Check **Last observed** for the date and any reason the result was retained.
Use **Filters → Observation** to choose **Latest scan**, **Retained**
or **Incomplete**. Check each asset separately. A failed attempt without
saved results leaves all current checks uncertain until a result is saved.
See [how to read the observation](DASHBOARD.md#check-when-a-finding-was-observed).

**Notification delivery** separates scan alerts from CVE watch alerts by
channel. Scan totals count findings, including those grouped into one row.
Open **Alerts** to see each alert's delivery status. Mixed outcomes show
channel counts. **Waiting** means queued and **Sending** means delivery is
underway. **Unsure** means the message may have arrived. Check the destination
before retrying. A report mark records a separate action. For waiting or failed
deliveries, select **Recent deliveries** to open the CVE's **Events** section.
**Latest recorded failure** shows the most recent failure time still recorded for
the matching channels. A retry can replace that time.
Expand the highest score to compare versions and vectors.
Select a filter chip to remove it.

Source health is recorded per asset and source. Home summarises observations by source and result with counts and oldest and newest check times; the asset page shows its per-asset rows. For generic product targets, an NVD failure degrades discovery coverage while independent evidence remains available. For exact packages, OSV alone decides applicability, so an outage of NVD, CVE List or EUVD does not invalidate it. The scan still counts as failed while one of these enabled sources does not answer. If EPSS fails, applicability can remain valid while the score is unavailable. KEV outages degrade prioritization enrichment. Notification channels do not depend on one another.

Empty independent product searches and disabled core sources leave coverage unconfirmed. KEV membership is `null` when unavailable, `false` when a healthy catalogue does not list the CVE, and `true` when listed. VulnCheck KEV is unavailable without a token; that state is `off: no token`, not a source failure. A Shodan CVEDB lookup cap or truncated discovery result is degraded health for that source only. None of these values implies absence of exploitation outside that catalogue. Reports are fresh query results; they do not contain notification delivery state. Inspect SQLite deliveries for channel acceptance details.

During a core source outage, monitoring still alerts on confirmed new CISA or EU KEV listings and higher scores in the stored CVSS version. It uses known CVE aliases if OSV is unavailable. A failed score lookup alone cannot lower a package's stored score. When OSV confirms a package is unaffected, the alert omits the earlier score. For an unchanged target, monitoring keeps the previous applicability decision during a core outage unless the record is rejected or withdrawn. If the installed version changes, a confirmed increase names the new version. Otherwise the earlier observation stays historical until a complete refresh.

When a scan keeps an earlier product assessment, a newer EPSS score for the same target and CVE still replaces the old one. This includes decreases. The score, percentile, date and evidence update together. A failed, missing or older answer leaves them unchanged. In Findings and on the asset page, open **Evidence and assessment** to see the EPSS date. It can be later than **Last observed**. EPSS alone creates no scan alert or history event.

If a later scan gets an older dated EPSS score for the same product and CVE,
Findings keeps the newer verified score. The scan report shows the answer
received during that scan, so the dates can differ.

When a core source or KEV list recovers for the same target, monitoring updates the evidence silently if applicability, rejection status, score, CVSS version and positive KEV listings are unchanged. Changes to affected versions still trigger alerts during an EPSS outage or a package metadata outage when OSV is healthy.

If a stored finding cannot be read, the scan continues with the other findings. It warns once and exits with incomplete coverage if the advisory appears again or coverage for that asset is uncertain. A complete observation can replace the damaged row. If the asset has left the inventory or a complete search no longer finds the advisory, the row stays in history without affecting the scan's exit code. The dashboard still flags incomplete totals.

Failed CISA KEV and EU KEV refreshes retain previous membership and its original evidence timestamps in monitoring state. Missing findings are never automatically resolved or deleted. Previously observed CVEs for the same product/version are refreshed even if discovery no longer returns them, allowing rejected records to produce material events. Source health must be read alongside stored findings. There is no persistent offline source cache; retained findings are historical observations, not fresh source responses.

Validate local configuration and state access:

```console
cvebeacon doctor
cvebeacon doctor --live
cvebeacon source-status
```

With an inventory, `doctor` shows scan history size, free disk space and estimated monthly growth under `space`. The time left covers history alone. Free up space if the next full backup cannot fit or less than a month remains. This warning leaves the exit code unchanged.

`doctor --live` also performs a bounded query against enabled public sources without committing scan state and returns a nonzero status if any check fails. Without an inventory, `doctor` checks the watch deployment instead: configuration, the watch and state data directories, watch database, channels, sources and the native schedule; it says that inventory checks are skipped and exits nonzero only for a real problem. `doctor` also stops with code `2` when an installed Extensions or Automation package does not match the Core version. `source-status` reports the latest persisted scan’s per-asset source outcome, including failed refreshes. When completion times tie, source status and the weekly coverage chart use the scan recorded last. An incomplete scan is recorded with run status `failed` and retains its source-health evidence and useful partial findings. Use `--verbose` for additional local diagnostics. Secrets and full webhook URLs are not printed.

Common failures:

- If `doctor` or `scan` cannot open the folder with client lists, it exits with
  code `2`. Check that the service account can enter and list the folder.
- `coverage_unknown`: verify vendor/product spelling and add a verified product mapping if CPE resolution is ambiguous.
- HTTP 429: keep default pacing, reduce concurrent external use, or configure an NVD API key.
- certificate errors: verify the host trust store, corporate proxy, and TLS-inspection CA; do not disable TLS verification.
- inventory mapping errors: run `inventory inspect`, then match the exact configured header names.
- notification authentication errors: verify environment variables, tenant consent, sender, recipient, and workflow ownership.

## 11. Teams notifications

`[notifications.teams]` and `[notifications.email]` are the scan-report notification sections. They are legacy, send scan findings, and read secrets from the environment. Watch alert channels use the separate `[watch.channels.*]` tables described in [watch mode](WATCH.md#channels); the two mechanisms are independent.

Create a Teams Workflow with the “When a Teams webhook request is received” trigger and an action that posts the received Adaptive Card to the intended channel or chat. Store the generated URL in an environment variable, then enable the channel:

```toml
[notifications.teams]
enabled = true
webhook_env = "CVEBEACON_TEAMS_WEBHOOK_URL"
```

Set the environment variable in the account that runs the scan and test it:

```console
cvebeacon notify test --channel teams
```

Treat the webhook URL as a secret. Workflow lifecycle and ownership remain Microsoft tenant administration concerns.

The Teams integration sends the secret URL without an Entra bearer token. Use a workflow trigger configured to accept that request mode; triggers restricted to tenant-authenticated callers require an authentication flow this integration does not implement. Test the actual tenant workflow before enabling scheduled alerts.

## 12. Microsoft 365 email

Register an Entra application, grant the Microsoft Graph `Mail.Send` application permission, obtain administrator consent, and limit mailbox scope with Exchange controls where appropriate. Configure only non-secret sender and recipient values in TOML:

```toml
[notifications.email]
enabled = true
tenant_id_env = "CVEBEACON_M365_TENANT_ID"
client_id_env = "CVEBEACON_M365_CLIENT_ID"
client_secret_env = "CVEBEACON_M365_CLIENT_SECRET"
sender = "scanner@example.invalid"
recipients = ["security@example.invalid"]
```

Set the three credential variables outside the configuration, then run:

```console
cvebeacon notify test --channel email
```

Graph HTTP 202 means Microsoft accepted the request for processing; it is not proof of final recipient delivery.

Enable both channel tables to send scan alerts independently to each channel. On split success, the successful channel stays accepted and only the failed channel retries on a later scan. Use `cvebeacon notify test` to test all enabled channels.

Remote acceptance and local SQLite acknowledgement are separate operations. A crash after remote acceptance but before local acknowledgement, or overlapping scanner processes, can produce a duplicate on retry. Delivery is at least once, not exactly once; run only one scheduled scanner per state database.

A scan sends at most five messages per channel. A Teams card holds up to
50 lines and an email up to 100. Long labels may be shortened and messages
may split earlier to fit. Confirmed findings come first, with known exploited
vulnerabilities ahead of the rest and higher CVSS scores first within each
set. Product summaries follow, starting with those that include known
exploitation. Other findings needing review come last.

When the backlog exceeds five messages, the fifth makes room for up to 20
product summaries and one other review item. It lists separate counts for
omitted confirmed and review events. Acceptance of that message also clears
the events counted as omitted. If a message fails, the next scan retries
the failed and unsent events. Open **History** for individual details.

### Products without a version

Open a client's inventory and look for **Version unknown**. It includes
detected products before the first scan and distinguishes inferences.
After a matching scan, follow the CVE links to check possible matches.
Ask for the installed version, record it in inventory and scan again.
In **Web assets**, the **Version unknown** notice appears on **Overview**
and **Products**. Choose **Review products and sites** to see where versions
are missing. After the first detection, Review proposes each eligible new
product found directly without a version at each site. With many sites you
may see **Review 4000 inventory changes**. Off and Auto leave these additions
to you. Inference alone never offers an addition.

In Off, Review or Auto, choose **Preview all eligible products without a
version** on Products to check all sites for that client. Check the list,
choose **Save to inventory**, then run an inventory scan. Auto can add
products with a detected version. It leaves new unversioned managed rows
to you because each site can add hundreds of possible matches to the scan
database. Adding them can produce one alert line per product and client.

After a manual or automatic removal, the next detection can bring a product
back. This also applies if a replacement inventory omits it. Choose **Ignore**
in Review to skip a proposal. If the version was unknown, finding a version
allows Review to propose the product again or Auto to add it.

When a missing version is the only reason for review, each product and client
gets one summary line. Unassigned assets appear under **No client**. A
summary might read

> No client · Acme / Widget, no version: 1,234 possible CVEs, 12 known exploited · CVE-2026-0005, CVE-2026-0004, CVE-2026-0003

The counts cover distinct IDs across the product’s assets. Up to three examples
appear, with known exploited vulnerabilities first and higher CVSS scores
first within each set. The known exploited count includes every match in the
group, even when its ID is outside the examples. Disabled optional sources
contribute no flags. Confirm the installed version to narrow the results.

Later alerts cover new or materially changed findings and any outstanding
delivery work. Other review reasons keep individual lines. The dashboard’s
**Recent changes** and **Recent scan deliveries** link each summary
to matching **Findings**. Each list examines up to 2,000 recent events or
deliveries and displays up to 20 lines. On longer lists, Home shows the
sample size and the total. At the limit, “at least” means the
count covers only the records examined. On Home, changes of
the same kind and risk for one advisory in one scan share a row. Open it for individual
changes or choose **Current findings** for today's inventory. **Shown** counts
only the changes in that group. **History** retains every event
and delivery totals still count events. Watch rules and single-CVE statements are independent.

## 13. Automatic scheduling

From the data folder, preview and install the four-hour schedule.

```console
cvebeacon schedule install --every 4 --dry-run
cvebeacon schedule install --every 4
```

Without a time or interval, `schedule install` asks for the interval in hours.
The preview shows the plan without installing it. Check any warning about another
configuration or program path. Installation asks before replacing that schedule.
For automation, `--every 4h --yes` skips the question and can replace another
installation's schedule.

Fixed times use `--times '07:00,19:00'`. Choose `--command scan|watch|both` or
keep the configured mode. Windows accepts 2 through 24 whole hours. Linux cron
accepts 2, 3, 4, 6, 8, 12 or 24. Check `schedule status` for duplicate runs.
`schedule remove` removes the managed cron block or Windows task. A systemd
timer runs independently. See [scheduling](SCHEDULING.md) for ownership and manual installation.

Ensure the scheduled account can read the inventory/configuration, write state/reports, reach source endpoints, and obtain notification environment variables.

## 14. Standalone use and upgrades

From the executable folder, run `.\cvebeacon.exe --config "C:\CVEBeacon\data\cvebeacon.toml" scan` in PowerShell or `./cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml scan` on Linux. Keep data separate. Before [upgrading](UPGRADING.md), stop jobs, verify a backup and copy any excluded files. Validate the inventory and preview the new schedule.

To open the [dashboard](DASHBOARD.md) with the same data, replace `scan` with `serve`.
Create the administrator before permitting remote access. Use HTTPS for remote sign-in.
On a new installation without accounts or a shared password, anyone on the computer
can access the dashboard. See [first sign-in](SETUP.md#dashboard-setup).

The default `operator` role can start scans, Watch runs, evaluations, deliveries
and channel tests. These background jobs have bounded logs and audited history.
Installing or removing the native schedule requires `manage_schedule` and a safe
host setup. The default `operator` role lacks this permission.

State schema version 3 retains version 2 scan-attempt and coverage metadata and adds an advisory alias index. Existing findings, material events, and delivery state are preserved transactionally. For rollback follow the [return steps](UPGRADING.md#return-to-the-previous-release) for the target version. Historical scans do not acquire invented coverage or attempt metadata.

### Export the account audit

Run `cvebeacon users export --from 2024-10-01 --to 2024-12-31 --format json --output audit.json`.
Both dates include the whole UTC day. Use `--format csv --output audit.csv`
for a spreadsheet. Choose a new file name. Keep the file private because it
includes account names, hosts and action details. Each export is recorded
after the snapshot, before delivery. A recorded export does not prove that
the file arrived. The export only reads audit fields. A name that somebody
typed at sign-in is included as stored.

Use JSON if the log is damaged. It keeps readable records and reports the
first broken link, even outside the period. CSV has no check result. An
unreadable field outside the period does not block export unless it is needed
to select the dates, check a link or record the export. If a date or a
selected row is unreadable, export stops. Run `cvebeacon users verify` and
keep a private copy of the database for investigation.

Save this as `check.py` beside `audit.json` and run `python check.py` there.

```python
import hashlib, json

with open("audit.json", encoding="utf-8") as file:
    audit = json.load(file)
runs = 0
for row in audit["rows"]:
    if "previous" in row:
        previous = row.pop("previous")
        runs += 1
    stored = row.pop("chain")
    text = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if hashlib.sha256((previous + text).encode()).hexdigest() != stored:
        raise ValueError(f"Mismatch at row {row['id']}")
    previous = stored
print(len(audit["rows"]), "rows in", runs, "runs. Whole log verified:", audit["verified"])
```

Each run starts with the stored value before its first row (empty at the
start of the log). If the clock moved back, rows outside the period can
separate runs. The check covers links within each run only. An empty period
has no links to check. `verified` reports the whole log check at export,
including rows outside the period. If false, investigate `broken_at`.

These checks detect edits that break a link. They cannot prove completeness,
authenticate the file or detect a database writer rebuilding the chain or
removing the newest rows. Keep a trusted copy elsewhere and compare matching
row IDs and chain values.
