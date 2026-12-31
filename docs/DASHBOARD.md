# Dashboard

For a new installation, start with [dashboard setup](SETUP.md#dashboard-setup).
With an administrator already set up, run `chmod 600 cvebeacon.toml` on Linux,
then `cvebeacon serve` from the data folder. Open the printed address on this
computer, normally `http://127.0.0.1:8787`. If the port is busy, add `--port 8788`.
Read [Network and security](#network-and-security) before allowing remote access.

Closing the terminal or pressing Ctrl+C stops the dashboard. Scheduled runs
continue separately. [Reopen the environment](../README.md#quick-start), run
`cvebeacon serve` again and check **Operations → Job history** before retrying.
Jobs that change the same data take turns with scheduled and command-line runs.
With Watch alone, add an inventory before starting a scan or combined run.

## Keyboard and screen readers

Press Tab, then Enter on **Skip to main content** to go past the navigation.
On a small screen, open **Menu** with Enter. Escape closes it and returns
focus to the button. Use Enter or Space to open and close a section.

On phones, wide lists such as **CVE explorer**, **History** and **Audit**
show labelled fields together for each entry. Read down the page to see
all the fields. This also works in **By technology** on the technology report.
These lists use the same labels on paper so the last columns fit on the page.
For tables that still extend beyond the screen, Tab to the outline and use the left
and right arrow keys to scroll. Screen readers announce the table name.
After you submit a form, look for the focus outline on the error message,
the field to correct or the next heading.

## Home setup checklist

Home links the next unfinished step to **Getting started** at the bottom of the page.
The checklist uses the current configuration
and recorded activity. It does not save or dismiss checklist state. The list
opens when a step is unfinished or needs attention and otherwise starts
collapsed.

With a configured inventory file, web snapshots, or managed inventory enabled
explicitly or already in use, start by adding an inventory. Then download Watch
data, set up and test an alert channel, choose a rule, set a schedule and make
a backup. With Watch alone, the inventory step comes after the rule.
On an empty installation, people who can manage inventory can also choose
**Add inventory** beside the first Watch step. A scan can start as soon as
you save the inventory.

The inventory step is Done when a configured file exists, an enabled
managed inventory file exists, or an enabled web snapshot directory contains a
snapshot file. Its detail reads “Inventory file found.” The check does not
read the inventory. If a snapshot folder cannot be listed, Home shows Unknown;
individual snapshots that fail validation are skipped and make the scan incomplete.
Check scan status at the top of Home. A client is optional. A no-client-only inventory can complete
the step. With no inventory, the step stays To do and links to the
**Add inventory** page. When managed inventories are disabled, it instead
links to Inventory settings; viewers without permission see a hint to ask
someone who can enable managed inventories or configure a shared file. If the
check cannot read its state, the step
says it could not be checked. A **Done** badge means only that the condition
for that step is recorded. It does not mean CVEBeacon found every flaw. For
example, Watch needs a recent sync without failures and a result for each
selected source. In baseline mode the first run sets a starting point.
Run Watch again to check for changes and complete the step.
A newly selected source says **Not synced yet** until its first sync.
The rule step checks for an enabled rule and channel. When Watch
is off, the rule stays configured but sends no alerts.
If you cannot open Schedule, ask an administrator for the run times.

The channel step uses the latest recorded test for each enabled channel.
For [Jira](WATCH.md#jira), **Check Jira access** checks the account, project,
permissions, issue type and required fields. No ticket is created.
For other channels, a successful test means the service accepted the message.
Open the destination and confirm that it arrived. Failed tests need attention. Test
results come from dashboard job history, which retains the last 200 finished
jobs, including failures and cancellations, so older tests eventually leave
the history.
The step is Done when at least one enabled channel's latest test was accepted
and no enabled channel's latest test failed. If several channels are enabled,
the count shows how many have an accepted latest test; every channel does not
need a test for the step to be marked Done.

To add an alert destination, open **Configuration → Alert channels → Guided
setup**. Choose a channel type, fill in its fields, review the proposed change,
and confirm it. The wizard then offers a test. The full form remains available
for options the guided setup does not cover. A successful test reports service
acceptance, not receipt by a person.

The **Test a channel** card on **Operations** can also send a labelled test
without changing alert delivery state. A test runs one at a time in its own
job lane and can finish while a scan or watch run is active. Its result page
shows whether it is waiting, sending, accepted, failed or cancelled, and links
to the job log. An accepted message still needs to be checked at its
destination.

## Home

Use **Shortcuts** beside the Home heading to choose what you do most often.

- **Home / personal** links to assets and gaps in scan coverage.
- **Small business** links to current findings and reports. Viewers without
  report access get finding history. With accounts, the findings link opens
  outstanding work.
- **Multiple clients** links to client progress and previous reports to clients.

Without an inventory, the first two choices link to Inventory and Alerts.
The choice changes only these links. All warnings, totals and access rules
stay the same. The browser remembers the choice for this site across logins.
Select **Default** to clear it and restore the Client progress shortcut.
With browser storage blocked the choice lasts for the page visit. Without
JavaScript the default shortcut remains available.

**Needs attention** shows up to three open findings for the current inventory.
Affected findings come first, followed by possible matches that need review.
Within each group, known exploitation takes priority, then higher CVSS scores.
Known exploitation means the vulnerability appears on a monitored list.
It does not establish that an incident occurred on your system.

Select a row to see the specific asset, assessment, next step and evidence.
The affected and review counts open their respective lists. Dismissed findings
still count toward exposure. Check the scan date, any coverage gaps and delivery
warnings before treating an empty work list as a clear result.

**Home**, **Alerts**, **Findings** and **Assets** are together at the top
of the menu. Assets show product names, client and system context alongside
the exact ID. Search by ID to distinguish installations with similar names.
**Asset history** uses the labels saved at the time of each observation.

On a client inventory page, the first three highlighted findings come from
the last successful scan, including any subsequently dismissed findings.
The alphabetical list below stays available. In **Web assets → Products**,
a collapsed group can show the highest recorded severity and the number of
product rows with CVEs on this page. Several products can share a CVE.

Home starts with the last successful full scan, its age and the latest attempt.
When two scans share a minute, their times include seconds in the same view.
This also applies to Recent changes, History, Job history and Client progress.
Before the first scan, **Run a scan** opens **Operations** if you have an
account with run permission. Otherwise the link says **View operations**. In watch-only mode,
Home offers an inventory link and keeps the Watch counts visible.

**Latest attempt** shows when the scan started. It includes scans run outside
the dashboard. A scan can save a full result before a later step fails.
Follow the link to **Sources** for incomplete coverage or **Operations**
to check jobs and run the scan again.

If a scan stops without recording its outcome, it can still say **Running**.
The next inventory scan or timer check that gets the scan lock marks it
**Interrupted**. **Detected** is when CVEBeacon noticed the interruption.
Home also says whether the scan saved a result. Use one path for the state
database. If it has multiple hard links, CVEBeacon skips automatic recovery
because another scan could be using a different lock.

Current results follow the order scans were saved. If the server clock
moves back, a newly saved scan still replaces the previous result. Views
that require a successful scan keep the last successful result until
another succeeds. Home warns about future timestamps. Check the server
clock before using reports for specific dates or months.

**Last Watch sync** shows when the last recorded sync started. If a source fails,
Home names the sources that failed and those that updated. **Check sources** opens
the results for each source. After a baseline or a completed NVD import,
other sources keep updating during an NVD outage. Watch can still alert on stored CVEs.
The next sync resumes NVD from the last saved window.

**Last delivery failure** shows the newest unresolved scan
or Watch alert failure on an enabled channel. Removed or disabled channels
still count in the delivery totals below. A successful retry clears the failure.

Open **Operations** to retry. With run permission, choose **Scan inventory**
to retry scan alerts or **Deliver pending alerts** for Watch alerts due for
another attempt. Watch skips deliveries still waiting for their retry time
before it fills a batch, so they cannot delay alerts that are ready. If Watch shows **Gave up**, fix the channel first. Someone
with retry permission can then choose **Retry failed deliveries**. This
retries all failed Watch deliveries on enabled channels. Either retry can
cover several CVEs. Check the destination before choosing **Retry Unsure
deliveries**. A message may arrive twice.

When a schedule is paused, Home shows the pause time if the timer saved it.
Home skips missed-start warnings while paused. Anyone with `manage_schedule`
can follow **Open Schedule** to resume automatic runs.

With dashboard timer control, check **Last scheduled start** and the estimated
**Next scheduled run**. Home warns when a scheduled start is at least 30 minutes
overdue. While another run holds the lock, Home shows **A run is in progress**
instead. The timer tries again at the next check. After you save a schedule,
Home allows 30 minutes for the first check. If the server clock falls more
than five minutes behind the saved schedule history, Home explains why
scheduled runs are skipped. Check the server time. If it is correct, save
the schedule again. Home flags failed timer checks
separately. An idle check can succeed without starting a scan. Check the
scan and Watch results separately. For a direct systemd timer, Home shows
the timer start, service result and next run in server time.
**Finished with warnings** means the service returned exit code 4. Check
**Latest attempt** to see whether the scan finished or coverage was incomplete.
Cron provides no run history. A manual scan cannot confirm that a schedule ran.

**Affected findings** and **Findings needing review** count one finding per
asset and advisory. The same advisory on two assets counts twice. Both the
latest scan's asset record and the finding must match the current asset ID,
client, site, product identity and version. These counts include retained
findings for matching assets. Open a total or its **latest**, **retained** or
**incomplete** count to see that selection in **Findings**. A possible match
for a product with no known release needs review.
**Assets with unknown coverage** counts inventory assets whose latest scan does not establish
coverage, including assets with no matching scan observation. Select that card
to open **Coverage** filtered to **Coverage unknown**.

A compact row below the cards also shows **Assets**, **Assets needing coverage review**,
**CISA KEV CVEs**, and **EU KEV CVEs**, plus **VulnCheck KEV CVEs** when that
source is on. The KEV counts cover findings for the current inventory. Each
primary CVE ID counts once. A match can come from an alias. The asset count
includes each affected asset once per list. **Listed** describes list membership.
If the latest scan did not confirm every affected finding, a breakdown shows how
many are **latest**, **retained** from earlier scans or **incomplete**. One asset
can have several findings.
Open a positive CVE count to see all matches, including those needing review.
**Assets needing coverage review** counts only assets whose coverage was
marked Needs review, independently of any findings needing review. The link below the main cards adds
these to **Assets with unknown coverage** and opens both groups in Coverage.
Scan-dependent counts say **Not known** before the first
scan. When the result is over 24 hours old, its time is unreliable, or the
latest attempt failed or is unfinished, one warning at the top says so. Counts
above zero then still show the last stored result. A zero says **Not known**
instead. The inventory size and delivery
history are independent of scan freshness. A zero for affected findings means
no match was recorded for the current inventory. It cannot prove full coverage.
Reload Home if the inventory changes while the page loads. Home flags
incomplete totals if it cannot read a finding's summary.

**Recent changes** shows the recorded client and flags KEV listings from
CISA and EU, plus VulnCheck and Shodan CVEDB when enabled.
Home shows the newest scan first, then the highest risk. Within one scan,
changes of the same kind and risk for one advisory share a row. **Shown** counts
only the changes in that group. Open the group for individual changes.
**Current findings** shows that advisory in today's inventory. Recent changes
and recent scan deliveries each show up to 20 lines from the latest 2,000
visible records. Larger lists show how many records were considered and the
full total. **History** lists the individual events, up to 200 per page.
**Older events** appears only when more events match.
**Notification delivery** follows. Scan alerts
and CVE watch alerts have separate totals by channel and state, failures first.
A scan failure total links to **Recent scan deliveries** only when the table
shows every failed delivery for that channel as an individual row. Scan totals
count individual findings even when a recent row groups several together.
Watch totals open **Alerts** with **Channel** and **Delivery state** selected.
Report and withdrawal notices are excluded.
**Watch deliveries needing attention** counts each waiting, sending, failed,
abandoned or uncertain delivery once. **Gave up** means automatic retries have stopped.
Service acceptance does not confirm that a person received the message.

After a scan, **Affected findings by severity** shows the current CVSS
severity mix for findings marked affected in the current inventory. Its
horizontal bars and data table show counts for Critical (9 and above), High (7
and above), Medium (4 and above), Low (above 0), None (0), and Unknown score
(no score). A missing score is not counted as zero. This is a snapshot of
current findings, not a history or trend. A valid inventory with no affected
findings says **No affected findings recorded for this inventory.** The chart
uses the same inventory, scan, and stale-data states as the first three cards;
it does not show bars or zero counts when the data cannot be checked. Bars from
an old, failed or incomplete scan keep positive counts. Each band that would
show zero says **Not known** in the chart and its table.

Next to it, or below it on small screens, **Coverage warnings by week** shows the latest scan recorded in each
of the last 12 weeks. Each point is the count of assets whose result was marked
needs review or coverage unknown. A completed run plots its count as a solid point.
A failed run with coverage warnings plots its count with a hollow point; when
any plotted point comes from such a run, a key inside the chart says **Count
from an incomplete run**. Only the latest plotted week shows its count on the
chart, for example **4 (incomplete run)**. Every point names its week and
value on hover, and the data table gives the full value for every week. A failed
run with no coverage warnings is not plotted: the week is a gap and its table
cells say **Incomplete**, never 0. Weeks without a scan are gaps instead of
zero. The data table lists every week in the window and marks weeks with no scan
**No scan**. These are counts, not percentages of the inventory; a change to the
inventory can change them. If all scans are older than the window, the chart says
**No scan recorded in the last 12 weeks.** Before the first scan or without
inventory, Home omits both empty charts. If the inventory or scan database
cannot be read, the cards and charts say **Could not check**. Readable partial
web snapshots still count.

**Source observations** groups the latest scan's source health into one row per
source and check result, problems first, with the number of assets and the
oldest and newest check times. Per-asset source observations are shown on the
asset page. On a phone, each source's freshness and check times appear below
its result.

## Views and investigation

- **Alerts** lists the newest matches first. Delivery and the client report mark are independent. **Waiting** means queued. **Sending** means delivery is in progress. **Queued delivery** checks the selected channel. Without a channel, **Yes** means at least one delivery is waiting and **No** means none is. **Unsure** means receipt is uncertain. Mixed outcomes count all matching channels.
  For Jira, select the ticket key beside the delivery in **Alerts** or **Events** to open it. A closed ticket still counts as delivered.
  For waiting or failed deliveries, **Recent deliveries** opens **Events** on the CVE page. The list shows the latest 50 alerts and up to 20 channels per alert. When more exist, it shows the totals and links to the full alert list for that CVE.
  **Latest recorded failure** uses the most recent recorded time among matching **Failed** and **Gave up** deliveries. The time includes matching channels beyond the 20 shown on the CVE page. A retry can replace a failure time. Waiting alone does not mean a delivery failed.
  Expand the highest CVSS score to see all scores, versions, providers and vectors. Remove a filter with its chip or use **Clear all**.
- **Findings** counts matches across all pages. **CISA KEV findings** counts matches per asset and advisory. **CISA KEV CVEs** on Home counts each CVE once. A zero applies to the current filters. **Switch to Needs review**, for example, replaces the current applicability filter. The list groups findings by client and asset, with 100 results per page. Findings checks summaries for its totals and full details for the current page. Findings and asset pages show readable findings with a warning if any checked data is unreadable. An invalid score or catalog value appears as unknown and the finding stays visible.
  Findings and client pages can reuse the same summaries for up to 30 seconds while the scan database stays unchanged. Each request checks the current inventory and applies your filters again.
- **Coverage** lists current assets with no conclusive scan result, including assets awaiting their first scan. Only asset filters apply. **Back to findings** restores the original finding filters and page. **Clear all** removes every filter and keeps Coverage open.
- **Assets:** search all current inventory assets, including dashboard uploads, and inspect an asset's source observations, coverage and stored findings. Each page lists 100 assets. On a phone, each asset's labelled values appear together in one block. Search covers the whole inventory. Assets and Findings accept both a saved site hostname and its system ID. A changed version or removed asset leaves its older observations explicitly labelled as historical.
- **History:** browse material events, filter exact asset/CVE identifiers, and open the evidence saved with an event. Older-event links provide access beyond the first page.
- **Manual query** checks one product or package, even in watch-only mode. It uses the same engine as the CLI. It saves no results and does not change alerts.
- **Reports:** query the current inventory and download an XLSX or JSON report using the existing reporting functions. Exports do not commit monitoring state. Check the report's coverage and source-health fields even when the download succeeds.
- **Sources:** view cached observations from the latest recorded scan, including check result, retrieval time and available source timestamp. **Answered** with **Product not identified** means NVD responded but could not identify a unique product. Check the product name or supply a product mapping. Opening this page does not contact the sources.
- **Operations** runs scans, Watch tasks, retries and channel tests. Turning Watch off hides the combined job, Watch jobs, channel tests and CVE refresh and delivery actions. **Current and recent jobs** shows the last failure of each kind in the retained job history until that task succeeds. Cancellation leaves the failure visible. Finished scan jobs link to the latest findings when results were stored during or after the job. The link identifies later scans and flags incomplete coverage. If only an optional source fails, the job succeeds with an optional source warning. Check the job log for the source name.
- **Backups** shows the backup count, last backup time and age, scan history size and free space on each disk. After two backups at least seven days apart, **Status** estimates how many months of history alone will fit. Ask an administrator to free up space if a warning appears. Administrators can [create, verify, download, prune and restore backups](BACKUP.md). Creation, verification and restore follow the usual background job and run-lock rules.
  **Compress scan history for this backup** is off by default. It affects only
  the selected copy. **Status** compares uncompressed sizes and shows the
  temporary space needed for both choices. The table shows the stored size
  and marks compressed copies. Keep a verified uncompressed backup for
  CVEBeacon 0.5.0 or earlier. See [space and compatibility](BACKUP.md#compress-scan-history).

### Check when a finding was observed

**Current inventory only** selects matching assets and versions. Their findings
can come from different scans. Check **Last observed** beside each finding.
Open **Filters → Observation** to narrow the list.

- **Latest scan** shows findings confirmed by a complete check of that asset.
  Another asset's failure, a delivery problem or a running scan does not undo
  that check. Check the date above the list.
- **Retained** shows older findings the latest stored scan did not confirm,
  including results kept after a failed check. A skipped advisory may still apply.
- **Incomplete** shows findings returned by the latest stored scan when
  the asset check was partial or its details were missing.

If a later attempt fails without saving results, findings from the last
stored scan move to **Incomplete**. Older retained findings stay **Retained**.
Starting a retry leaves that warning in place until the scan saves a result.

An earlier **Not affected** result cannot rule out a current problem.

### Client contacts

Client contacts are off by default. Turn them on to see who plans to contact
a client and who has already done so. For each CVE, **Contacted** covers one
client and **Reported** covers all clients.

An administrator can enable **Client contacts on Findings** under
**Configuration → Dashboard and sign-in**. Saving reloads the dashboard
and signs everyone out. If you edit the file instead, set
`client_contacts = true` under `[dashboard]` and restart the dashboard.
Turning it off hides the controls and keeps the entries in **Audit**.
Turn it back on to see entries that still match.
Before returning to 0.5.0 or older, remove `client_contacts` from
`[dashboard]` even when it is `false`.

On **Findings**, refresh the page and look above **Evidence and assessment**.
**Unclaimed** means there is no current entry. Check with your team if unsure.

1. Choose **I'll contact the client** and wait for **Contacting** with your
   name. If someone else claimed it, check with them. Choose **Release claim**
   if you cannot reach the client. A claim expires after 24 hours.
2. Choose **Client contacted** only when the client has been told, for
   example by phone or email. An attempt alone does not count. You can
   record it later without claiming it first, while the CVE is still listed
   for that client. The time shown is when you
   saved the entry. CVEBeacon sends nothing.
3. Use **Undo entry** for a mistake. Only the person who claimed the contact
   can finish it. You can release your own claim or undo your own entry.
   Administrators can do either for anyone.

Named accounts with `view` can see names and UTC times. Changes also need
`report`. The default operator and administrator can make entries.
One entry covers one named client and one exact CVE across all matching
assets, including dismissed findings. **View all matches** removes other filters.
Unassigned assets and advisories without a single clear CVE have no buttons.

A newer scan with the same matches and CVE details keeps the entry. The details
come from Watch. With Watch off they are the CVSS score and the CISA, EU and
VulnCheck KEV listings from the scan. With Watch on, only VulnCheck comes from the scan.
When matches or details change, check the earlier contact under **Unclaimed** before contacting
the client again. Even a revised CISA deadline can move an entry there. Watch can also
receive a score or an exploitation listing before the full CVE record.
EPSS and routine timestamp changes alone leave entries in place.

Run a fresh scan after moving, renaming or restoring a client. Reusing an
archived name and the same asset IDs does not transfer entries. A change in
capitalization alone keeps the same client. When some assets change, the
earlier name and time stay visible under **Unclaimed**. If no asset has stayed
the same, or the scan is incomplete, the page only says that an earlier entry
cannot be matched. Ask your team. Its name and time are in **Audit**.

While a scan runs, or after one was interrupted, you can see who is contacting
the client. The buttons return after the next completed scan.
If your session ends while saving, sign in and check Findings again.

**Audit** records **Contact claimed**, **Client contacted** and **Contact entry cleared**
with the client and CVE. Audit exports include these actions. Protect the
account database. The audit check cannot detect direct changes to the
references that select current entries.

### Dismiss or reopen a finding

**Findings** starts on **All**. **Open work** hides dismissed findings.
**Dismissed** lists them. Home, Clients and the exposure totals on Findings
include dismissed findings. Open an exposure count to see all matching findings,
then select **Open work** to hide dismissals. Alerts, reports, exports, STIX
and command line results also include dismissed findings.
Home counts dismissals for the current inventory covered by the latest scan.
The **Dismissed** and **Open work** links on Home keep that inventory filter. On Findings, clear the current inventory
filter to include historical dismissals.

On Findings or an asset page, choose **Dismiss**. Pick a reason, explain it
in one line (up to 500 characters), choose a date and confirm. The default is
30 days. Choose tomorrow through 90 days from today. Without a known version
or exact commit, the default and limit are seven days. The finding reopens at
00:00 UTC on that date. To reopen earlier, explain why and choose **Reopen finding**.
Viewers and people looking at an ineligible finding see **Decision details**.

To start a dismissal, the latest scan must have confirmed the finding as
Affected or Needs review. The observation must be at most eight days old.
Every enabled KEV list (CISA, EU, VulnCheck and Shodan CVEDB) must have
answered **Not listed** for that finding in the same observation. Shodan
CVEDB must answer for every CVE on the advisory. A CVE it does not know
yet has no answer. An advisory without a CVE stays open while any enabled
list requires a CVE.
A listing, ransomware use reported by VulnCheck or Shodan CVEDB, rejection
or disagreement about applicability prevents dismissal. Active exploitation
reported by SSVC alone does not block dismissal. Different CVSS ratings alone are fine. You review the highest score.

A scan ends a dismissal when it finds a new KEV listing or ransomware evidence,
a first or higher CVSS score, rejection, disagreement about applicability,
a change between Affected and Needs review, or a conclusive Not affected result.
Each scan compares the fresh result with the previous stored observation.
For example, a score that falls from 7 to 5 and then rises to 6 ends the
dismissal at 6. A positive result from an optional list counts even during
a source outage and even if it creates no alert.

Changing the observed client, site, software or version ends the dismissal
even when that scan omits the advisory. Changing the CVE attached to an
advisory also ends it. Returning to the original observation requires a new
decision. All findings stay open during an unfinished restore. After a
restore, a gap in scan history or a scan by an older release that cannot
track these answers, run a new scan and make a new decision.

Home and Findings link to dismissals ended in the last scan. The finding
shows the most recent relevant change and its time. New reasons name the
KEV list or the source reporting ransomware use. **Cannot dismiss** shows
the same details for current findings. Older reasons stay as recorded. The same listing on
consecutive scans counts once. The account history shows the latest 50 decisions
by people and the total for the matching identity.

If CVEBeacon cannot read the inventory to verify the asset, the finding stays
open until it can verify the dismissal again.
The finding appears open while the asset or its product mapping differs.
It also appears open once the stored observation is more than eight days
old. If a scan keeps the previous observation during an outage, its age
and its CISA KEV and EU KEV answers stay with it.

If any enabled list did not answer in the stored observation, the finding
appears in **Open work** immediately. An earlier answer, an answer for
another advisory or a scan with that list switched off does not count.
The finding names the missing list, even if that list has answered for other
findings since. Open work also shows a count when this affects several
dismissals. A scan that confirms the finding and gets all the negative
answers restores the dismissal automatically if it has not ended or expired.

A lower or missing score, an outage alone and Watch updates leave the decision intact.
If a later scan replaces a stored Needs review result with Affected, that
change ends the dismissal even when a disabled source has just returned.

A named account needs `view` and `dismiss_findings`. Only administrators
have both by default. Viewers see names, reasons and dates. Only viewers with
`dismiss_findings` or `view_audit` can read explanations. Keep secrets out of
them. Account backups include the history.

## Operations and background jobs

Operations run as short-lived children of the same `cvebeacon` executable with the same configuration and exit codes. The dashboard request returns immediately; the job page shows `queued`, `running`, `succeeded`, `failed` or `cancelled`, together with the queue and start times, end time, exit code and its documented meaning. A running or queued job page refreshes with a meta refresh, and only a bounded tail of the log is shown.
For backup jobs, anyone with `view` can see the status and who started the job.
Only administrators can read the result message and log.

If a stored finding cannot be read, the scan continues with the other findings.
It warns and reports incomplete coverage if the advisory appears again or
coverage for that asset is uncertain. A complete observation can replace the
damaged row. Until then, the dashboard flags incomplete totals.

A missing or invalid CVSS score is unknown, even with a CVSS version or vector.
If the score was already unknown, this alone does not trigger a new alert.
Zero is a valid score. Scan reports use `null` for unknown scores in JSON and
leave the XLSX cell blank.

**Single flight.** Data-changing operations take a persistent `cvebeacon-run.lock` beside each canonical storage location they write. Inventory scans lock `[state] database`; watch operations lock `[watch] database`. Combined runs take both required locks in sorted canonical path order, release any partial acquisition on failure, and take a shared-directory lock only once. Inventory-only or watch-only runs take only the applicable lock.

| Command | Storage locked |
| --- | --- |
| `scan` | Inventory state |
| `run` | Inventory state when a configured or uploaded inventory is available, plus watch storage when watch is enabled |
| `watch sync`, `watch evaluate`, `watch run` | Watch storage |
| `watch notify`, including retry variants | Watch storage |
| `watch report`, `watch unreport`, dashboard report/unreport | Watch storage |
| `watch notify test` | None; sends a labelled test without changing delivery state |

Configurations sharing either storage location therefore coordinate even when their other location differs. If another run holds the lock, the timer check (`run --if-due`) exits `0` and tries again at the next check. Other interactive or scheduled CLI commands print `another run is in progress`, name the holder when available, ask you to wait, and exit `2`. A dashboard-supervised child instead uses internal exit `75` to request a queue retry within its original deadline. Cancellation from the Operations page is offered only for a verified dashboard holder. Other lock failures are operational errors. Dashboard probes are advisory; the child takes the authoritative locks. The operating system releases locks on process exit.

**External runs.** Anyone with `view` can see an **Active run** panel for a scheduled or command-line holder, including its account, host, PID, UTC start time, short command label and elapsed seconds. External runs have no dashboard cancel button. Holder records are published atomically in owner-only `cvebeacon-run.lock.owner.<token>.json` files beside each lock and removed before release; full command arguments and credentials are never recorded. An opaque acquisition token in the lock, the lock inode and a live record lease bind the private record to its holder. Only these verified records identify a contended holder. Before a new record is ready, including when an older version left tokenless inline metadata, Operations shows an active run with identity unavailable. Legacy records remain observable as stale or unknown only while the lock is free. Existing files are never replaced. When permissions, unsupported hard links or link limits prevent private publication, monitoring still runs with holder identity unavailable after rollback completes. Rollback attempts every owned file and handle, retries a transient cleanup refusal once, and stops the operation if fallback cleanup remains incomplete. A write failure remains an operational error even if cleanup also fails; refused deletion can leave private artifacts, but no successful fallback is reported. Other accounts may share the lock without being able to read private identity fields.

Windows operational storage must support protected owner-only ACLs, such as NTFS. The hard-link fallback does not relax ACL validation; storage without those privacy guarantees is unsupported.

Operations observes existing lock files without creating storage. Missing locks are omitted. An unsafe or inaccessible lock is shown as unavailable without hiding the page. A busy lock always means an active run, even when its identity is unavailable. A free lock's record for a dead local process is labelled stale. The next holder of the run lock removes old owner files only when it can verify that the process has stopped and the file belongs to this lock on local storage. Operations leaves the files alone.

Operations shows whether monitoring is “Scheduled automatically”, “Paused”, “Unknown” or “Not scheduled”. This label covers managed cron, Windows Task Scheduler and a matching systemd timer. Status is cached for 30 seconds with a two-second command timeout. Full scheduler details remain on the Schedule page behind `manage_schedule`. Dashboard schedule changes invalidate the cache. The Operations overview does not predict the next execution time.

**Queues and channel tests.** Manual jobs that need a held storage lock remain queued and show “waiting for &lt;holder&gt; to finish”. They wait up to six hours from submission before failing with the holder conflict message, and can be cancelled while waiting. If another run acquires the lock between the dashboard probe and child launch, the job returns to waiting within its original deadline. Only the child's explicit lock-contention outcome is retried; validation failures remain failures. Queued jobs show their position within their lane and the job ahead of them on Operations, job history and job detail pages. State-changing jobs run serially. Watch channel tests use a separate lane with one test at a time, so they can complete during a long scan or watch run. They retain the same job history, cancellation and audit behavior. Channel tests are offered only when watch is enabled. Web detection, including `--plan`, still takes the inventory lock and uses the main lane.

**Cancel.** Cancelling a running job sends the documented interrupt: `SIGINT` to the command's process group on Linux, or `Ctrl+Break` on Windows. The CLI handles both interrupts through its cleanup path. Windows jobs require a console and a separate process group; console-less operation is refused. After three seconds without exit, the dashboard terminates the child, waits another two seconds, then kills it if necessary. Forced termination is labelled explicitly because cleanup is not confirmed. An interrupt the dashboard did not request, such as an external break or a running-job dashboard shutdown, is reported as an external interrupt rather than a cancellation and its audit entry names no cancelling account. Capture failures and orderly dashboard shutdown also stop and reap the child, including when cancellation bookkeeping fails. Queued rows whose cancellation cannot be saved remain stored for restart recovery. A queued job can be cancelled before it starts; cancellation records the requesting account separately from the starter.

**History.** Job history shows all queued and running jobs alongside the last 200 finished jobs. The last 200 terminal jobs are kept in `dashboard-jobs.db` inside the private `dashboard-jobs/` directory beside the state database, with the job logs in the same directory. Active jobs and logs are never pruned. At most 20 jobs may be queued or running; further submissions receive a conflict response. The directory is created 0700 on POSIX or with a protected owner-only ACL on Windows, and an existing directory that is accessible to other accounts is refused. The database and log files are created owner-only, without following links. Existing linked or non-regular log files are refused. Every job start, cancellation request and outcome is appended to the chained account audit trail with its job identifier and operation. Failed outcome appends stay pending and are retried independently, and their rows and logs remain retained. Transient storage or audit failures are logged and retried with a delay capped at five seconds; later jobs can still run once storage recovers. A dashboard restart marks jobs that were still queued or running as failed, because the tracking process no longer exists.

**Full history.** Operations asks for confirmation before a first Watch sync
that would download the full history. It reads the last saved settings without
changing the database or waiting for a running sync. If the settings cannot be
checked, Operations says so and still asks for confirmation. Confirm only if
you are ready for a download that could take hours. On phones, each start
button appears below its task description.

## Client web technology detection

**Web assets** is its own section in the sidebar. The client switcher lists up
to eight saved clients and shows the total when there are more. Use **All clients**
to find another client. **Overview** summarises the
client's sites, detected products, latest detection, inventory changes and next
actions. In **Next steps**, choose **Review products** to see only products
that need review. The list also points to expired or soon-to-expire site
authorisations, incomplete or old detection results and missing products
that still need a decision when sync is off. It suggests adding ready products
only when managed inventories are on.
**Sites** holds the saved list, add and change forms and bulk import.
**Detection** holds the plan and run controls, the latest run summary with its
notes, the entries to review and the latest detection job in retained history. **Products** holds the
product summary, filters with active chips, the By site, By technology and By
category views, the inventory and report-mark actions and the review hints.
**Changes** holds the inventory sync settings and the proposed additions,
version changes and missing products. **Report** opens the technology report.
The client switcher in the section header changes clients without returning to
the landing page. On phones the tabs wrap onto multiple lines.
`/web-assets/detection?client=...` is the Detection page,
`/web-assets/products?client=...` is the Products page and
`/web-assets/changes?client=...` is the Changes page.
`/web-assets/overview?client=...` redirects to `/web-assets?client=...`, and an
old product, view or filter query redirects to Products with the same values.
Old `sync_page` and `sync_result` queries redirect to Changes while the client's
sync mode is **Review** or **Auto**. The Changes tab appears only while
inventory sync is enabled for the client; otherwise Overview offers a small
**Turn on inventory sync** link to the settings on Changes. The old
`#inventory-sync` bookmark on Overview opens Changes.
The **Detection** tab counts entries to review. The **Products** tab counts
products ready to add. Open it for all detected products.
Products opens **By site** with every site group collapsed by default; each
summary shows the product count and the ready and needs-review badges. **By
technology** aggregates one row per technology, and **By category** groups by
the primary category in the detector's category order. Where product checkboxes
are shown, **Select all** and **Clear** act on the visible rows and the controls
appear only after the external script is ready; the server-side **Add all**
actions remain the fallback when scripts are disabled.

Open **Web assets**, choose an inventory client or enter a new client label,
and save each authorised hostname, scheme, port and starting path. A typed name
that matches an inventory client is saved with that client's exact name. `view`
permits reading allowlists and results;
`manage_web_assets` permits changes. Administrators have both capabilities. Only
account sessions can change assets or start jobs. Every saved addition or change
requires an explicit attestation and records the signed-in username and current
UTC time; the browser cannot supply those values. Redirects default to two and
can be configured from zero through ten. Optional expiry, redirects and
private-address authorisation follow the [companion policy](EXTENSIONS.md#web-technology-detection).
Expired entries must be renewed before detection. **Remove all assets** lets
you clear an expired list and rebuild it with fresh attestations; each removed
host is audited. Client CA bundle paths are
administrator-only; changing one renews and audits all entries under the same
attestation.

### Importing many sites

**Import sites from a file** on the Sites page adds many authorised sites
at once. **Download a CSV template** gives a ready-to-fill file with the header
`hostname,scheme,port,path,allow_redirects,max_redirects,expires_at,allow_private_address`
and two example rows. Only `hostname` is required. Empty cells use the defaults:
`https`, port 443, path `/`, redirects allowed with a maximum of 2, no expiry
and private addresses not allowed. Column names are case-insensitive, and
unknown columns are reported and ignored. Booleans accept yes, no, true, false,
1 and 0. `expires_at` is an ISO date (valid to the end of that day, UTC) or date
and time, and must be in the future.

Instead of the template, a CSV with a single `url` column, or a plain list of
URLs with one per line such as `https://shop.example.com:8443/app`, supplies
the scheme, host, port and path from each URL. A URL must not contain a user
name, password, query or fragment.

Upload a file or paste the text. The input must be UTF-8 (a byte order mark is
allowed), at most 256 KiB and 1,000 rows, and a client can hold at most 1,000
sites in total. Cells are read as plain text and never evaluated.

The preview lists each row as **Will be added**, **Already saved**, **Duplicate
in this file** or an error with the reason. Skipped and invalid rows are left
out. The companion validator then checks the whole resulting list, and a
refusal saves nothing. One attestation covers every listed site with the
settings shown, and a second confirmation is required when any listed site
allows private addresses. Saving re-reads the list under the web assets lock
and writes nothing if the saved sites or the import changed since the preview.
It records the signed-in username and the current UTC time for every site,
writes one `web_asset_add` audit entry per site, plus a `web_asset_import`
summary entry, in the same transaction that rechecks your permission.

The Detected products list on **Products** groups results by site by default and
sorts each site by category and display name. **Previous** and **Next** keep
your filters. Counts and group totals cover all matching products across pages.
On a phone, the **Site** filter fits the screen even for long site names.
If you can manage inventory and a removed client with the same name can be
restored, choose **Preview** before adding products. Adding products creates
a new inventory that blocks the restore.

By site and By category show up to 500 rows per page. By category lists each
product once under its primary category. **By technology** counts matching detections,
distinct technologies and distinct sites across all pages. Several sites
can share one technology. All sites for a technology stay together. Each page covers up to 500 products, with a
larger technology on a page of its own. By site and By category show
**Version unknown** when no version was observed. Evidence labels include
response header, page markup, linked file, script file and stylesheet. An
**Evidence** disclosure shows the source and a short matched excerpt as text;
file evidence may also show its SHA-256 and byte count. Inferred products name
the technology they follow. Inference alone never offers **Add**. A matching
inventory row still counts as monitored and shows its findings.

On **Overview** and **Products**, the **Version unknown** notice counts
distinct products detected or inferred without a version. A product leaves
the notice once the saved inventory has its version. Choose **Review
products and sites** to open Products with the version filter already set.
Ask the client which release is installed. Enter it when adding a product
or update the saved inventory. Use **Mark selected as reported** to record that you
contacted the client. A report mark does not confirm the version.

The client's inventory also lists products to check, including saved rows
without a version. Before a matching scan, the possible CVEs are not known
yet. After a successful scan, the card shows the known exploited count first
when available, the number of distinct possible CVEs and links to up to
three to check first. Known exploited CVEs come first, then higher CVSS
scores. Several sites can share a CVE. If some matches have no CVE ID, the
card counts advisories. A possible match needs confirmation,
and an empty search does not rule out a problem. The card shows up to 100
products and three site names per product. Open Products for all detections.

**Monitored** means that the client's managed inventory or an enabled web
snapshot has a matching entry. A scan may still be due. Products and the
Technology report use enabled sources. If the managed inventory cannot be
read, Web assets hides monitoring totals and add actions. Check the inventory
warning before deciding which products need monitoring. Changing automatic
snapshot inclusion in **Inventory settings** requires `edit_inventory`.

Products and the Technology report share these matching rules.

- **Site.** For a managed entry, enter the site's hostname in **System ID**, or
  leave it blank to cover all sites of this client. A web snapshot entry belongs
  to the site of the saved detection with the same asset ID.
- **Product.** When both sides have a CPE, the CPE identifies the product.
  Otherwise a detected package matches its package name and ecosystem first, then
  the vendor and product of an entry without an ecosystem. An entry with an
  ecosystem matches only that package.
- **Version.** The inventory version must equal a detected version or continue it
  after a dot or dash. A detected `2.4` matches `2.4.62` but not `2.40`. A label
  such as `v3` is not a version. When a page shows no version, the versions found
  on other pages for the same product and site count. If there are none, the
  inventory version counts. A blank inventory version matches only in that last
  case, and its possible findings show **Needs review**.

**Version change pending** names both versions when no row matches and no
page of the site explains the inventory version. If that version belongs
to another page, you can add the new one separately.

**Ready to add** means you can add the detected release to inventory.
**Needs review** asks you to check the evidence. The version may be missing,
conflicted or only a label such as `GA4`. **Third-party service** marks
hosted services, analytics tags and CDNs without a package or CPE identity
or a usable release.

Accounts with `view` and `run` can choose **Check** beside an unmonitored
product. In **By technology**, expand **Sites** to choose the right site.
On a phone, open the technology to see its sites. Scroll inside a long list
to see more sites. **Check** opens **Manual query** with the saved software details and any version you
typed beside the product. Review them and choose **Query sources** to start the
check. The client and hostname stay local. If you choose **Add to inventory** from the result, the form includes
the client and uses the hostname as **System ID**. Preview the row before saving.

Check is available for directly identified products even when the version
is missing. Inference alone, third-party services, labels and conflicting
versions do not qualify. Check links are specific to your account and client.
If the detection changes, choose **Check** again in **Products** to use the
current entry. You can also retry the submitted query without a client or site.

Users with `manage_inventory` can tick products in **By site** or **By category** and
choose **Add selected to inventory**. Enter in a version field previews the
selected products. For a product that needs review, enter a
version if you know it. When direct evidence identifies the product but gives
no version, tick **Add without a version** if offered. This selects the
product too, even without JavaScript. **Clear** resets both choices. Leaving
the field empty alone skips a row that needs review. **Add all ready
products** skips these rows too.

To check a whole client, open **Products** and choose **Preview all eligible
products without a version**. This includes all sites for the client, even
outside the current filters. It skips inferred products, products already
monitored and ignored proposals. Review the list before
choosing **Save to inventory**. Repeat for more than 2,000 rows. The next
inventory scan can return many possible CVEs for each site and one alert
line per product and client. To check fewer products, use the individual
**Add without a version** choices instead.

When several starting pages show the same product and release at one site,
**Add all** adds one row. The confirmation page lists the proposed rows and
flags possible matches for review. Saving rebuilds the rows from the saved
detection results and adds them to the client's managed inventory through
the same validated, journaled and audited path as the Inventory page. This
also creates the client and inventory if needed. Added rows use their own
asset IDs, so turning on web snapshots later cannot cause an asset ID
collision. They stay under manual control until you give Auto permission to
manage selected rows on **Changes**.

### Add by filters and confidence

The filters apply to all three views. With a filter active, **Add all N
ready products shown** includes matches across all pages. The server checks
the filters against the latest saved detection results and rebuilds the list.
Two quick actions select ready products with High confidence (**Add all High
confidence ready products**) or with High or Medium confidence (**Add all
except Low confidence**). Each shows its count and is hidden when there is
nothing to add. All of them open the same
confirmation page, which names the filter that produced the list, for example
"Ready products with High or Medium confidence". **Add all N ready products**
still ignores the filters.

For more than 2,000 ready products, check and save one batch at a time.
The preview and the confirmation after saving show how many rows the batch
adds and how many products will still be ready. A single row can cover
several detections. Filtered additions count only the remaining matches.
**Add selected** counts all products still ready for that client. Repeat
the bulk action to add the next batch.

### Reported marks

Users with the `report` permission can record which technologies were already
included in a report to the client. In **By site** or **By category**, tick products
(monitored products too), optionally type a short note, and choose **Mark
selected as reported** or **Withdraw report mark**. Each mark stores the date
(UTC), the signed-in user, the note and the version shown at that time. The
**Reported** column shows them, or **Not reported**. When the detected version
later differs from the marked one, the row shows **Changed since reported**.
**By technology** shows how many of the technology's sites were reported and the
latest date. The **Reported** filter selects reported, not reported, or changed
since reported. The count on each link keeps all other filters and replaces
only the Reported filter. Users without the permission
see the column but no actions. Each action enters the chained audit with the
client, the action, the count and the user, without the note.

Marks are kept per client in a private file next to the saved detection results
(`<data>/web-inventory/<client-key>.json.reported.json`), under the same lock as
other Web assets writes. A file that is not valid shows a warning and no marks.
**Remove all sites and results** deletes it.

The **Known CVEs** column also counts package advisories that have only an
advisory ID. **By technology** counts each ID once across sites.
**Partially monitored** means only some of the detections have matching
inventory entries. The count of sites without monitoring includes only
sites with no matching entry at all. Expand a count with several contributing
assets to open the findings for each asset.

**Scanned** names the release that supplied the findings when it differs
from the detection. Both the latest scan observation and the finding must
match the current inventory entry, including its client, site and version.
Run a scan after adding a product or changing its version.

The optional Extensions package must be installed in the dashboard's Python
environment. Without it the Detection page explains the requirement and
disables the companion actions. **Show planned requests** validates the saved
document and shows the request budget without resolving names or sending anything. **Detect
web technologies** needs `run` and launches `web-detect <client>` through the job
manager with a fixed companion argument list, including `--allow-partial`.
Both actions appear in job history. Detection, plans, edits and normal scans
share the state directory's run lock. The dashboard adds no network transport.
Detection scheduling is future work.

Allowlist files live in `<data>/web-assets/<client-key>.json`, where `<data>` is
the state database's parent directory and the key is a SHA-256 digest of the
case-folded client label. Files are replaced atomically. The `web-assets/` and `web-inventory/`
directories and their files must be owner-only (0700/0600 on POSIX, protected
owner ACLs on Windows), without symlinks. Existing shared state-directory
parents are supported. Adds, changes and removals enter the chained audit
with the actor, client and hostname. Stale forms are refused. Snapshots,
manifests and review metadata live in `<data>/web-inventory/`.

The **Latest run** card on **Detection** says how many authorised sites were
fetched, how many products were recognised, how many disclosed a version, and
whether saved results came from that run or an earlier run, with the snapshot
time. A run that
fetched sites but found no usable inventory versions succeeds and keeps the
previous snapshot. A run where every site failed to fetch remains failed; its
message gives the failed-site count, and a danger callout groups the saved
fetch-failure reasons with their counts, without naming a host. When no reason
was saved, the callout says the reason counts are unavailable.
When versions are hidden, the page explains where to review those products.
When resource counts are present, it also says how many script and style files
were read from the sites and how many were skipped. Products without a version
are listed for review and stay out of automatic managed inventory additions.
If you turn on `web_snapshots`, scans also include saved snapshot rows with
a validated CPE and no version, without a separate selection on Products.
Entries to review translate reason codes into plain wording and retain the raw
code in muted text. Redirect details explain why the hop was blocked. For an
unlisted host and port, the page offers to pre-fill the add-site form; saving
still requires a fresh authorisation attestation. Reaching the redirect limit
points to the Maximum redirects field. Request counts include connection
attempts and redirects. The page never renders response bodies, cookie values
or arbitrary response fields. The Detection review table shows up to 1,000
entries. The tabs, next steps and Detection count every saved entry. When
there are more than 1,000, the table states how many it shows and how many
are saved. The remaining entries stay in the private files.

The client's inventory page links to **Web assets** and shows the number of
authorised sites saved for that client. Web asset filenames remain keyed by the
existing trimmed, case-folded client label.

#### Inventory sync

On **Changes**, choose the client's mode under **Inventory sync**. **Default**
uses **Configuration → Inventory**. The global default is **Off**. The
**Changes** tab appears only while the client's mode is **Review** or **Auto**.
The settings card shows whether the mode is a client override or the global
default and whether automatic removal is on. In Review, **Off in Review,
on in Auto** means removal would apply if you switched to Auto.
Proposals are grouped into **New products** (Add or Ignore),
**Version changes** (Update or Keep) and **Not
detected** (Remove, Keep or Undo keep), with the counts and up to 500 proposals
per page. Each group opens when it has proposals on the page. **Add** opens the
normal inventory preview and returns to Changes after the product is saved, on
the same proposal page if it still exists.
With **Off**, the Changes tab is hidden. Missing products keep their
flags and **Remove**, **Keep** and **Undo keep** actions on Overview, where they
remain reachable without the Changes tab. The rest of the sync setting still
applies as the table below describes.

| Mode | What a rescan does |
| --- | --- |
| Off | Flags missing products. Additions and version updates are manual. |
| Review | Shows new ready products and direct detections eligible for **Add without a version**. Choose **Add** to preview or **Ignore** to skip. Single-version changes offer **Update** or **Keep**. |
| Auto | Adds ready products with a version after a complete detection. It never adds a managed row without a version on its own. With web snapshots enabled, Auto relies on the snapshot for new products. |

After the first detection, Review shows one proposal per site for each new
directly detected product eligible for **Add without a version**. With many
sites you may see **Review 4000 inventory changes**. Off and Auto leave
these additions to you because checking every version can save
hundreds of possible matches per site and send many alert lines at once.
The warning and the manual preview are available in all three modes.

If a product returns after you or Auto removed it, Review can propose it
again and Auto can add it with a version. The same applies if you replace
the inventory with a list that omits the product.

Choose **Ignore** to skip a proposal. If the version is unknown, the
proposal stays hidden until detection finds a version. If you ignore a
specific version, a different version can bring the product back.
Hiding a version never clears a saved version.

Auto can update or remove an unchanged row that it wrote or that you
explicitly handed over. Replacing or restoring an inventory puts all its
rows under manual control, even if the contents are identical. Appending
rows preserves the existing decisions for older rows. Choosing **Update**
puts future changes under your control. Run an inventory scan to check the
saved version. With the `run` permission, choose **Run a scan now for all clients**
on **Changes**. The job links to results for the client you updated.
Choosing **Keep**
for a version or a missing product puts that row under manual control until
you hand it over again.

To give Auto permission, run a complete detection. Open **Changes** in Review
or Auto mode. Users with `manage_inventory` can see **Manually managed rows**,
including older rows whose last writer is unknown. Check the client, site,
product and version. Select individual rows or **Select all on this page**
(up to 100 eligible rows), choose **Let Auto manage the selected rows**, check the count
and confirm. Repeat for the remaining rows you want to hand over.

The latest complete detection must still show each selected product at its
original site. The version can differ. If anyone saves the inventory or a
sync decision again, even with identical contents, reload the list and
select again. Do the same if the detection, mode, removal setting or grace
period changes. A rejected selection leaves the entire batch unchanged.
Confirmation records permission in the
audit log. It leaves the inventory and sync mode unchanged. On the next
complete detection in Auto mode, Auto can update versions and, if automatic
removal is enabled, remove missing rows after the grace period.

In every mode, a web-added product missing from two consecutive complete
detections of its site gets a **Not detected since YYYY-MM-DD** badge: in
**Changes since the last scan** for Review or Auto, and in **Missing products**
on Overview for Off. It stays in the inventory and is still included
in CVE scans. With automatic removal off, someone must click **Remove** to
remove it. **Keep** leaves it flagged in inventory and prevents automatic
removal. **Undo keep** clears that decision. The row stays under manual
control.
The flag clears when the product is detected again. Failed, incomplete or
stopped observations cannot count as misses for the affected site. Only
complete site results from detections started and finished through CVEBeacon
count as misses. Automatic removals wait for a complete detection run.
If an older row cannot be tied to an exact endpoint, sync waits until it
observes that product again.

Automatic removal is **off by default**. Enable **Automatic removal** for a
client or set the global `inventory_auto_remove` option, and use
**Auto** mode. Eligible products then show **Pending removal from** with the
grace date. The grace period starts when the product is first flagged and
defaults to 30 days. A delay of zero allows removal as soon as the flag is set.
Detection completion records observations and checks for automatic changes,
including due removals. A settings change saved while a detection is running
means that detection's results are recorded but not applied automatically; run
detection again. When a detected product relies on a saved web snapshot for monitoring,
automatic removal waits until the snapshot can be read and confirms coverage
of the detected version. Editing a web row puts it under manual control.
Auto can update or remove it again only after you hand it back.

Opening a Web assets page never applies changes or triggers a retry. The running
dashboard service checks for confirmed changes that failed to publish and for
removals whose grace period has expired. It starts after binding the listening
address, checks up to 16 directory entries at a time and waits 15 seconds
between batches. It yields between clients after a quarter of a second of work.
Large lists, busy storage, configuration changes and pending updates can delay
the next check. While the service is stopped, due removals wait for another
detection or a service restart. Background checks use local files only and
never run detection or send notifications. They need a configuration file owned
by the service account or root that no other account can change.

Older confirmations may lack the configuration revision required for Auto.
If **Changes** asks for a new scan, open **Detection** for that client and
complete a scan so Auto can apply additions or version changes.

An interrupted inventory transaction is recovered against its audit record at
startup or by a writer. Pages show data as unavailable while a transaction is
pending or storage changes during a read. A retry requires the current Auto
setting and matching confirmation, detection results, allowlist, inventory and
configuration file revision. Run detection again after editing or replacing
the configuration file, even if you restore the previous settings. Switching
a client out of Auto and back also requires fresh detection. Existing flags
and Keep decisions remain visible. Saved results alone cannot recreate an
archived inventory. Restoring an archived client puts its web rows under
manual control, even if a removal fell due while the client was archived.
Run a new complete detection before handing any of those rows back to Auto.

The service can retry with a read-only configuration directory on POSIX.
It still checks the configuration file and honors an existing writer lock.
An unsafe lock, configuration drift or a pending update defers maintenance.
If sync state is corrupt, you can still turn off Auto. Changing the mode
leaves the damaged state in place for recovery.

Use **Previous** and **Next** when the changes span several pages.
Inventory sync records changes in the audit log and saves the previous inventory
for restore. Changing sync settings or acting on a proposal requires
`manage_inventory`. Unreadable inventory or sync state stops sync and displays
a warning.

To include detected products in ordinary scans, enable **web_snapshots** in
**Configuration → inventory** (`edit_inventory`), or set:

```toml
[inventory]
web_snapshots = true
```

The boolean defaults to false and does not require administrator path privileges.
A configured inventory file is optional when it is true: saved snapshots alone
can supply inventory, even without watch mode. Core checks each web snapshot's
contract, hash-bound manifest and rows with its public inventory validator,
accepts partial snapshots with a warning, skips corrupt snapshots with a warning,
and refuses an asset ID collision. An empty web-only inventory fails validation.
A scan that skipped a snapshot is incomplete: it exits with code `4`, counts as
failed and leaves client pages on the last successful scan. If no other asset
can be read, it stops with code `2`. Reports wait until every snapshot can be
read. STIX exports keep using the last successful scan. Run detection again to
repair it. If the site no longer answers, use **Remove all sites and results**
for that client. When web snapshots are enabled, **Inventory** names each unreadable
detection by client or file and counts only readable results. Restoring a client also stops and
identifies the damaged detection if it prevents a check for duplicate assets.
Saved snapshots are retained observations with their original timestamps; they
are not refreshed automatically or removed by an age limit. Review their age and
rerun detection as needed. Removing one asset retains observations and shows
"Results include assets removed since the last run" until a detection
successfully refreshes the saved results; a request plan or a failed detection
does not clear that notice. **Remove all assets** also deletes
the client's saved snapshot, manifest and review metadata, with an audit entry.
Oversized hostnames in corrupt saved rows are recorded as `invalid` in recovery
audit entries. If a result path is a directory, move that directory out of
`web-inventory/` before retrying bulk removal; no allowlist change is made.
Normal scans preserve the client label in assets and
in **Affected clients** alert lines.

#### Host exposure with InternetDB or a Shodan account

Host lookups are off by default. InternetDB needs two approvals.

1. The operator switch `sources.shodan_internetdb_enabled` under
   **Configuration → Sources** (`view` and `edit_sources`).
2. A per-client opt-in on the client's **Host exposure** page, linked from the
   client page at `/watch/clients/<key>` only while the operator switch is on,
   the client has an allowlist, and the account can view web assets. Opening
   the page requires `view`. Enabling, disabling or running a lookup requires
   both `view` and `manage_web_assets`. Enabling also requires a CSRF token
   and a checked acknowledgement box. The submitted disclosure version
   must match the one shown.

Before enabling InternetDB, the page shows what is sent.

> The public IP addresses of this client's allowlisted web hosts are sent to
> internetdb.shodan.io (Shodan). Hostnames are resolved locally; client names and
> inventory are never sent. Shodan returns open ports, product CPEs, tags and CVE
> IDs it has recorded for each IP. Check Shodan's terms of use for your use case.

**Use your Shodan account** is optional. In **Configuration → Sources**,
leave host exposure on and turn on **Allow manual lookups with your Shodan account**
(`shodan_account_enabled`). Set `shodan_api_key_file` to an owner-only file
of at most 16 KiB, with one key on one line. The file field takes a path.
Use **New secret value** for the key itself. The usual permission to manage
secrets applies. Only an administrator can change the path. Environment
variables can show up in process listings, so this key uses a file only.

On **Host exposure**, accept the separate disclosure for this client.
This replaces InternetDB approval. Check that your Shodan plan allows this use.
**Run lookup with your Shodan account** sends public IP addresses and the key
to `api.shodan.io`. No names go to Shodan. The account behind the key is
shared across clients. There is no plan test or credit estimate.
To return to InternetDB, disable lookups and approve InternetDB again.

The hosts come only from the client's saved web-assets allowlist, and only when
their `authorized_by`, `authorized_at` and optional `expires_at` attestation is
currently valid. DNS resolution is local and bounded, at most 32 hosts and 64
public addresses per run, with at most four addresses per host. Only public
unicast addresses are sent; private, loopback, link-local, multicast, reserved,
carrier-grade NAT, documentation and unique-local ranges are refused. Scoped
IPv6 literals, Teredo, NAT64, IPv4-mapped and IPv4-compatible forms, site-local
space and 6to4 addresses embedding a nonpublic IPv4 address are refused too.

Shodan data can be weeks old and is not verified. Only public addresses of
allowlisted hosts are checked, up to 64 per run. Hosts behind a CDN or shared
hosting show the provider's servers, not yours.

Successful and no-data results are cached for 24 hours per address (failed
addresses are retried on the next run). Each source has its own cache. Each InternetDB lookup is a
`GET https://internetdb.shodan.io/<ip>` with a generic `CVEBeacon` User-Agent
and no cookies. Request starts are paced to at most one per second across
addresses and retries. Each request uses the shared HTTP
client's normal connect and read timeouts and is retried at most once; a run has
no separate deadline. With up to 64 addresses at one request per second, a full
run usually takes about a minute or more.
Responses must be uncompressed, are size-limited and are strictly validated.
Shodan documents `200` and `422` responses; a `404` is treated locally as
"no data".

Account lookups use `GET https://api.shodan.io/shodan/host/<ip>` with
`minify=true` and the key in the HTTPS query. They need a direct connection.
They never retry automatically or fall back to InternetDB. A 401 or 403 means
Shodan refused the key or your plan does not allow this use, a 402 means the plan does not allow the lookup and a
429 means a limit was reached. Each stops the run. Finished rows keep their
lookup times. **Not queried** marks skipped addresses. A 404 only means
Shodan has no record for the address. It does not show that the host is safe.

Run InternetDB with **Run lookup now**, or let it run after a successful
`web-detect` web run for clients that opted in. **Run lookup now** starts a
dashboard background job and returns at once; the Operations job history shows
its log and exit code. The Host exposure page shows **Lookup running** while the
job is queued or running and the stored result with its time afterwards. One
lookup per client can be active; a second dashboard request for the same client
is refused until its job finishes, and command-line runs share the same storage
lock. The same command can be run directly:

```console
cvebeacon --config CONFIG web exposure-lookup --client=CLIENT
```

For an account lookup, add `--shodan-account`. The chosen source must match
the client's approval. Web detection never starts an account lookup.

Normal inventory scans do not run host lookups. The live operator switch and the
account-store consent are re-read before every DNS lookup and every HTTP attempt,
including retries. If either is turned off, or the disclosure version changes,
the run stops before the next request with status `cancelled` and the result
code `switched-off` (shown as "stopped: switched off"). If the operator switch
is off, stored results remain visible with their last-run time and no DNS
resolution or Shodan request is made. You can still revoke account approval.

Consent is stored in the dashboard account database together with its audit
row, in one transaction; the cached results file cannot grant or change it. A
consent for an older disclosure version is inactive and can be enabled again
after reviewing the current disclosure. A backup restore writes a new restore
generation before it changes anything, so every consent given before the
restore is inactive afterwards, even if the backup or its automatic rollback
restores the old consent row. The Host exposure page says when a restore reset
consent; review the disclosure and enable the client again. The feature is
unavailable when the account store is missing.

Results say “Reported by Shodan, not verified”. They never enter inventory,
findings, alerts or exports. The table shows the source and lookup times.
Both sources show reported ports, tags, CVE IDs and hostnames. CVE IDs link
to the local CVE page when the ID is in the watch database. The page checks
every ID in the saved results. Only InternetDB
shows CPEs. Account results show **Last seen by Shodan** beside the lookup
time when Shodan supplies a valid date. **Not supplied** means a field was
missing or unusable. **None reported** means the list had no entries to show. The
latest result per client is stored in `<data>/web-exposure/<client-key>.json`
for InternetDB or `<data>/web-exposure/<client-key>.account.json` for the account,
with owner-only permissions, separate from the `web-assets/` allowlists. The
reader validates the whole file; malformed content is shown as "stored results
unreadable" and does not block a fresh permitted run. The `web-exposure/`
directory and files keep the same owner-only requirements as the allowlist.

The chained audit records `shodan_exposure_enable`, `shodan_exposure_disable`,
a run-start row before any egress, and a completion row. Run rows identify the
client by its opaque web key rather than its label, and keep the machine host
column. They also contain the actor and time, the acknowledged disclosure
version, and the number of hosts, resolved addresses, addresses actually
queried, cached results, stored results and errors with fixed error codes. The
queried count is the number of addresses queried, not hosts or requests. They
never contain IP addresses or hostnames. A run also stops with status
`cancelled` if the account-store path, the state path or the allowlist revision
changes, or if the host's attestation expires. If the run-start audit row cannot
be written, no DNS or HTTP request is made. Shodan's InternetDB data is free for
non-commercial use and updated about once a week; review
[Shodan's terms of use](https://www.shodan.io/terms) for your use case.

### Technology report

Open **Technology report** from the **Report** tab in Web assets or from the
client's inventory page. Viewing and exporting require `view`. The report
page is part of the Web assets section: the Report tab is current, and the
client switcher stays in the section header. Opening the page without a client
shows the section's client chooser. The header offers **Export XLSX**
as the primary action, with **Export CSV**, **Export JSON** and **Printable
view** as secondary links. An account without `manage_web_assets` gets
**Printable view** as its primary action and the exports as secondary links.

**Detections** counts one product on one site. The same product on four
sites counts as four detections and one technology. In **By technology**,
the page number includes the total pages and the number of detections on
this page. Each detection stays with its CVEs, so page lengths can vary.
Use **First** or **Last** to skip intermediate pages without losing your filters.
A page number beyond the end opens the last page.

**Awaiting scan** means the latest scan has no result for the matching inventory
entry. After updating the inventory, run a scan that includes the new entry.
A partial scan can leave other entries awaiting results. **Coverage unknown**
means the scan could not check everything. If another page of the site runs a
version that is not in the inventory, the group shows **Coverage unknown** and
keeps the matched findings. A row with findings names the scanned versions they
belong to.
Known findings still count toward technology, site and report totals. When
coverage is incomplete and no findings are known for a count, it appears as a
dash or a status on screen, blank in XLSX and `null` in JSON. Only a checked
result can establish zero.

Report counts labeled CVEs also include package advisories by advisory ID.
Each site counts each ID once in the selected window, including findings
beyond the display limit. The headline counts each ID once across sites.
**Total current CVEs** includes findings outside the window. This site
total also counts each ID once, even across several technologies.
Detail exports list the inventory versions that contributed each finding.
**Version not disclosed** marks a blank version, including alongside exact
versions. A label such as GA4 can appear in the evidence alongside an exact
version from the CPE.

Choose the last 7, 30, 60 or 90 days, any number of days from 1 to 3,650, a date
range, or all time. Relative windows include today in UTC. A custom range includes
both dates, spans at most 3,650 calendar days and ends no later than today in UTC.
The window applies to CVE publication by default. It can also use the date
CVEBeacon first detected the finding or the CVE's modification date. Findings
without the selected date appear only in **All time**. Invalid windows reset to
the last 30 days by publication date.

Clear **Show detections with no CVEs in the window** to hide checked rows
with no matches and ordinary unmonitored rows. The warning counts uncovered
detections before this step. The summary counts only the detections shown.
The report keeps rows marked
**Version change pending**, **Awaiting scan**, **Coverage unknown** or
**Unavailable**.

The exploitation column uses watch catalog evidence. SSVC active exploitation
or an EUVD exploited-since date means **Active**. SSVC proof of concept means
**PoC** when neither active signal is present. **None** means the catalog view
has no active or PoC indicator. **Unknown** means the catalog view is unavailable
for that CVE. KEV flags are displayed separately from exploitation.

If the managed inventory cannot be read, the report ignores the status filter.
Monitoring totals are unavailable. Detections without other coverage show **Unavailable**.

The same filters apply to XLSX, CSV and JSON downloads. XLSX includes a window
and filter header, the total number of matching **Detections** and three sheets.
JSON lists detections under `technologies`. In XLSX, **Technology rows**
counts detections per site. The **Technologies** column lists distinct names.

- **Technologies** keeps one row per detection with site, technology, versions,
  confidence, status, CVE counts, severity, KEV, exploitation, EPSS and dates.
- **By site** has one row per site: the site, its technologies, detection
  count, monitored count, distinct CVEs in the window, total current CVEs
  (each ID counted once per site), critical and high CVE counts, CISA KEV,
  EU KEV (and VulnCheck KEV when enabled), actively exploited and highest
  severity.
- **CVEs** keeps the per-CVE rows with the technology identity and the CVE
  fields.

CSV includes a status row with empty CVE fields for each exported detection
without matching findings. JSON nests CVEs under each detection and includes
the window and filters. The report displays up to 1,000 detections and 200 CVEs per
detection. **By technology** splits long tables into pages and keeps each row's
CVE details together. **Previous** and **Next** preserve the filters. Summary
counts cover all matching rows. Exports include up to 50,000 CVE entries across
all technologies. If more match, the report shows the export limit and total
before download. The workbook, JSON notices and CSV response headers also
give both numbers.

Products and the report read up to 200,000 current findings for the selected
technologies before applying CVE date and severity filters. If more qualify,
counts can be incomplete. A notice shows how many findings were used and
the total. Narrow the site or technology selection to see complete counts.

**Printable view** shows a card for each displayed detection and the same
site totals as the report. Use the browser's Print command and choose **Save
as PDF** to keep a copy for the client.

## Native schedule

Choose **Pause** to keep the times and commands during maintenance. A run in
progress continues and you can still start a scan by hand. **Resume** or saving
a new schedule clears the pause. Check for other active schedules before
maintenance. See [Pause and resume](SCHEDULING.md#pause-and-resume)
for missed runs and administrator commands.

The **Schedule** page requires `manage_schedule`. The Linux dashboard checks
whether the loaded reference `cvebeacon.timer` targets `cvebeacon.service` and
whether that service runs monitoring for this configuration. Both standalone
and updater-managed installations can use the timer editor. With legacy timer
units, the page describes the current schedule and shows the one-time command
an administrator can use to enable editing. The administrator command adds two
private root-owned drop-ins and sets the 15-minute tick. The dashboard saves
cadence settings in the data directory after confirmation and records the
change in the audit trail. It shows the next eligible timer check and lists the
last scheduled monitoring start separately from the last timer check.

When a matching timer is off and will not start at boot, the dashboard uses
the Linux cron schedule. If the timer is on or enabled at boot, Home,
Operations and Schedule also report an active managed cron block for the
same installation under the dashboard account. Check for duplicate runs
when both are active. Pausing or changing the timer leaves cron unchanged.
If the timer schedule is paused and cron cannot be checked, the overall
status is **Unknown**. Check cron before assuming that automatic runs have stopped.
Resuming a saved schedule clears the pause. A stopped timer still needs to be started on the server.

Without a matching timer or administrator updater
policy, the page manages the Windows task or Linux crontab block. The form
accepts an interval or fixed local times, the `scan`, `watch` or `both` command,
and the Windows `--run-logged-out` option. The separate cron removal action
removes the dashboard-managed cron block.

If the cron block or Windows task uses another configuration or program path,
Operations and the client inventory show **Unknown**. The Home checklist says
**Could not check**. The existing job can still run.
**Schedule** shows the path to people with `manage_schedule`.
Only if you intend to replace that job, tick the box and choose **Replace schedule**.
This activates the new schedule.

If a manual edit prevents pausing or resuming, **Schedule** explains how to
restore or replace the cron block. With an administrator update policy, remove
the block before installing updates. Pausing it still blocks updates.

The **Updates** page shows the installed version, any available version and
the last check. When an administrator checks for updates, the page says
`Version <version> is available.` or `Checked just now. You have the latest
release (<version>).` A failed check says `The release check failed. Try again
later.` To queue the advertised version, choose **Request update**, review the
version and select **Confirm update request** in the same session.
While the dashboard is offline, use [update status](UPGRADING.md#follow-an-update-while-the-dashboard-is-offline)
on the server to see the last recorded step. If the request stays on the page, check `cvebeacon-update.path` on the server.
Leave an unreadable `update-request.json` in place and check the updater log.
Starting the service or watcher can install a pending update. See the
[upgrade guide](UPGRADING.md#enable-checking-and-applying).

On a native updater installation, **Installed versions** lists program folders,
their dates and estimated sizes. **Current** is running. Keep **Previous** to
go back. If there is no update record for the current version, the updater
protects the next lower installed version. **Kept** versions cannot be removed here.

With updates enabled, an account administrator can choose **Review removal**
beside one older version. Check the folder and estimated space, then choose
**Remove version** or **Keep version**. Nothing is selected in advance.
Removal cannot be undone. Point custom cron entries and scripts at `current` first.
If the folder changes after review, start a new review. Removing a link
inside the program folder leaves files outside that folder alone.
**Audit** records who requested removal and which version. Check **Updates**
for the result before requesting another removal. Client data, backups and
update snapshots stay in place. To go back with a snapshot, you need its
matching program version. See [removing old versions](UPGRADING.md#remove-an-old-version).

Schedule changes require an audited intent before installation, update, pause, resume or removal. Timer schedule edits also require a separate review step. An outcome audit failure returns an error and retains the pending audit for retry; check schedule status before repeating the action. Audit history is append-only and grows independently of job retention.

Operation storage accepts existing shared POSIX and Windows parent directories; the path itself and each ancestor must be a directory, not a link or reparse point. New directories use 0700 on POSIX and a protected owner-only ACL on Windows. The `dashboard-jobs/` directory is always private even under a shared parent: on POSIX it must be owned by the service account and have no group or other permission bits, and on Windows it must have a protected owner-only ACL. The run-lock file carries no state and may be owned by another service account, so only its regular-file shape, link count and non-truncating open are checked. A new POSIX lock file is created under the process umask instead of a forced mode, so in a cross-account setup both accounts need write access to the lock file. Job history and log files still require service-account ownership, private permissions and no links; new POSIX files use 0600. Use a single dashboard process per state directory. Every account that can write the state directory is trusted with the SQLite databases in it and their sidecar files; keep it writable only by trusted accounts.

On Windows, logged-out registration requires the service account password. The dashboard accepts it in a password field, passes it only to the existing installer in memory, and never writes, logs or displays it. The operating system's task service stores it only according to the same rules as the CLI.

If installing from the dashboard is unsafe for the current host, the page refuses the action and shows the exact equivalent command for the intended account. This happens on unsupported platforms and when the dashboard itself runs as root on POSIX, because a schedule installed there would run as root. Always use the command-line fallback when the dashboard service account is not the account that should own monitoring work.

### Watch views

The **Watch** pages read the watch database through the same store and status
helpers as `cvebeacon watch status`. They never contact a source and do not
change scan or delivery state.

- **Watch overview:** if you can edit rules, **Watch a product** opens a new
  rule with **Include** selected and the cursor in the product field.
  Enter the product, name the rule, choose a channel and preview the change.
  If you enter a product and leave the name blank, the editor asks for a name.
  The page also shows the database path and schema, NVD, EUVD and CVE List cursors
  (including EUVD page progress and the CVE List initial mode/start), the last
  sync per source with request counts, EPSS score date, SSVC counts, the
  reported-to-clients count and initial mode.
  After a first baseline run, **Starting point set** explains why a source
  can show zero requests. Later runs look for changes.
  **Stored CVEs** counts every CVE in Watch. A rule can match now without
  an earlier alert. **Stored CVEs in KEV** counts known matches from enabled
  sources. A list that synced successfully with no matches shows **0**, even
  if the list was empty. A list that is off or not synced yet shows **Unknown** unless NVD supplies positive
  CISA evidence. Missing CISA details stay unknown when membership is unknown.
  **Alert and report notice delivery** includes both kinds of messages.
  Each channel shows **Enabled**, **Disabled** or **No longer configured**.
  Past failures still count when you disable or remove a channel.
  **Waiting** means queued. For **Unsure**, check the destination before retrying.
  Home and Alerts exclude report notices.
  CVE details show each delivery's state and update time.
  A database written before sync summaries were recorded shows the counts as not
  recorded until the next sync.
- **Alerts:** filter by rule, kind, initial flag, date range, exact CVE, client,
  **Channel**, **Delivery state** and **Queued delivery**. The client filter
  matches CVEs for that client in the latest successful scan. Results are
  grouped by the day the alert was raised in UTC, newest first. The Time
  column shows the time in UTC. Hover over it for the full date and time.
  Screen readers announce both. **Date unknown** groups missing or unreadable
  times. The Time column keeps any text that was recorded. Each page
  holds up to 50 alerts. A day can continue on the next page. Client choices are capped at
  1,000 with an explicit notice. Select other clients through the Clients page.
  A client filter exceeding 100,000 CVEs shows a results-incomplete notice;
  an exact CVE filter checks membership directly without that cap.
  Each row explains what triggered the alert and what to check next.
  Inventory counts refer to the latest successful scan for the selected clients.
  **Open findings** uses that scan even if a newer incomplete scan changed a result.
  When a newer successful scan replaces it, reopen the alert for current results.
  Findings identifies matches based on a previously recorded advisory alias.
  **Review scanned assets** lists affected assets without a client across all pages.
  If saved details cannot confirm which source reported a review, **Results incomplete**
  warns that a disabled source may be included. Run a complete scan before generating
  a statement for that CVE.
  Software names and versions come from up to 100 matching assets per CVE.
  Products named only in the CVE record do not confirm a local match.
  Each row shows all available CVSS scores with versions and providers, the
  **Published** and **First stored in Watch** dates, and the current reported mark. Report and unreport notices are excluded;
  they appear in the CVE trail.
- **Clients** lists 50 scanned clients per page. Each row shows how many
  scanned assets lack a conclusive result. The first page also shows
  profiles absent from the latest successful scan. If saved details cannot be
  read, **Totals are incomplete** replaces the affected results.
  Choose **Show findings** for one list or **Show
  all findings** to expand every list on the current page. Printing includes
  the identifiers on that page. Advisory identifiers without a CVE have no CVE
  link. Client names stay local.
- **CVE detail:** start with **What to do** for affected assets, versions to
  verify and client reporting. For a rejected CVE, check whether earlier alerts
  or reports need a correction. Open **Jump to a section** for evidence,
  findings, sources, scores, events or reporting history. In Summary, hover over a date to see
  the stored value. Times with a time zone are shown in UTC. If the source
  gives no zone, the time stays as supplied and midnight shows as a date.
  The stored view includes all versioned CVSS scores, EPSS, CISA and EU KEV
  dates and required action, exploitation and its sources, CWEs, products, references,
  publication date, **First stored in Watch**, the time and matching clients
  of the last successful inventory scan, any newer failed or running attempt,
  the CVE's events with per-channel delivery
  state, and the report/unreport trail with its notice states. The trail is
  paginated at 50 entries per page; each event or notice shows at most 20
  channel deliveries and says explicitly when more exist. Links open NVD,
  CVE.org and EUVD. Reference links are rendered only for HTTP and HTTPS URLs.
  **First stored in Watch** dates the Watch record. A scan may have
  found the CVE earlier. Follow **History** to find the first recorded change
  for that ID.
  If you open a CVE from a client and Watch has no record for it, use **View
  stored findings for all clients** to find it after an asset moves.
- **Reported to clients:** current report marks, 100 per page. The full
  append-only report/unreport trail downloads as CSV or JSON and requires
  `view_audit`; the current list requires `view`. CSV cells beginning with
  `=`, `+`, `-`, `@`, tab or carriage return are prefixed with an apostrophe so
  spreadsheet software treats them as text.
- **Statement:** render one stored CVE from the built-in Markdown template or an
  uploaded UTF-8 `.md`/`.txt` or `.docx` template. Uploads are limited to 5 MiB,
  read through the existing hardened statement renderer, and processed only in a
  temporary directory. The generated file is downloaded and not stored by the
  dashboard.

Choose **Mark as reported for all clients**, then **Confirm mark for all
clients** to save the CVE's report mark. The mark applies to all clients even
when **Alerts** is filtered by client. Reporting from the dashboard requires
`report` and uses the signed-in account. The configured identity mode still
applies: in `open` mode the account username is recorded as the open identity,
in `registered` mode the enabled account is resolved to its display identity,
and in `authenticated` mode the existing dashboard session proof is accepted
without asking for the password again. The dashboard session proof itself
authorizes the write in every mode; the account, credential version and
`report` permission are rechecked inside the report write transaction, so a
disabled account, changed password or revoked permission fails closed even if
it changes after the request began. A channel with `notify_reported = true`
gets a queued notice; its delivery state is shown in the trail, and delivery
still runs through `cvebeacon watch notify` or `watch run`. The shared-password
compatibility mode can browse watch pages and generate statements, but cannot
record a client report because there is no CVEBeacon account identity.

### Client progress

Open **Client progress** from Home or Clients with the `view` permission.
**Clients to check first** highlights up to five clients across all pages.
Known exploited advisories affecting a client come first, followed by new
advisories and increases in affected, review or inconclusive counts. Select a
client to see the comparison for the same dates. A missing comparison or an
incomplete check can hide changes.

For a date or a day shortcut, **Latest** is the latest successful scan.
**Earlier** is the last successful scan on or before the selected UTC day,
excluding **Latest**. The shortcuts count back 7, 30 (default) or 90 days
from **Latest**. If the date is too early, choose the oldest available scan.
These views mark a client with no current assets **No longer in the inventory**
when the inventory can be read. The counts still come from saved scans.

Choose **Last month** for the previous calendar month in UTC. For another
month, select **Report month** and choose **View month**. If there is no
picker, enter `YYYY-MM`. Both options keep the selected client. **Earlier** is
the last successful scan before the month began. **Later** is the last
successful scan in the month. If there was no earlier scan, the first
successful scan in the month serves as the starting point. Without two
distinct scans or a successful scan in the month, there is nothing to compare.
The month and both scan times appear on screen and in print.

Save the link to reopen the same month. For example,
`/watch/clients/progress?month=2026-12` selects December 2026.
Use a past or current month, without `days`, `date` or `oldest`. The current
month can change as scans finish. On screen and in print, it shows the last
successful scan for the month and warns if the latest attempt failed or is still running.
Finished months exclude later scans and warnings about the latest attempt.
Monthly reports omit today's inventory labels and links to current Findings.

If saved records disagree about client ownership, **Clients** hides the
affected totals. The comparison for all clients and the monthly ZIP stop
until the assignments can be verified. You can still open a client whose
records agree and download that client's workbook.

For a finished month, choose **Excel** beside a client in the table
or **Download Excel** on the client's page. This
uses the same `view` permission, counts and limits as **Print this client**.
The workbook contains only that client's results. **Summary** explains KEV
when a list is enabled. Otherwise it says **No KEV lists enabled**.
**Advisories**, the page and the print view show each listed asset's product
and installed version when recorded. Earlier-only examples use the earlier
scan. Other examples use the later scan. Assigning an asset or
changing its client label keeps the asset's first seen date and the
advisory's saved CVSS and KEV history. Each incomplete check appears
only for the client that had the asset at the time of the scan.
For all clients, use the [monthly command](USER_GUIDE.md#monthly-client-workbooks).

A scan can finish
with coverage warnings when the whole inventory was read and all enabled
required sources answered. The dashboard job then succeeds with code `4`.
The same applies when CVEBeacon reaches its own result limit or OSV no longer
provides an earlier advisory. The finding stays, and the asset counts as an
incomplete check. A CVE without an official record is accepted only when NVD
confirms that it does not know it either. With NVD switched off, such a CVE
makes the scan fail.

Each advisory counts once per client. **Affected advisories** takes priority
over **Advisories needing review**. Dismissed findings count, but assets without a client do
not. **All clients** sums every page, so the same advisory can count for
several clients. A warning above the table tells you how many clients were
in only one scan. Their counts contribute to that scan's totals, but not
to **New** or **No longer found**. Their advisories count as **Not compared**.
Another line and a note under each client count the advisories that could
not be compared. These can change the counts without being new or no longer
found.

Select a client name for details. A single client opens directly. In date
and day views, follow an identifier from **Latest** to open Findings for that client.
**Still found** means both scans reported the advisory as affected or needing
review. A returning advisory counts as new and keeps its first seen date.
**No longer found** can follow an asset move or removal and does not prove a
repair. Each advisory shows separate asset counts and IDs for **Affected**
and **Needs review**. **Assets needing review** counts distinct assets with
a finding needing review, even if another asset is affected by the same
advisory. **Inconclusive assets** counts missing or unknown coverage and
coverage needing review in each scan. **No results** counts empty searches
without a gap in that scan.
An earlier finding followed by an empty search is **Not compared** if the
asset still has the same version or the product could not be identified. After a
version or commit change it can be **No longer found**. OSV searches all versions
of a package. An earlier advisory stays **Not compared** if
the search omits it, even when other advisories return. A returned withdrawal
needs review. An explicit exclusion can count as **No longer found**.
If an automatically included product disappears from the later web detection,
its advisories are **Not compared**. Removing a manual entry can put its
advisories under **No longer found**. A site that starts answering can add
**New** advisories because scans do not record earlier blocked requests.
Packages that OSV cannot look up count as incomplete
checks. **Assets with incomplete checks** counts each asset once per client
across both scans. A source, version or scan detail may be missing. **Not compared** also covers incomplete
checks and ambiguous matches, including overlapping identifiers after a
merge or split. Disabled product lookups do not prevent comparison of
packages checked by OSV. An optional source outage only holds back findings
that depend on that source. With Shodan CVEDB off, findings reported
only by Shodan are hidden on both sides.

**CISA or EU KEV** counts affected advisories on either list. The label
names the lists used in the comparison. CISA and EU each count if enabled in either scan. VulnCheck
counts when currently enabled. With no lists, a dash replaces the count.
The latest successful scan keeps full details. After a clock correction,
CVEBeacon may also keep the scan that 0.6.0 would select by time. Monthly
reports use saved events for both scans so the next scan cannot change
the comparison.
After a search returns no results, a lower score or a removed KEV listing
is not saved as a change, so the month can show the earlier value.
Other views use events when earlier details are missing. The last matching
event up to each scan can supply CVSS and CISA or EU status, but cannot
establish VulnCheck status. Changes to today's VulnCheck and Shodan CVEDB
settings can affect all views, including saved month links. A saved positive can still count
when a list was unavailable. **Not listed** requires a negative answer
from every included list on every matching asset. Uncertain values appear
as **not recorded**. A CVE can still have **Actively exploited** evidence
from another source. **CVSS version unknown** refers to the scoring system.
It says nothing about the installed software version.

The overview shows 50 clients per page. **Printable view · all clients**
starts with the full table and totals, then starts each client on a new
page with up to 20 entries per section. Opening or printing one client
shows up to 100. Each advisory shows up to three asset IDs per status. Counts include
entries beyond these limits. **How to read this page** expands in print.

### Inventory and clients

**Clients → Inventory** lists uploads by client, **No client**, the shared file
and saved web results. **Saved** shows the save or modification time.
**Browse assets** searches the inventory. Web results join scans only with
`web_snapshots` enabled.

The shared file is read-only here. If it blocks a save, have an administrator
run `cvebeacon inventory validate` in the data folder and fix the errors.
To stop scanning that file, clear **Configuration → Inventory → Inventory file**.
Keep **Include client lists saved in the dashboard** checked for uploads.
Choose **Validate and preview**, then **Confirm and save**. The original file
stays on disk. You can turn off Watch before your first upload.

Choose **Add inventory** to upload one or more clients together.
You can also [keep a shared file](USER_GUIDE.md#xlsx).
Upload CSV, Excel, JSON or YAML up to 32 MiB (also after decompression),
or paste CSV, JSON or YAML up to 100 KB. Use the first sheet and first row
for Excel headings. Enter exact versions as text. Leave guesses like `4.x`
or `latest` blank to check all versions. The preview and `inventory validate`
show how many versions need checking and up to three examples. The note
does not change your data. Choose **Check column mapping**.

The **Client (optional)** list offers clients with a live profile or a saved
inventory. Choose one or enter a new name to assign the whole list. If you
leave **No client** selected and every row names the same existing client,
the preview selects that client. The **Client** heading
can use any letter case. For a single new name, choose **Create client**
or **Use No client** to enable Save. Either choice returns you to the save
options. Only **Save inventory** creates the client. A removed name requires confirmation.

For two or more distinct names, match **Client** to the column with the names. Neither
destination is selected. Choose **Save rows under the clients named in the file**
or **Save all rows under No client**. The first choice sends blank names to
**No client**. A client actually named No client appears as **Client “No client”**.
Excel includes hidden and filtered rows. Only the first row in a merged cell
has a name. Check the blank count and repeat the name on each row if needed.

Check the replacement totals for each choice and confirm any new clients.
**Add** keeps existing rows and requires new asset IDs. **Replace** changes
only the selected lists. All lists save together. You can restore each list
separately if it has a previous version.

**First rows in your file** keeps the original letter case of column headings.
The preview warns you if it ignores names in the file. Check the destination
beside **Save inventory**. Choose **Use No client instead** to turn off the
automatic choice. For a single list, **Add these assets to the current inventory** is selected
by default, so uploads accumulate. Choose
**Replace this inventory** for a no-client list or **Replace this client's
inventory** for an assigned list only when the file is complete. Check the
replacement totals at the top and beside **Save inventory**. Both show how
many assets would be added, changed or removed across all pages.
Submitting the same preview again cannot save it twice. If the preview or
session expires, check **Inventory** before previewing the file again.
After an interrupted save of several lists, [finish recovery](BACKUP.md#unfinished-inventory-changes)
with 0.6.0 or later before switching to an older version.
The **No client** detail page lists its saved rows and version history.
On a client page choose **Show assets** to expand the saved rows. On either page you can
download the canonical JSON, restore one of five prior versions, or remove the
inventory. Restoring needs a usable saved version and readable storage; if the
storage cannot be read, ask an administrator. The no-client inventory lives
alongside client-assigned files in the private `inventories/` directory.

**Clients** and each client page count each advisory once per client at the
last successful scan. An advisory belongs to **Affected advisories** if it
affects any asset. Otherwise a possible match counts under **Advisories
needing review**.

**Assets needing review** counts each asset once, even if several advisories
need review on it. For example, a CVE affects one server and needs a version
check on another. It counts as one affected advisory, zero advisories needing
review and one asset needing review. Select the asset count to open those
findings from the last successful scan. The filter uses the client name as
saved in that scan. An unchanged finding shows its latest
check. If a later partial scan or reassignment changed it, open **Check latest
finding** before deciding.

Under **Latest findings**, **Last successful scan** opens the findings for
that client as recorded in the scan. **Include older findings** also shows
retained findings and uses current client assignments for matching assets.
Each link counts individual findings, so one advisory on two assets counts twice.

The client summary also shows when the inventory changed, who changed it
when known, the last successful scan and the scan schedule. **Update inventory**
opens automatically for a first upload or after an upload error. Contact and
notes follow it, with **Remove inventory** and **Remove client** at the bottom. **No client** has
no client profile.
Assets without a client are still scanned, reported and eligible for alert
rules. Client impact summaries include named clients only. Inventory rows and
client profile details stay out of the audit; inventory changes record the
account, action and row count for each saved list.

**Remove client** moves managed files to a private archive in
`inventories/.archive/`. Scans skip archives. Web assets and scan history stay.
To bring a client back, open **Clients → Removed clients**, preview a complete
archive by date and type the client name. Both actions require a signed-in
account with `view` and `manage_inventory`. In **Audit**, expand **Details**
under **Client removed** to see the archive identifier.

Restore moves the profile, inventory and saved versions back and uses up that
archive. It cannot replace a client you created again. CVEBeacon asks before
you reuse the name of a removed client. On the command line, `web-detect`
stops and names the option to continue. Dismissals end for the
assets in the restored inventory. Other clients keep their decisions.
The acknowledgement for host exposure lookups stays off.
Run a scan before making new decisions. Complete and
confirm a new detection before using Auto.

An interrupted move blocks changes to that client. If a restore stopped while
the current inventory was being moved, saves for other clients are refused too,
so that none can take one of its asset IDs. Check
`cvebeacon inventory archives` and finish with
`cvebeacon inventory restore-client ARCHIVE`. Retry any refused saves afterwards.
If deletion stopped before the manifest was saved, you can retry it. An empty
folder or a lone verified manifest draft does not block updates. The restore
command also clears these folders. Inspect invalid archives first.
Backups include complete archives by default.

Viewers need `view` to browse Inventory. Adding, replacing, restoring or
removing inventories requires an authenticated account with both `view` and
`manage_inventory`. Administrators have these capabilities. To delegate the
workflow, grant those two permissions to a role. Add `run` if that person
should also be able to choose **Run a scan now for all clients**.

After saving an import, choose **Run a scan now for all clients** on the
confirmation page. If you split a file across clients, you can refresh
that page or repeat the same save in another tab to return to the same
confirmation while the session and import link remain valid and the saved
lists are unchanged. The full inventory is scanned. Return to the job in
the importing session. If its scan succeeded, is still the latest scan and
the import confirmation is still valid, **Findings for imported rows**
limits the findings and coverage to rows in
that file, including rows saved to multiple clients or without a client.
The link expires an hour after saving the import and can
expire sooner after another scan, changes to those assets, a dashboard
restart or many imports. Open **View latest findings** for the wider list.

Starting a scan from a named client's inventory page checks the whole
inventory. The job address includes the client name. Anyone with `view`
can open that address. **Results for** opens the client’s findings when
this job produced the latest scan and that scan completed successfully
with the client included. The link still works if alert delivery failed.
After another successful scan, reopen the job to find the latest results.
**Client progress** compares the latest two successful scans when both
exist. **View latest findings** opens results for the whole inventory.

When an inventory is readable, its detail page shows whether the installed native schedule includes
scans; the Inventory index does not. Changing the schedule requires
`manage_schedule`. The **Both** command appears only on the **Install or
update** form, and only when watch mode is enabled and managed inventory is on
or an inventory source is configured. A monitoring timer's editor changes
timing only. To start a scan from **Operations**, you need `run`.
**Clients with matching assets** on the CVE page shows the latest successful
scan. Select a client to see its findings for this exact CVE in that scan.
Use **Next clients** after the first 100 matches. In Findings, select the
client heading to open its profile and check the contact details.
Choose **View stored findings for all clients** to open Findings for
that exact CVE, including aliases and older observations. For format details, see the
[user guide](USER_GUIDE.md#inventory-and-clients).

## Freshness and failures

Stored data is not live source availability. A successful check is labelled as a cached observation and becomes stale after 24 hours. Old scan data, failed/degraded scans, and scan attempts without recorded completion receive prominent warnings. An unfinished attempt may represent a running or interrupted scanner; check the actual process and logs.

Retained findings keep their last observation timestamp. During an outage, a healthy source can still confirm a new CISA or EU KEV listing or a higher score in the stored CVSS version. The scan records the increase and keeps the original timestamps on retained evidence. Asset identities absent from the last scan, changed inventory versions, and legacy scans without per-asset metadata have unknown coverage. Counts describe stored observations, not proof that the current inventory is clean.

New scan-attempt metadata covers failures after configuration loads and the state database opens. Failures before that point cannot be written to SQLite; monitor scheduler exit codes/logs as well as the displayed scan age. Delivery acceptance is reported separately from full-scan success and does not establish recipient receipt.

## Network and security

With no CVEBeacon accounts, localhost use requires no login by default. Without authentication, clients that can reach the dashboard can read observations and initiate manual queries or reports. A non-loopback bind without authentication is refused unless you explicitly pass `--allow-unauthenticated-remote`. Use that override only with appropriate external access controls; do not expose an unauthenticated instance to the public internet.

### Accounts and bootstrap

The dashboard uses the same accounts as `cvebeacon users` and watch reporting,
regardless of the reporting identity setting. Create the deploying administrator
with `cvebeacon users add USERNAME --admin` (see [accounts](WATCH.md#identity-modes-and-accounts)).
Keep a second enabled administrator for recovery. The last enabled administrator
cannot be disabled or demoted, including through the CLI; concurrent changes
are checked in the same database transaction. Accounts are disabled rather than
deleted, preserving identity and audit references.

Alternatively, on a fresh installation visit `/bootstrap` from localhost and
choose the first administrator's username and password. This works only while
the account store is completely empty and the directly connected peer is a
loopback IP address. When a shared password is configured, complete the
shared-password login before opening bootstrap. It ignores forwarded addresses.
**The first person to
complete this form controls the dashboard. Bootstrap on a trusted local
computer before exposing the service. A local reverse proxy makes remote
visitors appear local: never expose an empty account store through it.** CLI
bootstrap remains available when existing non-admin accounts predate dashboard
setup; the dashboard bootstrap cannot claim such a store.

Once any account exists, every dashboard request uses individual account login.
The shared dashboard password and old shared-password sessions are refused,
including when accounts are created while the server is running. A disabled
account or an account without a password cannot log in. If all pre-existing
accounts lack passwords, set them using `users passwd` locally. Account-store
errors fail closed; they do not enable anonymous access. Restart after restoring
an account-store backup. The persistent sibling creation-lock file
(`cvebeacon-users.db.lock`, or the configured database name plus `.lock`) also
records prior initialization. Keep it with the account database and its backups;
do not remove it to work around an error. If it exists but the database is
missing, startup fails even with a shared password or the remote-access override.
Unreadable or invalid stores also fail closed. Stop the dashboard, restore the
correct account database with service-account ownership and private permissions,
then restart. A fresh installation has neither file.

An upgraded store with **no enabled administrator** reports that condition in
the startup logs. Recover from the service-account shell with
`cvebeacon users add RECOVERY_NAME --admin`, choosing a new username and a strong
password. This local bootstrap works only while there is no enabled administrator,
including in authenticated reporting mode; it is checked again in the creation
transaction. Existing disabled administrators remain disabled. Dashboard bootstrap
still requires a completely empty store.

Login uses the existing scrypt verification, dummy verification for unknown or
unusable accounts, generic failure message, and account lockout: five failed
attempts lock the account for fifteen minutes. Administrators can unlock it.
Account login also reserves per-origin exponential backoff from 1 to 60 seconds
before verification, using at most 4096 origins retained for fifteen minutes.
Only two password verifications can run concurrently in the server; excess
attempts fail immediately without occupying workers waiting for a hash slot.
Forwarded addresses are ignored, so clients behind one proxy share its limit.
Password hashing runs outside the account write transaction; credentials and
lockout are rechecked atomically afterward. Identity checks use read transactions.
The first 10,000 failed or locked attempts per store are retained, followed by one
`login_failures_suppressed` entry. Further failures do not add audit rows; lockout
still applies and successful logins and administrative actions remain audited.
Existing audit rows are preserved, including when an older store exceeds this
limit. Requests rejected before password verification do not add audit entries.
Passwords accept 12–1024 characters, must contain non-whitespace text, and must
differ from the username and email. Users can change their own password under
**My account and sessions** by supplying their current password. Administrators
set a password when creating or resetting an account and must share it privately
with its holder. There is no temporary-password or email-delivery workflow.

### Roles and permissions

**Users** requires `manage_users`; **Roles** requires an administrator.
User management supports adding accounts, editing display name and email,
setting passwords, enabling/disabling accounts, unlocking, and assigning one
role per account. The `admin` role follows the
existing account admin flag, always has every permission, and cannot be edited
or deleted. Editable defaults are `viewer` (`view`) and `operator` (`view`,
`report`, `statement`, `run`, `retry`, `test_channel`). Existing non-admin accounts
receive `viewer` during migration. Administrators can create roles with any
subset of the fixed permissions, edit defaults, and delete unassigned roles.
Reassign users before deleting their role. Deleted defaults stay deleted.

Only administrators can grant or revoke admin, modify an administrator's
profile, enabled state or password, unlock an administrator, or create, edit or
delete roles. A non-admin with `manage_users` can manage non-admin accounts only
within their own permissions and assign roles whose permissions are a subset of
their own. They cannot change their own role. Password resets cannot take over an
account with broader permissions. These limits are rechecked inside each user-store
transaction. Every route declares a policy checked on the server. Changing a
role's permissions takes effect on the next
request; changing an account's profile, role or enabled status revokes its
existing sessions. Each account can always access its own account page and
logout, even if its role has no permissions.

| Permission | Capability |
| --- | --- |
| `view` | Observation pages, findings, watch pages, the current reported list, query results, exports, operations and job history |
| `dismiss_findings` | Dismiss or reopen one finding and read explanations with `view` |
| `report` | Mark or unmark a CVE as reported from the CLI or dashboard |
| `statement` | Generate statements from the CLI or dashboard |
| `run` | Start scan, sync, evaluation, notification and combined run jobs; submit manual queries and inventory report exports with `view` |
| `retry` | Retry failed deliveries or those marked Unsure as background jobs |
| `test_channel` | Check Jira access or send a labelled channel test message |
| `edit_rules` | Edit rules |
| `edit_channels` | Edit credential-free notification channels; credential-bearing channels require `manage_secrets` for any change, `*_file` paths are administrator-only, and any channel may be deleted |
| `edit_sources` | Edit source settings |
| `edit_watch` | Edit watch settings |
| `edit_reporting` | Edit reporting settings |
| `edit_dashboard` | View dashboard sign-in and session settings; changes are administrator-only |
| `edit_inventory` | Edit inventory settings |
| `edit_http` | Edit HTTP client settings |
| `edit_system` | View state database and report output paths; changes are administrator-only |
| `manage_inventory` | With `view`, manage inventories and remove or restore clients. Restoring a client's inventory ends its dismissals. |
| `manage_web_assets` | Add, change and remove attested client web assets |
| `manage_schedule` | View, install, edit, pause, resume and remove the native schedule, including the Windows logged-out password prompt |
| `manage_secrets` | Change any credential-bearing channel, add/change/remove environment references, and stage file-secret contents; `*_file` paths are administrator-only |
| `manage_users` | Manage non-admin accounts and role assignments within the acting permissions; administrators can manage all accounts |
| `view_audit` | View and export account activity, check its chain, export the full reported audit trail and, with `view`, read private dismissal explanations |

Only administrators may change a filesystem path setting: the state database, watch database, output directory, inventory path, or any `*_file` reference. They are also the only accounts that may change the whole `[dashboard]` sign-in and session section, because it controls access for everyone. Delegated editors see those controls read-only, and the server rejects changes at preview and again inside the write transaction. Administrators remain subject to the protected-path checks.

Each operation route declares its own permission: running jobs needs `run`, retry jobs need `retry`, channel tests need `test_channel`, schedule changes need `manage_schedule`, and job pages need `view`. A role without `view` cannot open the operations page even if it can call an action route directly. Opening query/report forms requires `run`; submissions require both `run` and `view` because they return findings or exports.
Role changes and administrative account actions are recorded in the existing
chained user audit trail. Verification detects changes within that trail, not
direct edits to `cb_user`, `cb_role` or `cb_user_role`, or removal of its final
rows; protect database files and backups as described in the watch guide.

### Export account activity

**Audit** shows the newest entries first, up to 100 per page.
Open it with an administrator account or a role with `view_audit`.
**What happened** summarizes each action. When an action has extra details,
open **Details** to read them. For an unrecognized action, open **Technical details**.
Exports keep the stored action text.

**Job queued** records when a job entered the queue. Check **Jobs** for the outcome.
**Backup requested** lists the options chosen. Check **Backups** for the saved copy.
**Download prepared** means the backup was ready to send. Check that the file
arrived. **Role saved** can include saving the same permissions again.
Resuming a schedule clears its pause. Check **Schedule** to see whether the
timer is running. After inventory removal the count shows how many rows remain.
The automatic removal setting applies only in Auto mode.
Expired backup cleanup and product report withdrawal show how many backups
or report marks were removed, which can be zero.

Choose the first and last UTC dates and select **Export audit**. Both days
are included across all pages. Use CSV for a spreadsheet or JSON to
[check the records independently](USER_GUIDE.md#export-the-account-audit).
Each export is recorded before the download starts. Keep the file private
and save a copy elsewhere. If the record check fails, use JSON for the
check result. A damaged field may appear as **[unreadable]** or **Action unreadable** on the page.
The export never substitutes that label for a stored value.

### Account sessions

Account login places only a fresh random session identifier in the
`cvebeacon_account` cookie. The server keeps the identity, credential version,
CSRF token, creation time and last activity in bounded process memory. This
avoids persistent bearer credentials and additional database writes for each
session touch. Separate pools hold at most 256 authenticated sessions and
256 anonymous login forms. Anonymous allocation never evicts an authenticated
session. Authenticated sessions are limited to 16 per account; another login can
evict that account's oldest session. When the authenticated pool is full, new
logins are refused until space becomes available. Other accounts' sessions are
preserved. Use one server process; independent processes do not share sessions. Restarts invalidate them all.

Cookies are HttpOnly and SameSite=Strict; enable `secure_cookie` with browser-facing
HTTPS. Account sessions expire absolutely after `session_lifetime_seconds`
(default 3600) or after `session_idle_seconds` without a request (default 900).
Both settings accept integers from 60 to 86400. Activity cannot extend the
absolute deadline. Password changes, enable/disable, profile/role assignment
changes, and credential-version changes revoke existing sessions. Logout
immediately revokes the current session. **Log out of all sessions** revokes
every login using the account's credential version, including other processes.
The account page lists valid sessions in the current process by age and idle
time without displaying bearer identifiers. All forms, including login and
bootstrap, require a session-bound CSRF token; login rotates both identifiers
and tokens.

```toml
[dashboard]
password_hash_env = "CVEBEACON_DASHBOARD_PASSWORD_HASH" # Used only without accounts
session_lifetime_seconds = 3600
session_idle_seconds = 900 # Account sessions only
secure_cookie = false # Set true behind browser-facing HTTPS
```

### Optional local password

This compatibility mode applies only while there are no CVEBeacon accounts.

Generate a strong salted scrypt hash with the existing Werkzeug primitives:

```console
cvebeacon dashboard hash-password
```

The helper requires a terminal with hidden input, asks for confirmation, and accepts 12–1024 characters. Use a long unique password. It prints only the hash and needs no inventory or configuration. Supply the output through `CVEBEACON_DASHBOARD_PASSWORD_HASH` in the server process environment using your deployment's secret injection. Never place the password or hash in TOML, source control, command arguments, logs, or SQLite. Keep the hash private too. The supported hash format is Werkzeug's `scrypt:32768:8:1`; regenerate unsupported hashes with the helper. In this compatibility mode, an unset variable disables shared authentication;
an empty or invalid value prevents startup. Once accounts exist, this hash is
ignored, including invalid values.

Optional TOML settings contain no password material:

```toml
[dashboard]
password_hash_env = "CVEBEACON_DASHBOARD_PASSWORD_HASH"
session_lifetime_seconds = 3600
secure_cookie = false
```

When enabled, all observation, query, report and history routes require login. The login page and bundled static assets are public. The
empty-store, direct-loopback `/bootstrap` exception described under
[Accounts and bootstrap](#accounts-and-bootstrap) requires shared-password login
when a shared password is configured. Login clears earlier session state and rotates the CSRF token. Sessions expire absolutely after one hour by default (configurable from 60 to 86400 seconds), regardless of activity. **Log out** uses a CSRF-protected POST and revokes that session immediately, including copies of its cookie. Cookies use HttpOnly and SameSite=Strict without a persistent remember-me expiry. Restarting the server invalidates all sessions. At most 256 active sessions are kept; a new successful login can evict the oldest.

Failed attempts use per-origin exponential delays from 1 to 60 seconds. The bounded process-local table retains at most 4096 origins for 15 minutes after an attempt. When full, a new origin evicts the least recently attempted entry so unrelated clients are not globally locked out. Cookies cannot bypass a retained origin's delay; attacks rotating through more origins than the table holds can defeat per-origin retention. There is no permanent account lockout. This is a small single-process dashboard, not a distributed authentication service; volumetric attacks still require network controls. A reverse proxy's backend address is the origin for throttling, so clients sharing that proxy share a limit.

### Remote transport and reverse proxy

Built-in password authentication does **not** protect passwords or session cookies from interception over plain HTTP. For remote authenticated use, terminate HTTPS at a trusted reverse proxy or provide an equivalent encrypted transport. Set `secure_cookie = true` when the browser-facing connection is HTTPS. This flag controls browser cookie transport; it does not enable TLS on the dashboard itself. Configure HSTS at the HTTPS proxy. Restrict direct backend access and protect any backend network hop. Password auth does not replace firewall or normal network security controls.

Sample nginx and Caddy configurations are in the [HTTPS guide](HTTPS.md).

Loopback bindings validate the requested host. Wildcard bindings accept numeric IP host headers and `localhost`, protecting against arbitrary hostname rebinding. For a reverse proxy, forward a numeric backend `Host` header and preserve the application at the URL root. Forwarded host, address and scheme headers are not trusted. A specific hostname binding accepts that hostname. Outbound TLS verification remains enabled. Password configuration affects only the dashboard; core monitoring continues to work without credentials.

Forms use CSRF protection, output is escaped, errors omit sensitive details, and downloads cannot select filesystem paths. Credential values are not rendered. Report/query operations are synchronous; avoid submitting repeated requests while an investigation is running.

The monitoring SQLite database stores observations and dashboard scan metadata.
Accounts and roles live separately in `cvebeacon-users.db` beside the watch
database. The operations job table (`dashboard-jobs.db`) and its logs share the
private `dashboard-jobs/` directory beside the state database; the directory and
its files are owner-only. Every account that can write the state directory is
trusted with the databases and SQLite sidecar files in it; keep it writable only
by trusted accounts. Before an
upgrade, stop the scanner/dashboard and back up the state databases and the private `inventories/` directory.
Always copy by hand the configured inventory file from `[inventory].path`,
`web-fingerprints/`, any Web allowlist CA bundle, and custom snapshot files,
wherever they are stored, including inside the managed folders.
Formats 2 and 3 can include the managed folders. Check that a backup shows managed data `included`.
Otherwise copy `inventories/`, `web-inventory/` and `web-assets/` by hand.
Also copy all three if a configured input sits inside one of them.
See [what to back up](UPGRADING.md#back-up).
Follow the [return steps](UPGRADING.md#return-to-the-previous-release) for your version.
Keep the inventory directory and its
retained versions with the matching account database backup, preserving
owner-only permissions.

## Configuration editor

After account login, open **Configuration**. Each section requires both `view`
and its edit permission for viewing, previewing and saving. Shared-password and
anonymous sessions cannot use the editor. A viewer without edit permissions
can see the section index, but cannot read configuration values.
Each section you can edit shows a short summary of its saved settings.
For example, **2 channels, 1 off** means one of the two channels is disabled.
Source counts show selections, not whether a source is available. If the file
cannot be read or validated, the summaries say **Unavailable**.

The editor needs a configuration directory that the dashboard service can
write: atomic replacement needs directory write access, not only write access
to the file. The hardened container example keeps the configuration mount
read-only. In that mode the editor shows a read-only notice: sections can be
inspected, but saving and rollback are disabled with an explanation. To enable
editing, give only the dashboard service a writable configuration directory,
for example a writable bind mount containing the TOML file; the container root
filesystem can remain read-only. Keep the watch and report services read-only
and restart them after a configuration save. See the deployment guide for the
container layout.

| Section | Required edit permission |
| --- | --- |
| Watch settings | `edit_watch` |
| Sources | `edit_sources` |
| Rules: conditions, event triggers and channel assignments | `edit_rules` |
| Watch notification channels, with fields for the selected type | `edit_channels` |
| Legacy Teams and email notifications | `edit_channels` (view; changes require `manage_secrets`) |
| Watch reporting identity | `edit_reporting` |
| Inventory and exact product mappings | `edit_inventory` |
| Dashboard sessions, cookies and client contacts | `edit_dashboard` (view; changes administrator-only) |
| HTTP client | `edit_http` |
| State database and report output paths | `edit_system` (view; changes administrator-only) |
| Backup directory and retention | `edit_system` (view; path changes administrator-only) |

The **Sources** section shows each optional source's effective state before the
fields: VulnCheck KEV is `on`, `off: no token` or `off: disabled`, and Shodan
CVEDB is `on` or `off: disabled`. VulnCheck needs a free community token from
[vulncheck.com](https://vulncheck.com/), supplied through an environment
variable or an owner-only file; without it the source stays off and scans
continue. Shodan CVEDB is keyless but off by default. When enabled it sends only
product CPE identifiers and CVE IDs to `cvedb.shodan.io`; no client names,
hostnames or IP addresses are sent. The page also notes that operators must
check Shodan's and VulnCheck's terms of use for their use case. Tokens are never
rendered in the editor or confirmation diff.

Blank fields omit a setting and use the configuration loader's default. String
fields accept plain text. Enumerated settings use selectors, boolean settings use
checkboxes, and numeric settings show the validator's bounds. Required fields
are marked; requirements on a blank final row apply only when that row is added.
Defaults appear as placeholders and beneath the controls. Email `to`, `cc`,
`bcc` and legacy `recipients` accept comma-separated addresses or TOML arrays;
watch-channel lists are trimmed, deduplicated and validated per address. Existing
items containing commas, including quoted display names, and lists whose joined
text starts with `[` render as TOML arrays so an unchanged form preserves their
meaning. Legacy `recipients` keeps the
loader's nonempty-string rules, ordering and duplicates, including distribution
names without `@`; it has no separate editor limit on recipient count. Other arrays,
column mappings and nested rule conditions accept TOML values. For example,
use `["soc-email"]` for channels and
`{ any = [{ cvss_min = 9.0 }, { epss_min = 0.5 }] }` for a condition.
The final blank row adds a rule, mapping or channel. Choose the new channel type
before making other changes; choosing it reloads the form. Removal checkboxes
remove existing rows. Every submitted document is validated by `load_config`,
including channel references and source requirements. Invalid submissions name
the field and expected format, keep ordinary form
values for correction, and leave the file intact. Secret contents are never
redisplayed. Changed credential references, unvalidated row labels, rejected
enum values and unsafe or malformed structured values retain their validated
baseline instead of repeating potentially sensitive text. This policy does not
read any reference target. Re-enter changed references and labels after correcting
an error. Comments are removed from retained TOML values, while hashes inside
quoted strings and ordinary correction text are preserved. Unreadable secret-file
errors identify the setting without repeating the resolved target path. The
condition editor lists valid leaves, values and examples from
the parser's schema; for example, `kev` accepts `"cisa"`, `"eu"` or `"any"`, and
`kev = true` reports the exact condition path and accepted values.

When a validation error names a setting that is rendered and editable on the
current page, such as the dotted `http.retries` key, a field in a rule row or a
product-mapping row, the form shows an error summary at the top with a link to
that control and an inline error beside it. Rule links follow the submitted row
after earlier rows are removed, and a rule condition, channel or event link is
shown only when that row is displayed in text mode; the visual builder reports
its own errors. A read-only page keeps the page-level message and does not link
to or mark a control. The control is marked `aria-invalid="true"` and
its `aria-describedby` references the existing help and error elements for number
inputs, text inputs, selects, checkboxes and textareas. If the error does not
name a rendered, editable control on this page, only the page-level message is
shown. Inline text is the sanitized loader message, or the fixed guidance already
used for watch catalogs, inventory columns and CVSS providers; it never repeats
submitted secrets, credential references, addresses, row labels or unvalidated
values. Channel setup errors in the full editor stay page-level; the channel
wizard keeps its field links for the mail port, Telegram chat ID, Matrix
homeserver and Webhook URL.

Field labels use plain words such as **Watch for new flaws**, **Watch catalogs**
and **Inventory file**; the corresponding setting key appears beside the
label in muted text.

Watch settings show `watch.sources` as catalog checkboxes. NVD is required.
This controls the watch catalogs only; `[sources].*_enabled` remains the
separate set of scan-source toggles. An untouched selection keeps its original
order, while a changed selection is written in the loader's canonical order.
A list with a repeated catalog name uses a TOML text field and is kept as it
is until edited.

The Watch page offers **NVD only** and **All watch catalogs** presets. Both
change only `watch.sources`; they leave scan-source toggles, credentials and
request pacing unchanged. The **Quiet baseline** preset sets the first-load
mode to `baseline`; **Backfill 7 days** sets `backfill` and a seven-day window;
**Full history** sets only the mode to `full`, keeping the current backfill
window. The first check in full history downloads much more data and takes longer.
These presets use the same preview and confirmation as other configuration
changes, and keep other edits already entered on the page.

Inventory column mappings use repeatable rows with a canonical field selector
and a free-text source heading. Every canonical and optional field is offered;
`asset_id` is required. A mapping with a non-text heading uses a TOML text
field so its values are kept as they are until edited. The loader still
validates the resulting document. A stored value the loader rejects, such as
an unknown catalog name, opens as an error page; fix it in the file first.
The **CVEBeacon required columns** preset sets `asset_id`, `vendor`, `product`
and `version` to their matching headings while keeping other mappings. The
**CVEBeacon general inventory** preset sets those fields and every optional
mapping to its matching heading. Both leave the inventory file and format
settings unchanged.

**Configuration → Backups** offers **7 days**, **30 days** and **90 days**
presets for retention. They change only `backup.retention_days`, keeping the
minimum retained count, download compression setting and backup directory. Presets show
the normal preview diff and require confirmation before saving.

Alert rules open in the builder when their condition fits its fixed criteria.
It can combine included criteria with **Any one** or **All**, then apply
exclusions that always prevent an alert. It covers known-exploited lists,
exploitation status, minimum and maximum CVSS scores, EPSS, vendor, product,
description keywords, CWE, reporting organisation and record status. Use
**Edit as text** for the full condition syntax. Conditions with nested groups,
repeated criteria, multiple criteria in one condition table, version- or
provider-specific score limits, or values the
builder cannot split safely open in text mode with an explanation. **Use the
builder** is offered when the text condition can be represented without
changing it.

Alert rules show `cvss_providers` as provider checkboxes. An untouched
selection keeps its original order, including an absent key, while an edited
selection is written in the provider metadata order. A stored value the
checkboxes cannot represent, such as an empty list or repeated or unknown
provider names, uses the ordinary TOML text field. Clearing that field omits
the key so the default providers apply. An invalid array or an unsupported
provider is reported by the same loader path used for the configuration file,
and a removed rule's text is not parsed. A rule that selects EUVD alone while
the EUVD catalog is disabled links to its provider control with fixed guidance.
A stored value the loader rejects opens as an error page; fix it in the file
first.

**Check against recent CVEs** is a read-only preview against the 100 most
recently modified stored CVEs. It reports the match count and shows up to ten
matching IDs. When there are more, it shows how many IDs are listed out of
all matches in the preview. It does not queue or send alerts or change watch state. A rule
configuration with more than 101 rules is read-only in the dashboard editor;
edit that configuration file directly.
Unrecognized configuration fields must be reviewed outside the editor before
editing; they are never silently copied or discarded. Column mappings must use
only the known canonical or optional inventory fields, so an unknown column is
never rendered or preserved. Channel types are matched case-insensitively after surrounding whitespace,
as the loader does; the submitted spelling is preserved. Existing generic webhook
endpoint values are legacy direct values: they are hidden and retained only
while the same direct value remains, including through a rename. New or
converted channels must supply `url_env` or `url_file`.

**Validate and preview** builds TOML in a temporary file beside the configuration.
The diff contains only the selected section and its editable fields; nested
sections with separate permissions are excluded. Review the diff, then
**Confirm and save**. Replacement file contents are validated through the same
loader before preview and again before publication; every consumer of a shared
file is checked with the staged bytes, even when another consumer names an
environment variable that would otherwise mask the file at run time. Previews
expire after ten minutes and belong to the current session and section. A
successful save consumes the preview; a failed confirmation leaves it usable
until it expires. Each session has a bounded number of pending previews, so one
editor cannot fill the shared preview space; one account may hold several
sessions. If the original file changed since the form loaded or preview was
created, the save is refused with a reload message. The editor serializes its
writers using the account database transaction and checks the file again
immediately before replacement. External editors do not participate in that
lock: avoid simultaneous filesystem edits. A configuration-file writer lock
covers target capture, live secret writes, transaction exit and compensation;
release and descriptor-close failures are sanitized maintenance so a completed
save is not reported as failed. The writer lock and orphan cleanup are created
on the first configuration request, not by dashboard startup. A configuration
request holds the editor's process lock for its full duration, deliberately
serialising configuration work with other dashboard traffic in the supported
single-process deployment.
Requests are bounded by the dashboard's
8192-byte form limit, and a section form accepts at most 101 rows per save;
split larger edits into smaller saves where possible. Pending previews hold
full documents, so a session's pending count is also a memory bound.

If you confirm unchanged settings or restore identical settings, the dashboard
says **Nothing changed**. It keeps the original file, including comments and
formatting. It makes no backup and records no save in the audit log. Replacing
a secret, applying a pending change to session access or loading settings edited
directly in the file still counts as a change.

Saving changes removes hand-written **comments and formatting**. Before replacement,
the original bytes are kept in an owner-only sibling directory named
`.CONFIG_FILENAME.backups`. The last ten timestamped backups are retained.
The new configuration is written atomically with `os.replace`, preserving the
original owner and mode. Configuration files must be regular files with no
extra hard links, owned by the service account and not group or other writable
on POSIX. Parent directories must pass the account store's ownership checks.
New backup and secret directories are owner-only. On Windows, apply the same
service-account-only ACL protections described in the account guide; POSIX
mode bits do not establish Windows ACL isolation.

The account audit records the actor, time, section, changed-line count and the
number of secret files written, never configuration values.
Permission and credential revocation are rechecked in the write transaction.
The complete replacement application is prepared from the validated final
contents before the live file changes. Validation, replacement preparation and
handled write or audit failures leave the existing application and configuration
in place, including restoring any secret contents already replaced. Post-commit
temporary cleanup is best-effort maintenance and cannot turn a completed save
into a failure. Successful saves reload the dashboard. Sessions end only for
changes to:

- any `[dashboard]` setting, including its password-hash environment reference,
  session lifetimes and cookie settings;
- `watch.database`, which determines the account database location;
- `[watch.reporting]`, whose identity mode controls who may record reporting;
- an unknown section or setting, including nested notification, channel or rule
  settings, or recovery from an invalid or missing file.

Session-preserving settings use a separately reviewed allowlist. Adding a field
to presentation metadata does not classify its session behavior. Comparisons
distinguish TOML booleans, integers and floats. A preview that required access
confirmation continues to end sessions even if its original recovery condition
clears before confirmation.

Effective dashboard settings, account database locations and reporting identity
are compared against both the valid current file and the running configuration.
These changes require access confirmation and end **all dashboard sessions**;
log in again. Other saves, including channel format, recipients, rules, sources,
HTTP, inventory, output and state settings, preserve all existing sessions,
their original expiry and CSRF tokens. A state-path change that indirectly
changes the default account database also ends sessions. The editor shows
**Saved; takes effect on the next run**. Other running commands must restart to
use the new settings. Already-running non-configuration requests finish with
their original configuration; a configuration request that reaches the old
application during the swap is refused and can be retried after reloading. Other
running commands retain their configuration until restarted. A reload reuses the
process's single dashboard job manager: queued and running jobs keep their
worker and store, future jobs use the reloaded settings, and `serve` shuts the
same manager down when the process exits. Moving the state database, and with it
the private job storage directory, is refused while a job or pending job audit
is active. The transition is reserved under the manager before the account
transaction and the live file replacement, so a refused move leaves no save
audit entry or new backup. Existing job history is not moved to a new store.
Run the disposable loopback acceptance check with
`python tools/dashboard_config_smoke.py`; it creates no schedules and sends no
notifications.

Access and session comparisons use the running configuration and the current
file where it is valid, at preview and again in the write transaction. A stale
in-process configuration therefore cannot skip a lockout confirmation or an
account-store administrator check. Operational watch, state and output paths
must not alias the configuration file or its writer lock, the account, watch or
state databases, any of their `-wal`, `-shm`, `-journal` or `.lock` sidecars,
the private `dashboard-jobs` directory with its database and logs, both operation
run-lock files and their entire `cvebeacon-run.lock.owner.*` namespace (including
legacy owner records, acquisition records and publication temporaries), the backup or secret directories, every file inside the private
`dashboard-secrets` directory (whether or not it is still referenced), and every
currently referenced `*_file`. Files outside that directory are the
administrator's responsibility because only administrators can change paths.
Candidate sidecars, job directories, databases, logs and run locks must not
overlap existing protected files or directories. The inventory input must not
equal, share an inode with, or resolve into
any of those protected files or directories. Equality, same-file identity and
any path beneath a protected file as an ancestor are rejected, as are watch,
state and output paths that alias each other. Resolved paths, symbolic links and existing hard links are
checked. A path collision is rejected with guidance.

All dashboard setting changes require an additional access confirmation.
Changing the effective account database path (the sibling of the watch
database, including changes induced by the state database default) also requires
an administrator and an existing destination store with an enabled administrator.
The editor cannot turn off account authentication. It does not move databases.
Host and port remain `serve --host` and `--port` options; they are not TOML
settings. Moving stores requires making the protected destination available
before choosing it. Keep a working administrator login for that destination.

Secrets remain `*_env` or `*_file` references. Environment variables can be named
but cannot be set. Names accepted by the editor begin with a letter or underscore
and contain only letters, digits and underscores, up to 128 characters; the core
loader accepts a wider historical range, so repair such a name outside the editor.
Existing secret contents are never returned, including in
validation errors, diffs, audit entries or logs. Slack, Teams, Discord and
generic webhook URLs are credentials: the first three use `webhook_url_env` or
`webhook_url_file`, and a generic webhook uses `url_env` or `url_file`. URL
values are hidden in forms, diffs and audit records. Existing generic webhook
`url` values remain supported for existing configurations, are hidden and
retained while the same direct value remains, including through a rename, and
are not used for new direct values. An existing
direct value can be converted to `url_env` or `url_file` with
`manage_secrets`; the conversion removes the direct value from the next saved
file. The resolved URL is revalidated with the channel's HTTPS or explicit
`allow_insecure` setting immediately before every delivery or test send.

Legacy `[notifications.teams]` and `[notifications.email]` rows are
credential-bearing channels even when disabled, because they carry default
environment references. They render read-only without `manage_secrets` and are
checked at preview and both commit stages.

A watch channel that has, or would have, any secret reference is credential-bearing:
an `*_env` or `*_file` reference, a URL reference, or a header secret. A direct
legacy webhook `url` is also a credential. Any edit of such a channel requires
`manage_secrets`: changing any field, adding, changing or removing a reference,
renaming it, or staging new contents for one of its secret files. Without that
permission the channel renders read-only with a short explanation. An editor
with `edit_channels` may create, edit and rename channels that carry no
credential at all, delete any channel, and change which channels a rule routes
to with `edit_rules`. A single save that deletes a credential-bearing channel
and adds a channel of the same type is treated as a credential change and needs
`manage_secrets`; the same deletion and addition in two separate saves do not. The server compares current, running and candidate
channels one-to-one before any target read and again inside the write
transaction, so a crafted form cannot bypass the UI.

Secret references and file-secret contents are read-only without
`manage_secrets`, including source, notification and dashboard references;
removing a reference also requires it. File-reference paths are additionally
administrator-only. With
that permission, added or changed environment references render editable;
`*_file` paths stay administrator-only. A submitted file value is staged,
validated by the shared loader, then written to the same owner-only file
atomically when the reference is unchanged. Conflicting new
contents for one physical file are rejected; identical writes are coalesced.
Renaming a channel and rotating its secret file must be saved separately: a
rename with new file contents is refused with guidance. Writable secret files must
resolve inside the current protected data directory and must not be symbolic
links or extra hard links. They use the same protected set as operational-path
checks: the configuration file and writer lock, every current, running and
candidate account, watch and state database with its `-wal`, `-shm`, `-journal`
and `.lock` sidecars, the private `dashboard-jobs` directory with its database
and logs, both operation run-lock files, backups, secret directories, and every
referenced `*_file`. The inventory input is checked against the same set.
Files inside the protected `dashboard-secrets`
directory remain writable when they are the referenced secret, including when a
report output directory contains that secret directory. Readable external
references remain usable by the loader but are never written through this
interface. Adding or changing an environment reference, or staging file
contents, requires `manage_secrets`; changing a `*_file` path requires an
administrator. A
supplied destination path is never overwritten: a new file secret is created
with a random name in `dashboard-secrets` beside the account database, inside
the protected data directory. No secret value is placed in TOML or a
confirmation form.

A new file value is rejected when its paired `*_env` reference is also set,
because the environment value would take precedence at run time. This includes
the NVD default `NVD_API_KEY` when that variable has a value, even if the form
field is blank. An explicit paired environment reference is rejected for file
rotation until it is cleared. `.dashboard-staged-` temporaries expire with their
preview after ten minutes and are removed on a later configuration request,
unless the current or running configuration or a retained backup references
them; when that cannot be determined, files are kept.
Committed `.dashboard-secret-` files are never deleted automatically, whether or
not they are still referenced, and remain inside the protected secret directory.
Cleanup runs on configuration requests; startup no longer writes the writer lock
or runs cleanup. Previews may reference another preview's generated file,
including across separate application instances. Invalid submissions remove
their own staging temporaries. Abandoned `.dashboard-staged-` names are removed
after their lease expires; no `.dashboard-secret-` or other data-directory files
are auto-deleted. Generated names use
`.dashboard-secret-` and `.dashboard-staged-`; configuration backups use
`.CONFIG_FILENAME.backups`, validation temporaries use `.config-`, and the
configuration writer lock uses `.config-CONFIG_FILENAME.lock`. These paths are
ignored by the repository's `.gitignore`; keep runtime data directories outside
the worktree where possible.

**Backups and rollback** requires `view` and every configuration edit permission,
because a backup can change every section. Rolling back an edit to a
credential-bearing channel also requires `manage_secrets`; a backup that simply
omits the channel is a deletion. Restoring path or dashboard settings that differ from the
running configuration requires an administrator. Choose a backup, validate it,
review the diff and confirm. Rollback uses the same validation, concurrency checks, access
confirmation, audit, atomic replacement, backup and reload path as saving.
The backups list remains available when the live file fails the loader or is
missing. The page reads the raw bytes and version signature; only the chosen
backup must validate (the live file is inspected only to classify it and to pick
the comparison baseline), and the page shows a static "current configuration is
invalid or missing" notice instead of diffing unvalidated live values. Rollback requires the access
confirmation. A missing or unparseable live file also requires
`manage_secrets`. A parseable file that fails validation is compared with the
running configuration and can be restored with the configuration edit
permissions unless the backup changes credentials; a backup whose path or
dashboard settings differ from the running configuration requires an
administrator. Sections cannot be edited
from an invalid live file, so restore a backup first. Rollback does not restore
secret-file contents; it preserves files referenced by retained backups.
Inventory parser diagnostics report only the line number and parser kind, never
source lines. Configuration permissions allow changing notification
destinations; path settings and the dashboard sign-in section are
administrator-only. Grant edit permissions only to accounts trusted to control
those settings.

## Package identities and advisory views

Open **Scans → Manual query**. Choose **Product** for a vendor and product,
**Package** for an ecosystem and package name, **PURL** for a package URL or
**CPE** for a complete CPE 2.3 name. Enter only public software details.
**Query sources** checks supported identities with enabled public sources.
Some identifiers, such as a PURL with qualifiers, cannot be checked. A check can take
several minutes. Each dashboard process runs one manual check at a time.
If it is busy, your entries stay on the page so you can try again.

The version is optional. A PURL or CPE can supply it. If you enter a separate
version, it must agree. Without a version the search spans versions within source limits.
Compare the installed version with each advisory.

Manual queries never read or change dismissals. A KEV
listing counts even if another list fails. A missing answer from an enabled
list, including a Shodan CVEDB lookup without a record, cannot confirm a
negative result.

The summary counts distinct CVEs that apply or need review. It shows the enabled KEV lists,
the count on those lists, the highest score and how many CVEs lack a score. A single
advisory may cover several CVEs. Disputed CVEs count once under review.
Advisories without a CVE have separate counts. Check for failed or cut-off
sources. An empty list cannot rule out vulnerabilities. Open groups of 50
advisories to see the full response without repeating the check.

With managed inventory enabled, accounts with `run`, `view` and
`manage_inventory` can choose **Add to inventory** after a check.
Review the suggested asset ID and software details in the existing form.
Choose a client if needed. Preview the row before saving.

Findings can be filtered by category, system, ecosystem, PURL, advisory ID and CVE alias. Asset and evidence details show supplied identities, aliases and fixed boundaries. Fixed boundaries require review of the branch and source range before choosing an upgrade. Reports include separate Identities and Advisory Details sheets to keep Findings compact. Authentication and CSRF protection apply equally to all query modes.

## CVE explorer and refresh

Enter a complete CVE ID in the header to open its stored record directly.
Letter case and surrounding spaces do not matter. If the ID is missing, the
explorer says so. Other searches show the matching records. Header searches
use only stored data. Searching inside the explorer always shows the list.

Open **CVEs** (`/watch/cves`) to browse stored watch records, including CVE
List-only entries. Search by CVE ID, description keyword or alias. Results show
the total and are paginated in groups of 50. Filters are in the URL, including
when moving between pages. Use **Clear filters** to reset them.

- KEV offers CISA, EU, either or neither. Exploitation offers active,
  proof of concept (`poc`), explicitly none, or unknown. The result shows the
  supporting source beside the status. KEV has its own filter.
- EPSS and CVSS minimum and maximum are inclusive. When you choose CVSS
  versions or providers, one scoring must satisfy both selections and the
  numeric range. Expand the highest score to inspect all versioned entries.
  The highest score band uses the explorer's numeric bands across scores.
- Filter by publication or modification date, source presence, events,
  reported status and affected client. Enter up to ten exact client names,
  one per line. Clients come from the latest successful scan. The client filter
  also offers **No client** for CVEs with affected or needs-review assets that
  have no client in that scan. No client combines with named clients as an
  any-of-these selection.
- Filter by vendor or product using up to 20 exact names per field, one per
  line. Names come from NVD product data and EUVD; very new CVEs may not have
  them yet, so use text search too. For a PHP search, enter `php` under Vendor
  or Product, set CVSS minimum to 9, then choose Active exploitation or Either
  catalog under KEV.

Filters combine with AND across fields and OR between choices in the same field.
Events and reported status each take a single choice.
Results sort by publication, modification, CVSS, EPSS or KEV. Searches are
limited to 256 characters. With FTS5, every word in the search must match
a word prefix. Without FTS5 the search uses literal LIKE matching.
The CVSS and exploitation indexes are built on the first watch write after
upgrading. Broad filters can take longer on databases awaiting that write.

When the explorer or a CVE page says **No Watch record**, it also checks
stored findings for that exact ID, including aliases. Any matches appear first,
with finding and client counts and a link to **Findings**. This search includes
older findings across all clients. An empty result cannot rule out exposure.
Source sync times appear below. Accounts with `run` can choose
**Fetch or refresh this CVE now**. The same action appears
on `/watch/cve/<CVE-ID>`. It submits an audited background job under the shared
run lock, requires CSRF protection, and refreshes only that CVE from enabled
sources. It evaluates that CVE's rules and queues matching deliveries without
sending them. They go out on the next `watch notify` or `watch run`; users with
`run` permission can choose **Deliver now** to start the existing audited notify
job. Both the CVE and refresh-job pages explain this timing. Errors remain visible
in the job log and source check status.

On a CVE page, **Evidence** lists known exploitation first. Select a source
to open its public record. **CVE stored here since** dates the CVE itself.
An older check of one CVE cannot hide a newer **Latest sync failed** warning.
Times are in UTC. Dates without a time zone keep the source day.
**date not given** means the date is missing or uncertain. CVSS scores
have no date. Finding details use the dates saved with the scan.
Missing evidence cannot rule out exploitation.

Expand **Plain text for a ticket** to copy the client selection, last
successful scan time in UTC and matching assets, followed by evidence and
public links. The text lists up to 20 affected or needs-review matches and
counts any others. Review the client names and exact asset IDs before
sharing. **Assets in this ticket** shows the saved software, version or
commit and system ID when available. These details stay outside the ticket
text. An empty list cannot rule out exposure.
Client filters limit this list. Other clients may also be affected.
If client records are missing or disagree with the saved assets or findings
for this CVE, the ticket withholds inventory details and statement generation
stops.
Filtered results warn when ownership is uncertain. Open Findings for all
clients in the last successful scan to review **Ownership unknown** separately
from **No client**. Check the inventory and complete a new scan before sharing.
The rest of the CVE page covers all clients.
Verify current owners and installed versions before reporting, even if
the scan is recent. Inventory changes since the scan can affect who needs
to hear from you. Ticket text and statements identify client names as
saved scan results. A coverage gap, a newer unfinished scan or an old scan adds a warning
to the ticket and to dashboard statement fields for clients and unassigned
assets. If a review source cannot be verified, the ticket says so and the
dashboard asks for a complete scan before generating a statement.

The existing detail page adds presence (present, absent or not synced), source
update and check times, retained provider containers, current rule matches and
up to 100 findings from the latest successful inventory scan, including
unassigned assets. Existing report history, statement generation, event and
delivery status remain available. Remote source values are escaped, provider
previews are capped at 64 KiB with
a truncation marker, and no channel credentials are displayed. Read-only pages
use snapshots and never migrate the watch DB or acquire writer locks. See
[watch behavior](WATCH.md#cve-list-and-the-explorer)
for feed limits, first-sync costs, upgrade behavior and CLI refresh.
