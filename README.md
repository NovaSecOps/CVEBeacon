# CVEBeacon

CVEBeacon checks a list of software against public records of known flaws.
It reports findings and gaps in coverage. You can also watch for new or
changed records and send alerts.

## Quick start

Already have a backup? [Restore it first](docs/BACKUP.md#moving-to-a-new-server-or-starting-again-after-a-loss).
Skip setup, account creation and scans until then.

Use Python 3.11 or newer with `venv` (an isolated Python environment) and outbound HTTPS.
No API key is needed. The first scan can take longer without one.
Unpack the [source ZIP or clone the repository](https://github.com/NovaSecOps/CVEBeacon).
Start in the folder containing `pyproject.toml` under a private account.

On Linux, run these commands in one terminal. For
[Windows PowerShell](#windows-powershell) or [Docker](docs/DEPLOY.md#b-docker),
follow the linked instructions.

```console
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade 'pip>=26.2'
.venv/bin/python -m pip install .
. .venv/bin/activate
mkdir -m 700 "$HOME/cvebeacon-data"
cd "$HOME/cvebeacon-data"
```

If needed, install your distribution's Python venv package and retry.
In a new terminal, run `. .venv/bin/activate` from the source folder,
then `cd "$HOME/cvebeacon-data"`. Scheduled runs need the original environment.

### Create the administrator

**For dashboard uploads**, switch to [dashboard setup](docs/SETUP.md#dashboard-setup)
now. One upload can cover several clients. Leave **No client** selected
and match the **Client** column in the preview.

**One shared file** can hold several clients. For [Excel or custom headings](docs/USER_GUIDE.md#xlsx),
use the mapping there. For CSV, save this as `cvebeacon.toml` in the data
folder (UTF-8 without a byte order mark). Skip the sample configuration.

```toml
[inventory]
path = "inventory.csv"
```

```console
cvebeacon users add admin --admin
```

Enter a unique password of at least 12 characters twice. Expect `added admin`.
On Linux, use a folder owned by you or root that others cannot write to.
Check its parents too if the command reports an unsafe directory.

### Scan your inventory

For CSV, save `inventory.csv` beside `cvebeacon.toml`. Replace the example
rows. Give each row a unique ID across clients. Enter exact versions as
text. Leave unknown versions blank, including guesses like `4.x` or `latest`.
Public sources receive product details. IDs and client names stay local during lookups.

```csv
asset_id,vendor,product,version,client
app-01,Example,Widget,2.1,East
app-02,Example,Widget,2.0,West
```

```console
cvebeacon inventory validate
```

Expect `valid: 2 asset(s)` for two rows. Check the count. Fix any errors and validate again.

```console
cvebeacon scan --report xlsx
```

Open the printed workbook path under `reports/`. Check **Summary** for missing coverage
and **Findings** for the client and reason. Act on `affected` and investigate
`needs_review`. Zero findings can mean the check missed the product.
For exit code 4, check **Source Health** or `cvebeacon source-status`,
fix the version or [connection](docs/NETWORK_REQUIREMENTS.md) and scan again.

Next, [test alerts, schedule runs and back up](docs/SETUP.md#after-your-first-scan).
To view this inventory, [start the dashboard](docs/DASHBOARD.md). Skip the upload.
After the next scan, [compare clients and export monthly reports](docs/USER_GUIDE.md#compare-client-scans).

### Windows PowerShell

Use a private profile. In a new window, repeat only the Path and
Set-Location lines from the source folder.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade "pip>=26.2"
.\.venv\Scripts\python.exe -m pip install .
$env:Path = "$PWD\.venv\Scripts;$env:Path"
New-Item -ItemType Directory -Path "$HOME\cvebeacon-data"
Set-Location -LiteralPath "$HOME\cvebeacon-data"
```

Continue with [Create the administrator](#create-the-administrator).
For a service account, use the [Windows deployment guide](docs/DEPLOY.md#c-windows-native).

## Capabilities

- XLSX, CSV, JSON, and YAML inventories with configurable field mappings
- NVD/CPE product resolution and exact-version discovery
- anonymous OSV package evidence through ecosystem/name/version, PURL, or exact repository/commit identity
- non-CVE advisories, authoritative aliases, optional categories and system grouping
- official CVE List V5 and ENISA EUVD cross-checks
- CISA KEV, ENISA EU KEV, and FIRST EPSS enrichment
- four explicit applicability/coverage states: `affected`, `not_affected`, `needs_review`, and `coverage_unknown`
- transactional history and independent notification delivery state
- on-demand XLSX and JSON reports
- Teams Workflows and Microsoft Graph app-only email
- Windows Task Scheduler and Linux user-cron integration
- dashboard for scan activity, findings, history, asset lookup, manual queries, and reports

## Other commands

For a new configuration, `cvebeacon setup` offers an
[interactive wizard](docs/SETUP.md#setup-wizard). The examples in `examples/`
use **Example Client**. To compare scans or print a PDF, see
[Client progress](docs/USER_GUIDE.md#compare-client-scans).

Common commands:

```console
cvebeacon query --vendor "Example Vendor" --product "Example Product" --version "1.0.0"
cvebeacon query --ecosystem PyPI --product requests --version 2.31.0
cvebeacon query --purl pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1
cvebeacon inventory validate --identities
cvebeacon asset app-01
cvebeacon history
cvebeacon export --format xlsx
cvebeacon export stix --output findings.json
cvebeacon doctor
cvebeacon source-status
```

Notifications can read credentials from environment variables or protected files.
Read the [dashboard guide](docs/DASHBOARD.md#network-and-security) before
allowing remote access. Remote password sessions need HTTPS.

See the [deployment guide](docs/DEPLOY.md), [user guide](docs/USER_GUIDE.md), [STIX export guide](docs/STIX.md), [source notes](docs/SOURCES.md), [network requirements](docs/NETWORK_REQUIREMENTS.md), [scheduling guide](docs/SCHEDULING.md), and [validation workflow](docs/VALIDATION.md).

System IDs and categories also stay local during lookups. Notifications send alert labels to recipients. See [identity](docs/IDENTITY.md) and [zero-credential checks](docs/ZERO_CREDENTIAL_ACCEPTANCE.md).

## System requirements

CVEBeacon runs on Linux and Windows with Python 3.11 or newer; see the
[validation matrix](docs/VALIDATION.md). The historical figures below were
measured with a five-asset inventory, no NVD API key and default pacing. RAM is
the process peak; database size is the watch database after the run. Resource
needs vary by environment; these rounded measurements are not system minima.

The historical measurements below **exclude `cve_list`** and do not describe
the complete new default source selection.

| Mode | Peak RAM | Disk after first run | First run | Scheduled run | Requests, first run (NVD, EUVD, KEV, EPSS; without CVE List) |
| --- | ---: | ---: | ---: | ---: | --- |
| inventory scan only | 87 MiB | 9.5 MiB state DB + about 8 MiB JSON report per scan | 3.5 min cold, 2.5 min warm | 2.5 min | not reported by `scan`; see [network requirements](docs/NETWORK_REQUIREMENTS.md) |
| watch baseline | 55 MiB | 30 MiB database | 0.3 s empty baseline, then 9 s first real sync | 9 s | NVD 2, EUVD 6, KEV 2, EPSS 2 |
| backfill 1 day | 108 MiB | 35 MiB database | 2.5 min | 7 s | NVD 5, EUVD 27, KEV 2, EPSS 2 |
| backfill 7 days | 171 MiB | 54 MiB database | 7.5 min | 7 s | NVD 29, EUVD 129, KEV 2, EPSS 2 |
| backfill 30 days | 226 MiB | 144 MiB database (EUVD incomplete) | 45 min | 30 s | NVD 157, EUVD 216, KEV 2, EPSS 1 |
| **backfill 120 days** (heavy) | 234 MiB | 231 MiB database | 64 min, plus a 4 min resumed sync | 4 min | NVD 220, EUVD 650 + 139 on resume, KEV 2, EPSS 1 |
| **full history** (heavy) | 372 MiB | 718 MiB database (EUVD incomplete) | 98 min, then further syncs to finish EUVD | about 20 min per resumed sync while EUVD catch-up lasts | NVD 508 (419,060 CVEs), EUVD 851 (incomplete), KEV 2 (CISA 1, EU 1), EPSS 1 |

CVE List adds the current day's hourly cumulative delta in normal operation and
one official end-of-day archive for each outstanding past day. There is no daily
full-baseline download and no rolling-log repair. A first backfill/full history
import, a missing archive or a gap longer than seven days can download one
baseline (about 635 MiB in public metadata observed on 2026-11-19), requiring
space for its cached archive, optional inner ZIP and new provider data. Preflight
reserves three times the expanded archive plus directory space, so a large
baseline can need several GiB of free disk even though the final database is
smaller. The archive cap is 1 GiB; a larger source fails visibly rather than
buffering without a limit. Schema 7 → 8 adds empty tables/indexes without copying
the historical NVD/EUVD database. See [source costs](docs/SOURCES.md#cve-list-watch-feed)
and [upgrading](docs/UPGRADING.md) for limits, retry costs and the reproducible
430,000-CVE migration check. The table's RAM, disk and timings are not updated
measurements for this additional source.

The 30-day database has incomplete EUVD data after an HTTP 403 that survived
retries; NVD, CISA KEV and EPSS completed in the first run, and the EU KEV dump
completed in the follow-up sync. The 120-day run hit the same limit, kept its
progress, and the next sync completed EUVD.

The full-history first run finished NVD (419,060 CVEs in 508 requests) in 98
minutes, but EUVD was throttled and incomplete. It stopped after 851 requests
with the cursor at 2024-08-02; two EUVD days in August 2024 alone hold about
55,000 items each. The EU KEV dump failed with HTTP 403 in that run and its
resumed syncs, so the measured database has no EU KEV entries. Each resumed sync
took about 20 minutes, made about 600 EUVD requests, and spent the 10-minute
throttle budget. EUVD resume commits every page, so the load finishes across
several scheduled runs and each one advances it; a run rejected on its first
EUVD request makes no EUVD progress. Pages read in earlier runs are verified
once, and that pass is also resumable.

Scheduled syncs after a backfill of up to 120 days stayed between about
7 seconds and 4 minutes and peaked at 78 MiB. A scheduled `watch run` also
evaluates new records and delivers notifications, which adds time to the sync
measured here.

**Disk growth** (estimate from database deltas): about 3–5 MiB per day of
recent history in a complete backfill (5.0 MiB/day over 1 day, 3.4 over 7 days).
The 30- and 120-day figures (3.8 and 1.7 MiB/day) are understated because EUVD
was incomplete. Incremental syncs after a backfill added 0–8 MiB each. Keep room
for one JSON report per scan (about 8 MiB with five assets) and for backups.

**Minimum recommendations** (with headroom over the measured peak):

- **2 GB RAM and 1 GB free disk**: enough for inventory scans, a baseline, and a
  backfill of up to 30 days on a Raspberry Pi 4 or 5. The largest of these peaks
  is 226 MiB; the largest database is 144 MiB. These figures exclude a CVE List
  full-baseline import, whose expanded-archive preflight can require several GiB
  of free space.
- **120-day backfill and full history are heavy first loads.** The 120-day load
  takes about an hour and leaves a 0.23 GB database. Full history took 98
  minutes for the first sync and leaves a database of about 0.7 GB while EUVD
  is still incomplete, with further syncs needed before EUVD finishes. Both
  write continuously. They are not suited to a Raspberry Pi or another SD-card
  device for the first load. Use an x86_64 machine or a larger ARM board with at
  least 2 GB RAM and 2 GB free disk; full history can exceed the measured 0.7 GB
  as EUVD completes (estimate). Scheduled runs afterwards are light and fit the
  2 GB class once the initial load, including the EUVD catch-up, is complete.
- With the default sources, even a short backfill can need several GiB for the
  full CVE List archive. Check [disk requirements](docs/SOURCES.md#cve-list-watch-feed)
  before relying on the figures above.
- To move a fresh first load to a smaller host, use the same CVEBeacon version
  on both. Get the database path from `watch status`, then stop writers on both
  hosts. In a new private directory run `umask 077` and
  `sqlite3 -readonly /path/to/cvebeacon-watch.db ".backup watch-copy.db"`
  with the actual source path. Transfer the copy securely to the configured Watch
  path on the empty host. For an existing installation, keep the matching accounts,
  inventory and other state together. See [backup and restore](docs/BACKUP.md).

An NVD API key is optional. It raises the NVD pacing limit from 5 to 50 requests
per 30 seconds and shortens NVD-heavy first loads. EUVD is paced at one request
per second and can throttle or reject bursts. Watch mode backs off on HTTP 403
or 429 after a successful request, retries within a 10-minute budget per run,
keeps every completed page, and the next sync resumes at the next unread page.
A large first load can therefore require more than one run.

## Extensions

Optional [inventory extensions](docs/EXTENSIONS.md) supply inventory to Core.
To install all three packages, use `pip install . ./extensions ./automation`
in place of `pip install .` in the quick start. See the [architecture](docs/ARCHITECTURE.md).

Optional [Automation and Integrations](docs/AUTOMATION.md) adds scheduled
collection, authenticated uploads, digest-bound SBOM acquisition, independent
notification channels and operational health. See the
[central VM reference](docs/HOME_LAB_AUTOMATION.md) for deployment examples.

## License

CVEBeacon is licensed under the [Apache License 2.0](LICENSE) (`Apache-2.0`). Project attribution is preserved in [NOTICE](NOTICE).
