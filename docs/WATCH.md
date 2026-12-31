# Watch mode

Watch keeps local CVE history, checks rules and sends matching alerts. You can start
without an inventory. Watch uses a separate database and reads saved scan results
for client impact. It does not scan your inventory file or change `scan` or `query`.

## Configuration

Watch defaults off. Edit the existing `[watch]` table in `cvebeacon.toml` or add it.
Keep any existing `database` path. For a first channel and rule, follow
[setup](SETUP.md#test-a-watch-alert).

```toml
[watch]
enabled = true
# Keep any existing database path. Omit it on a new install.
sources = ["nvd", "euvd", "cisa_kev", "eu_kev", "epss", "cve_list"]
initial = "baseline"
backfill_days = 7
overlap_minutes = 15
language = "en"
```

Keep `nvd`. The other five sources are optional. Omitting `sources` enables all six,
including `cve_list` on older installations. Explicit lists stay as written.
Unknown names fail validation. See [storage](#storage-model) before moving a database.

**Before sending**, check the [destinations and privacy settings](#channels).
Choose [initial history](#initial-modes) before the first sync. The email test sends a real message. Replace `soc-email` with your channel,
or skip the test if you only want local history.

```console
cvebeacon --config cvebeacon.toml watch rules check
cvebeacon --config cvebeacon.toml watch notify test soc-email
cvebeacon --config cvebeacon.toml watch sync
cvebeacon --config cvebeacon.toml watch status
```

`rules check` prints readable conditions even with Watch off, provided the config
loads. With Watch off, configure inventory or explicitly set `managed = true`
under `[inventory]`. Other Watch commands
need `enabled = true`. A test sends a labelled message outside the delivery queue.
For [Jira](#jira), it checks access without creating a ticket.
A first baseline sync normally stores no CVEs. **Starting point set** means
later runs will look for changes. Zero requests means Watch did not contact
that source. CVE List can still check its metadata.

## Daily use

```console
cvebeacon --config cvebeacon.toml watch run
cvebeacon --config cvebeacon.toml watch events
cvebeacon --config cvebeacon.toml watch notify
```

- **Schedule `watch run`** to sync, evaluate queued CVEs and deliver pending alerts and due retries.
  Changes saved by `watch sync` alone wait for evaluation. An interruption leaves unfinished work queued.
- Check `watch status` for source progress and [delivery failures](#delivery).
  `watch events [--limit N] [--rule NAME] [--pending]` lists newest events first.
  Rule names ignore case. `--pending` keeps events with pending deliveries.
- Use `watch notify` for delivery alone. To write a [statement](STATEMENTS.md) from
  stored data without syncing or sending, use
  `cvebeacon --config cvebeacon.toml watch statement CVE-2026-1234 --out statement.md`.
  Templates can be Markdown, plain text or Word.

Without inventory, `schedule install` defaults to Watch only. To add scans automatically
after an upload, use `--command both` for the combined `run` command.
See [scheduling](SCHEDULING.md). Use **Clients** or `[inventory] path` to supply inventory
for `scan`, `export`, `asset` and inventory operations that need it.
An empty inventory-only dashboard can start with `[inventory] managed = true` for upload or restore.
Otherwise configure Watch or an inventory.

### Failure behavior

| Exit | What to do |
| --- | --- |
| `0` | The command completed. Check `watch status` for **Unsure** or given-up deliveries. |
| `1` | Confirmation refused or cancelled. A cancelled full sync makes no source requests. |
| `2` | Check the error. An NVD feed failure gives `2` even when other sources updated. See `3` if delivery also failed. |
| `3` | Delivery failed, became ambiguous or recovered a stale claim on this run. On `watch run` this takes priority over source errors. A separate scan error still gives `2` on combined `run`. |
| `4` | An optional sync source failed, or `watch refresh` had a source failure, including NVD. Check the named source and retry. Earlier data and completed work remain. |

After a baseline or a completed NVD import, an NVD outage leaves other sources running.
Watch keeps completed windows and the last NVD success time. The next sync resumes
from the saved cursor. Single CVE lookups wait without using a retry.

`watch sync` leaves changes queued for evaluation. `watch run` and the Watch part
of `run` check those changes against stored NVD data and try new and pending alerts.
If the first backfill or full NVD import fails, Watch stops the sync and leaves initialization open.
If that download stops partway through, even
`watch notify` holds the first digest until the NVD download finishes.
During an NVD outage, that digest waits for NVD to recover.

If the last check is dated in the future, NVD and EUVD are not checked and Watch
reports them as failed. Check the system clock and run Watch again. The error stays
until the clock passes that date. If Watch first ran while the clock was ahead, stop
CVEBeacon, move the Watch database with any `-wal` and `-shm` files away and run
Watch again to set a new starting point.

Earlier ambiguous or given-up rows alone do not cause exit `3`. Check the destination
before retrying. Combined `run` returns the first applicable code in order `2`, `3`, `4`, `1`, `0`.
Without inventory, `doctor` skips inventory checks and checks config, watch and state data directories,
Watch database, channels, sources and native schedule. A schema this release migrates automatically is reported as `ok`
with a note. Newer, ambiguous or incompatible layouts fail. Fix failed checks before continuing.

### Summary lines

`watch status` shows an empty in-memory view if the database is missing. It shows path, schema, cursors,
EPSS date and rows, EUVD items, catalog entries, active SSVC, pending lookups and report counts.
Each enabled source shows its result for the last sync. `OK` means the check succeeded.
`failed` means the check had an error. `no request` means Watch made no request to that source. `not checked` means the sync has no result for that source.
**Stored CVEs** includes unmatched CVEs. **Stored CVEs in KEV** counts known matches.
A successful sync with an empty list counts as zero matches. Missing evidence
with a list off or unsynced is **Unknown**. Positive NVD CISA evidence still counts.

Sync counts every HTTP attempt including retries in `request(s)`.
For NVD, EUVD and KEV, `record(s)` counts CVEs, items or catalog entries read.
EUVD includes verification and repeated pages. `new` counts insertions or additions to the prior catalog.
`changed` counts changes in the combined alert data. For EPSS it counts queued CVEs
and `record(s)` counts scores loaded. EU source lines add `throttled Nx, waited Ns` after waits.

## Rules

Choose at least one configured [channel](#channels). Use the exact channel name.
This rule matches a severity score (CVSS) of 9 or higher or an exploitation probability
(EPSS) of at least 0.5. It shows the default event and provider lists.

```toml
[[watch.rules]]
name = "critical-or-likely"
enabled = true
condition = { any = [ { cvss_min = 9.0 }, { epss_min = 0.5 } ] }
channels = ["soc-email"]
events = ["match", "kev_added", "exploitation_active", "severity_increase", "epss_increase", "nvd_score_added", "rejected"]
cvss_providers = ["cna", "nvd", "cisa-adp", "euvd", "other"]
```

`name` and `condition` are required. Rule names are unique ignoring case.
Start with a letter or digit. Use at most 64 letters, digits, spaces, underscores,
dots or hyphens. `@` names are reserved. Rules default on. Empty `events` and
unknown channels fail validation. See [old CVEs](#old-cves) for `old_cves`.

**After adding a rule**, consider existing matches before the next `watch run`.
Run `cvebeacon --config cvebeacon.toml watch evaluate --all` to check all stored CVEs.
Confirm or add `--yes`. New `match` events go to the [initial digest](#first-run-and-initial).
A rule that omits `match` or ignores a [backlog](#old-cves) CVE records the match
silently. If you skip evaluation, an older CVE can first alert individually on a
later source change. Evaluation alone sends nothing.

### Conditions

Use one `all`, `any` or `not` per table, or combine simple tests in a table
to require all of them. Choose **one** of these lines per rule.

```toml
condition = { all = [ { cvss_min = 9.0 }, { epss_min = 0.5 } ] }
condition = { any = [ { cvss_min = 9.0 }, { epss_min = 0.5 } ] }
condition = { cvss_min = 9.0 }
condition = { cvss_min = { score = 9.0, versions = ["4.0", "3.1"] } }
condition = { epss_min = 0.5 }
condition = { kev = "any" }
condition = { all = [ { kev = "any" }, { any = [ { cvss_min = 8 }, { epss_min = 0.5 } ] } ] }
condition = { all = [ { vendor = ["microsoft"] }, { cvss_min = 8 } ] }
condition = { all = [ { cvss_min = 9 }, { not = { vendor = ["examplecorp"] } } ] }
```

Allow up to four nested groups, 32 simple tests per rule, 100 items per list and
200 characters per string. Unknown keys, empty `all` or `any` lists and mixing
groups with simple tests in one table are invalid.

- `cvss_min` and `cvss_max` (0–10) compare the highest score among `cvss_providers`
  with an inclusive lower or upper limit. Each provider prefers the highest 3.x or 4.0
  score to 2.0. Neither test matches missing scores. Selecting only EUVD requires `euvd`.
- For either limit a table can select **any** qualifying score. Supply `score` and
  nonempty `versions` from `"2.0"`, `"3.0"`, `"3.1"` and `"4.0"`.
  Optional `providers` overrides the rule list for that test.
  `{ cvss_max = { score = 7.0, versions = ["4.0"], providers = ["cna"] } }`
  accepts a CNA v4 score up to 7. The highest qualifying positive score sets the
  header and severity baseline. Messages still list all scores.
- `epss_min` (0–1) needs `epss` and a score at least that high.
- `kev` matches listings with an addition date. Use `"cisa"`, `"eu"` (needs `eu_kev`)
  or `"any"`. NVD can supply CISA evidence without the catalog.
- `exploitation = "active"` needs active NVD or CVE List SSVC evidence or a configured
  EUVD exploitation date. `"poc"` also accepts proof of concept.
- `keyword` matches a description substring ignoring case. `cna` matches
  `source_identifier` exactly ignoring case. `cwe` accepts `79`, `cwe-79` or `CWE-79`
  as `CWE-79` and rejects invalid identifiers.
- `status` accepts `"published"`, `"rejected"` or `"reserved"`. The latter two need
  an explicit matching status test for a first match. A negated test does not count.

### Vendor and product data

`vendor` and `product` match exact names ignoring case. Include NVD CPE tokens
(`palo_alto_networks`) and EUVD display names (`Apache Software Foundation`) when spellings differ.
Use a `keyword` alternative for new CVEs awaiting analysis.
A missing name fails the positive test, so `not` can match missing data.
Even `{ all = [ { vendor = ["palo_alto_networks"] }, { not = { product = ["globalprotect"] } } ] }`
can match an empty product list. Pair exclusions with positive evidence.

NVD skips platform-only CPEs with `"vulnerable": false` and stores up to 1,000 pairs.
The combined view keeps 500 vendor and 500 product names. EUVD supplies `enisaIdVendor`
and `enisaIdProduct`. Removing `euvd` drops those names, scores and exploitation dates
from the view and queues stored CVEs again.

### Dashboard rule editor

**Configuration → Alert rules** supports one of each criterion, comma-separated lists,
a flat any/all group and exclusions. Exclusions always win. Nested or repeated tests,
multiple tests in one table, qualified CVSS limits and values with commas or controls
open unchanged in **Edit as text**. **Use the builder** appears for compatible conditions.
**Check against recent CVEs** counts matches among the 100 most recently modified local CVEs
and shows up to ten IDs without saving events or deliveries.

## Events

The first match saves the rule and CVE state. Later changes can alert even if the
condition no longer matches. Events are unique by rule, CVE, kind and occurrence.
Reasons such as `cvss 9.8 v3.1 (cna)`, `epss 0.62` and `kev cisa` are separate.

| Kind and example label | Trigger | Occurrence |
| --- | --- | --- |
| `match` · `[NEW]` | First match | `match` |
| `kev_added` · `[KEV ADDED: CISA]` or `[KEV ADDED: EU]` | Enters a catalog | `<catalog>:<date_added>` |
| `exploitation_active` · `[ACTIVELY EXPLOITED]` | First active evidence, with source | `active` |
| `severity_increase` · `[SEVERITY UP high->critical]` | New highest selected CVSS band | New band |
| `epss_increase` · `[EPSS UP 0.08->0.61]` | New highest EPSS band, excluding first score below 0.1 | New band |
| `nvd_score_added` · `[NVD SCORED 9.1 v3.1]` | NVD adds a score | `nvd` |
| `rejected` · `[REJECTED]` | Status becomes rejected | `rejected:<last_modified date>` |

Falling scores update the current band silently. Returning to a previous maximum
does not alert. A KEV re-entry needs a new date to alert again. Repeating a run
or recovering the same catalog entry cannot duplicate an event.

Case-only renames and reusing a removed name keep prior matches. A different name starts fresh.
Editing conditions, channels, events or providers and evaluating all CVEs preserve matches.
Changing score selection resets the severity baseline silently. Other simultaneous escalations still count.
Disabled rules skip evaluation. Their queued changes are consumed. After re-enabling,
the next change to a CVE can reveal an escalation.

### Old CVEs

The cutoff is `initialized_at` for baseline and `initial_window_start` for history.
If one is missing, Watch uses the other. CVEs marked for initial CVE List evaluation
use that feed's own start date (1999-01-01 for full history).
A first match is backlog if publication predates the cutoff and neither catalog
has a `date_added` on or after it. A valid EUVD `exploitedSince`
on or after that date also exempts the CVE when EUVD is enabled. An invalid date cannot.
EPSS or SSVC changes alone do not exempt it.

| `old_cves` | First backlog match |
| --- | --- |
| `"digest"` (default) | Mark initial for the summary. |
| `"alert"` | Send as an ordinary alert outside initial evaluation. |
| `"ignore"` | Save the match without an event. |

Later escalations follow normal rules in all three cases.

### First-run and `initial`

During backfill or full initialization and on every `watch evaluate --all`, new match
events get `initial = 1`. Escalations keep `initial = 0` except when a CVE still has
a CVE List initial mark. Then all its events use initial delivery.
See [initial modes](#initial-modes) for when initialization closes.

## Channels

Each `[watch.channels.<name>]` table defines one destination. Use the rule naming
limits without spaces. Quote names containing dots. Legacy `[notifications.*]`
[scan notifications](USER_GUIDE.md#11-teams-notifications) use environment secrets separately.

### Privacy

Providers can see CVE IDs, descriptions, scores, rules, client labels and any report
details sent. Client labels and asset counts never go to public vulnerability sources.
For private delivery use your own SMTP, ntfy, Gotify or Matrix server.

Use `*_env` to name a secret's environment variable or `*_file` to name its file.
Supply at least one for required credentials. If both are set, a nonblank environment
value wins. Watch still checks the configured file. Files must be at most 16 KiB with no
group or other access on POSIX. Surrounding whitespace is stripped.
Never paste secrets into configuration.

**Common keys**

- `type` (required): `smtp`, `graph`, `teams`, `teams_bot`, `slack`, `discord`, `telegram`,
  `matrix`, `ntfy`, `gotify`, `jira`, or `webhook`.
- `enabled`: `true` by default. A disabled channel keeps its pending deliveries.
- `grouping` defaults to `"run"` for a combined message. `"event"` separates ordinary events.
- `max_items` limits the visible list to 1–100 entries (default 20). Use `watch events` for the rest.
- `min_interval_seconds` is 0–3600, default 0. Telegram's minimum and default are 3.
- `timeout_seconds` is 1–300, default 30.
- `allow_insecure` defaults off. Plain SMTP or HTTP for webhooks or ntfy requires explicit opt-in.
- `notify_reported` defaults off. See [report notices](#reported-notification).
- `language` overrides [Watch language](#format-and-language) for one channel.

### SMTP

```toml
[watch.channels.soc-email]
type = "smtp"
host = "smtp.gmail.com"
port = 587
security = "starttls"          # starttls, tls (implicit TLS), or none
username = "alerts@example.com"
password_env = "CVEBEACON_SMTP_PASSWORD"
from = "alerts@example.com"
to = ["soc@example.com"]
# cc = ["manager@example.com"]
# bcc = ["archive@example.com"]
format = "text"                # text (default) or html
```

Use STARTTLS on port 587 with a Gmail app password or `smtp.office365.com:587`
with SMTP AUTH enabled for the mailbox. Otherwise use Graph for Microsoft 365.
STARTTLS must be offered. TLS checks the system trust store. Check certificates for
“certificate verification failed”. `security = "none"` requires `allow_insecure = true` and warns.

Timeouts cover connection and each socket operation. The deadline is checked between phases.
Quoted-printable bodies need no 8BITMIME. Bcc stays in the envelope only.
HTML mail uses `multipart/alternative` with plain text first and HTML second.

### Microsoft Graph

```toml
[watch.channels.m365]
type = "graph"
tenant_id = "00000000-0000-0000-0000-000000000000"
client_id = "00000000-0000-0000-0000-000000000000"
client_secret_env = "CVEBEACON_GRAPH_CLIENT_SECRET"
sender = "alerts@example.com"
to = ["soc@example.com"]
format = "text"                # text (default) or html
```

Grant application permission such as `Mail.Send` for the sender mailbox.
`sendMail` maps `cc` and `bcc` to `ccRecipients` and `bccRecipients`.
HTML sends only the HTML body (`contentType: "HTML"`). Text sends the plain body.

### Teams bot

For direct messages or existing conversations use `type = "teams_bot"`, protected
`client_secret_file` and [Teams bot setup](TEAMS.md). Its only format is `adaptive_card`.

### Teams

```toml
[watch.channels.teams]
type = "teams"
webhook_url_env = "CVEBEACON_TEAMS_WEBHOOK_URL"
```

Use a Teams Workflows webhook URL. Messages use Adaptive Cards with Markdown escaping.

### Slack

```toml
[watch.channels.slack]
type = "slack"
webhook_url_env = "CVEBEACON_SLACK_WEBHOOK_URL"
```

The URL must start with `https://hooks.slack.com/services/`.

### Discord

```toml
[watch.channels.discord]
type = "discord"
webhook_url_env = "CVEBEACON_DISCORD_WEBHOOK_URL"
```

The URL must be a `discord.com` or `discordapp.com` webhook URL. Messages set
`allowed_mentions: {parse: []}` and escape Markdown and mentions.

### Telegram

```toml
[watch.channels.telegram]
type = "telegram"
bot_token_env = "CVEBEACON_TELEGRAM_BOT_TOKEN"
chat_id = "-1001234567890"
min_interval_seconds = 3
```

`chat_id` may be a numeric id or an `@channel` name. Watch stores it as text.

### Matrix

```toml
[watch.channels.matrix]
type = "matrix"
homeserver = "https://matrix.example.org"
room_id = "!room:example.org"
access_token_env = "CVEBEACON_MATRIX_ACCESS_TOKEN"
```

Only unencrypted rooms are supported. The channel first asks for the
`m.room.encryption` state and requires a 404 `M_NOT_FOUND`. Messages use plain text.
A retry reuses a transaction ID per part, usually avoiding duplicates.

### ntfy

**Protect the topic first.** Anyone who knows or guesses a public topic can read alerts.
Use an unguessable name and enforce access with a protected topic and token, or self-host.

```toml
[watch.channels.ntfy]
type = "ntfy"
server = "https://ntfy.sh"     # the default
topic = "cvebeacon-a1b2c3d4e5f6"  # choose a unique, unguessable topic
# token_env = "CVEBEACON_NTFY_TOKEN"
priority = 3                    # 1 to 5
```

The ASCII `Title` header replaces accents with `?`. The plain body keeps the full
text without repeating the title.

### Gotify

```toml
[watch.channels.gotify]
type = "gotify"
server = "https://gotify.example.org"
app_token_env = "CVEBEACON_GOTIFY_TOKEN"
priority = 5                    # -2 to 10
```

### Jira

Open one ticket per CVE in a project. No Jira channel is set up by default.
Choose **Configuration → Alert channels → Guided setup → Jira** or add the
following table. Use your own account and token. No app registration is needed.

```toml
[watch.channels.tickets]
type = "jira"
site = "https://jira.example.org/jira"
project = "OPS"
auth = "bearer"
token_file = "secrets/jira-token"
issue_type = "Task"             # default
labels = ["triage"]             # optional
comment_updates = false        # default
```

Include the site path, if any. Use HTTPS without credentials, a query or a
fragment. Set `token_file` or `token_env` as described under [Privacy](#privacy).

| Site | `auth` | `username` | Secret |
| --- | --- | --- | --- |
| Cloud | `cloud` | Account email | API token (Basic) |
| Data Center or Server 8.14 and later | `bearer` | Leave blank | Personal access token |
| Older Server with Basic sign-in enabled | `basic` | User name | Password |

For a [scoped Cloud token](https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/),
set `site = "https://api.atlassian.com/ex/jira/<id>"` with your Cloud ID.
Set `link_site` to the HTTPS site where you open tickets. Only `site` receives the token.
The token needs the scopes `read:jira-work`, `write:jira-work` and `read:jira-user`.
The sign-in option selects the REST v2 search path. Cloud uses
[`search/jql`](https://developer.atlassian.com/cloud/jira/platform/rest/v2/api-group-issue-search/).
Data Center and Server use [`search`](https://docs.atlassian.com/software/jira/docs/api/REST/9.1.0/#api/2/search).

1. Choose a project where everyone who can read tickets may see client names
   and asset counts. Tickets use the usual Watch alert text, even before a scan.
   The summary fits one line of up to 255 characters. Source text cannot add
   wiki formatting. Extra labels may contain letters, digits, dots, underscores and hyphens.
2. Select **Check Jira access** or run `cvebeacon watch notify test tickets`.
   This checks sign-in, search, Browse Projects, Create Issues, the issue type
   and its fields. **No ticket was created.** Put Summary, Description and
   Labels on the create screen. Set defaults for other required fields.
   Custom workflow checks can still reject a ticket.
3. Add `"tickets"` to the rule's `channels` list. Every CVE in a group or first
   digest gets a separate check, regardless of `grouping` or `max_items`.
   A large backfill can open many tickets over several runs. Each run handles
   up to ten CVEs per channel. New alerts go first and the rest stay queued.
   There is no limit on the total. Before a backfill or `watch evaluate --all`,
   check how many CVEs match the rule or leave Jira out of it.
   Jira runs after the other channels.

Watch searches the project for a label such as `cvebeacon-cve-2026-1234`
before creating a ticket. Keep this reserved label on the ticket. Closed
tickets count too. **Sent** means Watch found or created the ticket.
Select its key in **Alerts** or **Events** on the CVE page. Links disappear
when the channel is removed or points to a different project or API site.
Queued deliveries still use the channel name. Choose a new name for a new destination.
If Jira changes the project key, change `project` too. Watch then finds the existing tickets.
If someone deletes a ticket, Watch keeps its key and does not open another one.

Later matches reuse the ticket. To add a single comment for changes such as
a higher severity, turn on `comment_updates` in the full form or file.
Grant Add Comments and keep the update reference in the comment so a retry
can recognise it. Comments also reach a ticket that moved to another project.
First matches, initial digests and report notices add no
comments. Leave `notify_reported` and `allow_insecure` off.

**If the reply is lost**, the delivery stays **Unsure**. Check Jira before
using `watch notify --channel tickets --retry-ambiguous`. Watch waits at
least five minutes before retrying and searches again. Jira search can lag.
Wait until a new ticket is visible, including after a backup restore.
Later alerts for the same CVE stay **Waiting** until this retry succeeds.
Watch reuses a saved key during indexing. A missing label, hidden ticket,
outdated backup or two independent senders can still cause duplicates.
Use one sender and give its account access to all matching tickets.

For HTTP 401 check the token or password. For 403 check permissions and token
access. For 404 check the site path and project key. For 400 check the named
fields on the create screen. A 429 pauses delivery to that API site for
`Retry-After`, at most one day, even across runs. Watch never follows a redirect.

**Before going back to 0.5.0 or older**, remove the Jira channel from the
configuration and from every rule. Save Jira-only rules separately and remove
them too. Older versions reject the unknown type and an empty channel list.
The [return steps](UPGRADING.md#going-back-to-050) keep the Watch database
and its ticket keys for a later upgrade.

### Generic webhook

```toml
[watch.channels.hook]
type = "webhook"
url_env = "CVEBEACON_HOOK_URL"
# url_file = "secrets/hook-url"
# header_name = "X-Auth"
# header_value_env = "CVEBEACON_HOOK_SECRET"
```

Use `url_env` or `url_file`. The dashboard keeps legacy direct `url` values read-only
and excludes credentials from forms, diffs and audit. Each test or delivery resolves
and validates the URL again. HTTPS is required unless explicitly allowed above.
The channel POSTs a [JSON document](#webhook-document).

### HTTP behavior

HTTP sends have bounded responses, no redirects and no retries within one send.
Only provider success responses count. Errors show category and relevant HTTP status.
Logs omit request URLs, credentials and response bodies.

## Delivery

Each event gets a durable row per channel. Watch retries definite failures.
**Check the destination before retrying an ambiguous send.** It may already have arrived.

| State | Meaning |
| --- | --- |
| `pending` | Waiting for the first attempt. |
| `sending` | A conditional claim prevents competing runs from sending the same row. |
| `sent` | Provider accepted the message. Final. |
| `failed` | Definite connection, DNS, TLS or HTTP error, SMTP error reply even after DATA, or connection loss before DATA. |
| `ambiguous` | Possible acceptance, including loss, EOF or timeout after DATA, missing confirmation or a stale claim. No automatic resend. |

A delivery run reports and marks `sending` rows older than ten minutes ambiguous.
It leaves newer claims alone. A definite failure waits five minutes, doubling to six hours.
Automatic attempts stop at ten, or three for authentication failures such as SMTP 535
and Graph 401/403. Capped rows stay failed. A failure saved while the clock was ahead
is tried again on the first run after the clock is corrected.

- `cvebeacon watch notify --channel NAME` limits delivery to one channel.
  `--retry-failed` resets failed attempts and overrides backoff. `--retry-ambiguous` includes uncertain outcomes.
  If that retry fails, the row stays ambiguous and automatic retries stay off.
- Allow ten messages per channel per run and 60 seconds for delivery overall.
  Work that cannot start stays queued without counting an attempt. A channel failure
  does not cancel the others. The budget bounds HTTP body reads. Slow headers or
  SMTP operations within individual timeouts can still extend a run.
- `watch status` uses the dashboard's words **Waiting** for `pending` and **Unsure**
  for `ambiguous`. **Waiting** means queued. **Unsure** means the
  message may have arrived. Check the destination before retrying.
  Each channel also lists failed (including given up), sending and last success.
  `watch run` prints per-channel counts such as
  `soc (smtp): 1 message, 4 events sent`, failures, **Unsure** results and
  `N given up (run cvebeacon watch notify --retry-failed)` where applicable.

## Reported to clients

A mark applies to **all clients**. It records what you reported without confirming receipt.
The latest entry sets the state. Earlier reports and withdrawals remain.
Review [notice recipients](#reported-notification) before marking a CVE.
Choose one `report` example. Use `unreport` only to withdraw a mark.
These commands can send notices. The two `reported` commands only list records.

```console
cvebeacon --config cvebeacon.toml watch report CVE-2026-1234
cvebeacon --config cvebeacon.toml watch report CVE-2026-1234 --by account_user --note "Sent in ticket OPS-42"
cvebeacon --config cvebeacon.toml watch unreport CVE-2026-1234 --by account_user --note "Sent in error"
cvebeacon --config cvebeacon.toml watch reported
cvebeacon --config cvebeacon.toml watch reported --all
```

- `watch report` needs a stored CVE (otherwise exit `2`). Optional `--note` takes
  up to 500 single-line UTF-8 characters without controls.
- Repeating a report prints the mark, hints at retries after failed delivery and exits `0`.
  `--force` appends a report and queues another notice. `watch unreport` appends a
  withdrawal or exits `0` unchanged if unmarked. A failed notice can exit `3`.
- `watch reported` shows current reporter, UTC time and note. `--all` includes history
  and per-channel notice states. `watch reported --all --format text|csv|json` exports it.
  CSV and JSON require `--all` and add account ID, username, identity mode, OS account,
  host, chain and legacy flag. CSV prefixes possible formulas with an apostrophe.

`watch events`, alerts and initial digests show the current mark, for example
`Reported to clients by X at YYYY-MM-DD HH:MM UTC`, with a different username in parentheses.
Messages use the mark at send time.

### Reported notification

Set `notify_reported = true` on each intended channel. For example, add it to the Slack
table above. `watch report` and `watch unreport` attempt only their own notice immediately
and print the result. They leave unrelated alerts and digests queued.

Examples include
`[REPORTED] CVE-2026-1234 reported to clients by Example account (account_user) <account@example.test> at 2026-11-04 12:00 UTC`,
with the optional note as a second line, or
`[UNREPORTED] CVE-2026-1234 report withdrawn by Example account (account_user) at 2026-11-04 12:00 UTC`.
Open mode uses the typed name. Account notices include email when present.
Inspect notices in `watch reported --all` or `watch status`. `watch events` lists alerts only.

Normal retries apply. For each CVE and channel, insertion order wins over severity.
A later notice waits behind a pending, sending, ambiguous or retryable failed notice.
A capped failure stops blocking. An explicit retry handles the earlier notice first,
then its successor in the same run.

### Identity modes and accounts

All reporting uses the same identity policy and account store. Set the CLI policy here.

```toml
[watch.reporting]
identity = "open"   # open, registered, or authenticated
```

| Mode | Who may report | Recorded identity |
| --- | --- | --- |
| `open` (default) | anyone with local access | free-text `--by`, or the OS login name |
| `registered` | an enabled CVEBeacon user named by `--by` | display name, username and user id |
| `authenticated` | a CVEBeacon user who enters the password | display name, username and user id |

Open `--by` allows 100 single-line UTF-8 characters without controls. An unavailable
or unsafe login defaults to `unknown`. Registered accepts a username or email ignoring case.
Authenticated requires `watch report CVE-2026-1234 --user account_user` and a password.
Use the username only. `--by` is refused. Unknown or disabled users and wrong passwords
get the same error, exit `2` and no report.

**Treat file access as administrator access.** Anyone with the service account shell
can edit files. Passwords reduce mistakes but co-administrators can reset them.
For person-level separation use the [dashboard](DASHBOARD.md) with individual accounts.
[Dashboard permissions](DASHBOARD.md#accounts-and-bootstrap) apply in every mode.

Open and registered modes allow direct CLI administration. `--admin` records the flag.
Examples below are separate actions. Disable accounts instead of deleting their history.
Create a replacement before disabling or demoting the last enabled administrator.

```console
cvebeacon --config cvebeacon.toml users add account_user --name "Example account" --email account@example.test
cvebeacon --config cvebeacon.toml users add other_user --no-password
cvebeacon --config cvebeacon.toml users passwd account_user
cvebeacon --config cvebeacon.toml users disable account_user
cvebeacon --config cvebeacon.toml users enable account_user
cvebeacon --config cvebeacon.toml users unlock account_user
cvebeacon --config cvebeacon.toml users list
cvebeacon --config cvebeacon.toml users verify
```

Authenticated mode requires an administrator login with `--admin-user NAME` and a hidden
password prompt for another user's reset, additions, disable, enable and unlock.
The audit records the administrator. To change your own password enter the current one.
If no enabled administrator exists, bootstrap from the service shell with a fresh
username and password. The transactional check records `(bootstrap)` and leaves disabled
administrators disabled.

```console
cvebeacon --config cvebeacon.toml users add admin_user --admin
cvebeacon --config cvebeacon.toml users add other_user --admin-user admin_user
cvebeacon --config cvebeacon.toml users passwd other_user
cvebeacon --config cvebeacon.toml users passwd other_user --admin-user admin_user
cvebeacon --config cvebeacon.toml users disable other_user --admin-user admin_user
```

- Usernames take 1–64 letters, digits, dots, underscores, `@` or hyphens.
  Optional display names take 100 characters. Usernames and lightly checked optional
  emails must be unique ignoring case. `--no-password` is for registered use.
  Set one with `users passwd` before login. Authenticated mode rejects passwordless creation.
- Enter new passwords twice at hidden prompts. There is no `--password` or environment
  option. Use 12–1024 characters, never all whitespace or the username or email in any case.
  CLI and dashboard share salted `scrypt:32768:8:1` hashes with stored parameters,
  constant-time hash comparisons and a dummy check for unknown or unusable accounts.
  `users list` never shows password material.
- Five consecutive failures lock an account for 15 minutes. Success resets the count.
  `users unlock` clears the lock. UTC wall-clock time controls expiry. Moving the host clock
  forward can end a lock early. Moving it back extends it. Restrict clock changes to administrators.
  Failure logs use a sanitized name or `(invalid name)`, time, OS account and host.
  After 10,000 failure entries one `login_failures_suppressed` entry ends individual logging.

### Report audit trail

`watch reported --verify` checks `watch_report`. `users verify` checks the user-admin audit log only
(`cb_user_audit`). Both exit `2` at the first broken row. Report verification counts chained and legacy rows.
An empty actor after authenticated bootstrap indicates activity outside the administrator gate.

Report rows store CVE, action, displayed identity, account ID and username where available,
mode and optional note. User audit rows store action, subject and optional actor.
Both include UTC time, OS account, host and chain. OS names come from `pwd.getpwuid`,
`GetUserNameExW` on Windows or `getpass.getuser()` as fallback. They confer no authority.

`chain = sha256(previous chain || canonical JSON of the row)` is **unkeyed**, not a signature.
It detects unrecomputed edits and middle deletions. A database writer can recompute hashes,
forge entries, truncate the end or change the legacy boundary and schema to hide a total rewrite.
Compare counts and the chain head with an external backup, off-host copy or write-once record.
`cb_user` (including password, email and disabled state), `cb_role`, `cb_user_role`
and configuration are not covered by either chain.

Migration records the highest legacy row ID once in `watch_meta`. Pre-identity rows keep
their data with null account fields, null chain and `chain_version = 0`.
Chaining begins with the next report. Schema 6 gains version 1 markers without rehashing.
A later row labelled legacy or missing chain columns after the boundary fails checks.
Rolling metadata back cannot make verification rewrite hashes. A rewritten history
can still resemble an untouched schema 5 database.

## Messages

Messages put dated KEV listings and active exploitation first, then higher CVSS and EPSS.
The KEV check marks also cover listings without an addition date.
Matching rules with the same CVE, label and score summary share one block.
A run title can read `CVEBeacon: 3 new, 1 KEV added (critical-or-likely)`.
An event title can read `CVEBeacon: [KEV ADDED] CVE-2026-1234`.

```text
[NEW] CVE-2026-1234 · CVSS 9.8 v3.1 (CNA: Acme), NVD pending · EPSS 0.62 · KEV: CISA ✓ EU – · Exploitation: active (NVD SSVC)
  Published 2026-10-30 · first seen 2026-11-04
  CVSS scores:
  9.8 critical · CVSS 3.1 · CNA: Acme
  Acme Widget before 4.2.1 allows unauthenticated remote code execution…
  Rule: critical-or-likely · https://nvd.nist.gov/vuln/detail/CVE-2026-1234
```

- `Published` is the official publication date or `Published unknown`.
  `first seen` means **First stored in Watch** here. Event listings also show both UTC dates.
  A scan can predate the Watch record. Follow **History** for the first scan finding.
- **CVSS scores** shows base score, severity, version (4.0 down to 2.0) and provider.
  Within a version the order is NVD, CNA (name or email domain), CISA ADP, EUVD, then others.
  Missing ratings use the version's scale. A note flags differing severities.
  Vectors appear on CVE pages and in webhooks only. A non-rejected CVE scored by
  other providers can show `NVD pending`. Exploitation shows the strongest status
  and the sources that support it, or unknown. If only EUVD reports active
  exploitation, a proof-of-concept assessment from NVD stays off the active
  source list. See **Evidence** on the CVE page for both assessments.
- Descriptions stop at 160 characters. KEV additions can include CISA due date and
  required action (120 characters). Links cover NVD and CVE.org, EUVD when identified,
  and the CISA catalog for KEV. Channel-specific escaping protects markup and mentions.
- The latest successful scan can add affected clients and a separate line such as
  `Your assets with no client: 2 affected, 1 needs review`. No asset names or IDs are sent.

**Initial digest.** Each channel groups selected initial events once per run,
including due retries and explicitly retried ambiguous rows. The title counts
distinct CVEs (`1 CVE across 1 rule` for one). Rule totals count events, so the same CVE
can appear under multiple rules. SQL counts the entire selection even beyond 1,000,
samples by KEV, exploitation, CVSS and EPSS and sorts the top `max_items` for display.
“And N more” counts omitted distinct CVEs. The list command quotes rule names with spaces.
Webhooks instead send up to 1,000 initial events per JSON document, one attempt for its rows.
[Jira](#jira) checks each CVE separately.

### Format and language

`[watch] language` defaults to `"en"` and also accepts `"pt-PT"`. Invalid choices show
supported values. Alerts, summaries, notices, subjects and test messages use the selected language.
Identifiers, CVSS, EPSS, KEV, SSVC, provider and rule names, URLs and ISO dates
(`YYYY-MM-DD` or `HH:MM UTC`) stay unchanged. CLI status, events and errors stay English.
Webhook JSON stays English except for the test `message`.
For another language copy `en` in `src/cvebeacon/watch/catalog.py`, translate values
and update `SUPPORTED_LANGUAGES`. Keep keys and placeholders identical across catalogs.

SMTP and Graph accept `format = "html"` or the default `"text"`.
Only the Teams bot also has a format setting. HTML uses the same facts, escaped text,
fixed links with percent-encoded IDs and inline table styles. There are no images,
web fonts, scripts, tracking pixels or remote stylesheets. Alerts show scores, dates,
impact, report marks, description, rules and links. Digests show per-rule counts
and a CVE table with severity, EPSS, KEV, exploitation and dates.

Messages split at line boundaries into numbered parts where needed.
For chat, subtract 300 from the limit below for formatting, in the same bytes
or characters as the channel limit. Watch shortens lists to fit.
A fixed summary that cannot fit fails delivery.

| Channel | Limit |
| --- | --- |
| Telegram, Discord, Slack, Gotify | 4,096, 2,000, 3,800 and 32,768 characters respectively |
| Matrix, Teams (both types), ntfy | 30,000, 24,000 and 4,096 UTF-8 bytes respectively |
| SMTP, Graph | 1,000,000 decoded characters. For HTML count both SMTP parts together or Graph HTML alone. |

### Webhook document

Version 2 preserves version 1 fields and adds full stored `published` and `first_seen`
timestamps. Alerts follow message order. Notices come last.

```json
{
  "version": 2,
  "events": [
    {
      "rule": "critical-or-likely",
      "cve_id": "CVE-2026-1234",
      "kind": "match",
      "reasons": ["cvss 9.8 v3.1 (cna)"],
      "initial": false,
      "created_at": "2026-11-03T12:00:00+00:00",
      "affected_clients": [
        {"name": "Acme", "assets": 2, "status": "affected"},
        {"name": "Globex", "assets": 1, "status": "needs_review"}
      ],
      "unassigned_assets": {"affected": 2, "needs_review": 1},
      "view": {
        "published": "2026-10-30T14:00:00.000",
        "first_seen": "2026-11-04T09:15:00+00:00",
        "cvss": [
          {"provider": "cna", "source": "security@acme.example", "version": "3.1", "score": 9.8, "vector": null}
        ],
        "cvss_scores": [
          {"provider": "cna", "source": "security@acme.example", "version": "3.1", "score": 9.8, "vector": null, "severity": "critical"}
        ],
        "cvss_note": null,
        "exploitation": {"status": "active", "sources": ["CISA Vulnrichment (CVE List SSVC)"]},
        "kev": {
          "cisa": {"added": "2026-11-03", "due": "2026-11-20", "required_action": "Apply the update."},
          "eu": null
        },
        "epss": {"score": 0.62, "percentile": 0.97, "date": "2026-11-03"},
        "reported": null,
        "vendors": ["Acme"],
        "products": ["Widget"],
        "links": {
          "nvd": "https://nvd.nist.gov/vuln/detail/CVE-2026-1234",
          "cve": "https://www.cve.org/CVERecord?id=CVE-2026-1234",
          "euvd": null,
          "kev": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        }
      }
    }
  ]
}
```

- Missing `published`, `kev.cisa`, `kev.eu`, `epss`, `links.euvd` and `reported`
  are `null`. A report contains `by`, `at`, `note` and any account `username`.
  For a listing without an addition date, `kev.cisa` or `kev.eu` is an object
  with `"added": null`. Check for the object to detect a listing.
- `view.cvss` keeps its original precedence. `cvss_scores` lists all scores in display
  order with lowercase severity and nullable vector, or `[]` when unscored.
  `cvss_note` is `"Severity differs between CVSS versions"` or `null`.
  Qualified events add `cvss_selected` in the same shape, captured at evaluation
  or `null` if none qualifies. Exploitation lists supporting `sources` for
  `active`, `poc`, `none` or `unknown`. Use `view.exploitation.sources` for
  attribution. The stored rule match in `reasons` can name sources that
  gave different assessments.
- Tests add `"test": true` and `message` with empty `events`. Report notices use
  `rule` `@reported`, `kind` `reported` or `unreported` and `notice` with
  `action` (`report` or `unreport`), `by`, `note` and optional `username` and `email`.
- `affected_clients` includes up to 50 names per event, matching asset counts
  and `affected` or `needs_review` status. Watch trims details across the document
  toward 32,768 UTF-8 bytes. `affected_clients_omitted` counts omitted names even
  if none fit. If the document already exceeds that size without client details,
  Watch keeps the original details only when no inventory warning is needed.
- `unassigned_assets` adds only integer counts if either is nonzero and the final
  document fits. It never drives trimming or appears on notices. Notices can include
  clients.
- The optional top-level `inventory_note` gives the successful scan time in UTC
  and flags incomplete or outdated coverage. When space is tight, the time
  alone can be omitted. Watch drops client names and omission counts before
  dropping a warning. If the warning cannot fit, Watch omits the inventory
  details with it. An absent field never proves there is no exposure.

Watch alerts, initial digests and `watch events` use the last successful
inventory scan at the time of preparation. If a newer scan is incomplete,
the named clients can be historical. Check current owners and installed
versions before contacting anyone. An unreadable scan leaves exposure unknown.
New messages filter reviews from disabled sources as the dashboard does.
[Teams bot retries](TEAMS.md) reuse the saved cards, including their original
inventory details, even if source settings have changed since then.

Impact uses one SQLite `mode=ro` transaction on live scan state. SQLite can need
directory writes for WAL sidecars. If unreadable, impact fields and lines disappear.
Use a consistent writer-prepared backup for read-only storage. Never treat a live
database as an immutable snapshot.

## Storage model

Keep `[watch] database` pointed at your existing SQLite file. Relative paths start
beside the configuration. The default is `cvebeacon-watch.db` beside `[state] database`,
normally `.cvebeacon/cvebeacon-watch.db`. If an old build stored it beside the config,
pin `database = "cvebeacon-watch.db"` before upgrading or a new baseline may start.

The Watch database schema is version 10. Back up before [upgrading](UPGRADING.md#watch-schema-7-to-8).
Read-only pages can browse older observations without migration or writer locks.
Unknown versions fail. An incompatible pre-release schema 2 requires rebuilding.
Preserve the old file before removing it and running `watch sync` again.

- From schema 1, the unused `watch_touched` queue is cleared. Stored `initial_mode`
  sets `initial_evaluated_at`. With both dates present, `euvd_cursor` rewinds once
  to `initial_window_start` to get missing vendors, back to 1999-01-01 in full mode.
  [Seed rules](#rules) before the next run when upgrading from a build without rules.
- Schema 2 → 3 keeps deliveries and adds sending and ambiguous states.
  3 → 4 records first claim in `first_attempt_at`. 4 → 5 adds `watch_report`.
  See [audit migration](#report-audit-trail) for 5 → 7 and [upgrading](UPGRADING.md#watch-schema-7-to-8)
  for provider, Teams and exploitation changes.

### Accounts on disk

`cvebeacon-users.db` beside Watch keeps accounts, roles, password hashes and user audits
separate across history rebuilds. Back up both together. Keep the account database
and copies `0600` on POSIX. On Windows use the [ACL-protected data directory](DEPLOY.md#windows-data-directory-acls).

On POSIX every ancestor must be owned by the CVEBeacon account or root without group
or other writes, or have sticky-bit protection (such as `/tmp`). Read-only permissions
alone cannot establish trust in another owner. Use `chmod go-w <dir>` for unsafe writes.
New data directories use `0700` regardless of umask.

`cb_user_meta` holds a random store ID, added once to older files. After SQLite opens,
a read-only transaction checks `cb_user` schema and store ID against file identity
(device and inode). POSIX pins the original inode for the process lifetime to prevent
inode number reuse while preserving SQLite locks. Concurrent writes can change size and time.

### What changes trigger evaluation

Source transactions queue changed CVE IDs in `watch_touched`. `pending_evaluations`
reads them and `acknowledge` removes completed work. The combined view is derived on demand.

- `watch_cve` holds NVD status, descriptions, CNA, CVSS, SSVC, CPEs, references and CISA fields.
  `watch_origin` distinguishes identity and first-seen placeholders discovered elsewhere.
  `watch_provider` holds additional evidence without duplicating NVD.
- `watch_view` fingerprints alert data, excluding EPSS, identity, observation times
  and product and vendor names. Changes to products, CWEs or descriptions still queue work.
- `watch_alert_state` stores first match, snapshot, rule and score-selection hashes
  per casefolded name and CVE. `watch_event` preserves [unique events](#events).
  `watch_delivery` tracks status, `attempts`, `last_error` and `updated_at`.
- `watch_meta.view_policy` tracks `cisa_kev`, `eu_kev`, `euvd`, `epss` and `cve_list`.
  Changes recompute views in batches of 5,000 and queue affected records even without
  fingerprint changes. A CVE List-only change queues just its stored evidence.
  Enabling it empty skips historical NVD rows.
- `watch_meta.last_sync_at`, `last_sync_failures` and `sync_<source>_*` store the latest
  sync's time, counts and errors, including failed NVD requests.
  The failed window does not advance the cursor or replace the last success time.

## Initial modes

| `initial` | First sync |
| --- | --- |
| `"baseline"` (default) | Start NVD now and EUVD today. Check CVE List metadata. No historical alerts. |
| `"backfill"` | Read recent changes for `backfill_days` (1–120, default 7) from NVD and enabled EUVD. |
| `"full"` | Start both histories at 1999-01-01. Read [cost](#cost) before confirming. |

With `cve_list` enabled, even a short backfill downloads a full archive.
Allow space for the [archive and provider storage](SOURCES.md#cve-list-watch-feed).
Initial events can still produce a digest when you run delivery.
Full mode prints window and request estimates, minimum pacing time and EPSS frequency.
Confirm interactively or run `cvebeacon watch sync --yes` once before scheduling.
Without a terminal or `--yes` the first full run prints instructions and cancels.
A saved NVD cursor lets an interrupted import resume without another prompt.

`initialized_at` marks completion of the initial NVD windows. See the [backlog cutoff](#old-cves).
For history imports, `initial_sync_completed_at` requires a successful sync of enabled
sources apart from independent CVE List. `initial_evaluated_at` closes initialization.
During an open backfill or full import, `watch evaluate --all` clears evaluated
work from `watch_touched` and closes initialization only once the sync marker exists
and the latest NVD sync has no error.
Before then it reports initialization still open and keeps that queue. It always
clears the separate `watch_initial_cve` marks for evaluated CVEs.
Older databases lacking the marker need a successful `watch sync` then evaluation,
or one clean `watch run`.

### Cost

Routine sync reads NVD pages, usually a few EUVD pages, enabled KEV catalogs,
CVE List changes and at most one current EPSS file plus a publication check.
Full history can take hours, many small commits and several runs under throttling.
Plan for roughly 85 NVD windows by late 2026, 400+ NVD requests and 4,200 EUVD requests.
These estimates assume both sources. At the default six-second NVD interval and
one-second EUVD pace, allow about two hours of pacing alone. Add time for extra
pages, retries, verification and archive downloads. Prefer an NVD API key.

## NVD sync

Set `sources.nvd_api_key_env` or, if unset, `sources.nvd_api_key_file`.
`sources.minimum_request_interval` controls pacing. Plan for five requests per 30 seconds
without a key or 50 with one. Later runs start `overlap_minutes` before `nvd_cursor`
(0–1440, default 15) and end at the current time. A gap over 120 days warns but still proceeds.

Windows span up to 120 days. Above 2,000 results Watch halves the time span down to
one hour or less, then pages if needed. A changed total or repeated ID restarts the
window, with three attempts total. Each window commits records and cursor together.
The cursor uses the earlier of window end and NVD's response timestamp when present.
Valid timestamps use no suffix, `Z` or `+00:00`. Early lookups and [refresh](#refresh-one-cve)
can also create NVD rows.

## EUVD sync

`watch_euvd_item` stores each `euvd_id` even without a known CVE. `watch_euvd_alias`
maps aliases. Prefer an exploitation date, then latest `dateUpdated`, then highest
numeric ID. Changes replace items. Even identical reads update `seen_at`.
Daily pruning removes items unseen for 30 days only if they lack exploitation dates
and every alias is absent from `watch_cve`.

- **Windows.** Read up to 30 days, pacing requests at least one second apart.
  Extend the request end by a day to avoid same-day undercounts. Above 10,000 items,
  halve by days down to one day. Save the first half in `watch_meta.euvd_next_window`
  and clear earlier page progress atomically. Rebuild later windows from that half's end.
- **Resume.** Each accepted page commits with `watch_euvd_scan` IDs and page numbers.
  `watch_meta.euvd_page_cursor` saves window, pinned total, next page, size and scan
  or verification phase. `watch status` shows phase and next page or the saved next window.
  Even one busy day can span runs.
- **Verify.** Check expected page sizes, distinct IDs and pinned total. Repeated IDs,
  inconsistent progress or missing page size or phase restart from page 0 with a fresh ledger.
  Verify pages from earlier runs by rereading their IDs. This pass also resumes.
  Changed IDs or total restart the scan. After three scans per window in one sync,
  instability fails the source. Later runs retry with fresh attempts and keep committed data.
  A single-run window needs no second pass. Without a source snapshot, later mutations can escape detection.
- **Commit.** Advance `euvd_cursor` to the last complete day without moving backward.
  Clear page progress and ledger and save any successor window in the same transaction.
  This avoids replaying a busy day during catch-up. Clear the successor as pages commit.
  Once current, reread the cursor day inclusively on each sync.

**Throttling.** The single EU KEV dump runs before EUVD backfill. Each source's
first 403 fails immediately, even after success on the other. After a successful
request from that source, 403 or 429 can retry the same request.
Both sources share 600 seconds of waits and up to 20 retries per run.
A valid `Retry-After` is capped at 240 seconds. Stop if that wait exceeds the remainder.
Otherwise use 60, 120, then 240 seconds repeatedly, shortening the last scheduled wait.
Exhaustion fails the source and retains committed pages or the previous failed catalog's rows.
Scan and package-query EUVD searches use a separate unpaced adapter and report failure per asset.

## KEV and early lookups

Each enabled CISA or EU catalog replaces its `watch_kev` rows by catalog and CVE
in one transaction per successful download, including removals. Turning off a
catalog hides its saved listings. When CISA KEV is off, NVD's CISA fields
can still supply evidence. Watch shows listings without an addition date,
but KEV rules require that date. Only sources that report active exploitation are
credited for it in messages. The CVE page shows differing assessments separately.

For IDs absent from `watch_cve`, `watch_lookup` queues exploited EUVD aliases and
configured KEV additions dated on or after the initial window start (no KEV lookups in full mode).
After a successful NVD sync, Watch tries up to 25 lookups, oldest due first.
If an NVD window fails, lookups keep their attempt counts and retry dates.
A failed lookup waits one hour, doubling to seven days. A later date was saved while
the clock was ahead, so Watch tries that lookup at once.
New catalog downloads preserve attempts. Discovery or removal of the trigger drops the row.
NVD reports `N lookup(s) failed` without changing the exit code.
Status shows `lookups pending/backing off: N`.

## EPSS

Until `epss_file_day` reaches today, Watch requests
`https://epss.empiricalsecurity.com/epss_scores-YYYY-MM-DD.csv.gz` without redirects.
A 403 or 404 for today tries yesterday unless already loaded. Later runs check again.
A backward clock never reloads an older file. Full history also uses current scores only.

`watch_epss` stores score, percentile and score date. Watch streams one transaction
in 5,000-row batches. Invalid input, including corrupt gzip, leaves the previous table
and fails the source (exit `4`).

- Limits are 20 MiB compressed, 64 MiB expanded, 4,096 characters per comment or header
  and 256 per data line. Only a complete final data line may lack a newline.
- Comma-separated IDs and scores must validate. Require 100,000–1,000,000 rows
  and at least half the previous count. `score_date` must be the requested day
  or previous day, as a date or UTC timestamp ending in `Z` or `+00:00`.
- Views read scores directly. Appearance, disappearance or crossing 0.1, 0.5,
  0.9 or any enabled `epss_min` queues the watched CVE, even within a band.

## CVE List and the explorer

On a fresh installation the [CVE List feed](SOURCES.md#cve-list-watch-feed) follows `watch.initial`. Baseline records the newest archive
boundary without history. Backfill imports recent modifications and full imports history,
both for initial delivery. Adding `cve_list` after initialization starts a separate
baseline regardless of the older mode. Its failure degrades coverage without blocking
the other sources' initialization or resetting EUVD progress.

To **resume**, run `watch sync` without `--cve-list-initial`. An explicit mode
resets saved CVE List progress. `--cve-list-initial baseline` jumps to the latest
boundary without importing the gap. It needs no confirmation.
To reimport history with `cve_list` enabled, choose one command below. Both
download a full archive and ask for confirmation unless you pass `--yes`.
Other enabled sources still sync. `watch run` accepts the same option and can deliver alerts.

```console
cvebeacon watch sync --cve-list-initial backfill --yes
cvebeacon watch sync --cve-list-initial full --yes
```

`watch_meta` stores the start, mode, pending and completion markers, cursor and asset token.
Status and Watch overview show cursor, mode and start. `watch_initial_cve` keeps initial
evaluation work across failures. There is no rolling log or per-ID repair queue.

- Select the newest hourly cumulative delta by UTC archive name from a bounded release list,
  ignoring GitHub's `/latest`. For unfinished past days use one `cve_YYYY-MM-DD_at_end_of_day`
  archive each. Baselines can end in `.zip` or `.zip.zip`. The 00:00 release can use yesterday's baseline.
- After more than seven days of lag or a missing daily archive, one newer baseline can bridge the gap.
  Continue from its midnight boundary. If no suitable archive exists, retry from the last
  fully validated and committed boundary. Avoid 00:00–00:45 UTC while daily tags appear.
- Once initialized, all archive types import ordinary changes at or after the cursor.
  Repeated boundary records are safe. Import and count missing or invalid `dateUpdated`
  regardless of `dateReserved` or `datePublished`. The newer valid update wins when
  both dates parse. Otherwise the most recent fetch wins.
- Only visible reserved IDs can be stored. NVD status and description take precedence.
  CVE List fills missing text, adds CVSS for display and qualified tests, and contributes
  CISA Vulnrichment SSVC. Disabling it hides its evidence but keeps stored records.

### Find a CVE

[CVEs](DASHBOARD.md#cve-explorer-and-refresh) keeps filters in the URL. Search by
case-insensitive exact ID, alias or keywords. Filter by source, KEV, exploitation,
scores, version, provider, highest band, dates, events, report or client.
Sort by publication, modification, CVSS, EPSS or KEV. An empty search cannot rule out exposure.

`watch_search` indexes new provider descriptions. Older NVD text stays in place.
FTS5 matches unordered word prefixes across active descriptions using Unicode and
diacritic rules. Clear single-word matches can skip the in-memory SQLite check.
Without FTS5, literal LIKE substring search applies. Limits are 256 query characters,
100 results per storage request and 50 per dashboard page.

**No Watch record** can still show matching stored findings by ID or alias, client counts
and a Findings link. Check sync times. Details show source presence, observations and checks,
rule matches, events, deliveries, reports and the latest successful scan's clients and findings
(up to 100 rows), plus newer failed or running attempts. Provider previews stop at 64 KiB
before decoding and flag truncation. Full records remain. Later absent checks appear alongside
retained evidence. Older absent checks cannot displace newer observations.
An older check of one CVE cannot hide a later failed sync. Check **Evidence**
for source dates and links. Review any client names and asset IDs before
sharing **Plain text for a ticket**. Both the dashboard and the command line
stop statement generation when saved client assignments cannot be verified,
even if the template omits the client fields.

### Refresh one CVE

`cvebeacon watch refresh CVE-2026-12345` validates the ID before requests, looks up
enabled NVD, EUVD, CVE List and EPSS records and reads enabled KEV catalogs.
Only the requested CVE changes. CVE List replies allow 4 MiB and other replies 8 MiB.
No feed cursor moves. EUVD or KEV alone can create a Watch record without claiming NVD evidence.
Source errors retain prior observations and report degraded coverage.

`watch_euvd_override` isolates targeted EUVD scores and aliases. Scores can rise or fall
without changing sibling views, fingerprints or queues. Only changed shared data dated at
least as recently can supersede an override. Reconciliation includes removed aliases.

Refresh evaluates this CVE and queues deliveries without sending. Use `watch notify`,
`watch run` or **Deliver now**. Dashboard refresh and delivery require Watch on, `run`,
a valid CSRF token and an audited job. Retry after a shared run lock clears.

## Source attribution

Watch mode uses the same public sources as the rest of CVEBeacon.

- [NIST National Vulnerability Database](https://nvd.nist.gov/developers/vulnerabilities)
  for CVE records, CVSS, SSVC, and KEV metadata. This product uses data from
  the NVD API but is not endorsed or certified by the NVD.
- [ENISA EUVD](https://euvd.enisa.europa.eu/) for European enrichment and
  exploitation information.
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and
  the ENISA consolidated EU KEV dump.
- [FIRST EPSS](https://www.first.org/epss/) for exploitation probability.

See [sources](SOURCES.md) for the full source roles and limitations.
