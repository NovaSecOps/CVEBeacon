# Setup

## After your first scan

For uploads, use [Dashboard setup](#dashboard-setup). For the [quick start](../README.md#quick-start)
shared file, stay in the data folder. Stop the dashboard before editing files.

### Test a Watch alert

Watch checks new and changed records against rules. This example sends
alerts for a severity score (CVSS) of 9 or higher, even for products outside
your inventory. For scan findings alone, see [scan notifications](USER_GUIDE.md#11-teams-notifications).

Use a private HTTPS address that accepts messages in JSON (a webhook).
For [email or chat](WATCH.md#channels), use that channel's name in the rule and test.

1. Create `hook-url` beside `cvebeacon.toml`. On Linux run `chmod 600 hook-url`.
   On Windows restrict it to your account and administrators.
2. Save only the URL on one line. Append the following to `cvebeacon.toml`.

```toml
[watch]
enabled = true
initial = "baseline"

[[watch.rules]]
name = "critical"
condition = { cvss_min = 9.0 }
channels = ["hook"]

[watch.channels.hook]
type = "webhook"
url_file = "hook-url"
```

This command sends a labelled test immediately.

```console
cvebeacon watch notify test hook
```

Expect `hook (webhook): test message sent`. Check the destination for
`CVEBeacon test message`. If it fails, check the file permissions, URL and
receiver. To record a test on Home, use **Operations → Test a channel**.
This sends another message. A terminal test does not update it.

```console
cvebeacon watch run
```

Expect `Starting point set` and no alerts on the first baseline run.
Later runs check for changes. If a source fails, check
`cvebeacon watch status` and [network access](NETWORK_REQUIREMENTS.md),
then repeat `cvebeacon watch run`.

### Schedule both checks

Use a running cron service on Linux or Task Scheduler on Windows. Preview
the plan first. Installing replaces the existing CVEBeacon schedule for
that user on Linux or the **CVEBeacon Monitor** task on Windows.

```console
cvebeacon schedule install --every 4 --command both --dry-run
```

Check for `every 4 hours`, your configuration path and a command ending
in `run` (scan then Watch). Stop if another installation would lose its schedule.
Otherwise install, answer `y` and check the interval.

```console
cvebeacon schedule install --every 4 --command both
cvebeacon schedule status
```

If missing, check the account and scheduler permissions. On Windows stay
signed in or set up [logged-out runs](SCHEDULING.md#fixed-times).

### Add a viewer and back up

Optional on a fresh installation. Run `cvebeacon users add reader`, enter
a different password twice and share it privately. Check `cvebeacon users list`.
The new `member` can view findings but cannot start scans or manage users.

```console
cvebeacon backup create
```

Copy the ID after `created`, leaving out the colon. Replace `BACKUP_ID` below with that ID.

```console
cvebeacon backup verify BACKUP_ID
```

Expect `verified` and `managed data included`. Fix any failure and back up again.
Keep the [whole backup folder](BACKUP.md#moving-to-a-new-server-or-starting-again-after-a-loss)
in private storage off the server. Copy the shared inventory and `hook-url` separately.

## Dashboard setup

For a **new** installation with uploads, follow the [quick start](../README.md#quick-start)
through opening the data folder. Save this as `cvebeacon.toml` (UTF-8 without a byte order mark).

```toml
[inventory]
managed = true

[watch]
enabled = true
```

On Linux run `chmod 600 cvebeacon.toml`. Run `cvebeacon serve` and leave it open.
On a trusted computer, immediately open `http://127.0.0.1:8787/bootstrap`.
The first person there controls the dashboard. Never expose it through a proxy.
Create the administrator with a unique password of at least 12 characters and sign in.

1. **Home → Add inventory**. [Upload or paste your rows](USER_GUIDE.md#inventory-and-clients).
   For several clients, leave **No client** selected, match **Client** and choose
   **Save rows under the clients named in the file**. Review new names before saving.
   If a file names one new client, choose **Create client** or **Use No client**.
   To clear an automatic choice, select **Use No client instead**.
2. Open a saved list and choose **Run a scan now for all clients**. Wait for the result. Check **Clients**
   for affected advisories and incomplete checks, then **Findings** for reasons.
3. **Configuration → Alert channels → Guided setup**. Choose a destination,
   review, save and test it. For [Jira](WATCH.md#jira), select **Check Jira access**.
   No ticket is created. For other channels check that the message arrived.
4. **Configuration → Alert rules**. Name a rule, include a condition and select
   the channel. Review and save. **Operations → Watch run** sets the starting
   point. Later runs check for changes, including products outside your inventory.
5. **Schedule**. Check the times and choose **Both** to scan and run Watch.
   Check for an existing schedule before choosing **Install schedule**.
6. **Backups → Create backup**. Wait for completion, return to **Backups**
   and choose **Verify**. [Copy the backup and omitted keys](BACKUP.md) off the server.

“An inventory is set up.” means a file exists. If a snapshot folder cannot be listed, Home shows Unknown;
individual snapshots that fail validation are skipped and make the scan incomplete.
Check [Home](DASHBOARD.md#home-setup-checklist) for scan and Watch status.

## Setup wizard

For a new installation, you can use the wizard instead of writing TOML.
Start in a private data folder after installing CVEBeacon. The wizard asks
before replacing a file and saves the previous one as `<name>.bak-<timestamp>`.

```console
cvebeacon setup
```

Press Enter to accept a default shown in brackets.
`--force` skips the
overwrite question but still creates the backup. Ctrl-C or end of input before
the configuration is written cancels without writing one. Look for
`Configuration written:` and the path. Run `cvebeacon users add admin --admin`
before starting the dashboard. Keep the configuration the wizard wrote.

## What it asks

1. **Mode.** `inventory` scans a component file, `watch` monitors CVE changes,
   and `both` does each. The default is `watch`.
2. **Inventory.** The file path and format, defaulting to the extension. The
   file is loaded once so a bad path or format can be corrected immediately,
   or skipped and fixed later. Paths in the file are relative to the
   configuration directory. See [dashboard uploads](USER_GUIDE.md#inventory-and-clients)
   for client assignment.
3. **Watch sources.** NVD, EUVD, CISA KEV, EU KEV, EPSS and CVE List V5 are enabled by
   default; NVD cannot be disabled. Disabling EPSS warns that `epss_min` rules
   will be unavailable. Disabling both KEV catalogs or EUVD warns that the
   matching rule presets cannot fire.
4. **First run.** `baseline` (default, no history; alerts start now), `backfill
   N days` (1 to 120), or `full` history with a warning about time and
   bandwidth. The first `watch sync` still asks before downloading full history.
5. **NVD API key.** Optional. Use an environment variable or a protected secret
   file; a key raises the request limit and speeds up syncs.
   VulnCheck KEV is also optional: it stays off until a VulnCheck token is set
   in `VULNCHECK_API_TOKEN` or an owner-only file. Shodan CVEDB is keyless but
   disabled by default; enable it only after reviewing what it sends.
6. **Rules.** Choose one or more presets, edit their thresholds, name them, add
   an optional vendor filter, and choose how old CVEs are handled (`digest` by
   default). The presets are critical CVSS, likely-exploited EPSS, any KEV,
   KEV plus a score, active exploitation, and a custom condition with an
   AND/OR choice. The wizard requires at least one rule.
7. **Channels.** Pick one or more types, answer only that type's required
   fields, and assign rules to channels (default: every channel). Optional
   fields stay at their defaults and are written as comment lines. Email
   presets cover Gmail, Microsoft 365 SMTP, Microsoft 365 Graph, and a custom
   SMTP server. Webhook URLs are checked for the right scheme and host while
   you type. ntfy suggests a random topic and warns that ntfy.sh topics are
   public unless protected. [Jira](WATCH.md#jira) needs an HTTPS site, project key,
   issue type and sign-in method. After saving, the wizard offers to test each
   channel. Jira checks access. Other channels send a message.
8. **Schedule.** Choose fixed times (default `07:00,19:00`) or an interval in
   hours, and what the schedule runs (`scan`, `watch`, or `both`). `both` is
   scheduled as the single ordered `run` command. The exact command is shown
   before installation; the default is not to install, and the `schedule
   install` command is printed for later.

## Secrets

The wizard saves generic webhook URLs in files. For other secrets, choose
an environment variable or file when prompted. Files go next to the
configuration in `secrets/` on every OS, as
`secrets/<channel>-<field>` (`secrets\<channel>-<field>` on Windows), with
directory mode `0700` and file mode `0600` on POSIX. On Windows, restrict the
directory with NTFS permissions. An existing secret file is backed up to
`<name>.bak-<timestamp>` before it is replaced. The configuration contains only
the environment variable name or the relative file path. When you choose an
environment variable, set it in the environment of the account that runs
CVEBeacon. For scheduled runs, prefer a secret file: a logged-out task's
environment is not reliable.

## After setup

Run only the commands for the mode you chose. For an inventory, validate
it and [scan it](../README.md#scan-your-inventory). For Watch, run
`cvebeacon watch run`. The default channel name is `alerts`. To test it
again, run `cvebeacon watch notify test alerts` with your channel name.

To inspect downloads first, run `cvebeacon watch sync`. For backfill or full
history, follow it with `cvebeacon watch evaluate --all --yes` before
`cvebeacon watch run`. See
[initial modes](WATCH.md#initial-modes) before downloading full history.
