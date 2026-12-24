# Setup

## After your first scan

Start with the [quick start](../README.md#quick-start). Stay in the data
folder with the same terminal open. Stop the dashboard before editing files.

### Test a Watch alert

Watch checks new and changed records against rules. This example sends
alerts for a severity score (CVSS) of 9 or higher, even for products outside
your inventory. For scan findings alone, see [scan notifications](USER_GUIDE.md#11-teams-notifications).

Use an HTTPS webhook that accepts JSON from CVEBeacon. If you use email
or chat instead, choose a [channel](WATCH.md#channels) and use its name
in both the rule and the test.

1. Create an empty file named `hook-url` beside `cvebeacon.toml`. On Linux,
   run `chmod 600 hook-url` before adding the URL. On Windows, restrict
   access to your account and administrators.
2. Save just the webhook URL on one line in that file. Keep it private.
3. Append these lines to the quick start's `cvebeacon.toml`. Keep the
   existing inventory section.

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
in `run`. It scans the inventory first, then runs Watch. Stop if the preview
warns that you would replace another installation's schedule. If the plan is
right, run the following and answer `y` when asked.

```console
cvebeacon schedule install --every 4 --command both
cvebeacon schedule status
```

Expect `installed` and the same interval. If the schedule is missing,
check the account and scheduler permissions. Windows runs this task only
while you are signed in. See [scheduling](SCHEDULING.md#fixed-times) for
logged-out runs.

### Add a viewer and back up

```console
cvebeacon users add reader
cvebeacon users list
```

Enter a different password twice and share it privately with the new user.
Expect `added reader`. The list shows `admin` and `member`, both enabled.
On a fresh installation the member has the `viewer` role. They can read
findings but cannot run scans or manage users.

```console
cvebeacon backup create
```

Copy the ID after `created`. Replace `BACKUP_ID` below with that ID.

```console
cvebeacon backup verify BACKUP_ID
```

Look for `verified` and `managed data included`. If managed data failed,
fix the reported problem and create a new backup. Keep the backup private.
Copy `inventory.csv` and `hook-url` separately to protected storage.
See [backup and restore](BACKUP.md) for what is included.

On Linux, run `chmod 600 cvebeacon.toml` after editing it. If other users can
write the file, the dashboard log says that Web inventory maintenance is off
and names the file.

```console
cvebeacon serve
```

Open `http://127.0.0.1:8787` on this computer. Sign in as `admin` and
check **Users** for the viewer role. The viewer should see **Home** without
**Users**. Ctrl+C stops the dashboard. Scheduled runs continue separately.

## Dashboard setup

Follow **Getting started** on Home. Inventory comes first if configured,
already present or explicitly enabled with `[inventory] managed = true`.
The wizard sets this even for Watch alone. You can skip the upload for Watch.
Download Watch data, test an alert channel and choose a rule. With no inventory
or explicit managed setting, the inventory step appears here. Then set a
schedule and make a backup.

To add an inventory, open **Clients → Inventory** and choose **Add inventory**.
The Client field defaults to **No client**. A client profile is optional.
The inventory step is Done when a configured file exists, an enabled managed
inventory file exists, or an enabled web snapshot directory contains a snapshot
file. Its detail reads “An inventory is set up.” The check does not read the
inventory. If a snapshot folder cannot be listed, Home shows Unknown; individual
snapshots that fail validation are skipped and make the scan incomplete. Scan
status appears at the top of Home. **Done** does not guarantee complete vulnerability coverage or
that a person received a test alert. See the [dashboard guide](DASHBOARD.md).

For guided channel setup, open **Configuration → Alert channels → Guided
setup**, choose the channel type, enter its details, review the change and save
it. You can then send a test message. Use the full channel form for additional
settings.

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
   configuration directory. With dashboard setup, this is the first asset
   step. Add an inventory and check the destination beside **Save inventory**.
   If the file selected a client, choose **Use No client instead** to leave
   the list unassigned. For a single new name, choose **Create client** or
   **Use No client** to return to the save options and enable Save.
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
   public unless protected. After writing, the wizard offers a test message per
   channel.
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
