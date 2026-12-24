# Setup

`cvebeacon setup` writes a commented TOML configuration, validates it with the
same loader used by every command, and offers to install the native schedule.
It asks before overwriting an existing file and keeps a copy at
`<name>.bak-<timestamp>`. Secrets are never written into the configuration.

```console
cvebeacon setup
cvebeacon setup --config /etc/cvebeacon/cvebeacon.toml
cvebeacon setup --config cvebeacon.toml --force
```

Follow **Getting started** on Home. With inventory enabled, add an inventory
first, download Watch data, test an alert channel, choose a rule, set a
schedule and make a backup. For Watch alone, start with Watch data. The
inventory step comes after the rule.

To add an inventory, open **Clients → Inventory** and choose **Add inventory**.
The Client field defaults to **No client**. A client profile is optional.
The inventory step is Done when a configured file exists, an enabled managed
inventory file exists, or an enabled web snapshot directory contains a snapshot
file. Its detail reads “An inventory is set up.” The check does not read the
inventory. If a snapshot folder cannot be listed, Home shows Unknown; individual
snapshots that fail validation are skipped and make the scan incomplete. Scan
status stays in the Scan activity area. **Done** does not guarantee complete vulnerability coverage or
that a person received a test alert. See the [dashboard guide](DASHBOARD.md).

For guided channel setup, open **Configuration → Alert channels → Guided
setup**, choose the channel type, enter its details, review the change and save
it. You can then send a test message. Use the full channel form for additional
settings.

Every question that has a default shows it in brackets; Enter accepts it.
Required fields show an example and must be answered. `--force` skips the
overwrite question but still creates the backup. Ctrl-C or end of input before
the configuration is written cancels without writing one. After the write it
prints `Configuration saved: <path>`, shows the next steps, and exits 0.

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
3. **Watch sources.** NVD, EUVD, CISA KEV, EU KEV and EPSS are enabled by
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
   AND/OR choice. Watch mode requires at least one rule.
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

For each channel secret, choose an environment variable or a file. File
secrets are written next to the configuration in `secrets/` on every OS, as
`secrets/<channel>-<field>` (`secrets\<channel>-<field>` on Windows), with
directory mode `0700` and file mode `0600` on POSIX. On Windows, restrict the
directory with NTFS permissions. An existing secret file is backed up to
`<name>.bak-<timestamp>` before it is replaced. The configuration contains only
the environment variable name or the relative file path. When you choose an
environment variable, set it in the environment of the account that runs
CVEBeacon. For scheduled runs, prefer a secret file: a logged-out task's
environment is not reliable.

## Example session

```text
Mode (inventory/watch/both) [watch]:
Enable EUVD? [Y/n]:
Enable CISA KEV? [Y/n]:
Enable EU KEV? [Y/n]:
Enable EPSS? [Y/n]:
First run history:
  baseline - no history; alerts start from now
  backfill - download the last N days and evaluate them
  full     - download all available history; this can take hours
First run history (baseline/backfill/full) [baseline]:
An NVD API key is optional; it raises the request limit and speeds up syncs.
NVD API key (skip/env/file) [skip]:
Rule numbers (comma-separated) [1]:
CVSS minimum [9]:
Rule name [critical]:
Vendor filter (comma-separated, blank for none):
Old CVEs: digest sends a summary, alert sends each one, ignore leaves them out.
Old CVEs (digest/alert/ignore) [digest]:
Channel name [alerts]:
Channel type [smtp]:
Email preset (gmail/m365-smtp/m365-graph/custom) [gmail]:
From address (e.g. alerts@example.com):
To addresses (e.g. security@example.com):
SMTP username (use - for no authentication) [alerts@example.com]:
Store the SMTP password in (env/file) [env]:
Environment variable name [CVEBEACON_SMTP_PASSWORD]:
Set CVEBEACON_SMTP_PASSWORD in the environment of the account that runs CVEBeacon. For scheduled runs, prefer a secret file.
Channels for rule "critical" (comma-separated or all) [alerts]:
Send a test message to each channel now? [y/N]:
Schedule type (times/interval) [times]:
Times (comma-separated HH:MM) [07:00,19:00]:
Scheduled command: watch
Install this schedule now? [y/N]:
```

The final lines list the configuration path and the commands to run next.

## After setup

```console
cvebeacon --config cvebeacon.toml watch sync
cvebeacon --config cvebeacon.toml watch evaluate --all --yes
cvebeacon --config cvebeacon.toml watch run
cvebeacon --config cvebeacon.toml scan
```

Run `watch evaluate --all --yes` after a `backfill` or `full` first run. The
wizard only prints the commands that apply to the selected mode. See
[watch mode](WATCH.md) and [scheduling](SCHEDULING.md) for the details.
