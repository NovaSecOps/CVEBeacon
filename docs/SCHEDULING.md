# Native scheduling

On Windows, CVEBeacon manages the task named `CVEBeacon Monitor`. On Linux,
use one marked block in the current user's crontab or a root-owned systemd
timer. If both are active, the same job can run twice.

From the data folder, preview the four-hour schedule. Check the account,
configuration and command before installing.

```console
cvebeacon schedule install --every 4 --dry-run
cvebeacon schedule install --every 4
cvebeacon schedule status
```

With no `--every` or `--times` value, setup asks for an interval and defaults to four hours. `--hours` is accepted as an alias for `--every`. For unattended installation, use a value such as `--every 4h --yes`. Windows accepts whole hours from 2 through 24. Linux cron accepts only divisors of 24 (2, 3, 4, 6, 8, 12, 24), preventing a shorter interval when the hour field wraps at midnight. NVD asks automated clients not to request modified data more often than every two hours.

## Fixed times

Use `--times` with one to twelve distinct local times in `HH:MM` form:

```console
cvebeacon schedule install --times '07:00,19:00'
```

`--times` and `--every` are mutually exclusive. Duplicate times, `24:00`, a
single-digit hour such as `7:5`, and more than twelve times are rejected.

On Linux, times that share a minute become one cron line, for example
`0 7,19 * * *`, while different minutes produce separate lines. Every line is
kept inside the single managed block. Removing or replacing it still preserves
unrelated crontab entries.

On Windows, fixed times create one task, `CVEBeacon Monitor`, through
`schtasks /Create /XML <file> /TN "CVEBeacon Monitor" /F`. The generated XML has
one daily `CalendarTrigger` per time, runs at the least-privilege level, and
starts only when the user is logged on. It is written as UTF-16 to a temporary
file that is deleted after `schtasks` returns. Interval mode uses the plain
`schtasks /SC` form and needs no XML: `/SC HOURLY /MO N` for intervals below 24
hours, or `/SC DAILY` for 24 hours.

Add `--run-logged-out` to run the task whether the account is signed in or not.
It is Windows-only, and Linux rejects it. The task principal uses `LogonType
Password` with an explicit `UserId` and `RunLevel` least privilege. The account
defaults to the current OS account; use `--account DOMAIN\user` to run the task
as another account from an elevated administrator shell. The password comes from
a hidden prompt (entered twice for confirmation), or from `--password-stdin`,
which requires `--yes` and an explicit `--times` or `--every` and reads one
UTF-8 line from stdin for automation. CVEBeacon passes it to PowerShell only on stdin and never stores it;
Windows stores it in its own credential store. Changing the account password
requires re-running `schedule install --run-logged-out`.

The task is registered through the Task Scheduler COM API with
`RegisterTask` and `TASK_LOGON_PASSWORD`. The plan prints `Runs as: <account>
(stored password, while logged off)`; check that line before `--yes`. The account
must already exist and, unless policy grants it, needs the "Log on as a batch
job" right (`secpol.msc`, Local Policies, User Rights Assignment; a domain GPO
can override it). An identifiable access-denied, bad-password or missing-right
failure prints a one-line hint. With this flag, interval mode also uses the XML
form. Without it the default stays `InteractiveToken` for desktops. `schedule
status` shows the account when the task XML has a `UserId`, and whether the task
runs while logged off. S4U is not used: Windows refuses passwordless S4U for
this setup, and a password-logon task is the documented alternative.

For account names and paths with accents, CVEBeacon reads the task details
in UTF-16, UTF-8 or the Windows OEM code page.

## What runs

`--command scan|watch|both` chooses the scheduled action. With no value, it
follows the configuration:

- `watch` when watch mode is enabled and there is no inventory;
- `scan` when a configured or uploaded inventory is available and watch mode is disabled;
- `both` when both are configured.

`watch` runs `<executable> --config <path> watch run`. `scan` runs
`<executable> --config <path> scan`. `both` runs the single command
`<executable> --config <path> run`: `scan` when a configured or uploaded inventory is available,
then `watch run` when `[watch].enabled` is true, in that order in one process.
It is one cron line or one Windows task action, never shell chaining.

To hear about new KEV entries sooner, use `schedule install --command both --every 2`.
This scans your inventory and updates Watch every two hours, making more requests to outside sources.

`run` reports the most severe result of its parts:

- `2` when either part failed;
- otherwise `3` when any notification or delivery failed;
- otherwise `4` for coverage warnings or degraded sources;
- otherwise `1` when either part was cancelled;
- otherwise `0`.

Any other unexpected part code is also reported as `2` when no `2`, `3`, `4` or
`1` result takes precedence. A cancelled part is reported as `1` only when no
part failed or warned. In particular, a scheduled `run` exits `1` when the
first `full` history sync needs an interactive confirmation and stdin is not a
terminal. Configure `baseline` or `backfill` for unattended first runs, or run
`watch sync --yes` once before the first scheduled run.

## Systemd timer schedule control

The reference systemd timer checks every 15 minutes. Its service runs
`cvebeacon --config CONFIG run --if-due`; the command uses the private
`schedule.json` file beside the state database to decide whether monitoring is
due. With no file, it uses the shipped local times `07:00` and `19:00`. An
interval is measured from the start of the previous scheduled run; fixed times
use the server's local clock. Saving fixed times establishes eligibility for
that local day. The default starts with the day of its first check. A later
check catches up at most one missed run, including after
midnight. If a fixed time repeats at a daylight-saving transition, its first
occurrence defines the window. If the time falls in a gap, the window opens at
the first valid instant after the change. The dashboard estimates the next run
at the first eligible quarter-hour check. Systemd's timer accuracy, downtime
and active monitoring can affect the actual start. A check with no due work
exits successfully, and the shared run lock prevents overlapping writers.

New reference units already use this timer. On an existing installation, use
the loaded service's executable and configuration path to enable dashboard
control as root. This example uses an installation with an administrator
update policy:

```console
sudo /opt/cvebeacon/current/.venv/bin/cvebeacon \
  --config /var/lib/cvebeacon/cvebeacon.toml schedule timer-control enable
sudo /opt/cvebeacon/current/.venv/bin/cvebeacon schedule timer-control status
```

For a standalone installation, add `--data-dir /var/lib/cvebeacon` after
`enable`, using the administrator-approved directory that directly contains
the configured state database. The command validates the loaded monitoring
command, reads the runtime configuration as the service account and stores
the initial schedule as that account.

Conversion preserves simple daily local times down to the minute, including
times from multiple calendar entries, within the editor's 12-time limit. A
single midnight-based whole-hour step that divides 24 becomes an elapsed
interval. Uneven hour steps become fixed times that preserve their daily
pattern. Custom forms such as weekday filters, explicit time zones or subminute
slots start with `07:00` and `19:00`. The command writes two private root-owned
drop-ins. The base units stay in place, and the timer switches to a 15-minute
tick with `Persistent=true`.

Use **Operations → Schedule** to select an interval from 2 to 24 hours or fixed
local times. Saving requires review and is recorded in the account audit
trail. The service account owns both the cadence and the admission history in
`schedule.json`. Checks skip when the recorded start is in the future and
report an error when history is more than five minutes ahead. In that case,
`run --if-due` exits with code 2 and leaves the schedule unchanged. **Home**
warns while the clock is behind by more than five minutes. Check the server
time and clock synchronisation. The timer checks again at the next tick.
If the clock was ahead earlier and is correct now, save the schedule again. This
clears the future start.

An account that can edit the file also has authority to start monitoring
directly. Systemd unit changes require an administrator.

The root-only commands are idempotent:

```console
sudo cvebeacon schedule timer-control status
sudo cvebeacon schedule timer-control disable
```

`disable` removes the two `dashboard-schedule.conf` drop-ins and reloads the
original unit configuration. It restarts a previously active timer and keeps
an inactive timer stopped. The current reference service runs `run --if-due`,
so it still follows the saved schedule and pause. A service without `--if-due`
ignores a saved pause until you enable dashboard control again. Use
`schedule resume` to restart automatic runs. If a switch is interrupted,
repeat the command to recover the previous unit configuration before retrying
the change.

## Pause and resume

Use **Schedule → Pause** before maintenance. Choose **Resume** when you are
ready. For cron and Windows, use the same account, configuration and program
path as the installed schedule. If the schedule shows **Unknown**, check
`schedule status` before trying to pause or resume it.

```console
cvebeacon --config CONFIG schedule pause
cvebeacon --config CONFIG schedule status
cvebeacon --config CONFIG schedule resume
```

Pause and resume ask for confirmation. Use `--yes` to skip the prompt or
`--dry-run` to preview the change. Repeating either action leaves the schedule
unchanged. A run in progress continues. You can still start a scan by hand.
Status keeps showing the times and commands. Installing a replacement makes it
active. You can also remove a paused cron block or Windows task.
The native updater refuses a paused cron block too, so remove it before an update.

If CVEBeacon cannot pause a cron block you edited by hand, it leaves the
block unchanged. Use `crontab -e` to restore the original lines, or replace
the block with `schedule install`. Then try again.

Cron skips missed times. Windows keeps the task and its missed-start policy.
With dashboard timer control, checks continue every 15 minutes and log that
the schedule is paused. After you resume, the next check catches up at most
one missed run. The service still
sets the command. Change its times with **Schedule** or `schedule install`.
Removing a cron block leaves the systemd timer alone.

On Linux, if the matching timer is off and disabled at boot, `schedule status`
shows cron alone. Otherwise it shows the timer state and whether it starts
at boot. It also shows an active managed cron schedule
for the same program and configuration under the current account. A stopped
or paused timer does not stop cron. A service using `--if-due` follows a
saved pause even with a custom timer interval. If the saved schedule is
unreadable, check the error and the cron times separately. If both are
active, check for duplicate runs before deciding which schedule to keep.

For a direct systemd timer, ask an administrator to run
`sudo systemctl stop cvebeacon.timer` and later
`sudo systemctl start cvebeacon.timer`. A timer enabled at boot can start
again after a restart.

To use cron instead of the timer, first run
`sudo systemctl disable --now cvebeacon.timer`. The dashboard and the
`schedule` commands then use the cron block.

**Going back to 0.5.0.** Cron entries stay commented and the Windows task
stays disabled, although 0.5.0 does not label them paused.
For dashboard timer control, stop the timer and run `schedule resume` with
the newer release before switching back, because 0.5.0 rejects `paused_at`
in `schedule.json` and skips the run with `schedule data file is invalid`.

## Monthly client reports

Use one separate schedule for [client workbooks](USER_GUIDE.md#monthly-client-workbooks).
Run it on day 1 after midnight UTC, away from scans. The examples use
05:30 UTC. Adjust local times for the time zone and daylight saving.
Use absolute paths and an account that can read the configuration and
scan history and write private files in the output directory. Keep logs private.
If your installation has no `/opt/cvebeacon/current` folder, use
`/opt/cvebeacon/.venv/bin/cvebeacon` in the Linux examples.
**The ZIP contains data for all clients.** Check every workbook for findings
before you send it. Check for clients no longer in the current inventory. A repeat run leaves the existing ZIP in place.

### Cron

On a host where cron uses UTC, add this line to the service account's
crontab outside the CVEBeacon schedule block.

```cron
30 5 1 * * /opt/cvebeacon/current/.venv/bin/cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml client-reports --output-dir /var/lib/cvebeacon/monthly
```

Check the command output. Exit `0` means the ZIP was written, even if
**Incomplete comparisons** or **Shortened lists** names clients. A client
can appear on both lines. Exit `4` means there was nothing to
compare and no ZIP. Exit `2` means an error.

### Systemd timer

Save these files in `/etc/systemd/system/`. Set `User` to the service account.

`cvebeacon-monthly.service`

```ini
[Service]
Type=oneshot
User=cvebeacon
ExecStart=/opt/cvebeacon/current/.venv/bin/cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml client-reports --output-dir /var/lib/cvebeacon/monthly
```

`cvebeacon-monthly.timer`

```ini
[Timer]
OnCalendar=*-*-01 05:30:00 UTC
Persistent=true

[Install]
WantedBy=timers.target
```

Run `sudo systemctl daemon-reload` and
`sudo systemctl enable --now cvebeacon-monthly.timer`.
Check `journalctl -u cvebeacon-monthly.service` for the file path and
both lists, **Incomplete comparisons** and **Shortened lists**.
A written ZIP returns `0`. Systemd flags both
`4` (nothing to compare, no ZIP) and `2` (error) as failed runs.

### Windows Task Scheduler

Choose **Create Task** and select the service account. Add a **Monthly**
trigger for day **1** of every month at a local time after midnight UTC.
Choose **Start a program**. Set **Program/script** to the full path of
`cvebeacon.exe` and put the following in **Add arguments**.

```text
--config "C:\CVEBeacon\data\cvebeacon.toml" client-reports --output-dir "C:\CVEBeacon\data\monthly"
```

Choose **Run whether user is logged on or not** for unattended runs.
Check **Last Run Result** and the output folder each month. A result of
`0x0` means the ZIP was written, `0x4` means there was nothing to compare
and no ZIP, and `0x2` from CVEBeacon means an error.

## Single-flight lock

`scan` locks the inventory state storage beside `[state] database`. `run` locks
that storage when a configured or uploaded inventory is available and the watch storage when watch
is enabled. `watch sync`, `watch evaluate`, `watch run`, `watch report`,
`watch unreport` and delivery runs (`watch notify`, including the retry
variants) lock the watch storage beside `[watch] database`. Channel tests do
not take the lock because they do not change delivery state.

Each locked storage location uses a persistent `cvebeacon-run.lock` file in its
directory. The lock file carries an opaque holder reference, not monitoring state, so a shared storage directory and a
lock file created by another service account remain usable. A new POSIX lock
file is created under the process umask rather than a forced mode, so in a
cross-account setup both accounts need write access to the lock file. Each
acquisition publishes an owner-only `cvebeacon-run.lock.owner.<token>.json`
beside it when directory permissions and filesystem link support allow; link
limits also permit a run with identity unavailable. See the
[Operations holder-record behavior](DASHBOARD.md#operations-and-background-jobs).
This private record is bound to
the acquisition and removed before release. Successors never replace another
account's orphan record, including in sticky shared directories. If permissions
prevent private publication, the run continues with identity unavailable; the
shared lock still excludes concurrent writers. Other accounts may see an active
run without its private account, host or command details. `run`
takes both required locks in sorted canonical path order, takes a
shared-directory lock only once, and releases any partial acquisition if a
later lock is busy. Inventory-only or watch-only runs take only the applicable
lock. Configurations sharing either storage location therefore coordinate even
when their other location differs. The dashboard's background jobs take the
same locks. If a lock is busy, the timer check (`run --if-due`) exits `0`
without recording a start. Other interactive or scheduled runs fail immediately with
`another run is in progress` and exit code `2`. Dashboard
manual jobs queue instead (see below). No run changes state concurrently. The
operating system releases the lock when a process exits, including after a
crash.

Inspect or remove the owned schedule:

```console
cvebeacon schedule status
cvebeacon schedule remove
```

`schedule status` shows the installed times or interval and the commands.
When CVEBeacon manages cron or a Windows task, `schedule status` and
`schedule install` warn about a different configuration or program path. Links to the
same launcher count as the same program. A different Python interpreter
can trigger a warning even in the same directory. Separate virtual environments
can also share a system Python and still run different copies of CVEBeacon.
Check the path before confirming replacement. With `--yes`, installation prints the
warning and replaces the schedule without asking. A preview for another
platform cannot check the schedule on that platform. If the scheduler cannot
be read, you can still preview the plan. Installation stops.

On Windows, CVEBeacon reads Unicode replies or uses the console output code
page. Without a console, it tries UTF-8 and then the system OEM code page.
The Windows result code identifies a missing task in any language. An account
lookup error, a stopped scheduler service or a permission error means the
task could not be checked.

Removal requires confirmation unless `--yes` is used. It never
performs wildcard deletion. On Linux, only text between
`# BEGIN CVEBEACON MANAGED` and `# END CVEBEACON MANAGED` is replaced or
removed; unrelated crontab entries are preserved byte for byte, including
trailing whitespace, carriage returns and non-UTF-8 bytes. A separating newline
is added when the entry before the managed block has none, and removal restores
the original final newline state.

`--platform auto` is the default. An explicit `windows` or `linux` override is rejected for live changes on an incompatible host, but can be used with `--dry-run` to inspect the generated proposal.

The generated command uses absolute executable and configuration paths. A packaged executable schedules itself. A source invocation uses the installed console launcher when available, or the active Python interpreter with `-m cvebeacon`.

Cron, Task Scheduler, interactive commands and dashboard jobs share storage locks.
When a command reports a held lock, it includes the holder's account, host,
PID, UTC start and short command label when readable.
With dashboard timer control, the next check tries again.
Wait for that run to finish; cancellation from Operations is offered only when
the holder is a dashboard job. The dashboard shows external holders in its
**Active run** panel without a cancel button. Its manual jobs wait in the queue
for up to six hours from submission, displaying the holder they are waiting for,
and can be cancelled before they start. Channel tests have a separate serial lane
and can run during this wait without changing watch state. A stale holder record
from a dead local PID is labelled stale; the operating system releases the lock
when the process exits. Do not remove a live lock file to bypass a collision.

For manual administration, create an equivalent task or cron entry that runs
`cvebeacon --config <absolute-path> scan`, `... watch run`, or both. Run it under
an account with read access to the inventory and configuration, write access to
the state/output directories, and access to required environment variables.

Linux user cron requires an installed, running cron service. It uses the host's local clock and does not recover runs missed while the host is off; daylight-saving transitions can skip or repeat executions. Its environment is usually smaller than an interactive shell, so provision notification credentials for the scheduled account. Percent characters and line breaks in schedule paths are rejected. Do not create a second scheduler that bypasses the shared single-flight lock. Windows task credentials and execution while logged out must be verified for the intended account through Task Scheduler; CVEBeacon passes the password to Task Scheduler and does not retain it.

## Dashboard service unit

The repository ships `deploy/systemd/cvebeacon-dashboard.service`, which runs the
dashboard on `127.0.0.1` as the service user with `NoNewPrivileges=yes`. The
Schedule page recognizes the loaded `cvebeacon.timer` and `cvebeacon.service`
when they target this configuration. This includes standalone installations.
Before timer control is enabled, the page shows the current schedule and the
one-time root command for eligible installations. With control enabled, the
dashboard edits the private data-directory schedule and shows the last
scheduled monitoring start separately from the last timer check.

For a direct systemd timer, **Schedule** and **Home** show **Finished with
warnings** for exit code 4. The scan may have finished with inconclusive
results for some assets, or it may be incomplete. Check **Latest attempt**
on **Home** for the scan result.

Other standalone installs use the native Windows task or managed Linux
crontab editor. When an administrator update policy is present and the
reference units are unavailable, the page reports Unknown. The separate
cron removal action removes the CVEBeacon-managed crontab block. For
systemd, use the repository's reference units or the deployment guide's
[Schedule it](DEPLOY.md#schedule-it) section.

For cron installations only, the following optional drop-in restores the
privilege transition and write access to the distribution's cron spool:

```ini
[Service]
NoNewPrivileges=no
ReadWritePaths=/var/spool/cron/crontabs
```

Use `ReadWritePaths=/var/spool/cron` on hosts whose spool is directly under that
directory. `NoNewPrivileges=no` lets `crontab` switch to its privileged user or
group, and the `ReadWritePaths` entry keeps that spool writable under
`ProtectSystem=strict`.
Both settings are required for the Schedule page to read or update the crontab.
The dashboard process can then gain privileges through setuid and setgid helpers
such as `crontab`, so accept that trade-off only where dashboard access is
already equivalent to the service account. This cron-specific exception is not
used for systemd timer schedule control. See the
[deployment guide](DEPLOY.md#run-the-dashboard) for the complete drop-in and
restart commands.
