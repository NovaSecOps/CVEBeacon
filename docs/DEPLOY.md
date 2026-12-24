# Deployment

To recover an existing installation, start with
[Moving to a new server or starting again after a loss](BACKUP.md#moving-to-a-new-server-or-starting-again-after-a-loss).

For a first scan on your own computer, use the [quick start](../README.md#quick-start).
For a service, choose [Linux](#a-linux-vm-native-install), [Docker](#b-docker)
or [Windows](#c-windows-native). The examples below start with Watch.
In the [setup wizard](SETUP.md#setup-wizard), choose `watch`, keep
`baseline` and name the channel `alerts`. Docker uses its own example file.

For HTTPS, see the [reverse-proxy guide](HTTPS.md). For creating, verifying,
retaining and restoring local backups, see [backup and restore](BACKUP.md).

## Storage trust

Every account that can write a state directory is trusted with the SQLite
databases stored there, including monitoring, watch and account data and their
`-wal`, `-shm` or journal sidecar files. The monitoring and watch databases are
created with the process umask, not owner-only, so another writer can read or
change them. The account database remains owner-only, but a directory writer can
still delete or replace it. Keep state directories writable only by the service
account and trusted administrators. A shared operation directory is acceptable
only when every writer is trusted. The dashboard's `dashboard-jobs/` history
directory is created and checked owner-only regardless of its parent.

## A. Linux VM, native install

### Prerequisites

- Python 3.11 or newer, `git`, `venv`, the `sqlite3` CLI, and outbound HTTPS to
  the [network requirements](NETWORK_REQUIREMENTS.md) hosts; the built-in
  schedule needs a running cron daemon (`crontab`).
- A dedicated unprivileged account and separate code and state directories.

Check the interpreter; use `python3.12` below when `python3` is older.

```console
python3 -c 'import sys; raise SystemExit(sys.version_info < (3, 11))'
sudo useradd --system --user-group --home-dir /var/lib/cvebeacon --shell /usr/sbin/nologin cvebeacon
sudo install -d -m 0750 -o cvebeacon -g cvebeacon /opt/cvebeacon /var/lib/cvebeacon
sudo -u cvebeacon git clone https://github.com/NovaSecOps/CVEBeacon.git /opt/cvebeacon
sudo -u cvebeacon python3 -m venv /opt/cvebeacon/.venv
sudo -u cvebeacon /opt/cvebeacon/.venv/bin/python -m pip install --upgrade 'pip>=26.2'
sudo -u cvebeacon /opt/cvebeacon/.venv/bin/python -m pip install /opt/cvebeacon
```

### Write the configuration

```console
sudo -u cvebeacon /opt/cvebeacon/.venv/bin/cvebeacon setup \
  --config /var/lib/cvebeacon/cvebeacon.toml
```

The wizard writes the configuration and any `secrets/` files beside it (`0700`
directory, `0600` files on POSIX), and relative paths resolve there; leave the
schedule question for later. Choose `file` for scheduled channel secrets. If you
choose `env`, supply the variable separately to each service, cron job and test.
The dashboard works with Watch alone. For scans
too, choose `both` and supply an inventory. The wizard sets the watch database
path beside the configuration.

Load the command once as a function (a variable would not split in zsh):

```console
cb() { sudo -u cvebeacon /opt/cvebeacon/.venv/bin/cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml "$@"; }
```

### First day

Create the dashboard administrator before starting the service. Enter a
password of at least 12 characters twice. Expect `added admin`. Test the
channel and check that the message arrived before scheduling runs. Replace
`alerts` if you chose a different name.

```console
cb users add admin --admin
cb watch notify test alerts
cb watch run
```

A baseline sends no alerts. Run `cb watch status` to check the database path,
source progress and pending deliveries. See [initial modes](WATCH.md#initial-modes)
for backfill and full history.

### Schedule it

The command writes one managed block to the service account's crontab.
Check the paths before confirming. Decline if the existing block belongs to another installation.

```console
cb schedule install --times 07:00,19:00 --command watch
```

Use `--command both` with an inventory ([native scheduling](SCHEDULING.md)).
A systemd service and timer are an alternative; save each unit under its own
path:

```ini
# /etc/systemd/system/cvebeacon.service
[Unit]
Description=CVEBeacon watch run
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
User=cvebeacon
Group=cvebeacon
EnvironmentFile=-/var/lib/cvebeacon/cvebeacon.env
ExecStart=/opt/cvebeacon/.venv/bin/cvebeacon --config /var/lib/cvebeacon/cvebeacon.toml run --if-due
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/cvebeacon
PrivateTmp=yes
```

```ini
# /etc/systemd/system/cvebeacon.timer
[Unit]
Description=Run CVEBeacon on a schedule
[Timer]
OnCalendar=*:0/15
Persistent=true
[Install]
WantedBy=timers.target
```

`EnvironmentFile=` is read before privileges drop, so it can be mode `0600`
owned by `root`. The timer checks every 15 minutes; `run --if-due` reads the
private schedule beside the state database and catches up at most one missed
scheduled run. With no schedule file, it uses `07:00` and `19:00` in local time.
The reference units are `deploy/systemd/cvebeacon.service` and
`deploy/systemd/cvebeacon.timer`.
Enable the timer:

```console
sudo systemctl daemon-reload
sudo systemctl enable --now cvebeacon.timer
```

### Run the dashboard

`deploy/systemd/cvebeacon-dashboard.service` is the reference dashboard unit for
the administrator-owned versioned layout described in
[upgrading](UPGRADING.md). It runs `cvebeacon serve` on `127.0.0.1:8787` as the
`cvebeacon` user with the updater's `update guard --role serve` startup fence.
It assumes the paths in this section; edit `WorkingDirectory`, `ExecStartPre`,
`ExecStart`, `EnvironmentFile` and `ReadWritePaths` when the checkout, data
directory, environment file or other writable output paths differ. For the
original single-venv checkout before adoption, use
`/opt/cvebeacon/.venv/bin/cvebeacon` in both `ExecStartPre` and `ExecStart`. If
any of those paths is under a home directory, adjust or remove
`ProtectHome=yes`.

```console
sudo install -m 0644 /opt/cvebeacon/deploy/systemd/cvebeacon-dashboard.service /etc/systemd/system/
# For the single-venv install above, edit both executable paths now.
sudoedit /etc/systemd/system/cvebeacon-dashboard.service
sudo systemctl daemon-reload
sudo systemctl enable --now cvebeacon-dashboard.service
```

The unit sets `NoNewPrivileges=yes` and other hardening that keeps the service
inside the data directory. The Schedule page discovers the loaded reference
systemd timer and service when they point to this configuration, including on
standalone installs. The examples above already enable dashboard control.
For older timer units, follow the one-time conversion in [scheduling](SCHEDULING.md#systemd-timer-schedule-control).
For cron installs, use the CLI as the service user
(`sudo -u cvebeacon ... schedule install`) or follow the cron-specific option
below.

For cron installations only, a dashboard that must manage the service user's
crontab needs the following complete drop-in at
`/etc/systemd/system/cvebeacon-dashboard.service.d/crontab.conf`:

```ini
[Service]
NoNewPrivileges=no
ReadWritePaths=/var/spool/cron/crontabs
```

Use `ReadWritePaths=/var/spool/cron` on hosts whose crontab spool is directly
under that directory. `NoNewPrivileges=no` restores the setuid or setgid
transition for `crontab`, and the spool path makes it writable under
`ProtectSystem=strict`; both are required for the Schedule page to
read or update the crontab. Reload and restart after adding the drop-in:

```console
sudo systemctl daemon-reload
sudo systemctl restart cvebeacon-dashboard.service
```

This trade-off lets the dashboard process gain privileges through setuid and
setgid helpers such as `crontab`, and gives it write access to the cron spool.
It is not needed for systemd timer schedule control. Enable it only where
dashboard access is already equivalent to the service account.

### Check the result

```console
cb watch status
cb schedule status
sudo systemctl list-timers cvebeacon.timer
sudo systemctl status cvebeacon-dashboard.service
```

Use the line for the scheduler you installed; see [exit codes](DEVELOPMENT.md#exit-codes).

### Upgrade

Use [upgrading](UPGRADING.md) for manual signed-wheel upgrades, backups, rollback
and adoption of the administrator-owned versioned layout. The original
single-venv install above allows service-account writes. Before using the privileged
updater, [rebuild from verified wheels in a fresh administrator-owned tree](UPGRADING.md#adopt-an-existing-single-venv-install).
Changing ownership alone cannot establish trust. New reference systemd units in `deploy/systemd/`
call `/opt/cvebeacon/current/.venv/bin/cvebeacon`; the service account must never
be able to modify the installed code.

Account database backups contain password hashes. Keep them private from the
moment they are created, including when replacing an older backup. The
[backup command](BACKUP.md) takes consistent, verified copies of every state
database and the configuration with owner-only permissions:

```console
cb backup create
```

For a one-off account database copy, check the source path first. The account
database is beside the Watch database. This example uses the wizard layout and
refuses to replace an earlier copy. Use a new private destination for each backup.

```console
sudo -u cvebeacon sh -c 'umask 077
cd /var/lib/cvebeacon &&
test ! -e users-backup.db &&
install -m 600 /dev/null users-backup.db &&
sqlite3 -readonly cvebeacon-users.db ".backup users-backup.db"'
```

### Windows data-directory ACLs

Section C uses `C:\CVEBeacon\data`. If you use `%PROGRAMDATA%\CVEBeacon`
instead, substitute that path throughout and apply these permissions before
setup. Grant only the account
that runs CVEBeacon and local administrators; remove inherited access from
ordinary users.

```powershell
$data = Join-Path $env:ProgramData "CVEBeacon"
New-Item -ItemType Directory -Path $data -Force | Out-Null
icacls $data /inheritance:r
icacls $data /grant:r "CVEBeaconSvc:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F"
icacls $data /remove:g "BUILTIN\Users" "NT AUTHORITY\Authenticated Users"
icacls $data
```

Replace `CVEBeaconSvc` with the actual service account (for example
`NT AUTHORITY\LocalService`). The final `icacls` command must show only that
account and administrators. Put the account file and account backups in this
directory; their protection is the directory ACL, because Windows does not use
the POSIX `0600` mode. See also
[watch identity](WATCH.md#identity-modes-and-accounts) and the
[scheduler guide](SCHEDULING.md).

## B. Docker

### Prerequisites

Requires Docker Engine with Compose 2.24 or newer (`docker compose version`);
`cvebeacon.env` uses the long `env_file` form. Skip the clone if you already have the
checkout from A. Build the image in either case.

```console
sudo git clone https://github.com/NovaSecOps/CVEBeacon.git /opt/cvebeacon
sudo docker build --target core --tag cvebeacon:local /opt/cvebeacon
```

Build only from the checkout. In the copy below, `build.context: ../..`
points at `/`. Use that copy only to run the prebuilt `cvebeacon:local` image.

### Prepare the runtime directory

```console
sudo install -d -m 0700 -o 65532 -g 65532 /srv/cvebeacon/state /srv/cvebeacon/reports /srv/cvebeacon/secrets
sudo install -d -m 0700 -o 65532 -g 65532 /srv/cvebeacon/inventory
sudo cp /opt/cvebeacon/deploy/container/compose.yml /srv/cvebeacon/compose.yml
sudo install -o 65532 -g 65532 -m 0644 /opt/cvebeacon/deploy/container/cvebeacon.example.toml /srv/cvebeacon/cvebeacon.toml
```

Load this function in the shell where you will run Compose commands.

```console
dc() { sudo docker compose -f /srv/cvebeacon/compose.yml "$@"; }
```

Edit `/srv/cvebeacon/cvebeacon.toml` on the host. For Watch alone, remove
the `[inventory]` section. Set `enabled = true` in both `[watch]` and
`[watch.channels.soc-webhook]`. Leave `[watch] database` unset so the
database goes to `/state`. The native wizard writes it beside the
configuration, which is read-only here.

For scans, keep `[inventory]`. To use the [quick start CSV](../README.md#scan-your-inventory),
change **both** `path` to `"/inventory/inventory.csv"` and `format` to `"csv"`.
From the folder containing your CSV, install it and validate it.

```console
sudo install -m 0600 -o 65532 -g 65532 inventory.csv /srv/cvebeacon/inventory/inventory.csv
dc --profile scan run --rm scan --config /config/cvebeacon.toml inventory validate
```

Check the asset count. Run `dc --profile scan run --rm scan` to write JSON under
`/srv/cvebeacon/reports`. If it cannot read the file, check the mount,
owner and format. The `scan` profile does not load `cvebeacon.env`.

### Secrets

For the sample webhook, create `/srv/cvebeacon/cvebeacon.env` with mode
`0600`. Set `CVEBEACON_HOOK_URL` and `CVEBEACON_HOOK_SECRET`, one
`NAME=value` per line. If your receiver needs no secret header, remove both
`header_name` and `header_value_env` from the configuration. Only the
`watch` and `run` services load this file. For dashboard tests and deliveries,
supply the same channel credentials to `dashboard` too. Use protected files as
below or add the required variables to that service.

Secret file paths are relative to `/config`, so
`secrets/...` is `/config/secrets/...`. Install each prepared file directly,
mode `0600` owned by `65532:65532`:

```console
sudo install -m 0600 -o 65532 -g 65532 /path/to/prepared-secret /srv/cvebeacon/secrets/hook-secret
```

Repeat for each named secret; do not use a wildcard, because a normal shell
cannot list the `0700` directory. CVEBeacon rejects group- or other-readable
secret files, including `sources.nvd_api_key_file`. Existing files under
`/config/secrets` remain readable by the loader and are suitable for command-line
runs, but dashboard in-place rotation requires the referenced file to resolve
inside the account data directory (the directory containing the watch and
account databases; `/state` in this layout). Use an environment reference or
place a dashboard-managed secret in that protected data directory instead.

### Dashboard configuration editor

The container example runs the dashboard with a read-only root filesystem and
mounts `cvebeacon.toml` and `secrets/` read-only. That is the hardened default,
and the configuration editor will show a read-only notice: sections can be
inspected, but saving and rollback are disabled. Keep this layout unless
browser-based editing is required. The dashboard service runs as `65532:65532`,
so the configuration file and secrets are installed with that owner; a
root-owned readable file cannot be inspected by the editor.

To enable editing, give only the dashboard service a writable configuration
**directory** (not a single-file mount, because atomic replacement needs
directory write access). For example, keep the file at
`/srv/cvebeacon/config/cvebeacon.toml`, owned by `65532:65532`, and replace the single-file mount as shown below.

```yaml
  dashboard:
    read_only: true
    volumes:
      - ./config:/config:rw
```

Mount the same directory read-only in the `watch`, `scan` and `run` services.
The dashboard still needs its normal writable `/state` and `/reports` mounts.
The configuration directory, its `.CONFIG_FILENAME.backups` directory and any
dashboard-managed secret files must be writable by the service account; keep
them owner-only and outside the checkout. After a save the dashboard reloads
its own configuration, but other services keep their old configuration until
restarted. Start a new container for each scan or Watch run. See the [dashboard guide](DASHBOARD.md#configuration-editor) for the
validation, backup and permission behavior.

### First day

Use the same state mount for the dashboard and the command line.
Create the administrator before starting the dashboard. Test the webhook
and check the destination for the test message.

Choose the [initial mode](WATCH.md#initial-modes) before the last command.
For full history set `initial = "full"` under `[watch]` **before the first run**.
Replace the last command with
`dc --profile watch run --rm watch --config /config/cvebeacon.toml watch run --yes`.
This confirms the import and can send alerts. `--yes` alone keeps the configured mode.

```console
dc --profile watch run --rm watch --config /config/cvebeacon.toml users add admin --admin
dc --profile watch run --rm watch --config /config/cvebeacon.toml watch notify test soc-webhook
dc --profile watch run --rm watch
```

The last command runs `watch run`. The default baseline stores no history
and sends no alerts. Check for source errors.

To add a viewer, back up and start the dashboard, run the following.

```console
dc --profile watch run --rm watch --config /config/cvebeacon.toml users add reader
dc --profile watch run --rm watch --config /config/cvebeacon.toml backup create
dc --profile dashboard up -d dashboard
```

Sign in on the host at `http://127.0.0.1:8787`. Check the backup in
**Backups**. Keep separate copies of the inventory, environment file and secrets.

### Schedule it

The image contains no scheduler. Use host cron or a systemd timer, with one lock
and `-T` (no TTY). Put the watch-only line in root's crontab
(`sudo crontab -e`), or in an account with Docker access that owns the lock path:

```cron
0 7,19 * * * /usr/bin/flock -n /srv/cvebeacon/cvebeacon.lock /usr/bin/docker compose -f /srv/cvebeacon/compose.yml --profile watch run -T --rm watch
```

With an inventory, replace the final `--profile watch run -T --rm watch` with
`--profile run run -T --rm run`. NVD asks automated clients not to request
modified data more often than every two hours; `0 */4 * * *` is also valid.

A systemd timer is equivalent. Save each unit under its own path:

```ini
# /etc/systemd/system/cvebeacon-container.service
[Unit]
Description=CVEBeacon container run
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/docker compose -f /srv/cvebeacon/compose.yml --profile watch run -T --rm watch
```

```ini
# /etc/systemd/system/cvebeacon-container.timer
[Unit]
Description=Run CVEBeacon container on a schedule
[Timer]
Unit=cvebeacon-container.service
OnCalendar=*-*-* 07,19:00:00
Persistent=true
[Install]
WantedBy=timers.target
```

```console
sudo systemctl daemon-reload
sudo systemctl enable --now cvebeacon-container.timer
```

Docker access is root-equivalent; restrict the account that runs the schedule.

### Upgrade

Follow [upgrading](UPGRADING.md) from your installed version and use the
[Docker steps](UPGRADING.md#docker) for backup, image selection and rollback.
Substitute `dc` for `docker compose` in this layout. Disable the host cron entry
or stop `cvebeacon-container.timer` and wait for the service to finish.
Keep the deployed Compose file and its mounts. Never build from the copy in
`/srv/cvebeacon`. Start the dashboard and check its version and health before
resuming the schedule. Omit dashboard steps if unused.

### Check the result

```console
dc --profile watch run --rm watch --config /config/cvebeacon.toml watch status
sudo systemctl list-timers cvebeacon-container.timer
```

`watch status` should report `/state/cvebeacon-watch.db`; exit codes match the native install.

## C. Windows (native)

Windows 11 or Windows Server 2019 or newer, with Python 3.11 or newer from
python.org or `winget install Python.Python.3.12` on Windows 11 (Server:
python.org), Git for Windows, and outbound HTTPS to the [network requirements](NETWORK_REQUIREMENTS.md)
hosts. Use a dedicated local or domain account such as `svc-cvebeacon`; keep the
checkout and virtual environment in `C:\CVEBeacon\app`, and configuration,
state and secrets in `C:\CVEBeacon\data`.

### Prepare the account and directories

As an elevated administrator, create the account and directories, and grant the
service account "Log on as a batch job" in `secpol.msc` (Local Policies, User
Rights Assignment; a domain GPO can override it). Replace `CVEHOST` with the
computer name for the local account below (or use `$env:COMPUTERNAME`). For a
domain account, create it in Active Directory and use `DOMAIN\account` instead.
Never add the service account to Administrators.

```powershell
New-LocalUser svc-cvebeacon -Password (Read-Host -AsSecureString "Password") -PasswordNeverExpires
New-Item -ItemType Directory -Force C:\CVEBeacon\app, C:\CVEBeacon\data | Out-Null
icacls C:\CVEBeacon\app /grant "CVEHOST\svc-cvebeacon:(OI)(CI)M"
icacls C:\CVEBeacon\app /setowner "CVEHOST\svc-cvebeacon"
icacls C:\CVEBeacon\data /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" "CVEHOST\svc-cvebeacon:(OI)(CI)F"
```

`/inheritance:r` drops inherited permissions and `(OI)(CI)` applies the grants
to new files and subdirectories, including `data\secrets`. Run it before the
first secret is created; on an existing directory, add `/T` and review
unrelated explicit entries. `setowner` makes the service account the owner of
the checkout so Git accepts its own pulls; if ownership must stay with an
administrator, add a `safe.directory` entry for only `C:/CVEBeacon/app` for the
maintenance account, never disable Git's ownership checks globally. On
non-English Windows, use localized names or equivalent SIDs.

### Install

Sign in as the service account, or run `runas /user:CVEHOST\svc-cvebeacon powershell`.
Check that `python --version` shows 3.11 or newer in that shell. For scans
as well as Watch, save the [CSV](../README.md#scan-your-inventory) in
`C:\CVEBeacon\data` first and choose `both` during setup.

```powershell
git clone https://github.com/NovaSecOps/CVEBeacon.git C:\CVEBeacon\app
python -m venv C:\CVEBeacon\app\.venv
C:\CVEBeacon\app\.venv\Scripts\python.exe -m pip install --upgrade "pip>=26.2"
C:\CVEBeacon\app\.venv\Scripts\python.exe -m pip install C:\CVEBeacon\app
C:\CVEBeacon\app\.venv\Scripts\cvebeacon.exe setup --config C:\CVEBeacon\data\cvebeacon.toml
```

The wizard writes `data\cvebeacon.toml` and secret files under `data\secrets`,
and prints an NTFS reminder when writing secrets. Decline the schedule
installation for now. Load `cb` in this shell; a new shell needs it again:

```powershell
function cb { & C:\CVEBeacon\app\.venv\Scripts\cvebeacon.exe --config C:\CVEBeacon\data\cvebeacon.toml @args }
```

For scheduled runs, use secret files in the ACL-restricted `data\secrets`; the
wizard writes them there. Use environment variables only for interactive runs
(`[Environment]::SetEnvironmentVariable('NVD_API_KEY', '<value>', 'User')` as
that account); a logged-out task's environment is not reliable for credentials.

### First day

Still as the service account, run these commands. Enter a different password
twice for each user. Substitute your channel name if you changed `alerts`.

```powershell
cb users add admin --admin
cb watch notify test alerts
cb watch run
cb watch status
cb users add reader
cb backup create
```

Check that the test arrived. The baseline sends no alerts. Look for the
watch database under `C:\CVEBeacon\data` and a backup ID after `created`.
Run `cb serve` to sign in locally at `http://127.0.0.1:8787`.

If you chose `both`, run `cb inventory validate` before `cb scan --report xlsx`.
Use `--command both` in the schedule below.

### Schedule it

In the service account's own shell, register the task for that same account.
Never run the service-writable environment above as administrator. If policy
requires an administrator, use Task Scheduler to create **CVEBeacon Monitor**
with the account and triggers below. Run the same executable with
`--config C:\CVEBeacon\data\cvebeacon.toml watch run` (or `run` for both)
at least privilege. Leave **Run with highest privileges** off.

```powershell
function cb { & C:\CVEBeacon\app\.venv\Scripts\cvebeacon.exe --config C:\CVEBeacon\data\cvebeacon.toml @args }
cb schedule install --times '07:00,19:00' --command watch --run-logged-out --account CVEHOST\svc-cvebeacon
cb schedule status
```

Check for `Runs as: CVEHOST\svc-cvebeacon (stored password, while logged off)`
before confirming. Enter the Windows service account password twice.
Windows stores it in its credential store. Changing the service account password later requires re-running this
install. For automation, `--password-stdin` requires `--yes` and an explicit
`--times` or `--every`, and reads one UTF-8 line from stdin instead of prompting.

Check Task Scheduler: General shows `CVEHOST\svc-cvebeacon` and "Run whether
user is logged on or not"; Triggers shows 07:00 and 19:00. The creator or an
administrator can change or remove the task. Then test it immediately:

```powershell
schtasks /Run /TN "CVEBeacon Monitor"
schtasks /Query /TN "CVEBeacon Monitor" /V /FO LIST
```

Read `Last Result` with the [exit codes](DEVELOPMENT.md#exit-codes). If the task
does not run, check "Log on as a batch job" in `secpol.msc` and any domain GPO.
A scheduled `watch run` needs an unattended first run: use `baseline` or
`backfill`, or run `cb watch sync --yes` once first.

S4U is not used: Windows refuses passwordless S4U for this setup (a standard
account cannot self-register it, and an administrator cannot register it for
another account), so the task uses the stored service-account password.

### Upgrade

Follow [upgrading](UPGRADING.md) from your installed version and use the
[Windows steps](UPGRADING.md#windows) for both the executable and Python.
Have the task owner or administrator save and disable **CVEBeacon Monitor**.
Wait for running jobs to finish and stop the dashboard before backup.
Use the service account for data commands. Keep the old environment intact
and the verified backup outside `C:\CVEBeacon\data`. Check the release and the
disabled task's new action before restoring its previous enabled state.

### Docker Desktop or WSL 2 on Windows

Docker Desktop's Linux engine runs in the signed-in user's session, so a
logged-out task cannot use it; schedule it with an interactive task that runs
only while that user is signed in, and use native Windows or a Linux VM for
unattended service. The WSL 2 backend runs Section B's compose file as-is: use
`C:\CVEBeacon\docker` in place of `/srv/cvebeacon`, build `cvebeacon:local` from
the checkout as in B, and call `docker compose -f
C:\CVEBeacon\docker\compose.yml --profile watch run -T --rm watch` from Task
Scheduler. Windows bind mounts do not preserve Unix `0600`, so use
`cvebeacon.env` for secrets; file secrets need the WSL filesystem. Docker
Desktop has a free tier for smaller companies (under 250 employees and $10M
annual revenue); government entities are not eligible, and personal,
education and open-source use has separate terms. It is not supported on
Windows Server.

WSL 2 stops an idle distribution, and systemd in `/etc/wsl.conf` does not keep
it alive. Follow Section A inside the distribution, then use a recurring
Windows task calling `wsl.exe -d <distro> -u cvebeacon --
/opt/cvebeacon/.venv/bin/cvebeacon --config
/var/lib/cvebeacon/cvebeacon.toml run`; the task must run as the Windows account
that owns the distribution, because `-u` selects only the Linux user. WSL 2 is
supported on Server 2022/2025, not 2019, and needs nested virtualization when
Windows is itself a VM. On Windows Server, native Windows is simplest.

## D. Resource notes

Measured memory, disk, time and request figures are in
[System requirements](../README.md#system-requirements). Plan the first 120-day
or full-history load on a machine with free disk and a stable connection; full
history needs several syncs before EUVD is complete. Steady state after the
initial load is small.
