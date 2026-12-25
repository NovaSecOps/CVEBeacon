# Container deployment

The core image runs the same CLI as a source installation. It contains no
optional companion, host collectors, Kubernetes clients, cron or supervisor.
The reference build below is local and does not publish anything. When a
release is published, the core image is also available from
`ghcr.io/novasecops/cvebeacon`; build and test locally first. See the
[deployment guide](DEPLOY.md) for a complete Linux VM and Docker walkthrough.

```console
docker build --target core --tag cvebeacon:local .
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true cvebeacon:local --help
```

The multistage build uses official Python 3.13 slim Debian Trixie pinned by
manifest digest. Runtime receives installed core dependencies, a signal adapter,
LICENSE and NOTICE. The build context excludes private files, Git, operational
configuration/state, tests and local environments. Base pinning does not freeze
Python dependency resolution: compatible ranges remain in effect. CI records
resolved versions; review dependencies and the base digest regularly. Source and
native executable installations remain independent of Docker.

The optional `extensions` build target installs the companion and starts
`cvebeacon-ext`. Build it separately with `docker build --target extensions --tag
cvebeacon-extensions:local .` for the [Kubernetes reference](KUBERNETES.md).
The default/final target remains the standalone core image.

## Runtime and mounts

The default user/group is **65532:65532**, with no login shell or home. Use
read-only root, drop all capabilities and enable no-new-privileges. No Docker
socket, host PID namespace, device access or privileged mode is needed. The
image does not create anonymous writable volumes.

| Path | Access | Purpose |
| --- | --- | --- |
| `/config/cvebeacon.toml` | read-only | Administrator-owned configuration |
| `/inventory` | read-only | Inventory; validate extension sidecars before scanning |
| `/state` | writable | SQLite database and WAL/SHM files |
| `/reports` | writable | Reports |
| `/tmp` | bounded tmpfs | Temporary XLSX/dashboard report files |

Prepare dedicated host state/report directories owned by the runtime UID/GID,
or deliberately select another non-root UID with appropriate ownership. Keep
production permissions private; do not make state world-writable. Example:

```sh
sudo install -d -m 0700 -o 65532 -g 65532 /srv/cvebeacon/state /srv/cvebeacon/reports
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m,mode=1777 \
  --mount type=bind,src=/srv/cvebeacon/cvebeacon.toml,dst=/config/cvebeacon.toml,readonly \
  --mount type=bind,src=/srv/cvebeacon/inventory,dst=/inventory,readonly \
  --mount type=bind,src=/srv/cvebeacon/state,dst=/state \
  --mount type=bind,src=/srv/cvebeacon/reports,dst=/reports \
  cvebeacon:local --config /config/cvebeacon.toml scan --report json
```

Adapt [the sample configuration](../deploy/container/cvebeacon.example.toml). Normal scans
need outbound public-source HTTPS ([network requirements](NETWORK_REQUIREMENTS.md)).
`--network none` is for help/validation or deliberately offline tests with all
sources disabled. Scan exit code 4 means incomplete/review/unknown coverage.

SQLite needs local storage with correct locking. Use one scheduled scanner per
state directory and prevent overlapping manual/scheduled writers. A local
dashboard may share state under normal core transactions; do not scale replicas
across hosts or put WAL state on an arbitrary network share. Follow [upgrading](UPGRADING.md) and its [Docker steps](UPGRADING.md#docker).
Preserve the deployed image and matching recovery set. Stop host schedules and
drain jobs before backup. The example mounts config and secrets read-only.
If a backup restore must replace them, use a stopped installation and a one-off
restore container with private, writable directories at the paths in the backup.
For different paths inside the container, [import a copy first](BACKUP.md#moving-to-a-new-server-or-starting-again-after-a-loss).
Restore the read-only mounts before resuming service.

## External scheduling

The host/orchestrator schedules one-shot containers. Put the validated command
above in an administrator-owned `/srv/cvebeacon/scan.sh`, then use host cron or a
systemd timer. Example cron entry:

```cron
0 */4 * * * /usr/bin/flock -n /srv/cvebeacon/scan.lock /bin/sh /srv/cvebeacon/scan.sh
```

Use the same lock for manual scans and secure Docker access as privileged host
administration. Monitor exit status and freshness. The image runs no scheduler.
Its PID-1 adapter converts SIGTERM into the core cancellation path, runs resource
cleanup and exits 143. Interrupted scans remain distinct from successful scans.
Allow a shutdown grace period before forced kill.

## Compose and dashboard

[The Compose reference](../deploy/container/compose.yml) has explicit `scan`,
`watch`, `run` and `dashboard` profiles. Prepare private `state`, `reports`,
`secrets` and `inventory` directories beside it, owned by `65532:65532`.
Supply `deploy/container/inventory/inventory.json` or change the path and
format as in the [Docker walkthrough](DEPLOY.md#prepare-the-runtime-directory).
Copy the sample only on a fresh install. Build from the checkout as shown.
The relative build context `../..` changes if you move `compose.yml`. Use a
prebuilt image with the deployed copy. Validate before scanning.

```console
sudo install -o 65532 -g 65532 -m 0644 deploy/container/cvebeacon.example.toml deploy/container/cvebeacon.toml
# For CSV, edit the path and format in the copy now.
docker compose -f deploy/container/compose.yml --profile scan build
docker compose -f deploy/container/compose.yml --profile scan run --rm scan --config /config/cvebeacon.toml inventory validate
docker compose -f deploy/container/compose.yml --profile scan run --rm scan
```

Before starting the dashboard, create the first administrator on the shared
state mount. Enter a password of at least 12 characters twice.

```console
docker compose -f deploy/container/compose.yml --profile dashboard run --rm dashboard --config /config/cvebeacon.toml users add admin --admin
```

Alternatively, for a shared password with no accounts, generate a hash with
`docker run --rm -it cvebeacon:local dashboard hash-password`, then
inject `CVEBEACON_DASHBOARD_PASSWORD_HASH` through a trusted runtime environment
or secret manager. The sample forwards it by name, keeping its value out of YAML
and command arguments. Core does not implement a `_FILE` convention: mounting a
secret file alone does not enable authentication. Never bake hashes into images
or commit local environment files. Runtime environment values are visible to
operators with Docker inspection access; restrict access to the Docker daemon.
Avoid printing expanded Compose configuration
or runtime environments.

```console
docker compose -f deploy/container/compose.yml --profile dashboard up -d dashboard
```

The application binds `0.0.0.0` inside its network namespace for bridge forwarding;
the host publishes only `127.0.0.1:8787`. Core requires authentication for that
internal wildcard bind. Without accounts it needs a valid hash. The sample never
enables the unauthenticated-remote override.

Remote password sessions require browser-facing HTTPS through a trusted reverse
proxy or equivalent encrypted transport, `secure_cookie=true` and restricted
backend access. The app does not terminate TLS. Follow the
[dashboard guide](DASHBOARD.md) for Host headers and shared-origin throttling.

## Validation

Native Linux CI builds without publishing and exercises help, validation, two
offline scan containers sharing state, reports, SQLite integrity, zero
notifications, non-root identity and read-only root. Auth/no-auth dashboard tests
run on container loopback with external networking disabled; the no-auth test is
not a published-port example. Tests verify login, protected routes, unchanged
monitoring state and graceful stop without SIGKILL. Filesystem and saved-layer inspection
rejects private/Git/operational files and extension packages. Core Windows/Linux
source and native-package jobs continue independently.
