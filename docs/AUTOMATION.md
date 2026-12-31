# Optional Automation and Integrations

Automation is a third, separately installed distribution. Dependency direction
is Core ← Extensions ← Automation. Core and Extensions production code,
metadata and v1 deployment files remain unchanged. Core users need neither
Automation nor integration credentials.

```console
python -m pip install . ./extensions ./automation
cvebeacon-auto --config /etc/cvebeacon/cvebeacon-automation.toml run
cvebeacon-auto --config /etc/cvebeacon/cvebeacon-automation.toml status --json
```

Start from [the example](../automation/examples/cvebeacon-automation.example.toml).
Configuration version is 1. Unknown settings, invalid bounds, duplicate source
identifiers and colliding paths fail. Paths are relative to the configuration
file. Staging and state parents must be administrator controlled local storage.
Do not share writable directories with untrusted processes. Source IDs use
ASCII letters, numbers, dots, dashes and underscores, with a maximum of 96
characters and no Windows reserved filename stems.

`run` terminates after collection, source validation, deterministic Extensions
merge, Core inventory validation, Core CLI scan, optional notification dispatch
and health recording. An OS lock covers the whole operation and releases after
process death. External systemd timers, cron, Windows Task Scheduler and
Kubernetes CronJobs provide scheduling. No embedded scheduling daemon is used.

Every source has explicit `required`, `max_age_seconds` and `allow_partial`
policy. Automation rechecks each source’s age before merging and again before
publishing. A private copy that goes missing during the merge counts as a
failed source. A failed or expired required source stops the scan and
preserves the previous good inventory. If an optional source fails or expires,
Automation records the failure and merges the remaining valid inputs into a
partial inventory. With no valid inputs it stops before the scan. A prior remote source may be
used only while its original observations remain fresh; recollection failure
is still reported. Snapshot dates and identity semantics come from Extensions.

When the merged inventory declares omissions, Automation invokes Core with
`scan --partial-inventory`. Core records the observations it has and returns
a coverage warning. The previous successful scan remains the baseline for
Watch and client reports. A missing input cannot make an affected asset
look removed. Older Core versions that lack this option reject a partial run.
Upgrade Core alongside Automation before using partial inventories.

Keep the published JSON file and its `.manifest.json` together. A scan
started in the dashboard or directly in Core also checks the manifest,
including for JSON read through the YAML parser. If it lists omissions, the
scan keeps the previous baseline until a complete snapshot arrives. Core
stops if the files disagree or change during the read. Choose a separate
path for report and STIX exports. If you copy only the
JSON file, Core cannot infer that the inventory was partial. Use
`scan --partial-inventory` in that case.

Exit 0 means the configured pipeline completed. Core exits 2/3/4 are preserved;
4 means incomplete coverage. Automation failure returns 2, and a completed
scan with degraded optional operations returns 5. Operational health does not
assert vulnerability absence. `health.json` and the independent integration
ledgers reside under `state_dir`; Automation never stores operational state in
Core SQLite.

## Checking a scheduled run

Use `status --max-age-seconds 90000` or `doctor --max-age-seconds 90000`
for a daily job with one hour of grace. Choose a positive limit that fits
your schedule. Both commands return 4 if the last run was not operational
or the completion time is missing, invalid, in the future or too old.
Without the option, only run status controls the exit code.

The JSON keeps the saved `status` and `ended_at`. Check `age_seconds`
and `freshness` for timing. A valid past completion is `unchecked` until
you specify a limit. `partial_sources` lists inputs that reported omissions,
and `unavailable_sources` lists missing, stale or invalid inputs.
`needs_attention` includes those conditions even when a permitted partial
input produced an operational run. These checks only read the saved run.
They do not recheck individual sources or write to the health file.

Integration credentials use `{env = "VARIABLE_NAME"}` or
`{file = "/run/secrets/integration-token"}` references. POSIX secret files must
have no group/other permissions; Windows requires administrator-controlled
ACLs. No raw secret belongs in TOML. Core is invoked with a minimal environment;
its separately configured `core_env` allowlist is empty by default.

Uploaded and collected sources use immutable exact-byte generations, selected
by an atomic pointer. Keep staging, state, Core database and reports in your
backup plan. Do not edit generation files or reset pointers to bypass replay
protection. Retention requires an explicit administrator policy; the service
does not automatically delete historical evidence.

Automation replaces the v1 manifest first, so even the first partial inventory
carries its omissions as soon as it appears. Ordinary publication errors
restore the previous pair. An abrupt process or power failure between
the two replacements can leave a hash mismatch: the frozen reader refuses that
pair, and the next successful pipeline rebuilds it from accepted source
generations. This boundary does not provide crash-atomic two-file rollback.
Keep cooperating readers under the shared resource locks and retain backups.

The default CLI preserves Core exit 4. `run --accept-coverage-warning` is an
explicit deployment choice that maps that process exit to 0 so a completed scan
can continue an init-container sequence. Stored health still records Core 4,
`coverage_warning` and incomplete coverage; it never asserts a clean scan.

Guides: [uploads](INGESTION.md), [SSH and Windows](REMOTE_COLLECTION.md),
[notification setup](NOTIFICATION_EXTENSIONS.md), [registry SBOMs](REGISTRY_SBOM.md),
[authorized discovery](DISCOVERY.md), [central VM and schedulers](HOME_LAB_AUTOMATION.md),
[container isolation](AUTOMATION_CONTAINER.md), [Kubernetes stages](AUTOMATION_KUBERNETES.md),
[deterministic lifecycle](AUTOMATION_LIFECYCLE.md) and [security boundaries](AUTOMATION_SECURITY.md).
