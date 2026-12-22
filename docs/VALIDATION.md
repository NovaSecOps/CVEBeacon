# Validation

The cross-platform workflow tests Windows Server 2025 and Ubuntu 24.04 on x86-64 with CPython 3.11, 3.12, 3.13, and 3.14. All eight native combinations and both native packaging jobs have passed. Consult the completed workflow results for the commit being deployed; this matrix does not claim support for untested architectures, operating systems, or future Python versions.

Each test job installs the declared dependencies into a clean runner environment, runs `pip check`, and executes:

```console
python tools/test_offline.py -q
python tools/smoke.py
```

The test runner blocks socket connections and DNS before test collection. The smoke checks disable every external source and both notification channels, copy the example inventories to a temporary working directory, and verify startup, configuration, inventory validation, SQLite state, reports, source status, and scheduler generation. An offline scan must report incomplete coverage, rather than success. Separate server smoke checks use only loopback HTTP to test dashboard pages, stylesheets, manual investigation, exports, and monitoring-state isolation, then stop the temporary server. Both unauthenticated localhost and password-authenticated login/logout flows run against source and packaged applications. Offline authentication regressions also cover expiry, cookie replay after logout, CSRF, throttling, host validation, secret non-disclosure, and remote binding controls.

Python 3.12 jobs also exercise a uniquely named native schedule on disposable hosted runners. They check installation, status, removal, and preservation of unrelated entries. These checks do not establish that a deployed machine will execute unattended jobs under its intended account; perform that acceptance check during deployment. The native mutation harness refuses to run outside GitHub-hosted runners.

The Ubuntu 24.04 Python 3.12 test lane also installs the Extensions distribution, verifies it imports before pytest so a broken installation cannot be hidden by import skips, requires the existing offline browser layout tests to run with `CVEBEACON_REQUIRE_BROWSER=1`, and runs the local dashboard configuration and web smoke checks:

```console
python tools/test_offline.py -q tests/test_web_assets_browser.py
python tools/dashboard_config_smoke.py
python tools/dashboard_config_ux_smoke.py
python tools/dashboard_web_smoke.py
```

Those browser layout tests use only local files and the runner's existing Chromium-family browser and system fonts. They fail clearly on that lane if no supported browser is installed; elsewhere they skip when browser discovery finds none. The three dashboard smoke tools use scratch files, loopback servers and local fixtures only, with external sources disabled and no schedules or notifications sent.

After all test jobs pass, native packaging jobs build both one-folder and one-file applications with Python 3.13. They run the same isolated smoke checks and inspect the archives for operational data and embedded local application paths. Successful jobs retain platform-specific ZIP or tar archives for 14 days as workflow artifacts. The tar archive preserves Linux executable permissions. These artifacts are validation builds, not published releases.

Dependency installation requires internet access. Normal tests do not require vulnerability-service availability, credentials, or live notification endpoints. Live source acceptance is a separate operation; use `cvebeacon doctor --live` to check enabled sources during deployment.

Generalized-identity tests cover four inventory formats, type-specific PURL case and encoding, ecosystem range boundaries, malformed/partial OSV responses, withdrawals, authoritative aliases, non-CVE findings, source-specific degradation, outbound metadata minimization, transactional schema migration and alert deduplication. CLI and dashboard package/PURL queries and report formula safety run offline; native application smoke includes these query modes with external sources disabled.

For the explicit anonymous live workflow and seven-ecosystem matrix, see [zero-credential acceptance](ZERO_CREDENTIAL_ACCEPTANCE.md). Run it separately from CI and retain failures alongside successful repetitions. Current public source disagreements may legitimately produce `needs_review` at a boundary that one source calls fixed.

## Optional extensions and deployments

Install the companion with `python -m pip install ./extensions`, then run
`python tools/test_offline.py -q tests extensions/tests`. The separate extension
workflow covers the same eight OS/Python combinations and repeats native local
host collection on disposable runners. Its synthetic three-host lifecycle uses
real normalization, merge, core state and report APIs with network and live host
collection blocked; see [the home-lab demonstration](HOME_LAB.md).

Linux container validation builds without publishing and exercises read-only,
non-root execution, two persisted offline scans, reports, dashboard authentication,
signal handling and image-layer hygiene. Kubernetes validation builds a separate
companion image and uses an isolated kind cluster to exercise real in-cluster TLS,
namespace Pod-list RBAC and denied requests, supplied digest-mapped SBOMs,
credential/state separation, serialized persistence and actual CronJob scheduling.
See the [container](CONTAINERS.md) and [Kubernetes](KUBERNETES.md) guides for the
tested guarantees and storage/coverage limitations. Check each workflow on the
exact commit being deployed; static manifest tests alone are not runtime proof.
