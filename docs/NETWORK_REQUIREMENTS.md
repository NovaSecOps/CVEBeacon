# Network requirements

CVEBeacon uses DNS and outbound HTTPS over TCP 443. It does not require inbound access for its CLI workflows.

By default, the HTTP client sends `CVEBeacon/<installed version>` as its
User-Agent. An explicit `[http]` setting such as `user_agent = "CVEBeacon/0.1"`
keeps sending that value. Remove the setting to follow installed versions.
If you set `user_agent`, use printable ASCII characters.

Web detection sends `CVEBeacon-web-detect/<version>`. From 0.10.0,
Automation sends `CVEBeacon-Automation/<version>` by default. These clients
use their own package versions independently of Core's `[http]` setting.

## Anonymous core vulnerability sources

| Purpose | Destination |
| --- | --- |
| NVD CVE and CPE APIs | `services.nvd.nist.gov` |
| CVE List V5 targeted records | `raw.githubusercontent.com` |
| CVE List release metadata | `api.github.com` |
| CVE List delta/baseline asset URLs | `github.com` |
| GitHub release asset redirects | `release-assets.githubusercontent.com`, `objects.githubusercontent.com` |
| ENISA EUVD search and KEV dump | `euvdservices.enisa.europa.eu` |
| CISA KEV JSON | `www.cisa.gov` |
| FIRST EPSS API and dated score files | `api.first.org`, `epss.empiricalsecurity.com` |
| OSV package queries and advisory records | `api.osv.dev` |

These sources require no API key, token or account. Requests carry public vendor/product/version or CPE terms, a supported versionless PURL, ecosystem/package name, an exact supplied commit hash, or advisory/CVE identifiers. Package version comparisons happen locally. OSV repository URLs are compared locally, not fetched. Full CISA/EU KEV catalogs are downloaded without inventory metadata.

CVE List watch sync is archive-only: ordinary same-day updates download the
newest hourly cumulative delta; each past day adds its official end-of-day
archive. Full archives (about 635 MiB in metadata observed on 2026-11-19) are
limited to initial history, a missing archive or a gap longer than seven days,
not daily operation. See [source limits and costs](SOURCES.md#cve-list-watch-feed).
The anonymous GitHub API normally permits 60 requests/hour per originating IP;
conditional metadata avoids re-reading an unchanged release list, and catch-up
makes at most seven end-of-day tag lookups plus the current release list.
Shared egress can consume that quota. Rate-limit failures remain degraded source
coverage with retained progress. No GitHub token is required or sent.

Asset IDs, system IDs, categories, owners, comments, hostnames and local paths are never serialized into public vulnerability queries. Only provide public software names in identity fields. Component terms can reveal technologies being investigated. This is agentless monitoring, isolated from monitored assets; live public lookups are not air-gapped operation. Qualified PURLs and subpaths remain local and unsupported for exact lookup.

## Optional additional vulnerability sources

| Purpose | Destination | Sent data |
| --- | --- | --- |
| VulnCheck KEV cursor-paginated index | `api.vulncheck.com` | A bearer token in the request header and pagination parameters; the response is a public catalog. |
| Shodan CVEDB CVE lookup and CPE count/pages | `cvedb.shodan.io` | A CVE identifier or a CPE 2.3 name, with count and paging parameters. |

VulnCheck is enabled by default but stays off without a token; a missing token
sends nothing and is not a failure. Its catalog is read in up to 300 bounded
pages and 64 MiB per run, and the bearer value is never retained, logged or
copied from a response. Shodan CVEDB needs no key but is disabled by default
and contacts its endpoint only after an explicit
`shodan_cvedb_enabled = true`. Discovery asks for a count and then at most five
100-row pages per CPE, with an aggregate per-run request cap. Neither request
includes client names, hostnames, IP addresses, asset IDs, system IDs, categories
or local paths. Shodan describes keyless CVEDB access as free for
non-commercial use; check Shodan's and VulnCheck's terms of use for your use
case. See [source limits](SOURCES.md).

## Optional host exposure lookups

Both sources are off by default. Each client must approve the chosen source.
The local resolver sees the client's approved web hostnames. InternetDB gets
only public IP addresses at `internetdb.shodan.io`. Manual account lookups
send a public IP address and the configured key to `api.shodan.io` over HTTPS.
Neither source receives names or inventory.

Account requests need direct HTTPS access. A configured HTTPS proxy blocks
them unless the destination is exempt. The key is part of the encrypted
request URL. Protect logs on systems that inspect TLS traffic.
See [host exposure](USER_GUIDE.md#optional-shodan-host-exposure).

## Optional update checks

`cvebeacon update check` makes one anonymous HTTPS request to `api.github.com`;
applying an update downloads that release's assets from `github.com` and the
GitHub asset redirect hosts above. The request sends no token, inventory,
configuration, user, host or local path. See [upgrading](UPGRADING.md).

## Optional credentialed functionality

| Purpose | Destination |
| --- | --- |
| Microsoft Entra app-only token | `login.microsoftonline.com` |
| Microsoft Graph mail and optional Teams UPN lookup | `graph.microsoft.com` |
| Teams bot Connector | `smba.trafficmanager.net` |
| Teams Workflow webhook | the tenant-specific HTTPS hostname in the configured webhook URL |

Only enabled features contact their corresponding endpoints. The NVD API key and all Microsoft credentials are optional and are read from environment variables or protected files. Teams bot delivery also uses
`login.microsoftonline.com`, and UPN resolution uses `graph.microsoft.com`; its
client secret is file-only. See [Teams bot setup](TEAMS.md). The Teams webhook URL contains a secret and should be handled like a credential.

When explicitly enabled, notifications send finding summaries, asset IDs, category/system labels, client labels and advisory IDs to configured recipients and providers. They are disabled by default and are independent of public vulnerability lookups. Client labels remain internal and are never sent to public vulnerability sources.

Corporate proxies and TLS inspection can affect certificate validation or outbound access. Configure proxy behavior through the standard environment supported by the HTTP client (`HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY`) and install the organization’s trusted CA according to local policy. Do not disable TLS verification.

If CVEBeacon reports a proxy error, check the address, scheme and port in
`HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY`.

## Build traffic

Source installation and executable builds may require HTTPS access to the configured Python package index to download declared dependencies and build tools. Runtime source data is not downloaded during deterministic tests.

## Inbound traffic

CLI scans do not open an inbound service. The optional `cvebeacon serve` dashboard listens on `127.0.0.1:8787` without login by default. Built-in single-password authentication is optional, configured through an environment-supplied scrypt hash. Remote binding such as `--host 0.0.0.0` requires either that authentication or the explicit `--allow-unauthenticated-remote` acknowledgment. Configure firewall and access controls before using it.

The dashboard does not terminate TLS. Plain HTTP password authentication exposes credentials and session cookies to on-path interception. Protect remote browser traffic using HTTPS through a trusted reverse proxy or equivalent encrypted transport; enable `[dashboard] secure_cookie = true` for browser-facing HTTPS and restrict direct backend access. Forwarded headers are not trusted, and proxy clients share the proxy origin's login throttle. See the [dashboard guide](DASHBOARD.md) for password generation, expiry, logout and host configuration. Authentication introduces no external account or outbound endpoint.

Dashboard overview/history/findings/source views read local inventory and SQLite state. Manual queries and report generation contact the same enabled outbound sources as the CLI. Operations jobs run the same CLI commands as child processes, so they can contact those sources and the configured notification channels; a channel test sends one labelled message. No additional outbound service is required by the dashboard. See [dashboard deployment](DASHBOARD.md) for host-header handling and [operations](DASHBOARD.md#operations-and-background-jobs).
