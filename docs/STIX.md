# STIX 2.1 export

`cvebeacon export stix` writes the latest successful inventory scan as one
STIX 2.1 JSON bundle. It is an optional interoperability output: CVEBeacon has
no runtime dependency on STIX, OpenCTI, a SIEM, a data lake, or a TAXII server.

The export is a snapshot, not a threat-intelligence feed and not a claim that an
asset is safe. Review the access and handling rules before sharing a bundle.

## Command

```console
cvebeacon --config cvebeacon.toml export stix --output findings.json
cvebeacon --config cvebeacon.toml export stix --output acme.json --client Acme
cvebeacon --config cvebeacon.toml export stix --output clients.json --include-clients
cvebeacon --config cvebeacon.toml export stix --output recent.json --since 2026-11-01
```

`--output` is required. The export is read-only for findings: it does not create
the state database, change findings, deliver notifications, query public
sources, or read the watch database. It does create or update one additive
`stix_object_created` table in the state database to keep `created` timestamps
stable; that ledger is the only write. Only the configured state database is
needed; an inventory path is not read, so a state-only configuration is
sufficient for this command.

SQLite may create or refresh `-wal`, `-shm`, and `-journal` sidecar files
beside a state database while it is opened. Those files are a SQLite effect,
not a change to findings. If the database file is read-only but its directory
is writable, the export still runs; when a new ledger row needs writing it uses
computed `created` timestamps and prints a warning. If all exported IDs are
already in the ledger, no write or warning is needed. On read-only media, copy
the state database and any sidecar files to a writable location to keep the
ledger.

| Option | Meaning |
| --- | --- |
| `--output FILE` | Write the bundle to this file atomically. |
| `--client LABEL` | Export only findings on assets assigned to this client. Matching ignores case. The label is not emitted unless `--include-clients` is also set. |
| `--include-clients` | Emit one `identity` object per exported client, add client labels to relationship properties, and put a client label in the report name. Off by default. |
| `--since DATE` | Export only findings whose first-seen time is on or after this UTC date or ISO 8601 timestamp. |

Without `--client`, the export includes findings whether or not their assets
have a client label. `--client` selects findings for a named client only and
does not select assets with no client. If the saved client records disagree,
the export withholds the client label and excludes that finding from named
client exports. A warning appears when you use either client option. Older
scans with client labels but no lookup keys are checked against the saved
assets in memory. Exporting leaves the original membership table unchanged.

The export releases scan history as it builds the bundle. Large exports still
need enough memory for the complete bundle and space for a temporary file.

The source is the newest inventory run with `status='completed'` in the state
database. Asset coverage warnings can occur in a completed run. An unreadable
inventory or a failed required lookup leaves the last successful run in place.
Check Coverage before interpreting an empty export.

If the scan lists affected or review findings whose evidence cannot be
verified, the export stops before replacing the output file. This can
happen after upgrading a database where the clock moved back and an
older release discarded scan details. Check the system clock, run a
successful inventory scan and export again.

An empty state or a filter that matches nothing still produces a valid bundle:
the `objects` member is omitted, because STIX 2.1 `objects` is an optional set
of one or more objects rather than an empty list.

## What is exported

Only `affected` and `needs_review` findings are included. Relationships are
emitted once per state, so a software/vulnerability pair with both an affected
observation and a needs-review observation has two edges with their own sources
and confidence. A vulnerability object shows the highest state in
`x_cvebeacon_applicability` and lists every observed state in
`x_cvebeacon_states`; its sources and confidence describe that highest state.
The lower-state edge remains available for consumers that need it.

| Applicability | Exported | `x_cvebeacon_applicability` | Interpretation |
| --- | --- | --- | --- |
| `affected` | yes | `affected` | Affirmative primary-source evidence supports the match. |
| `needs_review` | yes | `needs_review` | Relevant evidence exists but the match is incomplete, unsupported, or conflicting. This is the "probable" state; it is not confirmation. |
| `not_affected` | no | not present | The exporter makes no statement about omitted assets. |
| `coverage_unknown` | no | not present | Unknown coverage is never presented as affected. |

The exporter does not add a clean result for an omitted finding. Consumers must
not infer that an absent object means an asset is unaffected.

## Mapping

| CVEBeacon value | STIX 2.1 representation |
| --- | --- |
| Finding identifier, preferring a CVE | `vulnerability.name` and the stable input to the vulnerability UUID |
| CVE ID | `external_references` with `source_name: cve` and the exact CVE, plus an NVD reference |
| Non-CVE advisory ID | The advisory ID becomes `vulnerability.name`; its external reference uses `source_name: advisory` |
| Vulnerability summary | `vulnerability.description` when present |
| Asset vendor, product, version, CPE | `software.name`, `software.vendor`, `software.version`, `software.cpe` |
| Asset PURL and ecosystem | `x_cvebeacon_purl` and `x_cvebeacon_ecosystem` on `software`; the PURL is reduced to type, namespace, name, and version |
| Finding applicability | `x_cvebeacon_applicability` on `vulnerability` and `relationship`; every state is in `x_cvebeacon_states` on `vulnerability` |
| Finding confidence | `x_cvebeacon_confidence` on `vulnerability` and `relationship` |
| Finding first-seen time | `created` on vulnerability and relationship; `x_cvebeacon_first_seen` |
| Finding last-seen time | `modified` on vulnerability and relationship |
| Evidence source names | `x_cvebeacon_sources` on vulnerability and relationship when at least one source exists |
| Client label (only with `--include-clients`) | An `identity` object, `x_cvebeacon_clients` and `x_cvebeacon_client_refs` on relationship, and the report name |
| Software-to-vulnerability match | `relationship` with `relationship_type: has` |
| The selected export | One `report` object containing every exported object reference |

The export deliberately omits asset IDs, system IDs, categories, repository
URLs, commits, evidence statements, and source details. Those values are local
operational data and are not needed for interoperability. PURL qualifiers and
subpaths are also dropped before the PURL is used in the output or in an object
key, so repository, download, VCS, and token-bearing qualifiers cannot leak.
PURL namespace and name components are treated as package identity and are
intentionally retained; they must not contain credentials, tokens, or other
secrets. Do not put a URL with user information or a token into a PURL
namespace or name. The software object uses the public component identity, so
two assets with the same vendor, product, version, and identity path produce one
software object. The software identity key uses the resolved version, including
a version taken from the PURL when the inventory row has no separate version.

### The `has` relationship

STIX 2.1 defines the name `has` only for Infrastructure -> Vulnerability and
Tool -> Vulnerability. It does not define a standard software-to-vulnerability
relationship type. The specification permits any relationship name for other
source and target pairs (section 5.1), so this exporter reuses `has` from
software to vulnerability to make the direction explicit.

A consumer that enforces the specification's source/target table for `has`
should treat this edge as an extension and may map it to `related-to`. This
exporter does not emit both because that would create two edges for one match.

## Deterministic identifiers

Every object ID is a UUIDv5 under the fixed project namespace
`1c0ca72c-9854-4be1-b48b-ef2e89900fdc`. The name is a stable key:

| Object | Stable key |
| --- | --- |
| `vulnerability` | `vulnerability\|<upper-cased identifier>` |
| `software` | `software\|purl\|<sanitised purl>\|<resolved version>`, `software\|cpe\|<cpe>\|<resolved version>`, or `software\|product\|<case-folded ecosystem>\|<case-folded vendor>\|<case-folded product>\|<resolved version>` |
| `relationship` | `relationship\|has\|<software id>\|<vulnerability id>\|<state>` |
| `identity` | `identity\|client\|<case-folded client label>` |
| `report` | `report\|<sorted object IDs>` |
| `bundle` | `bundle\|<sorted object IDs>`, or `bundle\|empty` when there are no objects |

Re-exporting the same state produces the same IDs, so a consumer that updates by
ID does not create duplicates. A new scan changes `modified` and can add or
remove objects. Removed findings are not emitted as revoked objects: the bundle
is a snapshot, not a tombstone feed.

Vulnerability and relationship `created` values come from the earliest
first-seen observation in the full stored `current_findings` history for that
object, including observations outside the selected run. `modified` is the
latest observation in the selected run, clamped to be no earlier than
`created`. Report `created` is the earliest such
value in the report, and identity `created` is the earliest first-seen
observation for that client in the full history. Report `modified`/`published`
and identity `modified` use the export time, clamped to be no earlier than
`created`. This keeps `created` stable when the same state is exported again
under the same fixed IDs, including after an earlier observation drops out of a
later scan. All timestamps are UTC with millisecond precision and a `Z` suffix.

### Created-timestamp ledger

The first export that writes objects creates an additive
`stix_object_created(object_id TEXT PRIMARY KEY, created TEXT)` table in the
state database. Each exported STIX object ID is recorded once with its first
computed `created` value. Later exports reuse the stored value for that ID,
even if the underlying observation or asset identity changes.

- Only object IDs that have a STIX `created` property are recorded:
  vulnerabilities, relationships, identities, and reports. Software SCOs are
  not versioned and are not recorded.
- The ledger is insert-only: an existing `object_id` row is never updated, so a
  stored first-created value cannot be replaced by a later computed value. It is
  created lazily on the first export; old state databases need no migration and
  keep working. The table is additive and the state schema version is unchanged.
- Findings, events, clients, and other monitoring state are not changed.
- If the database cannot accept the write, the export proceeds with computed
  values for the missing IDs and prints a warning. Existing ledger rows are
  still reused. Repeated exports against a read-only database can therefore
  produce different `created` values for objects that never got a ledger row.
- The ledger has one row per distinct exported object ID. It therefore grows
  with the number of distinct objects and report compositions, but each row is
  only an ID and a timestamp, so the table stays small in normal use. There is
  no automatic pruning; deleting the table starts a new first-created history.

## Privacy and client labels

Client labels are internal by default. Without `--include-clients`, the bundle
contains no client label, no client identity object, and no report name that
mentions a client. `--client` only selects which findings are exported; it does
not add the label to the output.

`--include-clients` is an explicit disclosure decision. It creates one
`identity` object per exported client, adds the labels to
`x_cvebeacon_clients` on relationships, adds the matching identity IDs to
`x_cvebeacon_client_refs`, and names the report after the client or after
"multiple clients". Review the result before sending it outside the team.

Identity IDs are derived only from the client label and the fixed project
namespace. Two independent deployments that both use a label such as `Acme`
therefore mint the same identity ID for unrelated organisations. That is useful
for stable re-exports but not a global identity guarantee; keep bundles from
different deployments in separate namespaces or review identity collisions
before merging them.

## Limits

- This is an inventory-derived applicability snapshot, not a threat-intelligence
  feed. It does not include actors, campaigns, malware, indicators, sightings, or
  analytic confidence in a threat.
- Watch-only alerts are not exported. A watch event has no inventory asset and no
  applicability state, so promoting it to a vulnerability finding would misstate
  what CVEBeacon knows. The watch database is not read.
- Applicability evidence, reasons, CVSS, EPSS, and KEV details are not copied into
  this version of the bundle. The state and source names are preserved; inspect
  the normal report or history for the full evidence.
- The export uses the last successful scan saved. If the clock moves back,
  CVEBeacon also keeps the successful scan with the latest timestamp so
  0.6.0 can still export it on return. At most two scans keep full details.
  Once the same successful scan is latest in both orders, only its details
  remain. Monitoring history and events are unaffected.
- A malformed row in the advisory `current_findings` history is skipped and
  counted rather than blocking the export. A malformed row in the selected
  successful run remains a hard error because it is part of the exported
  finding data.
- The created ledger's first values are computed from stored observations. If
  the state database file cannot accept the write, new values are not persisted
  and later writable exports start those rows from then-current computed values.
  Values already present in the ledger are reused even when the database is
  read-only.
- There are no STIX data markings. Handling rules are outside the bundle.
- The exporter does not deliver anything, run continuously, or act as a TAXII
  server. Re-run the command to refresh the snapshot.
- The target consumer may ignore custom properties or user-defined relationship
  types. Test ingestion and the queries you need before relying on it.
- The bundle is produced without the optional `stix2` package. The test suite
  checks required properties, ID formats, references, and timestamp forms with a
  small offline validator, not with a third-party schema implementation.
- Only databases without the scan details table use the current findings
  cache. The export checks advisory IDs without regard to case and requires
  `last_seen` to match the successful scan. It stops if a later scan shares
  that timestamp or the cache carries evidence from an earlier scan. A
  blank client never inherits an earlier label. Run a successful scan with the
  current version to store exact per-run details.
