from __future__ import annotations

import gzip
import os
from datetime import date, datetime, timezone
from functools import cache
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from cvebeacon.config import AppConfig, HttpConfig, load_config
from cvebeacon.http import HttpClient
from cvebeacon.watch.directories import ensure_private_directory
from cvebeacon.watch.users import UserStore

NOW = datetime(2026, 11, 3, 12, 0, tzinfo=timezone.utc)

DEFAULT_CHANNELS = """
[watch.channels.soc-email]
type = "webhook"
enabled = false
url = "https://example.invalid/cvebeacon"

[watch.channels.teams]
type = "teams"
enabled = false
webhook_url_env = "CVEBEACON_TEST_TEAMS_WEBHOOK"
"""


@cache
def _empty_user_schema() -> bytes:
    """Build the empty tables once, leaving each copy to generate its own store ID."""
    with TemporaryDirectory() as directory:
        store = UserStore(Path(directory) / "users.db")
        store.initialize()
        with store.transaction() as db:
            db.execute("DELETE FROM cb_user_meta WHERE key='store_id'")
        return store.path.read_bytes()


def dashboard_users(config: AppConfig) -> UserStore:
    path = config.watch.users_database
    ensure_private_directory(path.parent)
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(_empty_user_schema())
    return UserStore(path)


def write_config(
    tmp_path: Path,
    *,
    sources: tuple[str, ...] = ("nvd",),
    initial: str = "baseline",
    enabled: bool = True,
    backfill_days: int = 7,
    overlap_minutes: int = 15,
    extra: str = "",
    inventory: bool = True,
    channels: str = DEFAULT_CHANNELS,
) -> AppConfig:
    names = ", ".join(f'"{name}"' for name in sources)
    path = tmp_path / "config.toml"
    inventory_block = (
        '[inventory]\npath = "missing-inventory.csv"\n\n' if inventory else ""
    )
    path.write_text(
        f"""
{inventory_block}[state]
database = "state.db"

[output]
directory = "reports"

[http]
retries = 0

[watch]
enabled = {str(enabled).lower()}
database = "watch.db"
sources = [{names}]
initial = "{initial}"
backfill_days = {backfill_days}
overlap_minutes = {overlap_minutes}
{channels}
{extra}
""",
        encoding="utf-8",
    )
    return load_config(path)


def mock_client(handler) -> HttpClient:
    return HttpClient(
        HttpConfig(retries=0),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _: None,
    )


def nvd_cve(identifier: str = "CVE-2026-0001", **overrides) -> dict:
    value = {
        "id": identifier,
        "sourceIdentifier": "security@example.com",
        "published": "2026-11-01T00:00:00.000",
        "lastModified": "2026-11-02T00:00:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "Example vulnerability"}],
        "metrics": {
            "cvssMetricV31": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                    },
                }
            ]
        },
    }
    value.update(overrides)
    return value


def nvd_page(
    vulnerabilities: list[dict],
    *,
    start: int = 0,
    total: int | None = None,
    count: int | None = None,
) -> dict:
    size = len(vulnerabilities) if count is None else count
    return {
        "resultsPerPage": size,
        "startIndex": start,
        "totalResults": len(vulnerabilities) if total is None else total,
        "vulnerabilities": [{"cve": item} for item in vulnerabilities],
    }


def epss_gzip(
    rows: list[tuple[str, object, object]] | list[dict],
    *,
    score_date: date | str = "2026-11-03",
    model_version: str = "v2025.03.14",
) -> bytes:
    if isinstance(score_date, date):
        score_date = score_date.isoformat()
    lines = [
        f"#model_version:{model_version},score_date:{score_date}",
        "cve,epss,percentile",
    ]
    for row in rows:
        if isinstance(row, dict):
            lines.append(f"{row['cve']},{row['epss']},{row['percentile']}")
        else:
            lines.append(f"{row[0]},{row[1]},{row[2]}")
    return gzip.compress(("\n".join(lines) + "\n").encode("utf-8"))
