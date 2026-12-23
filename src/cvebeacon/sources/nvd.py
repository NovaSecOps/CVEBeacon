"""NVD CVE and CPE 2.0 adapter with explicit pagination."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterator

from ..http import HttpClient
from ..errors import SourceError
from ..models import Asset, Evidence, Vulnerability
from .common import as_float, cve_id, source_payload

CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
# A product-wide (wildcard-version) lookup can match thousands of CVEs. Keep
# one bounded page so a version-less asset cannot drive an unbounded sync.
MAX_WILDCARD_RESULTS = 2000
EXACT_STATEMENT = "NVD returned this CVE for the exact CPE name"
PRODUCT_WIDE_STATEMENT = "NVD returned this CVE for the product CPE across all versions"


@dataclass(frozen=True, slots=True)
class CPECandidate:
    name: str
    title: str
    part: str
    vendor: str
    product: str


@dataclass(frozen=True, slots=True)
class NVDResult:
    """Records from one lookup and whether the caller's limit truncated them."""

    records: tuple[tuple[Vulnerability, Evidence], ...] = ()
    truncated: bool = False

    def __iter__(self):
        return iter(self.records)

    def __len__(self) -> int:
        return len(self.records)


def _unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def split_cpe23(value: str, *, keep_escapes: bool = False) -> tuple[str, ...]:
    if not value.startswith("cpe:2.3:"):
        return ()
    if "\\" not in value:
        return tuple(value[8:].split(":"))
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for char in value[8:]:
        if escaped:
            current.extend(("\\", char))
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            fields.append("".join(current) if keep_escapes else _unescape("".join(current)))
            current = []
        else:
            current.append(char)
    if escaped:
        return ()
    fields.append("".join(current) if keep_escapes else _unescape("".join(current)))
    return tuple(fields)


class NVDSource:
    def __init__(self, http: HttpClient, *, api_key: str | None = None, interval: float = 6) -> None:
        self.http = http
        self.headers = {"apiKey": api_key} if api_key else None
        self.interval = interval

    def _pages(self, url: str, params: dict[str, Any], page_size: int) -> Iterator[dict[str, Any]]:
        start = 0
        while True:
            payload = self.http.get_json(
                url,
                source="nvd",
                params={**params, "startIndex": start, "resultsPerPage": page_size},
                headers=self.headers,
                minimum_interval=self.interval,
            )
            if not isinstance(payload, dict):
                raise SourceError("nvd", "source returned an invalid response envelope")
            collection = "products" if url == CPE_URL else "vulnerabilities"
            if not isinstance(payload.get(collection), list) or "totalResults" not in payload or "resultsPerPage" not in payload:
                raise SourceError("nvd", f"source response omitted required {collection} pagination fields")
            count, total, offset = (payload.get(key) for key in ("resultsPerPage", "totalResults", "startIndex"))
            if any(type(value) is not int or value < 0 for value in (count, total, offset)) or offset != start:
                raise SourceError("nvd", "source returned invalid pagination metadata")
            if len(payload[collection]) != count or start + count > total or (count == 0 and start < total):
                raise SourceError("nvd", "source returned an incomplete page")
            yield payload
            if start + count >= total:
                return
            start += count

    @source_payload("nvd")
    def resolve_cpes(self, asset: Asset) -> list[CPECandidate]:
        result: list[CPECandidate] = []
        keyword = f"{asset.vendor} {asset.product}"
        for page in self._pages(CPE_URL, {"keywordSearch": keyword}, 10000):
            for wrapped in page.get("products", []):
                cpe = wrapped.get("cpe", {}) if isinstance(wrapped, dict) else {}
                name = str(cpe.get("cpeName") or "")
                parts = split_cpe23(name)
                if len(parts) != 11:
                    raise SourceError("nvd", "source returned an invalid CPE name")
                if cpe.get("deprecated"):
                    continue
                titles = cpe.get("titles") or []
                title = next(
                    (str(item.get("title")) for item in titles if item.get("lang") == "en"),
                    str(titles[0].get("title")) if titles else "",
                )
                result.append(CPECandidate(name, title, parts[0], parts[1], parts[2]))
        return result

    @source_payload("nvd")
    def vulnerabilities(self, *, cpe_name: str | None = None, virtual_match: str | None = None,
                        limit: int | None = None) -> NVDResult:
        if (cpe_name is None) == (virtual_match is None):
            raise SourceError("nvd", "one CVE lookup identity is required")
        if virtual_match is not None:
            # NVD accepts a wildcard version only through virtualMatchString, which
            # cannot be combined with isVulnerable.
            params = {"virtualMatchString": virtual_match}
            statement = PRODUCT_WIDE_STATEMENT
        else:
            params = {"cpeName": cpe_name, "isVulnerable": ""}
            statement = EXACT_STATEMENT
        found: list[tuple[Vulnerability, Evidence]] = []
        total = 0
        truncated = False
        for page in self._pages(CVE_URL, params, 2000):
            total = page["totalResults"]
            for wrapped in page.get("vulnerabilities", []):
                raw = wrapped.get("cve", {}) if isinstance(wrapped, dict) else {}
                parsed = self.parse_cve(raw, statement=statement)
                if parsed:
                    found.append(parsed)
                else:
                    raise SourceError("nvd", "source returned a vulnerability without a valid identifier")
            if limit is not None and len(found) >= limit:
                found = found[:limit]
                truncated = total > len(found)
                break
        return NVDResult(tuple(found), truncated)

    @staticmethod
    def parse_cve(raw: dict[str, Any], *, statement: str = EXACT_STATEMENT) -> tuple[Vulnerability, Evidence] | None:
        identifier = cve_id(raw.get("id"))
        if not identifier:
            return None
        descriptions = raw.get("descriptions") or []
        summary = next((x.get("value") for x in descriptions if x.get("lang") == "en"), None)
        score = vector = version = None
        metrics = raw.get("metrics") or {}
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if entries:
                data = entries[0].get("cvssData", {})
                score, vector, version = as_float(data.get("baseScore")), data.get("vectorString"), data.get("version")
                break
        statuses = {str(item.get("status", "")).lower() for item in raw.get("vulnStatus", [])} if isinstance(raw.get("vulnStatus"), list) else {str(raw.get("vulnStatus", "")).lower()}
        rejected = "rejected" in statuses
        references = raw.get("references")
        if not isinstance(references, list):
            references = []
        refs = tuple(x["url"] for x in references if isinstance(x, dict) and isinstance(x.get("url"), str) and x["url"])
        vuln = Vulnerability(
            identifier, summary, raw.get("published"), raw.get("lastModified"), rejected,
            score, vector, str(version) if version else None, references=refs,
        )
        evidence = Evidence(
            "nvd", "applicability_and_enrichment", statement,
            f"{CVE_URL}?cveId={identifier}", raw.get("lastModified"),
            details={"configurations": raw.get("configurations", []), "affected": raw.get("affected", []), "metrics": metrics},
        )
        return vuln, evidence

    @source_payload("nvd")
    def by_id(self, identifier: str) -> list[tuple[Vulnerability, Evidence]]:
        from dataclasses import replace
        found = []
        for page in self._pages(CVE_URL, {"cveId": identifier}, 2000):
            for wrapped in page["vulnerabilities"]:
                parsed = self.parse_cve(wrapped["cve"])
                if not parsed or parsed[0].cve_id != identifier:
                    raise SourceError("nvd", "CVE lookup identity mismatch")
                vuln, evidence = parsed
                found.append((vuln, replace(evidence, role="cve_enrichment",
                    statement="NVD metadata for an authoritative CVE alias; no CPE/package equivalence inferred")))
        return found
