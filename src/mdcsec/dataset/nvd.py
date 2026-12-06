"""NVD CVE API 2.0 crawler.

* ``fetch_since(datetime)`` walks ``lastModStartDate``/``lastModEndDate``
  windows (the API limits a window to 120 days) with ``startIndex``
  pagination, honouring the public rate limit (5 requests / 30 s without an
  API key, 50 / 30 s with one).
* ``fetch_ids([...])`` refreshes specific CVEs (e.g. the seed list).
* ``parse_cve_item`` converts one ``vulnerabilities[].cve`` object into a
  :class:`~mdcsec.scanner.vulndb.CveRecord`, including CPE-derived affected
  version ranges and container-attack tags.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from ..common.log import get_logger
from ..scanner.vulndb import AffectedRange, CveRecord
from .tagger import PACKAGE_ALIASES, Tagger

log = get_logger("dataset.nvd")

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_WINDOW = timedelta(days=120)
PAGE_SIZE = 2000

_tagger = Tagger()


def _fmt(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


def _english(descriptions: Iterable[dict[str, Any]]) -> str:
    for d in descriptions:
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def _cvss(metrics: dict[str, Any]) -> tuple[float | None, str]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        primary = [e for e in entries if e.get("type") == "Primary"] or entries
        if primary:
            data = primary[0].get("cvssData") or {}
            score = data.get("baseScore")
            sev = data.get("baseSeverity") or primary[0].get("baseSeverity") or "UNKNOWN"
            return (float(score) if score is not None else None), str(sev).upper()
    return None, "UNKNOWN"


def _cpe_ranges(configurations: Iterable[dict[str, Any]]) -> tuple[list[AffectedRange], list[str]]:
    ranges: list[AffectedRange] = []
    products: list[str] = []
    for conf in configurations or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable", False):
                    continue
                parts = (m.get("criteria") or "").split(":")
                if len(parts) < 6:
                    continue
                product, version = parts[4], parts[5]
                products.append(product)
                names = PACKAGE_ALIASES.get(product, (product,))
                for name in names:
                    exact = version if version not in ("*", "-", "") else None
                    rng = AffectedRange(
                        ecosystem="*",
                        package=name,
                        version_exact=exact,
                        start_incl=m.get("versionStartIncluding"),
                        start_excl=m.get("versionStartExcluding"),
                        end_incl=m.get("versionEndIncluding"),
                        end_excl=m.get("versionEndExcluding"),
                        fixed=m.get("versionEndExcluding"),
                    )
                    if exact or any((rng.start_incl, rng.start_excl, rng.end_incl, rng.end_excl)):
                        ranges.append(rng)
    return ranges, sorted(set(products))


def parse_cve_item(cve: dict[str, Any]) -> CveRecord:
    description = _english(cve.get("descriptions") or [])
    cvss, severity = _cvss(cve.get("metrics") or {})
    cwes = sorted({
        d.get("value") for w in cve.get("weaknesses") or [] for d in w.get("description") or []
        if str(d.get("value", "")).startswith("CWE-")
    })
    affected, products = _cpe_ranges(cve.get("configurations") or [])
    tags = _tagger.tag(description, cwes, products)
    return CveRecord(
        id=cve["id"],
        description=description,
        published=cve.get("published"),
        modified=cve.get("lastModified"),
        cvss=cvss,
        severity=severity,
        cwes=cwes,
        attack_type=tags.attack_type,
        impact=tags.impact,
        components=tags.components,
        container_escape=tags.container_escape,
        affected=affected,
    )


class NvdClient:
    def __init__(self, api_key: str | None = None, client: httpx.Client | None = None,
                 base_url: str = API_URL, sleep=time.sleep) -> None:
        self.api_key = api_key
        self.base_url = base_url
        self._client = client or httpx.Client(timeout=60.0, headers={"User-Agent": "mdcsec-dataset/0.2"})
        self._sleep = sleep
        self.interval = 0.7 if api_key else 6.5  # stay under 50/30s or 5/30s
        self._last = 0.0

    def _get(self, params: dict[str, Any]) -> dict[str, Any]:
        wait = self.interval - (time.monotonic() - self._last)
        if wait > 0:
            self._sleep(wait)
        headers = {"apiKey": self.api_key} if self.api_key else {}
        for attempt in range(5):
            self._last = time.monotonic()
            resp = self._client.get(self.base_url, params=params, headers=headers)
            if resp.status_code in (403, 429, 503):
                backoff = min(60.0, self.interval * (2 ** attempt))
                log.warning("NVD rate-limited (%s); sleeping %.1fs", resp.status_code, backoff)
                self._sleep(backoff)
                continue
            resp.raise_for_status()
            return resp.json()
        raise RuntimeError("NVD API kept refusing requests")

    def _pages(self, params: dict[str, Any]) -> Iterator[dict[str, Any]]:
        start = 0
        while True:
            data = self._get({**params, "startIndex": start, "resultsPerPage": PAGE_SIZE})
            for item in data.get("vulnerabilities") or []:
                yield item["cve"]
            total = int(data.get("totalResults", 0))
            start += int(data.get("resultsPerPage", PAGE_SIZE)) or PAGE_SIZE
            if start >= total:
                break

    def fetch_window(self, start: datetime, end: datetime, keyword: str | None = None) -> Iterator[CveRecord]:
        params: dict[str, Any] = {"lastModStartDate": _fmt(start), "lastModEndDate": _fmt(end)}
        if keyword:
            params["keywordSearch"] = keyword
        for cve in self._pages(params):
            yield parse_cve_item(cve)

    def fetch_since(self, since: datetime, until: datetime | None = None,
                    keyword: str | None = None) -> Iterator[CveRecord]:
        until = until or datetime.now(timezone.utc)
        cur = since
        while cur < until:
            nxt = min(cur + MAX_WINDOW, until)
            yield from self.fetch_window(cur, nxt, keyword)
            cur = nxt

    def fetch_keyword(self, keyword: str) -> Iterator[CveRecord]:
        for cve in self._pages({"keywordSearch": keyword}):
            yield parse_cve_item(cve)

    def fetch_ids(self, ids: Iterable[str]) -> Iterator[CveRecord]:
        for cve_id in ids:
            data = self._get({"cveId": cve_id})
            items = data.get("vulnerabilities") or []
            if not items:
                log.warning("%s not found in NVD", cve_id)
                continue
            yield parse_cve_item(items[0]["cve"])
