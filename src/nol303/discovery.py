from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote_plus, urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from nol303.normalizer import InvalidURLError, NormalizedURL, normalize_url
from nol303.storage import Database
from nol303.verifier import PUBLIC_SHORTENERS, is_non_page_asset_url

DEFAULT_CRTSH_KEYWORDS = [
    "slotgacor",
    "gacor",
    "maxwin",
    "togel",
    "toto",
    "zeus",
    "scatter",
    "slot88",
    "judol",
    "pinjol",
]

DEFAULT_URLSCAN_QUERIES = [
    "page.title:gacor",
    "page.title:maxwin",
    "page.title:togel",
    "page.title:slot",
    "page.title:pinjol",
    'page.title:"link alternatif"',
    'page.title:"slot gacor"',
    "page.country:ID AND page.title:slot",
    "page.domain:id AND page.title:gacor",
    "page.domain:pages.dev AND page.title:slot",
    'page.title:"pinjaman online"',
]

DEFAULT_SEARCH_QUERIES = [
    'site:.ac.id "slot gacor"',
    'site:.go.id "slot gacor"',
    'site:.sch.id "slot gacor"',
    'site:.or.id "togel"',
    '"pinjaman online" "tanpa jaminan"',
]

_IGNORED_EXTERNAL_HOSTS = PUBLIC_SHORTENERS | frozenset(
    {
        "facebook.com",
        "instagram.com",
        "youtube.com",
        "twitter.com",
        "x.com",
        "tiktok.com",
        "google.com",
        "cloudflare.com",
        "w3.org",
    }
)


@dataclass(frozen=True)
class DiscoveryItem:
    """Raw candidate URL discovered by an OSINT source."""

    raw_url: str
    source: str
    seed_ref: str | None = None


@dataclass(frozen=True)
class IngestSummary:
    """Summary of normalizing and storing discovered items."""

    total_seen: int
    invalid: int
    inserted: int
    duplicates: int


def _strip_www(host: str) -> str:
    clean = host.lower().strip()
    return clean[4:] if clean.startswith("www.") else clean


def _is_ignored_host(host: str) -> bool:
    clean = _strip_www(host)
    return any(clean == h or clean.endswith(f".{h}") for h in _IGNORED_EXTERNAL_HOSTS)


def parse_url_file(path: Path, source: str = "manual") -> list[DiscoveryItem]:
    """Read candidate URLs from a .txt (one per line) or .csv file."""
    target = Path(path)
    items: list[DiscoveryItem] = []

    if target.suffix.lower() == ".csv":
        with target.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.reader(fh)
            rows = list(reader)
        if not rows:
            return items
        header = [col.strip().lower() for col in rows[0]]
        if "url" in header:
            idx = header.index("url")
            data_rows = rows[1:]
        else:
            idx = 0
            data_rows = rows
        for row in data_rows:
            if idx < len(row) and row[idx].strip():
                items.append(DiscoveryItem(raw_url=row[idx].strip(), source=source, seed_ref=target.name))
        return items

    for line in target.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        items.append(DiscoveryItem(raw_url=stripped, source=source, seed_ref=target.name))
    return items


def discover_crtsh(
    keywords: list[str] | None = None,
    client: httpx.Client | None = None,
    limit_per_keyword: int = 100,
    timeout: float = 35.0,
) -> list[DiscoveryItem]:
    """Query Certificate Transparency logs via crt.sh for matching domain names."""
    kw_list = keywords or DEFAULT_CRTSH_KEYWORDS
    items: list[DiscoveryItem] = []
    seen_hosts: set[str] = set()

    owns_client = client is None
    http_client = client if client is not None else httpx.Client(timeout=timeout)
    try:
        for kw in kw_list:
            q = quote_plus(f"%{kw}%")
            resp = http_client.get(f"https://crt.sh/?q={q}&output=json", timeout=timeout)
            resp.raise_for_status()
            rows = resp.json()
            count = 0
            for row in rows:
                name_val = str(row.get("name_value", ""))
                for entry in name_val.splitlines():
                    host = entry.strip().lower()
                    if host.startswith("*."):
                        host = host[2:]
                    if not host or "*" in host or host in seen_hosts:
                        continue
                    seen_hosts.add(host)
                    items.append(DiscoveryItem(raw_url=f"https://{host}", source="crtsh", seed_ref=kw))
                    count += 1
                    if count >= limit_per_keyword:
                        break
                if count >= limit_per_keyword:
                    break
    finally:
        if owns_client:
            http_client.close()
    return items


def discover_urlscan(
    queries: list[str] | None = None,
    client: httpx.Client | None = None,
    size: int = 50,
    timeout: float = 15.0,
) -> list[DiscoveryItem]:
    """Query urlscan.io public search API for indexed illegal-web candidates."""
    q_list = queries or DEFAULT_URLSCAN_QUERIES
    items: list[DiscoveryItem] = []
    seen_urls: set[str] = set()

    owns_client = client is None
    http_client = client if client is not None else httpx.Client(timeout=timeout)
    try:
        for q in q_list:
            resp = http_client.get(
                "https://urlscan.io/api/v1/search/",
                params={"q": q, "size": size},
                timeout=timeout,
            )
            resp.raise_for_status()
            results = resp.json().get("results", [])
            for row in results:
                page_url = (row.get("page") or {}).get("url") or (row.get("task") or {}).get("url")
                if not page_url:
                    continue
                url_str = str(page_url).strip()
                if url_str and url_str not in seen_urls and not is_non_page_asset_url(url_str):
                    seen_urls.add(url_str)
                    items.append(DiscoveryItem(raw_url=url_str, source="urlscan", seed_ref=q))
    finally:
        if owns_client:
            http_client.close()
    return items


def expand_mirrors(
    seed_urls: list[str],
    client: httpx.Client | None = None,
    timeout: float = 10.0,
) -> list[DiscoveryItem]:
    """Read seed public pages passively and collect outbound non-social mirror links."""
    items: list[DiscoveryItem] = []
    seen_urls: set[str] = set()

    owns_client = client is None
    http_client = client if client is not None else httpx.Client(timeout=timeout, follow_redirects=True)
    try:
        for seed in seed_urls:
            try:
                resp = http_client.get(seed, timeout=timeout)
                resp.raise_for_status()
            except httpx.HTTPError:
                continue
            seed_host = _strip_www(urlsplit(str(resp.url)).hostname or urlsplit(seed).hostname or "")
            soup = BeautifulSoup(resp.text, "html.parser")
            for a in soup.find_all("a", href=True):
                href = str(a["href"]).strip()
                if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                    continue
                abs_url = urljoin(str(resp.url), href)
                parts = urlsplit(abs_url)
                if parts.scheme not in ("http", "https") or not parts.hostname:
                    continue
                target_host = _strip_www(parts.hostname)
                if (
                    not target_host
                    or target_host == seed_host
                    or _is_ignored_host(target_host)
                    or is_non_page_asset_url(abs_url)
                ):
                    continue
                if abs_url not in seen_urls:
                    seen_urls.add(abs_url)
                    items.append(DiscoveryItem(raw_url=abs_url, source="mirrors", seed_ref=seed))
    finally:
        if owns_client:
            http_client.close()
    return items


def discover_search_api(
    queries: list[str],
    provider: str,
    api_key: str,
    client: httpx.Client | None = None,
    timeout: float = 15.0,
) -> list[DiscoveryItem]:
    """Query an optional official search API (serper or brave) without scraping HTML."""
    prov = provider.strip().lower()
    if prov not in ("serper", "brave"):
        raise ValueError(f"Unsupported search provider: {provider}")
    if not api_key:
        raise ValueError("Search API key is required")

    items: list[DiscoveryItem] = []
    seen_urls: set[str] = set()
    owns_client = client is None
    http_client = client if client is not None else httpx.Client(timeout=timeout)
    try:
        for q in queries:
            if prov == "serper":
                resp = http_client.post(
                    "https://google.serper.dev/search",
                    headers={"X-API-KEY": api_key, "Content-Type": "application/json"},
                    json={"q": q, "gl": "id", "hl": "id"},
                    timeout=timeout,
                )
                resp.raise_for_status()
                raw_links = [r.get("link") for r in resp.json().get("organic", [])]
            else:
                resp = http_client.get(
                    "https://api.search.brave.com/res/v1/web/search",
                    headers={"X-Subscription-Token": api_key, "Accept": "application/json"},
                    params={"q": q, "country": "id"},
                    timeout=timeout,
                )
                resp.raise_for_status()
                raw_links = [r.get("url") for r in (resp.json().get("web") or {}).get("results", [])]

            for link in raw_links:
                if not link:
                    continue
                url_str = str(link).strip()
                if url_str and url_str not in seen_urls and not is_non_page_asset_url(url_str):
                    seen_urls.add(url_str)
                    items.append(DiscoveryItem(raw_url=url_str, source=f"search:{prov}", seed_ref=q))
    finally:
        if owns_client:
            http_client.close()
    return items


def ingest_items(
    db: Database, items: list[DiscoveryItem], source_label: str
) -> IngestSummary:
    """Normalize, deduplicate, store discovery items, and log the scan run."""
    normalized: list[tuple[NormalizedURL, str, str | None]] = []
    invalid = 0
    for item in items:
        try:
            norm = normalize_url(item.raw_url)
        except InvalidURLError:
            invalid += 1
            continue
        normalized.append((norm, item.source or source_label, item.seed_ref))

    inserted, duplicates = db.upsert_candidates(normalized)
    db.record_scan_run(
        source=source_label,
        discovered_count=len(items),
        new_count=inserted,
        notes=f"invalid={invalid}, duplicates={duplicates}",
    )
    return IngestSummary(
        total_seen=len(items),
        invalid=invalid,
        inserted=inserted,
        duplicates=duplicates,
    )
