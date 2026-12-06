from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup
from PIL import Image, ImageDraw, ImageFont

from nol303.config import Settings
from nol303.investigation import (
    analyze_with_netra,
    deep_extra_checks,
    detect_network_owner,
    investigate_site,
    netra_attestation,
)
from nol303.normalizer import InvalidURLError, extract_root_domain, normalize_seed_domain, normalize_url
from nol303.storage import ClusterRecord, Database
from nol303.verifier import PUBLIC_SHORTENERS, ProbeTelemetry, _JUDOL_CORE, is_non_page_asset_url, run_probe_binary

_WIB = timezone(timedelta(hours=7))

_GA4_RE = re.compile(r"\b(G-[A-Z0-9]{6,14})\b")
_UA_RE = re.compile(r"\b(UA-\d{4,10}-\d{1,4})\b")
_GTM_RE = re.compile(r"\b(GTM-[A-Z0-9]{5,12})\b")
_ADSENSE_RE = re.compile(r"\b(ca-pub-\d{10,20})\b")
_FB_PIXEL_RE = re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]")

_BANK_RE = re.compile(
    r"\b(BCA|BRI|BNI|MANDIRI|CIMB|BSI|PERMATA|DANAMON|SEABANK|JAGO)\b"
    r"[\s:\-\|]{0,12}(\d[\d\s\-]{6,20}\d)"
    r"(?:[\s\S]{0,40}?\ba\s*/\s*n\s+([A-Za-z0-9\.\-\s]{3,45}))?",
    re.I,
)
_EWALLET_RE = re.compile(
    r"\b(DANA|OVO|GOPAY|LINKAJA|SHOPEEPAY)\b[\s:\-\|]{0,12}(08[\d\s\-]{7,13}\d)"
    r"(?:[\s\S]{0,40}?\ba\s*/\s*n\s+([A-Za-z0-9\.\-\s]{3,45}))?",
    re.I,
)
_QRIS_NMID_RE = re.compile(r"(?:NMID|QRIS)[^\n]{0,30}?\b(ID\d{11,18})\b", re.I)
_VA_RE = re.compile(r"(?:virtual\s+account|\bVA\b)[^\n]{0,20}?\b(\d{4,6})(?=(?:[\s\-]*\d){6,})", re.I)
_MIN_DEP_RE = re.compile(r"min(?:imal)?\s*deposit[^\n]{0,25}?(Rp\s?[\d\.,]+)", re.I)

_PROVIDERS = ("pragmatic", "pg soft", "pgsoft", "habanero", "joker", "spadegaming", "microgaming", "idn")
_PASARAN = ("singapore", "hongkong", "sydney", "macau", "sgp", "hk", "sdy")
_QUOTE_MARKERS = ("slot", "gacor", "maxwin", "togel", "toto", "rtp", "deposit", "withdraw", "wd", "qris", "bonus")
_STRONG_MIRROR_MARKERS = ("alternatif", "mirror", "slot", "togel", "gacor", "maxwin", "toto", "rtp", "judol")
_IGNORED_MIRROR_ROOTS = PUBLIC_SHORTENERS | frozenset(
    {
        "cloudfront.net",
        "telegram.me",
        "telegram.org",
        "whatsapp.com",
        "facebook.com",
        "fb.com",
        "instagram.com",
        "youtube.com",
        "twitter.com",
        "x.com",
        "tiktok.com",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googletagmanager.com",
        "cloudflare.com",
        "amazonaws.com",
        "b-cdn.net",
        "jsdelivr.net",
        "unpkg.com",
        "w3.org",
        "wikipedia.org",
    }
)


def _wib_now_iso() -> str:
    return datetime.now(_WIB).isoformat(timespec="seconds")


def mmh3_hash32(data: bytes, seed: int = 0) -> int:
    """Compute signed 32-bit MurmurHash3 (x86_32) compatible with Shodan favicon hashing."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    h1 = seed & 0xFFFFFFFF
    length = len(data)
    nblocks = length // 4

    for idx in range(nblocks):
        start = idx * 4
        k1 = int.from_bytes(data[start : start + 4], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = ((h1 * 5) + 0xE6546B64) & 0xFFFFFFFF

    tail_start = nblocks * 4
    if tail_start < length:
        k1 = int.from_bytes(data[tail_start:], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if (h1 & 0x80000000) else h1


def favicon_mmh3_hash(raw_bytes: bytes) -> int:
    """Return Shodan-style signed mmh3 hash of RFC-2045 base64-encoded favicon bytes."""
    encoded = base64.encodebytes(raw_bytes)
    return mmh3_hash32(encoded, 0)


def _find_quotes(text: str, limit: int = 5) -> list[str]:
    quotes: list[str] = []
    seen: set[str] = set()
    for raw_line in re.split(r"[\r\n]+|(?<=[\.\!\?\|])\s+", text):
        snippet = re.sub(r"\s+", " ", raw_line).strip()
        if len(snippet) < 8 or len(snippet) > 180:
            continue
        low = snippet.lower()
        if any(m in low for m in _QUOTE_MARKERS) and snippet not in seen:
            seen.add(snippet)
            quotes.append(snippet)
            if len(quotes) >= limit:
                break
    return quotes


def _extract_payments(text: str) -> dict[str, object]:
    banks: list[dict[str, str]] = []
    seen_banks: set[tuple[str, str]] = set()
    for match in _BANK_RE.finditer(text):
        bank_name = match.group(1).upper()
        acct = re.sub(r"\D", "", match.group(2))
        if not (8 <= len(acct) <= 18):
            continue
        owner = re.sub(r"\s+", " ", (match.group(3) or "")).strip(" ,.;|")
        key = (bank_name, acct)
        if key not in seen_banks:
            seen_banks.add(key)
            banks.append({"bank": bank_name, "account": acct, "owner": owner})

    ewallets: list[dict[str, str]] = []
    seen_ew: set[tuple[str, str]] = set()
    for match in _EWALLET_RE.finditer(text):
        prov = match.group(1).upper()
        num = re.sub(r"\D", "", match.group(2))
        if not (9 <= len(num) <= 15):
            continue
        owner = re.sub(r"\s+", " ", (match.group(3) or "")).strip(" ,.;|")
        key = (prov, num)
        if key not in seen_ew:
            seen_ew.add(key)
            ewallets.append({"provider": prov, "number": num, "owner": owner})

    qris_nmids = sorted({m.group(1).upper() for m in _QRIS_NMID_RE.finditer(text)})
    va_prefixes = sorted({m.group(1) for m in _VA_RE.finditer(text)})
    min_dep_match = _MIN_DEP_RE.search(text)
    return {
        "banks": banks,
        "ewallets": ewallets,
        "qris_nmids": qris_nmids,
        "va_prefixes": va_prefixes,
        "min_deposit": min_dep_match.group(1) if min_dep_match else "",
    }


def extract_html_intelligence(base_url: str, html: str) -> dict[str, object]:
    """Extract verifiable trackers, mirrors, gambling signals, payments, and legal claims from HTML."""
    empty_payments = {"banks": [], "ewallets": [], "qris_nmids": [], "va_prefixes": [], "min_deposit": ""}
    if not html:
        return {
            "title": "",
            "meta_desc": "",
            "favicon_url": urljoin(base_url, "/favicon.ico"),
            "tracker_ids": [],
            "adsense_ids": [],
            "affiliate_params": [],
            "sponsored_links": False,
            "keywords": [],
            "providers": [],
            "pasaran": [],
            "cms_hints": [],
            "mirror_domains": [],
            "mirror_urls": [],
            "alt_page_url": None,
            "deposit_page_url": None,
            "legal_claims": [],
            "payments": empty_payments,
            "quotes": [],
        }

    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    meta_desc_tag = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
    meta_desc = str(meta_desc_tag.get("content", "")).strip() if meta_desc_tag else ""

    cms_hints: list[str] = []
    gen_tag = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
    if gen_tag and gen_tag.get("content"):
        cms_hints.append(str(gen_tag["content"]).strip())
    if "_next/" in html:
        cms_hints.append("Next.js")
    if "/_nuxt/" in html:
        cms_hints.append("Nuxt")
    if "wp-content" in html and "WordPress" not in " ".join(cms_hints):
        cms_hints.append("WordPress")

    favicon_url = urljoin(base_url, "/favicon.ico")
    for link_tag in soup.find_all("link", href=True):
        rel = " ".join(link_tag.get("rel") or []).lower()
        if "icon" in rel:
            favicon_url = urljoin(base_url, str(link_tag["href"]).strip())
            break

    ga_ids = sorted(set(_GA4_RE.findall(html)) | set(_UA_RE.findall(html)))
    gtm_ids = sorted(set(_GTM_RE.findall(html)))
    adsense_ids = sorted(set(_ADSENSE_RE.findall(html)))
    fb_pixels = sorted(set(_FB_PIXEL_RE.findall(html)))
    tracker_ids = sorted(set(ga_ids) | set(gtm_ids) | set(adsense_ids) | set(fb_pixels))

    base_host = urlsplit(base_url).hostname or ""
    base_root = extract_root_domain(base_host.lower().lstrip("www.")) if base_host else ""
    mirror_domains: set[str] = set()
    mirror_urls: list[str] = []
    affiliate_params: set[str] = set()
    sponsored_links = False
    alt_page_url: str | None = None
    deposit_page_url: str | None = None

    for anchor in soup.find_all("a", href=True):
        href = str(anchor["href"]).strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        rel_val = " ".join(anchor.get("rel") or []).lower()
        if "sponsored" in rel_val:
            sponsored_links = True
        abs_url = urljoin(base_url, href)
        parts = urlsplit(abs_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        qs = parse_qs(parts.query)
        for pkey in ("ref", "clickid", "utm_source", "aff", "affiliate"):
            if pkey in qs:
                affiliate_params.add(pkey)
        target_host = parts.hostname.lower()
        if target_host.startswith("www."):
            target_host = target_host[4:]
        target_root = extract_root_domain(target_host)
        anchor_text = anchor.get_text(" ", strip=True).lower()
        path_l = parts.path.lower()
        if target_root == base_root:
            if any(k in path_l or k in anchor_text for k in ("link-alternatif", "alternatif", "mirror")) and not alt_page_url:
                alt_page_url = abs_url
            if any(k in path_l or k in anchor_text for k in ("/deposit", "/bank", "/kasir")) and not deposit_page_url:
                deposit_page_url = abs_url
            continue
        if is_non_page_asset_url(abs_url) or target_host in PUBLIC_SHORTENERS or target_root in _IGNORED_MIRROR_ROOTS:
            continue
        has_strong_mirror = any(k in anchor_text or k in path_l or k in target_host for k in _STRONG_MIRROR_MARKERS)
        has_auth_mirror = any(k in anchor_text or k in path_l for k in ("daftar", "login")) and (
            "sponsored" in rel_val or any(k in qs for k in ("ref", "clickid", "aff", "affiliate"))
        )
        if has_strong_mirror or has_auth_mirror:
            mirror_domains.add(target_root)
            if abs_url not in mirror_urls:
                mirror_urls.append(abs_url)

    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    body_text = soup.get_text("\n", strip=True)
    combined_l = f"{title}\n{meta_desc}\n{body_text}".lower()

    keywords = sorted({kw for kw in _JUDOL_CORE if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", combined_l)})
    providers = sorted({p for p in _PROVIDERS if p in combined_l})
    pasaran = sorted({p for p in _PASARAN if re.search(rf"(?<![a-z0-9]){re.escape(p)}(?![a-z0-9])", combined_l)})

    legal_claims: list[str] = []
    for marker, label in (
        ("pagcor", "Klaim lisensi PAGCOR"),
        ("bmm testlabs", "Klaim sertifikasi BMM"),
        ("18+", "Badge usia 18+"),
        ("syarat", "Halaman Syarat & Ketentuan"),
        ("terms", "Halaman Terms"),
    ):
        if marker in combined_l:
            legal_claims.append(label)

    return {
        "title": title,
        "meta_desc": meta_desc,
        "favicon_url": favicon_url,
        "tracker_ids": tracker_ids,
        "adsense_ids": adsense_ids,
        "affiliate_params": sorted(affiliate_params),
        "sponsored_links": sponsored_links,
        "keywords": keywords,
        "providers": providers,
        "pasaran": pasaran,
        "cms_hints": cms_hints,
        "mirror_domains": sorted(mirror_domains),
        "mirror_urls": mirror_urls[:20],
        "alt_page_url": alt_page_url,
        "deposit_page_url": deposit_page_url,
        "legal_claims": legal_claims,
        "payments": _extract_payments(body_text),
        "quotes": _find_quotes(f"{title}\n{body_text}", limit=5),
    }


def query_doh_records(
    domain: str,
    record_type: str = "A",
    client: httpx.Client | None = None,
    doh_url: str = "https://cloudflare-dns.com/dns-query",
    timeout: float = 6.0,
) -> list[str]:
    """Resolve public DNS records (A or NS) via DNS-over-HTTPS JSON API."""
    owns = client is None
    http_client = client if client is not None else httpx.Client(timeout=timeout)
    try:
        resp = http_client.get(
            doh_url,
            params={"name": domain, "type": record_type},
            headers={"Accept": "application/dns-json"},
            timeout=timeout,
        )
        resp.raise_for_status()
        answers = resp.json().get("Answer") or []
        vals = [str(a.get("data", "")).strip().rstrip(".").lower() for a in answers if a.get("data")]
        return sorted({v for v in vals if v})
    except (httpx.HTTPError, ValueError):
        return []
    finally:
        if owns:
            http_client.close()


def _extract_vcard_fn(entity: dict[str, object]) -> str:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
        for prop in vcard[1]:
            if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                return str(prop[3]).strip()
    return ""


def _extract_vcard_email(entity: dict[str, object]) -> str:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
        for prop in vcard[1]:
            if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "email":
                return str(prop[3]).strip()
    return ""


def query_rdap(domain: str, client: httpx.Client | None = None, timeout: float = 8.0) -> dict[str, object]:
    """Fetch public RDAP domain registration, registrar, and abuse email if available."""
    owns = client is None
    http_client = client if client is not None else httpx.Client(timeout=timeout, follow_redirects=True)
    out = {"registrar": "", "abuse_email": "", "created_at": "", "updated_at": ""}
    try:
        resp = http_client.get(f"https://rdap.org/domain/{domain}", timeout=timeout)
        if resp.status_code >= 400:
            return out
        data = resp.json()
        for ent in data.get("entities") or []:
            roles = [str(r).lower() for r in (ent.get("roles") or [])]
            if "registrar" in roles and not out["registrar"]:
                out["registrar"] = _extract_vcard_fn(ent)
            if "abuse" in roles and not out["abuse_email"]:
                out["abuse_email"] = _extract_vcard_email(ent)
            for sub in ent.get("entities") or []:
                sub_roles = [str(r).lower() for r in (sub.get("roles") or [])]
                if "abuse" in sub_roles and not out["abuse_email"]:
                    out["abuse_email"] = _extract_vcard_email(sub)
        for ev in data.get("events") or []:
            action = str(ev.get("eventAction", "")).lower()
            date_val = str(ev.get("eventDate", "")).strip()
            if action == "registration" and date_val:
                out["created_at"] = date_val
            elif action == "last changed" and date_val:
                out["updated_at"] = date_val
        return out
    except (httpx.HTTPError, ValueError):
        return out
    finally:
        if owns:
            http_client.close()


def query_crtsh_sans(domain: str, client: httpx.Client | None = None, timeout: float = 10.0) -> list[str]:
    """Fetch SAN root domains from crt.sh, skipping multi-tenant CDN certs (>25 roots)."""
    owns = client is None
    http_client = client if client is not None else httpx.Client(timeout=timeout)
    try:
        resp = http_client.get(f"https://crt.sh/?q={domain}&output=json", timeout=timeout)
        if resp.status_code >= 400:
            return []
        rows = resp.json()
        sans: set[str] = set()
        for row in rows[:25]:
            cert_roots: set[str] = set()
            for entry in str(row.get("name_value", "")).splitlines():
                host = entry.strip().lower().lstrip("*.")
                if not host or "." not in host or "*" in host:
                    continue
                cert_roots.add(extract_root_domain(host))
            if 1 <= len(cert_roots) <= 25:
                sans.update(cert_roots)
        return sorted(sans)
    except (httpx.HTTPError, ValueError):
        return []
    finally:
        if owns:
            http_client.close()


def query_urlscan_permalink(domain: str, client: httpx.Client | None = None, timeout: float = 8.0) -> str | None:
    """Return latest public urlscan.io archive permalink for domain if indexed."""
    owns = client is None
    http_client = client if client is not None else httpx.Client(timeout=timeout)
    try:
        resp = http_client.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": f"page.domain:{domain}", "size": 1},
            timeout=timeout,
        )
        if resp.status_code >= 400:
            return None
        results = resp.json().get("results") or []
        if not results:
            return None
        task = results[0].get("task") or {}
        uuid_val = str(task.get("uuid") or results[0].get("_id") or "").strip()
        return f"https://urlscan.io/result/{uuid_val}/" if uuid_val else None
    except (httpx.HTTPError, ValueError):
        return None
    finally:
        if owns:
            http_client.close()


def _probe_first_exposed(
    base_url: str,
    paths: tuple[str, ...],
    validator: Callable[[str], bool],
    http_client: httpx.Client,
    timeout: float,
    validators: Callable[[str, str], bool] | None = None,
) -> dict[str, object]:
    last_url = urljoin(base_url, paths[0]) if paths else base_url
    last_status = 0
    for path in paths:
        target = path if path.startswith(("http://", "https://")) else urljoin(base_url, path)
        last_url = target
        try:
            resp = http_client.get(target, timeout=timeout)
            last_status = resp.status_code
            body = resp.text[:4096]
            matched = validators is not None and validators(target, body)
            if resp.status_code == 200 and (matched or validator(body)):
                return {"url": target, "status": 200, "exposed": True, "excerpt": body[:400]}
        except httpx.HTTPError:
            continue
    return {"url": last_url, "status": last_status, "exposed": False, "excerpt": ""}


def _extract_sourcemap_candidates(base_url: str, html: str) -> tuple[str, ...]:
    if not html:
        return ()
    soup = BeautifulSoup(html, "html.parser")
    base_host = (urlsplit(base_url).hostname or "").lower()
    maps: list[str] = []
    for script in soup.find_all("script", src=True):
        src_url = urljoin(base_url, str(script["src"]).strip())
        parts = urlsplit(src_url)
        if parts.scheme not in ("http", "https") or (parts.hostname or "").lower() != base_host:
            continue
        if parts.path.endswith(".js") and not parts.path.endswith(".min.js"):
            cand = f"{parts.scheme}://{parts.netloc}{parts.path}.map"
            if cand not in maps:
                maps.append(cand)
        if len(maps) >= 3:
            break
    return tuple(maps)


def probe_public_deep_paths(
    base_url: str,
    html: str = "",
    client: httpx.Client | None = None,
    timeout: float = 6.0,
    extra_checks: dict[str, tuple[tuple[str, ...], Callable[[str], bool]]] | None = None,
    extra_validators: dict[str, Callable[[str, str], bool]] | None = None,
) -> dict[str, dict[str, object]]:
    """Perform read-only public HTTP GET checks for accidental config, log, dump, dirlist, or sourcemap leaks."""
    owns = client is None
    http_client = client if client is not None else httpx.Client(timeout=timeout, follow_redirects=False)
    checks: dict[str, tuple[tuple[str, ...], Callable[[str], bool]]] = {
        "git": (("/.git/config",), lambda b: "[core]" in b and "<html" not in b.lower()),
        "env": (
            ("/.env", "/.env.bak"),
            lambda b: any(k in b for k in ("APP_KEY=", "DB_HOST=", "DB_DATABASE=", "APP_SECRET="))
            and "<html" not in b.lower(),
        ),
        "log": (
            ("/storage/logs/laravel.log", "/debug.log", "/error.log", "/telescope"),
            lambda b: (
                any(k in b.lower() for k in ("production.error", "stack trace", "php fatal", "[20"))
                and "<html" not in b.lower()
            )
            or ("laravel telescope" in b.lower()),
        ),
        "dirlist": (
            ("/uploads/", "/images/", "/backup/", "/assets/"),
            lambda b: any(k in b.lower() for k in ("<title>index of /", "<h1>index of /", "parent directory")),
        ),
        "sql": (
            ("/backup.sql", "/dump.sql", "/db.sql"),
            lambda b: any(k in b.lower() for k in ("-- mysql dump", "create table", "insert into"))
            and "<html" not in b.lower(),
        ),
        "pma": (
            ("/phpmyadmin/", "/adminer.php", "/pma/"),
            lambda b: ("phpmyadmin" in b.lower() or "adminer" in b.lower()) and "<input" in b.lower(),
        ),
        "sitemap": (("/sitemap.xml",), lambda b: "<urlset" in b.lower() or "<sitemapindex" in b.lower()),
    }
    sourcemap_urls = _extract_sourcemap_candidates(base_url, html)
    if sourcemap_urls:
        checks["sourcemap"] = (
            sourcemap_urls,
            lambda b: '"version"' in b and '"mappings"' in b and "<html" not in b.lower(),
        )
    combined_keys = set(checks) | set(extra_checks or {})
    per_url_validators = {k: v for k, v in (extra_validators or {}).items() if k in combined_keys}
    if extra_checks:
        checks.update(extra_checks)

    out: dict[str, dict[str, object]] = {}
    try:
        for name, (paths, validator) in checks.items():
            out[name] = _probe_first_exposed(
                base_url,
                paths,
                validator,
                http_client,
                timeout,
                validators=per_url_validators.get(name),
            )
        return out
    finally:
        if owns:
            http_client.close()


def _fetch_favicon_mmh3(favicon_url: str, client: httpx.Client, timeout: float = 6.0) -> int | None:
    try:
        resp = client.get(favicon_url, timeout=timeout)
        if resp.status_code != 200 or not resp.content:
            return None
        ctype = resp.headers.get("content-type", "").lower()
        if "text/html" in ctype or resp.content.lstrip()[:15].lower().startswith(b"<!doctype"):
            return None
        return favicon_mmh3_hash(resp.content)
    except httpx.HTTPError:
        return None


def _fetch_headers_and_body(url: str, client: httpx.Client, timeout: float = 8.0) -> tuple[int, dict[str, str], str]:
    try:
        resp = client.get(url, timeout=timeout, follow_redirects=True)
        interesting = {
            k.lower(): v
            for k, v in resp.headers.items()
            if k.lower() in ("server", "content-type", "cf-ray", "x-powered-by", "cache-control")
        }
        return (resp.status_code, interesting, resp.text)
    except httpx.HTTPError:
        return (0, {}, "")


def capture_screenshot_with_banner(
    url: str,
    out_png: Path,
    *,
    chromium_bin: Path | None = None,
    timeout: float = 45.0,
) -> Path | None:
    """Capture headless Chromium 1440x900 PNG and add an external URL+timestamp banner outside DOM."""
    if chromium_bin is None or not Path(chromium_bin).is_file():
        return None
    out_png.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        raw_png = Path(tmpdir) / "raw.png"
        cmd = [
            str(chromium_bin),
            "--headless",
            "--disable-gpu",
            "--no-sandbox",
            "--hide-scrollbars",
            "--virtual-time-budget=10000",
            "--window-size=1440,900",
            f"--screenshot={raw_png}",
            url,
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0 or not raw_png.is_file():
            return None

        with Image.open(raw_png) as src:
            img = src.convert("RGB")
        banner_h = 46
        canvas = Image.new("RGB", (img.width, img.height + banner_h), color=(24, 24, 27))
        draw = ImageDraw.Draw(canvas)
        stamp = datetime.now(_WIB).strftime("%Y-%m-%d %H:%M:%S WIB")
        label = f"URL: {url[:95]}  |  Captured: {stamp}  |  {img.width}x{img.height}"
        try:
            font = ImageFont.load_default(size=20)
        except TypeError:
            font = ImageFont.load_default()
        draw.text((14, 12), label, fill=(244, 244, 245), font=font)
        canvas.paste(img, (0, banner_h))
        canvas.save(out_png, format="PNG", optimize=True)
    return out_png

_BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

_CHALLENGE_MARKERS = (
    "vercel security checkpoint",
    "just a moment...",
    "checking your browser",
    "attention required! | cloudflare",
    "enable javascript and cookies to continue",
    "pardon our interruption",
    "ddos-guard",
    "_incapsula_resource",
)

_DEAD_MARKERS = (
    "deployment_not_found",
    "the deployment could not be found",
    "404: not_found",
    "site not found",
    "this page could not be found",
    "domain is parked",
    "this domain is for sale",
    "this site can't be reached",
    "default web site page",
    "account suspended",
)


def is_bot_challenge(status: int, html: str) -> bool:
    """True when the response is a bot/JS challenge wall rather than usable site content."""
    if status in (403, 429, 503) and len(html or "") < 60000:
        return True
    lowered = (html or "")[:8000].lower()
    title = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", lowered, flags=re.S)
    if m:
        title = m.group(1)
    return any(marker in lowered or marker in title for marker in _CHALLENGE_MARKERS)


def is_dead_page(status: int, html: str) -> bool:
    """True when a live-DNS domain actually serves an empty/removed deployment or parked page."""
    lowered = (html or "").lower()
    if status in (404, 410) and len(lowered) < 20000:
        return True
    return any(marker in lowered for marker in _DEAD_MARKERS)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _ws_send(sock: socket.socket, text: str) -> None:
    data = text.encode("utf-8")
    header = bytearray([0x81])
    n = len(data)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header += struct.pack(">H", n)
    else:
        header.append(0x80 | 127)
        header += struct.pack(">Q", n)
    mask = os.urandom(4)
    header += mask
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    sock.sendall(bytes(header) + masked)


def _ws_recv(sock: socket.socket) -> dict:
    first = sock.recv(2)
    if len(first) < 2:
        return {}
    length = first[1] & 0x7F
    if length == 126:
        length = struct.unpack(">H", sock.recv(2))[0]
    elif length == 127:
        length = struct.unpack(">Q", sock.recv(8))[0]
    buf = b""
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            break
        buf += chunk
    try:
        return json.loads(buf.decode("utf-8", "replace"))
    except ValueError:
        return {}


def render_with_browser(
    url: str,
    *,
    chromium_bin: Path | None = None,
    timeout: float = 45.0,
    settle: float = 9.0,
) -> str:
    """Render a page via Chrome DevTools Protocol, waiting out JS/bot challenges (Vercel/Cloudflare)."""
    if chromium_bin is None or not Path(chromium_bin).is_file():
        return ""
    port = _free_port()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        proc = subprocess.Popen(
            [
                str(chromium_bin),
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--hide-scrollbars",
                "--disable-background-timer-throttling",
                "--user-data-dir=" + str(Path(tmpdir) / "profile"),
                f"--remote-debugging-port={port}",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            ws_url = ""
            for _ in range(120):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=1) as r:
                        tabs = json.loads(r.read())
                    for tab in tabs:
                        if tab.get("type") == "page" and tab.get("webSocketDebuggerUrl"):
                            ws_url = str(tab["webSocketDebuggerUrl"])
                            break
                except (OSError, ValueError):
                    pass
                if ws_url:
                    break
                time.sleep(0.1)
            if not ws_url:
                return ""

            parsed = urlsplit(ws_url)
            host = parsed.hostname or "127.0.0.1"
            with socket.create_connection((host, parsed.port or 80), timeout=timeout) as sock:
                key = base64.b64encode(os.urandom(16)).decode()
                handshake = (
                    f"GET {parsed.path or '/'} HTTP/1.1\r\nHost: {host}:{parsed.port}\r\n"
                    f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                )
                sock.sendall(handshake.encode())
                resp = b""
                while b"\r\n\r\n" not in resp:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
                _ws_send(sock, json.dumps({"id": 1, "method": "Page.enable"}))
                _ws_send(sock, json.dumps({"id": 2, "method": "Page.navigate", "params": {"url": url}}))
                time.sleep(settle)
                _ws_send(
                    sock,
                    json.dumps(
                        {
                            "id": 3,
                            "method": "Runtime.evaluate",
                            "params": {"expression": "document.documentElement.outerHTML", "returnByValue": True},
                        }
                    ),
                )
                deadline = time.time() + 15
                while time.time() < deadline:
                    msg = _ws_recv(sock)
                    if msg.get("id") == 3:
                        return str(msg.get("result", {}).get("result", {}).get("value") or "")
            return ""
        except (OSError, ValueError):
            return ""
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)


def harvest_domain_signals(
    db: Database,
    settings: Settings,
    *,
    limit: int = 25,
    client: httpx.Client | None = None,
    include_crtsh: bool = True,
) -> int:
    """Passively harvest cluster-building signals for verified_positive root domains."""
    roots = db.list_positive_roots_for_enrichment(limit=limit)
    if not roots:
        return 0

    owns = client is None
    http_client = client if client is not None else httpx.Client(
        timeout=settings.http_timeout,
        follow_redirects=True,
        headers={"User-Agent": _BROWSER_UA, "Accept-Language": "id-ID,id;q=0.9,en;q=0.8"},
    )
    saved = 0
    try:
        for item in roots:
            root = str(item["root_domain"])
            seed_url = str(item["submit_url"])
            category = str(item["category"])
            status_code, _, html = _fetch_headers_and_body(seed_url, http_client, timeout=settings.http_timeout)
            intel = extract_html_intelligence(seed_url, html)
            fav_hash = _fetch_favicon_mmh3(str(intel["favicon_url"]), http_client, timeout=6.0) if status_code == 200 else None
            ns_list = query_doh_records(root, "NS", client=http_client, doh_url=settings.doh_url)
            a_list = query_doh_records(root, "A", client=http_client, doh_url=settings.doh_url)
            sans = query_crtsh_sans(root, client=http_client) if include_crtsh else []

            db.upsert_domain_signal(
                root,
                seed_url=seed_url,
                category=category,
                favicon_mmh3=fav_hash,
                tracker_ids=list(intel["tracker_ids"]),
                san_domains=sans,
                ns_pair=",".join(ns_list) if ns_list else None,
                ips=a_list,
                mirror_domains=list(intel["mirror_domains"]),
                signals={
                    "title": intel["title"],
                    "keywords": intel["keywords"],
                    "providers": intel["providers"],
                    "pasaran": intel["pasaran"],
                    "payments": intel["payments"],
                    "legal_claims": intel["legal_claims"],
                    "adsense_ids": intel["adsense_ids"],
                },
            )
            saved += 1
    finally:
        if owns:
            http_client.close()
    return saved


def collect_seed_evidence(
    seed_domain_or_url: str,
    *,
    settings: Settings,
    db: Database | None = None,
    cluster: ClusterRecord | None = None,
    out_dir: Path | None = None,
    take_screenshots: bool = True,
    http_client: httpx.Client | None = None,
    probe_runner: Callable[[list[str], Settings], list[ProbeTelemetry]] | None = None,
    category_claim: str | None = None,
    abuse_tickets: list[dict[str, str]] | None = None,
    aduan_refs: list[dict[str, str]] | None = None,
    ai_used: list[str] | None = None,
) -> dict[str, object]:
    """Collect fresh (<24h), passive, reproducible OSINT evidence for a Hackathon 303 seed domain."""
    seed_host = normalize_seed_domain(seed_domain_or_url)
    root = extract_root_domain(seed_host)
    target_url = f"https://{seed_host}"
    found_at = _wib_now_iso()

    owns = http_client is None
    client = http_client if http_client is not None else httpx.Client(
        timeout=settings.http_timeout,
        follow_redirects=True,
        headers={"User-Agent": _BROWSER_UA, "Accept-Language": "id-ID,id;q=0.9,en;q=0.8"},
    )

    try:
        runner = probe_runner if probe_runner is not None else (run_probe_binary if settings.probe_bin else None)
        tel: ProbeTelemetry | None = None
        if runner is not None:
            tels = runner([target_url], settings)
            if tels:
                tel = tels[0]

        http_status, resp_headers, html = _fetch_headers_and_body(target_url, client, timeout=settings.http_timeout)
        if tel is not None and not html and tel.body:
            html = tel.body
        if tel is not None and http_status == 0 and tel.http_status:
            http_status = tel.http_status

        # Sites behind JS/bot challenges (Vercel/Cloudflare) serve a wall to plain HTTP. Render the real page.
        if (html and is_bot_challenge(http_status, html)) or not html:
            rendered = render_with_browser(target_url, chromium_bin=settings.chromium_bin)
            if rendered and not is_bot_challenge(200, rendered):
                html = rendered
                http_status = 404 if is_dead_page(404, rendered) else 200

        dead_page = is_dead_page(http_status, html)

        if db is not None and (http_status == 0 or http_status >= 400):
            known_sig = db.get_domain_signal(root)
            fallback_url = known_sig.seed_url if known_sig else None
            if not fallback_url:
                with db._connect() as conn:
                    row = conn.execute(
                        "SELECT submit_url FROM candidates WHERE root_domain = ? AND status = 'verified_positive' AND isp_blocked = 0 ORDER BY is_redirector ASC, confidence DESC LIMIT 1",
                        (root,),
                    ).fetchone()
                    fallback_url = str(row["submit_url"]) if row else None
            if fallback_url and fallback_url.rstrip("/") != target_url.rstrip("/"):
                fb_host = normalize_seed_domain(fallback_url)
                fb_target = f"https://{fb_host}"
                fb_status, fb_headers, fb_html = _fetch_headers_and_body(fb_target, client, timeout=settings.http_timeout)
                if fb_status == 200 and fb_html:
                    seed_host = fb_host
                    target_url = fb_target
                    http_status, resp_headers, html = fb_status, fb_headers, fb_html
                    if runner is not None:
                        tels2 = runner([target_url], settings)
                        if tels2:
                            tel = tels2[0]

        final_url = (tel.final_url if tel and tel.final_url else target_url)
        intel = extract_html_intelligence(final_url, html)

        # Follow public /link-alternatif or /deposit pages when linked cleanly without login.
        for extra_key in ("alt_page_url", "deposit_page_url"):
            extra_url = intel.get(extra_key)
            if isinstance(extra_url, str) and extra_url:
                st, _, extra_html = _fetch_headers_and_body(extra_url, client, timeout=settings.http_timeout)
                if st == 200 and extra_html:
                    extra_intel = extract_html_intelligence(extra_url, extra_html)
                    intel["mirror_domains"] = sorted(set(intel["mirror_domains"]) | set(extra_intel["mirror_domains"]))
                    intel["payments"] = _merge_payments(intel["payments"], extra_intel["payments"])

        fav_hash = _fetch_favicon_mmh3(str(intel["favicon_url"]), client, timeout=6.0)
        a_records = query_doh_records(seed_host, "A", client=client, doh_url=settings.doh_url)
        if tel and tel.system_ips:
            a_records = sorted(set(a_records) | set(tel.system_ips))
        ns_records = query_doh_records(root, "NS", client=client, doh_url=settings.doh_url)
        rdap = query_rdap(root, client=client)
        sans = query_crtsh_sans(seed_host, client=client)
        urlscan_link = query_urlscan_permalink(seed_host, client=client)
        deep_public = probe_public_deep_paths(
            target_url,
            html=html,
            client=client,
            extra_checks=deep_extra_checks(),
        )

        page_lang = _detect_page_lang(html)
        owner_label = _network_owner_label(resp_headers, a_records)
        investigation = investigate_site(
            target_url,
            html,
            response_headers=resp_headers,
            deep_public=deep_public,
            client=client,
            timeout=settings.http_timeout,
            page_lang=page_lang,
            legal_claims=list(intel["legal_claims"]),
            cms_hints=list(intel["cms_hints"]),
            network_owner=owner_label,
        )

        screenshots: dict[str, str] = {}
        if take_screenshots and out_dir is not None and settings.chromium_bin is not None:
            shot_dir = out_dir / "screenshots"
            home_shot = capture_screenshot_with_banner(target_url, shot_dir / "home.png", chromium_bin=settings.chromium_bin)
            if home_shot:
                screenshots["home"] = str(home_shot)
            for shot_key, url_key in (("alt", "alt_page_url"), ("deposit", "deposit_page_url")):
                sub_url = intel.get(url_key)
                if isinstance(sub_url, str) and sub_url:
                    sub_shot = capture_screenshot_with_banner(sub_url, shot_dir / f"{shot_key}.png", chromium_bin=settings.chromium_bin)
                    if sub_shot:
                        screenshots[shot_key] = str(sub_shot)

        if db is not None:
            cand = db.get_candidate(seed_host) or db.get_candidate(root)
            inferred_cat = category_claim or (cand.category if cand and cand.category in ("judol", "pinjol", "scam") else "judol")
            if cluster is None:
                cluster = db.get_cluster_for_domain(root) or db.get_cluster_for_domain(seed_host)
            db.upsert_domain_signal(
                root,
                seed_url=target_url,
                category=inferred_cat,
                favicon_mmh3=fav_hash,
                tracker_ids=list(intel["tracker_ids"]),
                san_domains=sans,
                ns_pair=",".join(ns_records) if ns_records else None,
                ips=a_records,
                mirror_domains=list(intel["mirror_domains"]),
                signals={
                    "title": intel["title"],
                    "keywords": intel["keywords"],
                    "providers": intel["providers"],
                    "pasaran": intel["pasaran"],
                    "payments": intel["payments"],
                    "legal_claims": intel["legal_claims"],
                    "adsense_ids": intel["adsense_ids"],
                    "registrar": rdap.get("registrar", ""),
                    "abuse_email": rdap.get("abuse_email", ""),
                    "urlscan_permalink": urlscan_link or "",
                    "quotes": intel["quotes"],
                    "deep_public": deep_public,
                    "investigation": _investigation_snapshot(investigation),
                },
            )
            merged_tickets = list(abuse_tickets or [])
            merged_aduans = list(aduan_refs or [])
            seen_refs = {t.get("ref_id") for t in merged_tickets + merged_aduans if t.get("ref_id")}
            effect_status = ""
            for log in db.list_takedown_logs(root) + (db.list_takedown_logs(seed_host) if seed_host != root else []):
                if log.status == "nxdomain":
                    effect_status = "nxdomain"
                elif log.status == "blocked" and effect_status != "nxdomain":
                    effect_status = "isp_blocked"
                if not log.ref_id or log.ref_id in seen_refs:
                    continue
                seen_refs.add(log.ref_id)
                if log.channel == "aduankonten":
                    merged_aduans.append({"target": log.target, "ref_id": log.ref_id, "status": log.status})
                elif log.channel != "cekrekening":
                    merged_tickets.append({"target": log.target, "ref_id": log.ref_id, "status": log.status})
        else:
            inferred_cat = category_claim or "judol"
            merged_tickets = list(abuse_tickets or [])
            merged_aduans = list(aduan_refs or [])
            effect_status = ""

        cat_map = {"judol": "judol", "pinjol": "ilegal_lain", "scam": "penipuan"}
        norm_cat = category_claim if category_claim in ("judol", "penipuan", "ilegal_lain", "tidak_yakin") else cat_map.get(inferred_cat, "judol")

        ai_summary = analyze_with_netra(
            seed_domain=seed_host,
            title=str(intel["title"] or ""),
            keywords=list(intel["keywords"]),
            quotes=list(intel["quotes"]),
            payments=dict(intel["payments"]),
            legal_inconsistency=dict(investigation.get("legal_inconsistency") or {}),
            cluster_size=cluster.member_count if isinstance(cluster, ClusterRecord) else 1,
            settings=settings,
            client=client,
        )
        recorded_ai = list(ai_used or [])
        attestation = netra_attestation(settings, ran=bool(ai_summary))
        if attestation and attestation not in recorded_ai:
            recorded_ai.append(attestation)

        return {
            "seed_domain": seed_host,
            "root_domain": root,
            "category_claim": norm_cat,
            "found_at": found_at,
            "http_status": http_status,
            "response_headers": resp_headers,
            "a_records": a_records,
            "ns_records": ns_records,
            "tls_issuer": tel.tls_issuer if tel else "",
            "registrar": rdap.get("registrar", ""),
            "abuse_email": rdap.get("abuse_email", ""),
            "created_at": rdap.get("created_at", ""),
            "urlscan_permalink": urlscan_link or "",
            "title": intel["title"],
            "meta_desc": intel["meta_desc"],
            "keywords": intel["keywords"],
            "providers": intel["providers"],
            "pasaran": intel["pasaran"],
            "quotes": intel["quotes"],
            "cms_hints": intel["cms_hints"],
            "mirror_domains": intel["mirror_domains"],
            "favicon_mmh3": fav_hash,
            "tracker_ids": intel["tracker_ids"],
            "adsense_ids": intel["adsense_ids"],
            "affiliate_params": intel["affiliate_params"],
            "sponsored_links": intel["sponsored_links"],
            "redirect_hops": tel.redirect_hops if tel else [],
            "san_domains": sans,
            "payments": intel["payments"],
            "legal_claims": intel["legal_claims"],
            "deep_public": deep_public,
            "investigation": investigation,
            "dead_page": dead_page,
            "isp_blocked": bool(tel.isp_dns_mismatch) if tel else False,
            "screenshots": screenshots,
            "cluster": cluster,
            "tools_used": _used_tools_list(tel is not None, urlscan_link, sans, screenshots),
            "ai_used": recorded_ai,
            "ai_analysis": ai_summary,
            "abuse_tickets": merged_tickets,
            "aduan_refs": merged_aduans,
            "effect_status": effect_status,
            "signal_hash": hashlib.sha256(f"{seed_host}|{found_at}".encode()).hexdigest()[:12],
        }
    finally:
        if owns:
            client.close()


def _investigation_snapshot(investigation: dict[str, object]) -> dict[str, object]:
    """Keep only the small, cached-friendly parts of an investigation result for offline kits."""
    identity = dict(investigation.get("identity") or {}) if isinstance(investigation.get("identity"), dict) else {}
    legal = dict(investigation.get("legal_inconsistency") or {}) if isinstance(investigation.get("legal_inconsistency"), dict) else {}
    readable = list(investigation.get("readable_records") or [])
    return {
        "identity": identity,
        "legal_inconsistency": legal,
        "readable_records": readable,
    }


def _detect_page_lang(html: str) -> str:
    if not html:
        return ""
    soup = BeautifulSoup(html, "html.parser")
    root = soup.find("html")
    if root is not None and root.get("lang"):
        return str(root["lang"]).strip().lower()
    meta = soup.find("meta", attrs={"http-equiv": re.compile(r"^content-language$", re.I)})
    if meta is not None and meta.get("content"):
        return str(meta["content"]).strip().lower()
    lowered = html.lower()
    if any(k in lowered for k in ("deposit", "situs", "pasaran", "daftar")):
        return "id"
    return ""


def _network_owner_label(response_headers: dict[str, str], a_records: list[str]) -> str:
    try:
        owner = detect_network_owner(response_headers, list(a_records))
    except Exception:
        return ""
    return owner.capitalize() if owner else ""


def _merge_payments(base: dict[str, object], extra: dict[str, object]) -> dict[str, object]:
    merged_banks = list(base.get("banks") or [])
    seen_b = {(b["bank"], b["account"]) for b in merged_banks}
    for b in extra.get("banks") or []:
        if (b["bank"], b["account"]) not in seen_b:
            merged_banks.append(b)

    merged_ew = list(base.get("ewallets") or [])
    seen_e = {(e["provider"], e["number"]) for e in merged_ew}
    for e in extra.get("ewallets") or []:
        if (e["provider"], e["number"]) not in seen_e:
            merged_ew.append(e)

    return {
        "banks": merged_banks,
        "ewallets": merged_ew,
        "qris_nmids": sorted(set(base.get("qris_nmids") or []) | set(extra.get("qris_nmids") or [])),
        "va_prefixes": sorted(set(base.get("va_prefixes") or []) | set(extra.get("va_prefixes") or [])),
        "min_deposit": base.get("min_deposit") or extra.get("min_deposit") or "",
    }


def _used_tools_list(
    used_probe: bool, urlscan_link: str | None, sans: list[str], screenshots: dict[str, str]
) -> list[str]:
    tools = ["httpx", "dns-over-https", "rdap.org"]
    if used_probe:
        tools.append("nol303-probe")
    if sans:
        tools.append("crt.sh")
    if urlscan_link:
        tools.append("urlscan.io")
    if screenshots:
        tools.append("chromium-headless")
    return tools
