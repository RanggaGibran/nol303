from __future__ import annotations

import json
import re
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from nol303.config import Settings
from nol303.normalizer import InvalidURLError, normalize_url
from nol303.storage import Database

PUBLIC_SHORTENERS = frozenset(
    {
        "bit.ly",
        "t.me",
        "wa.me",
        "linktr.ee",
        "tinyurl.com",
        "s.id",
        "rb.gy",
        "cutt.ly",
    }
)

_ISP_BLOCK_HOSTS = (
    "lamanlabuh.aduankonten.id",
    "internetpositif",
    "trustpositif",
    "nawala",
)

_ISP_BLOCK_TEXT = (
    "situs diblokir",
    "internet positif",
    "diblokir kominfo",
    "diblokir komdigi",
    "aduankonten.id",
    "trust+ positif",
)

_JUDOL_CORE = (
    "slot",
    "gacor",
    "maxwin",
    "togel",
    "toto",
    "rtp",
    "zeus",
    "pragmatic",
    "pgsoft",
    "scatter",
    "bandar",
    "judi",
    "casino",
    "sbobet",
    "baccarat",
    "parlay",
)

_JUDOL_CTA = (
    "link alternatif",
    "deposit",
    "withdraw",
    "qris",
    "rtp live",
    "bonus new member",
    "tanpa potongan",
    "daftar slot",
    "daftar togel",
    "login slot",
)

_PINJOL_TERMS = (
    "pinjol",
    "pinjaman online",
    "dana kilat",
    "cair cepat",
    "tanpa ktp",
    "tanpa agunan",
    "bunga harian",
    "limit pinjaman",
    "cair 5 menit",
    "ajukan pinjaman",
    "apk pinjam",
)

_SCAM_TERMS = (
    "klaim hadiah",
    "verifikasi akun bank",
    "dana kaget",
    "blokir rekening",
    "undian berhadiah",
    "update data rekening",
)

_EDITORIAL_NEGATIVES = (
    "siaran pers",
    "redaksi",
    "wartawan",
    "komdigi",
    "kominfo",
    "bareskrim",
    "polri",
    "kementerian",
    "pasal 303",
    "undang-undang",
    "bahaya judi",
    "edukasi",
    "wikipedia",
    "kompas",
    "detik",
    "tempo",
    "cnnindonesia",
    "antaranews",
    "republika",
    "melaporkan",
    "penindakan",
    "fakultas hukum",
    "judicial review",
    "dokumentasi jaringan",
    "voip",
)

_PARKED_NEGATIVES = (
    "domain for sale",
    "this domain is parked",
    "buy this domain",
    "sedoparking",
    "hugedomains",
    "404 not found",
    "page not found",
)

_BOT_CHALLENGE_MARKERS = (
    "just a moment",
    "cf-browser-verification",
    "enable javascript and cookies",
    "attention required! | cloudflare",
)

_NON_PAGE_EXTENSIONS = (
    ".webp",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".bmp",
    ".avif",
    ".css",
    ".js",
    ".mjs",
    ".map",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".mp3",
    ".webm",
    ".wav",
    ".avi",
    ".pdf",
    ".zip",
    ".rar",
    ".gz",
    ".xml",
    ".txt",
    ".json",
)

_NON_PAGE_PATHS = frozenset(
    {
        "/sitemap",
        "/sitemap_index",
        "/robots.txt",
        "/ads.txt",
        "/feed",
    }
)

_JUDOL_ID_MARKERS = (
    "gacor",
    "maxwin",
    "togel",
    "toto",
    "bandar",
    "judi",
    "judol",
    "qris",
    "pulsa",
    "idr",
    "rupiah",
    "daftar",
    "situs",
    "beranda",
    "resmi",
    "terpercaya",
    "link alternatif",
    "rtp live",
    "bonus new member",
    "tanpa potongan",
    "daftar slot",
    "daftar togel",
    "login slot",
    "minimal deposit",
    "deposit dana",
    "indonesia",
    "indo",
)

_STRONG_FOREIGN_GAMBLING_MARKERS = (
    "non-gamstop",
    "non gamstop",
    "gamstop",
    "casino en ligne",
    "casino sans kyc",
    "online casino malaysia",
    "casino malaysia",
    "gamcare",
    "begambleaware",
    "uk casinos",
    "gambling commission",
)

_FOREIGN_GAMBLING_NEGATIVES = _STRONG_FOREIGN_GAMBLING_MARKERS + (
    "casinos online",
    "best uk casinos",
    "betting sites",
    "sports betting",
    "malaysia",
    "log masuk",
    "myr",
)


@dataclass(frozen=True)
class ProbeTelemetry:
    """Structured network and HTTP probe output emitted by nol303-probe."""

    raw_url: str
    canonical_key: str
    submit_url: str
    valid: bool
    error: str
    network_stage: str
    curl_code: int
    http_status: int
    primary_ip: str
    system_ips: list[str]
    doh_ips: list[str]
    isp_dns_mismatch: bool
    redirect_hops: list[str]
    final_url: str
    tls_issuer: str
    tls_subject: str
    latency_ms: int
    body: str

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> ProbeTelemetry:
        return cls(
            raw_url=str(data.get("raw_url", "")),
            canonical_key=str(data.get("canonical_key", "")),
            submit_url=str(data.get("submit_url", "")),
            valid=bool(data.get("valid", False)),
            error=str(data.get("error", "")),
            network_stage=str(data.get("network_stage", "")),
            curl_code=int(data.get("curl_code", 0) or 0),
            http_status=int(data.get("http_status", 0) or 0),
            primary_ip=str(data.get("primary_ip", "")),
            system_ips=[str(x) for x in (data.get("system_ips") or [])],
            doh_ips=[str(x) for x in (data.get("doh_ips") or [])],
            isp_dns_mismatch=bool(data.get("isp_dns_mismatch", False)),
            redirect_hops=[str(x) for x in (data.get("redirect_hops") or [])],
            final_url=str(data.get("final_url", "")),
            tls_issuer=str(data.get("tls_issuer", "")),
            tls_subject=str(data.get("tls_subject", "")),
            latency_ms=int(data.get("latency_ms", 0) or 0),
            body=str(data.get("body", "")),
        )


@dataclass(frozen=True)
class VerificationOutcome:
    """Classification and network telemetry decision for one candidate URL."""

    status: str
    category: str
    confidence: float
    reason: str
    isp_blocked: bool
    is_redirector: bool
    network_stage: str
    http_status: int | None
    final_url: str | None
    tls_issuer: str | None = None
    system_ips: list[str] = field(default_factory=list)
    doh_ips: list[str] = field(default_factory=list)
    latency_ms: int | None = None
    discovered_links: list[str] = field(default_factory=list)


def _strip_www(host: str) -> str:
    clean = host.lower().strip()
    return clean[4:] if clean.startswith("www.") else clean


def _count_word_terms(text: str, terms: tuple[str, ...]) -> list[str]:
    found: list[str] = []
    for term in terms:
        if " " in term:
            if re.search(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", text):
                found.append(term)
        else:
            if re.search(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", text):
                found.append(term)
    return found


def _count_domain_terms(host: str, terms: tuple[str, ...]) -> list[str]:
    return [term for term in terms if " " not in term and term in host]


def is_non_page_asset_url(url: str) -> bool:
    """Return True if URL points to a static file asset or utility path instead of a web page."""
    path_l = urlsplit(url).path.lower().rstrip("/")
    if not path_l:
        return False
    if path_l in _NON_PAGE_PATHS:
        return True
    return any(path_l.endswith(ext) for ext in _NON_PAGE_EXTENSIONS)


def is_isp_block_page(final_url: str, title: str, text: str) -> bool:
    """Return True if destination URL or text matches Indonesian ISP/Komdigi block pages."""
    host = urlsplit(final_url).hostname or ""
    host_l = host.lower()
    if any(marker in host_l for marker in _ISP_BLOCK_HOSTS):
        return True
    combined = f"{title}\n{text}".lower()
    return any(marker in combined for marker in _ISP_BLOCK_TEXT)


def score_page(
    url: str, title: str, meta_desc: str, body_text: str
) -> tuple[str, str, float, str]:
    """Compute Stage 1 classification from real extracted URL and HTML text signals."""
    if is_non_page_asset_url(url):
        return ("false_positive", "benign", 0.1, "non-page asset or utility path")

    host_l = _strip_www(urlsplit(url).hostname or "")
    path_l = urlsplit(url).path.lower()
    head_l = f"{path_l} {title} {meta_desc}".lower()
    body_l = body_text.lower()
    combined_l = f"{head_l}\n{body_l}"

    parked_hits = _count_word_terms(combined_l, _PARKED_NEGATIVES)
    if parked_hits:
        return ("false_positive", "benign", 0.15, f"parked/error markers: {', '.join(parked_hits[:3])}")

    id_markers = _count_word_terms(combined_l, _JUDOL_ID_MARKERS) + _count_domain_terms(host_l, _JUDOL_ID_MARKERS)
    has_id_context = host_l.endswith(".id") or bool(id_markers)
    strong_foreign = _count_word_terms(combined_l, _STRONG_FOREIGN_GAMBLING_MARKERS)
    if strong_foreign and not host_l.endswith(".id"):
        return (
            "false_positive",
            "benign",
            0.15,
            f"foreign gambling content: {', '.join(strong_foreign[:3])}",
        )
    foreign_hits = _count_word_terms(combined_l, _FOREIGN_GAMBLING_NEGATIVES)
    if foreign_hits and not has_id_context:
        return (
            "false_positive",
            "benign",
            0.15,
            f"foreign gambling content: {', '.join(foreign_hits[:3])}",
        )

    judol_host = _count_domain_terms(host_l, _JUDOL_CORE)
    judol_head = _count_word_terms(head_l, _JUDOL_CORE)
    judol_body = _count_word_terms(body_l, _JUDOL_CORE)
    judol_cta = _count_word_terms(combined_l, _JUDOL_CTA)
    pinjol_hits = _count_word_terms(combined_l, _PINJOL_TERMS) + _count_domain_terms(host_l, _PINJOL_TERMS)
    scam_hits = _count_word_terms(combined_l, _SCAM_TERMS)
    editorial_hits = _count_word_terms(combined_l, _EDITORIAL_NEGATIVES)

    if len(editorial_hits) >= 2 and len(judol_cta) == 0:
        return (
            "false_positive",
            "benign",
            0.2,
            f"editorial/regulatory signals: {', '.join(editorial_hits[:3])}",
        )

    distinct_judol = set(judol_host) | set(judol_head) | set(judol_body)
    judol_score = (
        (len(set(judol_host)) * 2.0)
        + (len(set(judol_head)) * 2.0)
        + (len(set(judol_body)) * 1.0)
        + (len(set(judol_cta)) * 1.5)
    )
    pinjol_score = len(set(pinjol_hits)) * 1.5
    scam_score = len(set(scam_hits)) * 1.5

    scores = {
        "judol": (judol_score, sorted(distinct_judol | set(judol_cta))),
        "pinjol": (pinjol_score, sorted(set(pinjol_hits))),
        "scam": (scam_score, sorted(set(scam_hits))),
    }
    best_cat, (best_score, matched_terms) = max(scores.items(), key=lambda kv: kv[1][0])

    if best_score <= 0.0:
        return ("false_positive", "benign", 0.1, "no illegal web signals detected")

    if editorial_hits:
        best_score -= len(editorial_hits) * 1.5

    if best_cat == "judol":
        if len(distinct_judol) == 1 and not judol_cta and not judol_host:
            # Single isolated term (e.g. VoIP "RTP") without gambling context is insufficient.
            return ("false_positive", "benign", 0.2, f"single isolated term: {', '.join(matched_terms)}")
        if best_score >= 6.0 and (len(judol_cta) >= 1 or len(distinct_judol) >= 2):
            if not has_id_context:
                return ("false_positive", "benign", 0.2, f"non-Indonesian gambling signals: {', '.join(matched_terms[:4])}")
            conf = min(0.98, 0.72 + (best_score - 6.0) * 0.03)
            return ("verified_positive", "judol", round(conf, 3), f"judol signals: {', '.join(matched_terms[:5])}")

    if best_cat in ("pinjol", "scam") and best_score >= 6.0:
        conf = min(0.95, 0.72 + (best_score - 6.0) * 0.03)
        return ("verified_positive", best_cat, round(conf, 3), f"{best_cat} signals: {', '.join(matched_terms[:5])}")

    if best_score >= 2.5:
        conf = min(0.68, 0.40 + best_score * 0.05)
        return ("needs_review", best_cat, round(conf, 3), f"ambiguous {best_cat} signals: {', '.join(matched_terms[:4])}")

    return ("false_positive", "benign", 0.25, f"weak signals: {', '.join(matched_terms[:3])}")


def _extract_html_parts(base_url: str, html: str) -> tuple[str, str, str, list[str]]:
    if not html:
        return ("", "", "", [])
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    meta_tag = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
    meta_desc = str(meta_tag.get("content", "")).strip() if meta_tag else ""

    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    body_text = soup.get_text(" ", strip=True)

    discovered: list[str] = []
    base_host = _strip_www(urlsplit(base_url).hostname or "")
    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        abs_url = urljoin(base_url, href)
        parts = urlsplit(abs_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        target_host = _strip_www(parts.hostname)
        if target_host == base_host or target_host in PUBLIC_SHORTENERS or is_non_page_asset_url(abs_url):
            continue
        anchor_l = a.get_text(" ", strip=True).lower()
        if any(k in anchor_l for k in ("alternatif", "daftar", "login", "mirror", "slot", "togel")):
            if abs_url not in discovered:
                discovered.append(abs_url)
    return (title, meta_desc, body_text, discovered[:20])


def _call_ai_classifier(
    url: str,
    title: str,
    meta_desc: str,
    body_text: str,
    settings: Settings,
    ai_client: httpx.Client | None,
) -> tuple[str, str, float, str] | None:
    if not settings.ai_base_url or not settings.ai_api_key:
        return None

    excerpt = f"URL: {url}\nTitle: {title}\nMeta: {meta_desc}\nText: {body_text[:1800]}"
    payload = {
        "model": settings.ai_model,
        "temperature": 0.0,
        "messages": [
            {
                "role": "system",
                "content": (
                    "Classify Indonesian web pages strictly as JSON with keys "
                    "status (verified_positive|needs_review|false_positive), "
                    "category (judol|pinjol|scam|benign), confidence (0..1), reason."
                ),
            },
            {"role": "user", "content": excerpt},
        ],
    }
    endpoint = settings.ai_base_url.rstrip("/") + "/chat/completions"
    headers = {"Authorization": f"Bearer {settings.ai_api_key}"}

    try:
        if ai_client is not None:
            resp = ai_client.post(endpoint, json=payload, headers=headers, timeout=settings.http_timeout)
        else:
            with httpx.Client(timeout=settings.http_timeout) as client:
                resp = client.post(endpoint, json=payload, headers=headers)
        resp.raise_for_status()
        content = resp.json()["choices"][0]["message"]["content"].strip()
        if content.startswith("```"):
            content = re.sub(r"^```[a-zA-Z]*\s*|\s*```$", "", content, flags=re.S).strip()
        parsed = json.loads(content)
        status = str(parsed.get("status", "needs_review"))
        category = str(parsed.get("category", "unknown"))
        confidence = float(parsed.get("confidence", 0.5))
        reason = str(parsed.get("reason", "ai classification"))
        if status not in ("verified_positive", "needs_review", "false_positive"):
            return None
        return (status, category, max(0.0, min(1.0, confidence)), reason)
    except (httpx.HTTPError, KeyError, IndexError, ValueError, TypeError):
        return None


def run_probe_binary(
    urls: list[str], settings: Settings, allow_local: bool = False
) -> list[ProbeTelemetry]:
    """Execute the C++20 nol303-probe binary on a list of URLs and parse JSONL telemetry."""
    if not urls:
        return []
    if settings.probe_bin is None or not Path(settings.probe_bin).is_file():
        raise RuntimeError(f"C++ probe binary not found: {settings.probe_bin}")

    cmd = [
        str(settings.probe_bin),
        "probe",
        "--concurrency",
        str(settings.probe_concurrency),
        "--timeout",
        str(int(settings.http_timeout)),
        "--max-bytes",
        str(settings.max_body_bytes),
    ]
    if settings.doh_url and not allow_local:
        cmd.extend(["--doh-url", settings.doh_url])
    if allow_local:
        cmd.append("--allow-local")

    proc = subprocess.run(
        cmd,
        input="\n".join(urls) + "\n",
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"nol303-probe failed ({proc.returncode}): {proc.stderr.strip()}")

    results: list[ProbeTelemetry] = []
    for line in proc.stdout.split("\n"):
        stripped = line.rstrip("\r")
        if not stripped.strip():
            continue
        try:
            results.append(ProbeTelemetry.from_dict(json.loads(stripped)))
        except json.JSONDecodeError:
            continue
    return results


def classify_telemetry(
    telemetry: ProbeTelemetry,
    settings: Settings,
    use_ai: bool = True,
    ai_client: httpx.Client | None = None,
) -> VerificationOutcome:
    """Classify one C++ ProbeTelemetry record into a concrete verification decision."""
    if not telemetry.valid:
        return VerificationOutcome(
            status="unreachable",
            category="unknown",
            confidence=0.0,
            reason=telemetry.error or "invalid url",
            isp_blocked=False,
            is_redirector=False,
            network_stage=telemetry.network_stage or "invalid_url",
            http_status=None,
            final_url=None,
            tls_issuer=telemetry.tls_issuer or None,
            system_ips=telemetry.system_ips,
            doh_ips=telemetry.doh_ips,
            latency_ms=telemetry.latency_ms,
        )

    final_url = telemetry.final_url or telemetry.submit_url
    title, meta_desc, body_text, anchor_links = _extract_html_parts(final_url, telemetry.body)
    block_page = is_isp_block_page(final_url, title, body_text)
    isp_blocked = telemetry.isp_dns_mismatch or block_page

    initial_host = _strip_www(urlsplit(telemetry.submit_url).hostname or "")
    final_host = _strip_www(urlsplit(final_url).hostname or "")
    host_changed = bool(telemetry.redirect_hops) and bool(final_host) and (initial_host != final_host)

    discovered_links: list[str] = []
    if not block_page and host_changed and final_url:
        discovered_links.append(final_url)

    if telemetry.network_stage != "ok" or telemetry.http_status == 0:
        strong_domain = bool(
            _count_domain_terms(initial_host, _JUDOL_CORE)
            or _count_domain_terms(initial_host, _PINJOL_TERMS)
        )
        if isp_blocked and strong_domain:
            return VerificationOutcome(
                status="needs_review",
                category="judol",
                confidence=0.45,
                reason=f"network blocked ({telemetry.network_stage}) on suggestive domain",
                isp_blocked=True,
                is_redirector=False,
                network_stage=telemetry.network_stage,
                http_status=telemetry.http_status or None,
                final_url=final_url,
                tls_issuer=telemetry.tls_issuer or None,
                system_ips=telemetry.system_ips,
                doh_ips=telemetry.doh_ips,
                latency_ms=telemetry.latency_ms,
                discovered_links=discovered_links,
            )
        return VerificationOutcome(
            status="unreachable",
            category="unknown",
            confidence=0.0,
            reason=telemetry.error or telemetry.network_stage,
            isp_blocked=isp_blocked,
            is_redirector=False,
            network_stage=telemetry.network_stage,
            http_status=telemetry.http_status or None,
            final_url=final_url,
            tls_issuer=telemetry.tls_issuer or None,
            system_ips=telemetry.system_ips,
            doh_ips=telemetry.doh_ips,
            latency_ms=telemetry.latency_ms,
        )

    if initial_host in PUBLIC_SHORTENERS:
        return VerificationOutcome(
            status="false_positive",
            category="benign",
            confidence=0.1,
            reason="public shortener skipped; target queued",
            isp_blocked=isp_blocked,
            is_redirector=False,
            network_stage=telemetry.network_stage,
            http_status=telemetry.http_status,
            final_url=final_url,
            tls_issuer=telemetry.tls_issuer or None,
            system_ips=telemetry.system_ips,
            doh_ips=telemetry.doh_ips,
            latency_ms=telemetry.latency_ms,
            discovered_links=discovered_links,
        )

    if block_page:
        domain_hits = _count_domain_terms(initial_host, _JUDOL_CORE)
        return VerificationOutcome(
            status="verified_positive" if domain_hits else "needs_review",
            category="judol" if domain_hits else "unknown",
            confidence=0.75 if domain_hits else 0.4,
            reason="redirected to Komdigi/ISP block page",
            isp_blocked=True,
            is_redirector=False,
            network_stage=telemetry.network_stage,
            http_status=telemetry.http_status,
            final_url=final_url,
            tls_issuer=telemetry.tls_issuer or None,
            system_ips=telemetry.system_ips,
            doh_ips=telemetry.doh_ips,
            latency_ms=telemetry.latency_ms,
        )

    is_redirector = host_changed and not block_page

    combined_l = f"{title}\n{body_text}".lower()
    is_bot_challenge = telemetry.http_status in (403, 503) or any(
        m in combined_l for m in _BOT_CHALLENGE_MARKERS
    )
    if is_bot_challenge:
        judol_domain = _count_domain_terms(initial_host, _JUDOL_CORE)
        pinjol_domain = _count_domain_terms(initial_host, _PINJOL_TERMS)
        domain_hits = judol_domain + pinjol_domain
        if domain_hits:
            return VerificationOutcome(
                status="needs_review",
                category="judol" if judol_domain else "pinjol",
                confidence=0.5,
                reason=f"bot protection HTTP {telemetry.http_status} with domain signals: {', '.join(domain_hits[:3])}",
                isp_blocked=isp_blocked,
                is_redirector=is_redirector,
                network_stage=telemetry.network_stage,
                http_status=telemetry.http_status,
                final_url=final_url,
                tls_issuer=telemetry.tls_issuer or None,
                system_ips=telemetry.system_ips,
                doh_ips=telemetry.doh_ips,
                latency_ms=telemetry.latency_ms,
                discovered_links=discovered_links,
            )
        return VerificationOutcome(
            status="unreachable",
            category="unknown",
            confidence=0.0,
            reason=f"http {telemetry.http_status}",
            isp_blocked=isp_blocked,
            is_redirector=is_redirector,
            network_stage=telemetry.network_stage,
            http_status=telemetry.http_status,
            final_url=final_url,
            tls_issuer=telemetry.tls_issuer or None,
            system_ips=telemetry.system_ips,
            doh_ips=telemetry.doh_ips,
            latency_ms=telemetry.latency_ms,
        )

    if telemetry.http_status >= 400:
        return VerificationOutcome(
            status="unreachable",
            category="unknown",
            confidence=0.0,
            reason=f"http {telemetry.http_status}",
            isp_blocked=isp_blocked,
            is_redirector=is_redirector,
            network_stage=telemetry.network_stage,
            http_status=telemetry.http_status,
            final_url=final_url,
            tls_issuer=telemetry.tls_issuer or None,
            system_ips=telemetry.system_ips,
            doh_ips=telemetry.doh_ips,
            latency_ms=telemetry.latency_ms,
        )

    status, category, confidence, reason = score_page(final_url, title, meta_desc, body_text)
    if status == "needs_review" and use_ai:
        ai_res = _call_ai_classifier(final_url, title, meta_desc, body_text, settings, ai_client)
        if ai_res is not None:
            status, category, confidence, reason = ai_res

    if status == "verified_positive":
        for link in anchor_links:
            if link not in discovered_links:
                discovered_links.append(link)

    return VerificationOutcome(
        status=status,
        category=category,
        confidence=confidence,
        reason=reason,
        isp_blocked=isp_blocked,
        is_redirector=is_redirector,
        network_stage=telemetry.network_stage,
        http_status=telemetry.http_status,
        final_url=final_url,
        tls_issuer=telemetry.tls_issuer or None,
        system_ips=telemetry.system_ips,
        doh_ips=telemetry.doh_ips,
        latency_ms=telemetry.latency_ms,
        discovered_links=discovered_links,
    )


def run_verification(
    db: Database,
    settings: Settings,
    limit: int = 50,
    use_ai: bool = True,
    probe_runner: Callable[[list[str], Settings], list[ProbeTelemetry]] | None = None,
    ai_client: httpx.Client | None = None,
) -> dict[str, int]:
    """Probe pending discovered candidates, classify real telemetry, and persist results."""
    pending = db.list_candidates("discovered", limit=limit)
    if not pending:
        return {}

    runner = probe_runner if probe_runner is not None else run_probe_binary
    urls = [rec.submit_url for rec in pending]
    telemetries = runner(urls, settings)

    by_key = {t.canonical_key: t for t in telemetries if t.canonical_key}
    counts: Counter[str] = Counter()

    for idx, rec in enumerate(pending):
        tel = by_key.get(rec.canonical_key)
        if tel is None and idx < len(telemetries):
            tel = telemetries[idx]
        if tel is None:
            continue

        out = classify_telemetry(tel, settings, use_ai=use_ai, ai_client=ai_client)
        db.save_verification(
            rec.canonical_key,
            status=out.status,
            category=out.category,
            confidence=out.confidence,
            reason=out.reason,
            isp_blocked=out.isp_blocked,
            is_redirector=out.is_redirector,
            network_stage=out.network_stage,
            http_status=out.http_status,
            final_url=out.final_url,
            tls_issuer=out.tls_issuer,
            system_ips=out.system_ips,
            doh_ips=out.doh_ips,
            latency_ms=out.latency_ms,
        )
        counts[out.status] += 1

        new_items = []
        for link in out.discovered_links:
            if is_non_page_asset_url(link):
                continue
            try:
                norm = normalize_url(link)
            except InvalidURLError:
                continue
            if norm.host in PUBLIC_SHORTENERS or norm.canonical_key == rec.canonical_key:
                continue
            new_items.append((norm, "redirect_or_mirror", rec.canonical_key))
        if new_items:
            db.upsert_candidates(new_items)

    return dict(counts)
