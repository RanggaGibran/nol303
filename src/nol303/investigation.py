from __future__ import annotations

import re
import time
from typing import Any, Callable
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup

# We are the investigator, not the messenger. Everything here is passive, public, and reproducible, but it is
# aimed at proving *who runs the site* and *what data leaks out*: operator identity, exposed internal tools,
# leaked records, and inconsistent legal claims. The same artifacts feed the dossier pages and the item claims.

# "Backdoor" candidates: read-only internal tools and data dumps that sites forget to lock down.
_DEEP_EXTRA_CHECKS: dict[str, tuple[tuple[str, ...], Callable[[str], bool]]] = {
    "adminer": (
        ("/adminer.php", "/adminer/", "/db/adminer.php"),
        lambda b: "adminer" in b.lower() and "<form" in b.lower(),
    ),
    "phpmyadmin": (
        ("/phpmyadmin/", "/pma/", "/mysql/"),
        lambda b: "phpmyadmin" in b.lower() and "main" in b.lower(),
    ),
    "laravel": (
        ("/telescope", "/horizon", "/_debugbar/open"),
        lambda b: any(k in b.lower() for k in ("laravel telescope", "horizon", "debugbar")),
    ),
    "debugbar": (("/_debugbar/open",), lambda b: "sql" in b.lower() and "{" in b),
}

# After an engine is detected, follow its endpoints to see if the *data* is actually readable, not just the UI.
_ENGINE_DATA_ENDPOINTS: dict[str, tuple[str, ...]] = {
    "adminer": ("?server=db&username=root&db=&select=",),
    "phpmyadmin": ("/sql.php?sql=SHOW+TABLES", "/index.php?route=/sql"),
    "laravel": ("/telescope/requests", "/telescope/queries", "/horizon/api/stats", "/_debugbar/open"),
    "git": ("/.git/HEAD", "/.git/logs/HEAD"),
    "env": ("/.env",),
    "sql": (),
}

# Hosting / CDN ownership prefixes used to point "who serves this" at a real operator, not a guess.
_OWNER_PREFIXES: dict[str, tuple[str, ...]] = {
    "google": ("1.32.0", "34.", "35.", "104.196", "104.197", "104.198", "130.211", "142.250", "142.251", "172.217"),
    "aws": ("3.", "13.", "15.", "18.", "52.", "54.", "35.180", "99.84"),
    "cloudflare": ("104.16", "104.17", "104.18", "104.19", "104.2", "104.21", "104.22", "104.23", "104.24", "104.25", "104.26", "104.27", "172.64", "172.66", "172.67", "172.68", "172.69", "172.70", "172.71", "188.114", "162.158", "162.159", "173.245", "103.21", "103.22", "103.31", "197.234", "198.41"),
    "digitalocean": ("138.197", "143.198", "159.65", "159.89", "161.35", "164.90", "165.227", "167.71", "167.172", "167.99", "174.138", "178.62", "178.128", "188.166", "206.189", "209.97"),
    "hetzner": ("5.9.", "65.108", "65.109", "78.46", "88.99", "116.202", "116.203", "128.140", "136.243", "138.201", "142.132", "144.76", "148.251", "159.69", "167.235", "168.119", "176.9.", "178.63", "188.40", "213.239"),
    "vultr": ("45.32", "45.76", "45.77", "64.176", "66.42", "95.179", "108.160", "136.244", "139.180", "141.164", "144.202", "149.28", "155.138", "167.179", "173.199", "207.246", "216.128"),
    "linode": ("45.33", "45.56", "45.79", "45.118", "50.116", "66.228", "69.164", "72.14", "96.126", "139.144", "139.162", "170.187", "172.104", "172.105", "173.230", "173.255", "192.155", "198.58"),
    "contabo": ("5.189", "38.242", "62.171", "144.91", "161.97", "173.212", "194.164", "207.180", "213.136"),
    "hostinger": ("31.220", "31.170", "145.14", "153.92", "156.67", "191.96"),
}


def detect_network_owner(response_headers: dict[str, str], ips: list[str]) -> str:
    headers = {str(k).lower(): str(v).lower() for k, v in (response_headers or {}).items()}
    if "cf-ray" in headers or "cloudflare" in headers.get("server", ""):
        return "cloudflare"
    for ip in ips:
        for owner, prefixes in _OWNER_PREFIXES.items():
            if any(ip == p or ip.startswith(p) for p in prefixes):
                return owner
    return ""

_IDENTITY_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "company_pt",
        "Badan hukum PT/CV",
        re.compile(r"\b(?:PT\.?\s+[A-Z][A-Za-z0-9&.\-\s]{2,45}|CV\.?\s+[A-Z][A-Za-z0-9&.\-\s]{2,45})"),
    ),
    ("npwp", "Nomor NPWP", re.compile(r"\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b")),
    ("phone", "Telepon/WhatsApp resmi", re.compile(r"(?:\+62|62|0)8[1-9][0-9\s\-]{5,13}[0-9]\b")),
    ("email", "Email kontak", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    (
        "address",
        "Alamat kantor",
        re.compile(r"(?:Jl\.|Jalan)\s+[A-Za-z0-9.\-\s]{5,60}?(?:No\.?\s?\d+)?(?:,?\s*(?:Jakarta|Bandung|Surabaya|Tangerang|Bekasi|Depok|Bogor)[A-Za-z\s]*)?", re.I),
    ),
)
_PLAY_STORE_RE = re.compile(r"(?:play\.google\.com/store/apps/details\?id=|apkpure\.com/|apkcombo\.com/)[A-Za-z0-9._]+", re.I)
_ENTITY_MARKERS = (
    ("licence", re.compile(r"(PAGCOR|MGA|BMM\s*Testlabs|iTech\s*Labs|GLI|Malta Gaming Authority)", re.I)),
    ("address", re.compile(r"(Jl\.|Jalan|Street|Road|Avenue|Rd\.)\s+[A-Za-z0-9]", re.I)),
    ("contact", re.compile(r"(?:\+62|62|0)8[1-9][0-9]{6,11}\b|@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")),
)

# Public registry pages where that identity can be checked by a juror in one click.
IDENTITY_REGISTRY_URLS: dict[str, str] = {
    "company": "https://ahu.go.id/pencarian/profil/",
    "npwp": "https://pajak.go.id/",
    "play_store": "https://play.google.com/store/apps/developer?id=",
}

_PII_MASKS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?<![A-Za-z0-9\-])((?:1[1-9]|21|3[1-6]|5[1-3]|6[1-5]|7[1-6]|8[1-2]|9[1-4])\d{14})(?![A-Za-z0-9\-])"),
        lambda m: f"{m.group(1)[:4]}********{m.group(1)[-4:]}",
    ),
    (re.compile(r"\b((?:\+62|62|0)8[1-9])[0-9]{6,9}([0-9])\b"), lambda m: f"{m.group(1)}******{m.group(2)}"),
    (re.compile(r"\b([A-Za-z0-9._%+\-]{1,2})[A-Za-z0-9._%+\-]*@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b"), lambda m: f"{m.group(1)}***@{m.group(2)}"),
)


def mask_pii(text: str) -> str:
    """Mask juror-fragile personal data (NIK, HP, most of an email) while keeping it verifiable in shape."""
    out = text
    for pattern, repl in _PII_MASKS:
        out = pattern.sub(repl, out)
    return out


_SECRET_ENV_RE = re.compile(
    r"(?im)^([A-Z0-9_]*(?:PASS(?:WORD)?|SECRET|TOKEN|API_KEY|APP_KEY|PRIVATE_KEY|AUTH|SALT|CREDENTIAL)[A-Z0-9_]*\s*=\s*)([^\r\n]+)"
)
_URL_CRED_RE = re.compile(r"(https?://[^:/@\s]+:)([^/@\s]+)(@)")


def redact_secrets_and_pii(text: str) -> str:
    """Redact credentials/secrets and personal PII (NIK, personal phone, email) for public dossier compliance."""
    out = _SECRET_ENV_RE.sub(r"\1[REDACTED]", text)
    out = _URL_CRED_RE.sub(r"\1[REDACTED]\3", out)
    return mask_pii(out)


def deep_extra_checks() -> dict[str, tuple[tuple[str, ...], Callable[[str], bool]]]:
    return dict(_DEEP_EXTRA_CHECKS)


def _looks_like_json(text: str) -> bool:
    stripped = text.lstrip()
    return stripped.startswith("{") or stripped.startswith("[")


def _follow_engine_data(
    base_url: str,
    engines: list[str],
    client: httpx.Client,
    timeout: float,
) -> dict[str, dict[str, object]]:
    """Given detected engines, try to read real records out of them (SHOW TABLES, queries, requests, etc)."""
    read_data: dict[str, dict[str, object]] = {}
    for engine in engines:
        best: dict[str, object] | None = None
        for endpoint in _ENGINE_DATA_ENDPOINTS.get(engine, ()):
            target = endpoint if endpoint.startswith("http") else f"{base_url.rstrip('/')}/{endpoint.lstrip('/')}"
            if endpoint.startswith("?"):
                target = f"{base_url.rstrip('/')}/{endpoint}"
            try:
                resp = client.get(target, timeout=timeout)
            except httpx.HTTPError:
                continue
            if resp.status_code != 200:
                continue
            body = resp.text[:8192]
            lowered = body.lower()
            if engine == "git":
                has_records = "ref:" in lowered or "commit" in lowered
            elif engine in ("laravel", "debugbar"):
                has_records = _looks_like_json(body) or any(k in lowered for k in ("query", "request", "jobs"))
            elif engine == "adminer":
                has_records = "<table" in lowered and any(k in lowered for k in ("table", "insert", "select"))
            elif engine == "phpmyadmin":
                has_records = "<table" in lowered or any(k in lowered for k in ("_users", "_bets", "transaksi", "member"))
            else:
                has_records = bool(body.strip())
            if has_records:
                best = {
                    "url": target,
                    "status": 200,
                    "exposed": True,
                    "excerpt": mask_pii(body[:360]),
                    "engine": engine,
                }
                break
        if best:
            read_data[engine] = best
    return read_data


def probe_internal_data(
    base_url: str,
    *,
    deep_public: dict[str, Any],
    client: httpx.Client,
    timeout: float = 6.0,
) -> dict[str, dict[str, object]]:
    """Confirm data (not just an engine UI) is readable on each exposed leak we already detected."""
    engines = [name for name, info in deep_public.items() if isinstance(info, dict) and info.get("exposed")]
    return _follow_engine_data(base_url, engines, client, timeout)


def extract_identity(base_url: str, html: str) -> dict[str, Any]:
    """Pull the operator's stated identity (entity, NPWP, contact, address, store listing) from public pages."""
    found: dict[str, list[str]] = {}
    if html:
        soup = BeautifulSoup(html, "html.parser")
        text = soup.get_text(" ", strip=True)
        for key, _label, pattern in _IDENTITY_PATTERNS:
            matches: list[str] = []
            for match in pattern.finditer(text):
                value = re.sub(r"\s+", " ", match.group(0)).strip(" ,.;|")
                if key == "phone":
                    value = re.sub(r"[\s\-]", "", value)
                if value and value not in matches:
                    matches.append(value)
            if matches:
                found[key] = matches[:8]
        stores = []
        for url in re.findall(r"https?://[^\s\"'<>]+", html, flags=re.I):
            if _PLAY_STORE_RE.search(url) and url not in stores:
                stores.append(url)
        if stores:
            found.setdefault("play_store", stores[:3])
    host = urlparse(base_url).hostname or ""
    contacts = {
        "email": found.get("email", []),
        "phone": found.get("phone", []),
        "company": found.get("company_pt", []),
        "npwp": found.get("npwp", []),
        "address": found.get("address", []),
        "play_store": found.get("play_store", []),
        "host": host,
    }
    registry = {
        "company": IDENTITY_REGISTRY_URLS["company"],
        "play_store": found["play_store"][0] if found.get("play_store") else "",
    }
    if found.get("company_pt"):
        query = found["company_pt"][0].replace(" ", "%20")
        registry["company"] = f"https://ahu.go.id/pencarian/profil/{query}"
    return {**contacts, "registry": registry, "has_identity": bool(found)}


# Common "legal badges" operators paste in to look legit. We record the claim so we can test it against evidence.
_LEGAL_LICENCE_MARKERS: tuple[tuple[str, str], ...] = (
    ("PAGCOR", "PAGCOR (Filipina)"),
    ("MGA", "Malta Gaming Authority (MGA)"),
    ("BMM Testlabs", "BMM Testlabs"),
    ("iTech Labs", "iTech Labs"),
    ("GLI", "Gaming Labs International (GLI)"),
    ("18+", "Badge usia 18+"),
    ("bertanggung jawab", "Klaim main bertanggung jawab"),
    ("responsible gaming", "Klaim responsible gaming"),
)


def detect_legal_inconsistency(
    *,
    page_lang: str,
    legal_claims: list[str],
    html: str,
    identity: dict[str, Any],
    cms_hints: list[str],
    network_owner: str = "",
) -> dict[str, Any]:
    """Build a list of concrete, defensible legal/identity inconsistencies that a juror can re-verify."""
    lowered = (html or "").lower()
    licences = [human for marker, human in _LEGAL_LICENCE_MARKERS if marker.lower() in lowered]
    reasons: list[str] = []

    foreign_licences = [human for marker, human in _LEGAL_LICENCE_MARKERS if human != "Badge usia 18+" and marker.lower() in lowered]
    if foreign_licences and page_lang.startswith("id"):
        reasons.append(
            "Situs berbahasa Indonesia (" + ("ID" if not page_lang else "id") + ") mengklaim lisensi asing " + ", ".join(foreign_licences) + " yang tidak mengawasi pemain Indonesia."
        )
    if legal_claims and not identity.get("company"):
        reasons.append("Menyebut Syarat & Ketentuan / entitas namun tidak ada nama PT atau CV di halaman publik.")
    if identity.get("npwp") and not identity.get("company"):
        reasons.append("Nomor NPWP terpampang tetapi entitas pemilik PT/CV tidak disebut, sukar ditelusuri.")
    if identity.get("address") and network_owner:
        reasons.append(
            f"Alamat kantor tercantum, tetapi front-end dilayani {network_owner}: alamat sulit dibuktikan sebagai operasional."
        )
    play = identity.get("play_store") or []
    if play and not identity.get("company"):
        reasons.append("Punya listing Play Store, tetapi developer legal (PT) tidak dicantumkan di situs.")

    return {
        "licences": licences,
        "foreign_licences": foreign_licences,
        "reasons": reasons,
        "inconsistent": bool(reasons),
    }


_NETRA_ATTESTATION = "deepseek/deepseek-v4.1-flash:uncensored via api.netraruntime.com"


def netra_attestation(settings: Any, *, ran: bool = True) -> str | None:
    """Return the `ai_used` string for Netra when configured, or None when no key is available."""
    if not (getattr(settings, "ai_base_url", None) and getattr(settings, "ai_api_key", None)):
        return None
    if not ran:
        return None
    host = (urlparse(getattr(settings, "ai_base_url", "") or "").hostname or "").lower()
    model = getattr(settings, "ai_model", "") or "deepseek/deepseek-v4.1-flash:uncensored"
    if host:
        return f"{model} via {host}"
    return _NETRA_ATTESTATION



def probe_netra_capacity(settings: Any, client: httpx.Client | None = None) -> tuple[bool, str]:
    """Check once whether Netra OpenAI-compatible endpoint currently has free capacity."""
    base_url = getattr(settings, "ai_base_url", None)
    api_key = getattr(settings, "ai_api_key", None)
    if not (base_url and api_key):
        return False, "unconfigured"
    model = getattr(settings, "ai_model", "") or "deepseek/deepseek-v4.1-flash:uncensored"
    endpoint = str(base_url).rstrip("/") + "/chat/completions"
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    payload = {
        "model": model,
        "temperature": 0.0,
        "max_tokens": 12,
        "messages": [{"role": "user", "content": "Balas singkat: OK"}],
    }
    owns = client is None
    http_client = client if client is not None else httpx.Client(timeout=float(getattr(settings, "http_timeout", 10.0)))
    try:
        resp = http_client.post(endpoint, json=payload, headers=headers, timeout=12.0)
        if resp.status_code != 200:
            return False, f"http_{resp.status_code}"
        data = resp.json()
        content = str(data["choices"][0]["message"]["content"] or "").strip()
        if not content:
            return False, "empty_response"
        return True, "ok"
    except (httpx.HTTPError, KeyError, IndexError, ValueError, TypeError) as exc:
        return False, f"error:{type(exc).__name__}"
    finally:
        if owns:
            http_client.close()


def analyze_with_netra(
    *,
    seed_domain: str,
    title: str,
    keywords: list[str],
    quotes: list[str],
    payments: dict[str, Any],
    legal_inconsistency: dict[str, Any],
    cluster_size: int,
    settings: Any,
    client: httpx.Client | None = None,
    max_retries: int = 2,
    retry_delay: float = 0.8,
) -> str:
    """Request a concise OSINT analyst summary from Netra DeepSeek Uncensored (OpenAI-compatible).

    Returns the summary text on HTTP 200, or '' when Netra is unconfigured or temporarily saturated.
    """
    base_url = getattr(settings, "ai_base_url", None)
    api_key = getattr(settings, "ai_api_key", None)
    if not (base_url and api_key):
        return ""

    model = getattr(settings, "ai_model", "") or "deepseek/deepseek-v4.1-flash:uncensored"
    endpoint = str(base_url).rstrip("/") + "/chat/completions"
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    fact_lines = [
        f"Domain: {seed_domain}",
        f"Title: {title or '-'}",
        f"Keywords: {', '.join(keywords[:10]) or '-'}",
        f"Quotes: {'; '.join(quotes[:2]) or '-'}",
        f"Cluster size: {cluster_size}",
        f"Payments: banks={len(payments.get('banks') or [])}, ewallets={len(payments.get('ewallets') or [])}, qris={len(payments.get('qris_nmids') or [])}, va={len(payments.get('va_prefixes') or [])}",
        f"Legal inconsistency: {'; '.join(legal_inconsistency.get('reasons') or []) or 'none'}",
    ]
    payload = {
        "model": model,
        "temperature": 0.1,
        "max_tokens": 220,
        "messages": [
            {
                "role": "system",
                "content": (
                    "Kamu analis OSINT Hackathon 303. Buat ringkasan faktual 2-3 kalimat Bahasa Indonesia "
                    "hanya dari bukti yang diberikan: jenis situs ilegal, indikasi pembayaran/klaster, dan titik lemah takedown."
                ),
            },
            {"role": "user", "content": "\n".join(fact_lines)},
        ],
    }
    owns = client is None
    http_client = client if client is not None else httpx.Client(timeout=float(getattr(settings, "http_timeout", 10.0)))
    try:
        for attempt in range(max_retries + 1):
            try:
                resp = http_client.post(endpoint, json=payload, headers=headers, timeout=12.0)
                if resp.status_code in (429, 502, 503, 504) and attempt < max_retries:
                    if retry_delay > 0:
                        time.sleep(retry_delay * (attempt + 1))
                    continue
                if resp.status_code != 200:
                    return ""
                data = resp.json()
                content = str(data["choices"][0]["message"]["content"] or "").strip()
                return content[:600]
            except (httpx.HTTPError, KeyError, IndexError, ValueError, TypeError):
                if attempt < max_retries and retry_delay > 0:
                    time.sleep(retry_delay)
                    continue
                return ""
        return ""
    finally:
        if owns:
            http_client.close()


def investigate_site(
    base_url: str,
    html: str,
    *,
    response_headers: dict[str, str],
    deep_public: dict[str, Any],
    client: httpx.Client,
    timeout: float = 6.0,
    page_lang: str = "id",
    legal_claims: list[str] | None = None,
    cms_hints: list[str] | None = None,
    network_owner: str = "",
) -> dict[str, Any]:
    """Run the full read-only investigation: operator identity, legal inconsistency, internal data, PII safety."""
    identity = extract_identity(base_url, html)
    legal = detect_legal_inconsistency(
        page_lang=page_lang,
        legal_claims=list(legal_claims or []),
        html=html,
        identity=identity,
        cms_hints=list(cms_hints or []),
        network_owner=network_owner,
    )
    data = probe_internal_data(base_url, deep_public=deep_public, client=client, timeout=timeout)
    readable = [name for name, info in data.items() if info.get("exposed")]
    servers = {str(k).lower(): str(v) for k, v in (response_headers or {}).items()}
    source_checks = {
        "x-powered-by": servers.get("x-powered-by", ""),
        "server": servers.get("server", ""),
        "generator_hints": list(cms_hints or []),
    }
    return {
        "identity": identity,
        "legal_inconsistency": legal,
        "internal_data": data,
        "readable_records": readable,
        "server_side": source_checks,
        "notes": [
            "Semua akses di sini read-only dari halaman publik; tidak ada data yang diubah.",
            "PII pada kutipan data disamarkan (NIK, nomor HP, email) agar tidak melanggar aturan privasi.",
        ],
    }
