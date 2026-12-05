from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

import tldextract

# Offline snapshot avoids network calls when extracting eTLD+1 in tests or on LAN.
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


class InvalidURLError(ValueError):
    """Raised when a URL violates organizer submission rules."""


@dataclass(frozen=True)
class NormalizedURL:
    """Validated URL paired with organizer-canonical deduplication key."""

    raw_url: str
    submit_url: str
    canonical_key: str
    host: str
    root_domain: str


def extract_root_domain(host: str) -> str:
    """Return eTLD+1 for host using offline Public Suffix snapshot."""
    clean = host.strip().lower().rstrip(".")
    ext = _EXTRACTOR(clean)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return clean


def normalize_url(raw_url: str) -> NormalizedURL:
    """Validate and canonicalize raw URL per organizer duplicate and format rules."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise InvalidURLError("empty url")

    if "://" not in cleaned:
        raise InvalidURLError("missing scheme")

    scheme_raw, rest = cleaned.split("://", 1)
    scheme = scheme_raw.lower()
    if scheme not in ("http", "https"):
        raise InvalidURLError("unsupported scheme")

    delim_candidates = [idx for idx in (rest.find("/"), rest.find("?"), rest.find("#")) if idx != -1]
    delim = min(delim_candidates) if delim_candidates else len(rest)
    authority = rest[:delim]

    if not authority:
        raise InvalidURLError("empty host")
    if "@" in authority:
        raise InvalidURLError("userinfo not allowed")
    if authority.startswith("[") or ":" in authority:
        raise InvalidURLError("port or ipv6 literal not allowed")

    host = authority.lower()
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in host):
        raise InvalidURLError("invalid host character")
    if host.startswith("www."):
        host = host[4:]

    if not host or host.startswith(".") or host.endswith(".") or "." not in host:
        raise InvalidURLError("invalid domain")
    if host == "localhost" or host.endswith(".localhost"):
        raise InvalidURLError("localhost not allowed")

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise InvalidURLError("ip address not allowed")

    tld = host.rsplit(".", 1)[-1]
    if tld.isdigit():
        raise InvalidURLError("numeric tld not allowed")

    raw_suffix = rest[delim:]
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw_suffix):
        raise InvalidURLError("invalid path character")

    parsed = urlsplit(f"{scheme}://{host}{raw_suffix}")
    path = parsed.path.rstrip("/")

    canonical_key = f"{host}{path}"
    submit_url = f"{scheme}://{host}{path}"
    if len(submit_url) > 300:
        raise InvalidURLError("url exceeds 300 chars")

    return NormalizedURL(
        raw_url=raw_url,
        submit_url=submit_url,
        canonical_key=canonical_key,
        host=host,
        root_domain=extract_root_domain(host),
    )


def normalize_seed_domain(raw_domain_or_url: str) -> str:
    """Normalize URL or host into Hackathon 303 seed_domain format (lowercase, no www/path/port)."""
    cleaned = raw_domain_or_url.strip()
    if not cleaned:
        raise InvalidURLError("empty seed domain")
    target = cleaned if "://" in cleaned else f"https://{cleaned}"
    return normalize_url(target).host


def urls_to_canonical_keys(raw_urls: list[str]) -> list[str]:
    """Convert raw URLs or pre-canonical keys into normalized canonical_key strings."""
    keys: list[str] = []
    for raw in raw_urls:
        cleaned = raw.strip()
        if not cleaned:
            continue
        try:
            keys.append(normalize_url(cleaned).canonical_key)
        except InvalidURLError:
            if "://" not in cleaned:
                try:
                    keys.append(normalize_url(f"https://{cleaned}").canonical_key)
                    continue
                except InvalidURLError:
                    pass
            host_part, sep, path_part = cleaned.partition("/")
            host_clean = host_part.lower()
            if host_clean.startswith("www."):
                host_clean = host_clean[4:]
            keys.append(f"{host_clean}{sep}{path_part.rstrip('/')}")
    return keys
