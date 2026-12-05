from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values


@dataclass(frozen=True)
class Settings:
    """Runtime settings loaded from .env and process environment."""

    db_path: Path = Path("data/nol303.db")
    probe_bin: Path | None = None
    chromium_bin: Path | None = None
    ai_base_url: str | None = None
    ai_api_key: str | None = None
    ai_model: str = "deepseek/deepseek-v4.1-flash:uncensored"
    netra_rpm_limit: int = 30
    doh_url: str = "https://cloudflare-dns.com/dns-query"
    search_api_provider: str | None = None
    search_api_key: str | None = None
    team_name: str = "Tim Nol303"
    team_contact: str = ""
    http_timeout: float = 10.0
    max_body_bytes: int = 524288
    probe_concurrency: int = 16


def _clean_opt(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _default_probe_bin() -> Path | None:
    candidate = Path("native/build/nol303-probe")
    return candidate if candidate.exists() else None


def _default_chromium_bin() -> Path | None:
    candidates = [
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        shutil.which("google-chrome"),
        "/usr/bin/chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ]
    for raw in candidates:
        if raw and Path(raw).is_file():
            return Path(raw)
    return None


def load_settings(env_file: Path | None = None) -> Settings:
    """Load configuration from optional .env file overridden by environment."""
    target_env = env_file if env_file is not None else Path(".env")
    file_vals: dict[str, str | None] = {}
    if target_env.is_file():
        file_vals = dict(dotenv_values(target_env))

    def get(key: str, default: str | None = None) -> str | None:
        if key in os.environ:
            return os.environ[key]
        if key in file_vals and file_vals[key] is not None:
            return file_vals[key]
        return default

    probe_raw = _clean_opt(get("NOL303_PROBE_BIN"))
    probe_bin = Path(probe_raw) if probe_raw else _default_probe_bin()
    chromium_raw = _clean_opt(get("NOL303_CHROMIUM_BIN"))
    chromium_bin = Path(chromium_raw) if chromium_raw else _default_chromium_bin()

    return Settings(
        db_path=Path(get("NOL303_DB_PATH") or "data/nol303.db"),
        probe_bin=probe_bin,
        chromium_bin=chromium_bin,
        ai_base_url=_clean_opt(get("AI_BASE_URL")),
        ai_api_key=_clean_opt(get("AI_API_KEY")),
        ai_model=_clean_opt(get("AI_MODEL")) or "deepseek/deepseek-v4.1-flash:uncensored",
        netra_rpm_limit=int(get("NETRA_RPM_LIMIT") or "30"),
        doh_url=_clean_opt(get("DOH_URL")) or "https://cloudflare-dns.com/dns-query",
        search_api_provider=_clean_opt(get("SEARCH_API_PROVIDER")),
        search_api_key=_clean_opt(get("SEARCH_API_KEY")),
        team_name=_clean_opt(get("NOL303_TEAM_NAME")) or "Tim Nol303",
        team_contact=_clean_opt(get("NOL303_TEAM_CONTACT")) or "",
        http_timeout=float(get("HTTP_TIMEOUT") or "10.0"),
        max_body_bytes=int(get("MAX_BODY_BYTES") or "524288"),
        probe_concurrency=int(get("PROBE_CONCURRENCY") or "16"),
    )
