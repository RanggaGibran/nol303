from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values


@dataclass(frozen=True)
class Settings:
    """Runtime settings loaded from .env and process environment."""

    db_path: Path = Path("data/nol303.db")
    probe_bin: Path | None = None
    ai_base_url: str | None = None
    ai_api_key: str | None = None
    ai_model: str = "deepseek-chat"
    doh_url: str = "https://cloudflare-dns.com/dns-query"
    search_api_provider: str | None = None
    search_api_key: str | None = None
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

    return Settings(
        db_path=Path(get("NOL303_DB_PATH") or "data/nol303.db"),
        probe_bin=probe_bin,
        ai_base_url=_clean_opt(get("AI_BASE_URL")),
        ai_api_key=_clean_opt(get("AI_API_KEY")),
        ai_model=_clean_opt(get("AI_MODEL")) or "deepseek-chat",
        doh_url=_clean_opt(get("DOH_URL")) or "https://cloudflare-dns.com/dns-query",
        search_api_provider=_clean_opt(get("SEARCH_API_PROVIDER")),
        search_api_key=_clean_opt(get("SEARCH_API_KEY")),
        http_timeout=float(get("HTTP_TIMEOUT") or "10.0"),
        max_body_bytes=int(get("MAX_BODY_BYTES") or "524288"),
        probe_concurrency=int(get("PROBE_CONCURRENCY") or "16"),
    )
