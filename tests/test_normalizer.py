import json
import subprocess
from pathlib import Path

import pytest

from nol303.config import load_settings
from nol303.normalizer import (
    InvalidURLError,
    extract_root_domain,
    normalize_url,
    urls_to_canonical_keys,
)


def test_normalize_preserves_path_case_and_strips_www_query_fragment_trailing_slash():
    res = normalize_url("HTTPS://WWW.SlotGacor.ID/Promo/MaxWin/?ref=1#top")
    assert res.canonical_key == "slotgacor.id/Promo/MaxWin"
    assert res.submit_url == "https://slotgacor.id/Promo/MaxWin"
    assert res.host == "slotgacor.id"
    assert res.root_domain == "slotgacor.id"


def test_normalize_keeps_non_www_subdomain_distinct():
    res = normalize_url("http://login.SlotGacor.id/")
    assert res.canonical_key == "login.slotgacor.id"
    assert res.submit_url == "http://login.slotgacor.id"
    assert res.root_domain == "slotgacor.id"


def test_normalize_extracts_indonesian_second_level_root_domain():
    assert extract_root_domain("jurnal.kampus.ac.id") == "kampus.ac.id"
    assert extract_root_domain("dinas.pemda.go.id") == "pemda.go.id"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "ftp://contoh.id/slot",
        "contoh.id/slot",
        "https://contoh.id:8443/slot",
        "https://contoh.id:443/slot",
        "https://user:pass@contoh.id/slot",
        "http://127.0.0.1/slot",
        "http://www.127.0.0.1/slot",
        "https://www.103.10.10.10/slot",
        "http://example.123/slot",
        "http://103.10.10.10/slot",
        "http://[::1]/slot",
        "http://localhost/slot",
        "http://sub.localhost/slot",
        "http://intranet/slot",
        "https://contoh.id/a\tb",
        "https://contoh.id/a\nb",
        "https://contoh.id/" + ("a" * 290),
    ],
)
def test_normalize_rejects_invalid_organizer_formats(bad_url: str):
    with pytest.raises(InvalidURLError):
        normalize_url(bad_url)


def test_normalize_boundary_300_vs_301_chars():
    prefix = "https://contoh.id/"
    ok_url = prefix + ("a" * (300 - len(prefix)))
    too_long = prefix + ("a" * (301 - len(prefix)))
    assert len(normalize_url(ok_url).submit_url) == 300
    with pytest.raises(InvalidURLError):
        normalize_url(too_long)


def test_load_settings_defaults_without_env_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("NOL303_DB_PATH", raising=False)
    monkeypatch.delenv("AI_API_KEY", raising=False)
    monkeypatch.delenv("NOL303_PROBE_BIN", raising=False)
    settings = load_settings(env_file=tmp_path / "missing.env")
    assert settings.db_path == Path("data/nol303.db")
    assert settings.ai_api_key is None
    assert settings.http_timeout == 10.0
    assert settings.probe_concurrency == 16


def test_cpp_and_python_normalizer_parity():
    probe_bin = Path("native/build/nol303-probe")
    assert probe_bin.exists()

    sample_urls = [
        "HTTPS://WWW.SlotGacor.ID/Promo/MaxWin/?ref=1#top",
        "http://login.SlotGacor.id/",
        "https://kampus.ac.id/path/CaseSensitive/",
        "ftp://contoh.id/slot",
        "https://contoh.id:443/slot",
        "https://user:pass@contoh.id/slot",
        "http://127.0.0.1/slot",
        "http://www.127.0.0.1/slot",
        "https://www.103.10.10.10/slot",
        "http://example.123/slot",
        "http://[::1]/slot",
        "http://localhost/slot",
        "http://intranet/slot",
        "https://contoh.id/a\tb",
        "https://contoh.id/" + ("a" * (300 - len("https://contoh.id/"))),
        "https://contoh.id/" + ("a" * (301 - len("https://contoh.id/"))),
    ]
    proc = subprocess.run(
        [str(probe_bin), "normalize"],
        input="\n".join(sample_urls) + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    cpp_rows = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert len(cpp_rows) == len(sample_urls)

    for raw, cpp in zip(sample_urls, cpp_rows):
        try:
            py = normalize_url(raw)
        except InvalidURLError:
            assert cpp["valid"] is False, f"Mismatch on invalid URL {raw}: {cpp}"
        else:
            assert cpp["valid"] is True, f"Mismatch on valid URL {raw}: {cpp}"
            assert cpp["canonical_key"] == py.canonical_key
            assert cpp["submit_url"] == py.submit_url
            assert cpp["host"] == py.host


def test_urls_to_canonical_keys_preserves_path_case():
    keys = urls_to_canonical_keys(
        [
            "slotgacor.id/Promo/MaxWin",
            "WWW.SlotGacor.ID/Promo/MaxWin/?ref=1",
            "HTTPS://WWW.SlotGacor.ID/Promo/MaxWin/",
        ]
    )
    assert keys == [
        "slotgacor.id/Promo/MaxWin",
        "slotgacor.id/Promo/MaxWin",
        "slotgacor.id/Promo/MaxWin",
    ]
