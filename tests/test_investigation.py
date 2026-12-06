import httpx

from nol303.config import Settings
from nol303.investigation import (
    analyze_with_netra,
    detect_legal_inconsistency,
    extract_identity,
    investigate_site,
    mask_pii,
    netra_attestation,
    probe_netra_capacity,
    probe_internal_data,
)

_HTML = """
<html lang="id"><head><title>SLOT123</title></head><body>
<footer>
  PT Sinar Kemenangan Sejahtera
  NPWP 01.234.567.8-901.000
  Jl. Sudirman No. 45 Jakarta
  Hubungi admin@slot123.xyz atau 0812-8899-1122
  <a href="https://play.google.com/store/apps/details?id=com.slot123.app">App</a>
  Berlisensi resmi PAGCOR 18+
</footer></body></html>
"""


def test_extract_identity_finds_company_npwp_contact_and_store():
    ident = extract_identity("https://slot123.xyz", _HTML)
    assert ident["has_identity"] is True
    assert any("PT Sinar" in c for c in ident["company"])
    assert ident["npwp"] and ident["npwp"][0].startswith("01.234")
    assert ident["email"] and "admin@slot123.xyz" in ident["email"]
    assert ident["phone"]
    assert ident["play_store"] and "com.slot123.app" in ident["play_store"][0]
    assert ident["registry"]["company"].startswith("https://ahu.go.id")
    assert ident["registry"]["play_store"].startswith("https://play.google.com")


def test_detect_legal_inconsistency_flags_foreign_licence_on_indonesian_site():
    ident = extract_identity("https://slot123.xyz", _HTML)
    legal = detect_legal_inconsistency(
        page_lang="id",
        legal_claims=["Klaim lisensi PAGCOR"],
        html=_HTML,
        identity=ident,
        cms_hints=[],
        network_owner="Cloudflare",
    )
    assert legal["inconsistent"] is True
    assert any("PAGCOR" in r for r in legal["reasons"])
    assert any("Cloudflare" in r for r in legal["reasons"])


def test_mask_pii_hides_nik_phone_and_collapses_email():
    masked = mask_pii("NIK 3201234567890001 HP 081288991122 email admin@slot123.xyz")
    assert "3201234567890001" not in masked
    assert "3201" in masked and "0001" in masked
    assert "081288991122" not in masked
    assert "admin@slot123.xyz" not in masked
    assert masked.endswith("slot123.xyz")


def test_probe_internal_data_follows_engine_and_reads_records():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/telescope/requests":
            return httpx.Response(200, json=[{"method": "POST", "uri": "/deposit"}])
        return httpx.Response(404, text="nope")

    deep_public = {"laravel": {"exposed": True, "url": "https://target.example/telescope", "status": 200}}
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        data = probe_internal_data("https://target.example", deep_public=deep_public, client=client)
    assert data and data["laravel"]["exposed"] is True
    assert "deposit" in data["laravel"]["excerpt"] or "POST" in data["laravel"]["excerpt"]


def test_netra_attestation_requires_credentials():
    assert netra_attestation(Settings()) is None
    att = netra_attestation(Settings(ai_base_url="https://api.netra.sh/v1", ai_api_key="k", ai_model="deepseek/deepseek-v4.1-flash:uncensored"))
    assert att and "deepseek/deepseek-v4.1-flash:uncensored" in att and "api.netra.sh" in att
    assert netra_attestation(Settings(ai_base_url="https://api.netra.sh/v1", ai_api_key="k"), ran=False) is None


def test_investigate_site_combines_identity_data_and_pii_safe_notes():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/telescope/requests":
            return httpx.Response(200, json={"NIK": "3201234567890001", "uri": "/deposit"})
        return httpx.Response(404, text="nope")

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = investigate_site(
            "https://slot123.xyz",
            _HTML,
            response_headers={"server": "cloudflare", "cf-ray": "abc-SIN"},
            deep_public={"laravel": {"exposed": True, "url": "https://slot123.xyz/telescope"}},
            client=client,
            legal_claims=["Klaim lisensi PAGCOR"],
        )
    assert res["identity"]["has_identity"] is True
    assert res["legal_inconsistency"]["inconsistent"] is True
    assert "laravel" in res["readable_records"]
    assert "3201234567890001" not in res["internal_data"]["laravel"]["excerpt"]


def test_analyze_with_netra_retries_503_then_succeeds():
    calls = {"n": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        assert req.url.path == "/v1/chat/completions"
        if calls["n"] == 1:
            return httpx.Response(503, json={"error": {"code": 503, "message": "queue timeout"}})
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "Situs judol slot dengan QRIS aktif dan hosting Cloudflare."}}]},
        )

    settings = Settings(
        ai_base_url="https://api.netraruntime.com/v1",
        ai_api_key="sk_test_123",
        ai_model="deepseek/deepseek-v4.1-flash:uncensored",
    )
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        out = analyze_with_netra(
            seed_domain="slot123.xyz",
            title="SLOT123",
            keywords=["slot", "gacor"],
            quotes=["Bonus 100%"],
            payments={"banks": [{"bank": "BCA"}], "ewallets": [], "qris_nmids": ["ID123"], "va_prefixes": []},
            legal_inconsistency={"reasons": ["PAGCOR"]},
            cluster_size=3,
            settings=settings,
            client=client,
            max_retries=2,
            retry_delay=0.0,
        )
    assert calls["n"] == 2
    assert "QRIS" in out


def test_analyze_with_netra_returns_empty_on_persistent_503():
    calls = {"n": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(503, json={"error": {"code": 503, "message": "no capacity"}})

    settings = Settings(ai_base_url="https://api.netraruntime.com/v1", ai_api_key="sk_test_123")
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        out = analyze_with_netra(
            seed_domain="slot123.xyz",
            title="SLOT123",
            keywords=[],
            quotes=[],
            payments={},
            legal_inconsistency={},
            cluster_size=1,
            settings=settings,
            client=client,
            max_retries=1,
            retry_delay=0.0,
        )
    assert calls["n"] == 2
    assert out == ""


def test_probe_netra_capacity_reports_503_and_200():
    assert probe_netra_capacity(Settings()) == (False, "unconfigured")

    def handler_503(req: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": {"code": 503, "message": "queue timeout"}})

    settings = Settings(ai_base_url="https://api.netraruntime.com/v1", ai_api_key="sk_test")
    with httpx.Client(transport=httpx.MockTransport(handler_503)) as c:
        assert probe_netra_capacity(settings, client=c) == (False, "http_503")

    def handler_200(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": "OK"}}]})

    with httpx.Client(transport=httpx.MockTransport(handler_200)) as c:
        assert probe_netra_capacity(settings, client=c) == (True, "ok")
