from pathlib import Path

import httpx

from nol303.config import Settings
from nol303.takedown import analyze_takedown_candidates, build_takedown_kit, check_takedown_effect
from nol303.verifier import ProbeTelemetry


def test_build_takedown_kit_builds_registrar_cloudflare_aduankonten_and_cekrekening():
    ev = {
        "seed_domain": "1-slot365.com",
        "found_at": "2026-12-05T19:30:00+07:00",
        "http_status": 200,
        "a_records": ["104.21.41.171", "172.67.191.190"],
        "ns_records": ["arturo.ns.cloudflare.com", "kristina.ns.cloudflare.com"],
        "response_headers": {"server": "cloudflare", "cf-ray": "abc123-SIN"},
        "registrar": "NameCheap, Inc.",
        "abuse_email": "abuse@namecheap.com",
        "urlscan_permalink": "https://urlscan.io/result/uuid-1/",
        "quotes": ["SLOT365 Slot Gacor Tiap Hari, Sensasi Maxwin 365 Hari"],
        "mirror_domains": ["slot365.tech"],
        "payments": {
            "banks": [{"bank": "BCA", "account": "7390118842", "owner": "PT Contoh"}],
            "ewallets": [{"provider": "DANA", "number": "081288991122", "owner": "SLOT365"}],
            "qris_nmids": ["ID2024000111222"],
            "va_prefixes": ["3901"],
        },
        "deep_public": {
            "git": {"exposed": True, "url": "https://1-slot365.com/.git/config"},
            "env": {"exposed": False},
        },
    }
    kit = build_takedown_kit(ev, team="Tim Nol303", contact="ketua@example.com")
    assert kit["seed_domain"] == "1-slot365.com"
    channels = {r["channel"]: r for r in kit["rails"]}
    assert "registrar" in channels
    assert channels["registrar"]["to"] == "abuse@namecheap.com"
    assert "mailto:abuse@namecheap.com" in channels["registrar"]["mailto_uri"]
    assert "1-slot365.com" in channels["registrar"]["body"]
    assert "/.git/config" in channels["registrar"]["body"]
    assert "cloudflare" in channels
    assert "cloudflare.com/trust-hub/reporting-abuse" in channels["cloudflare"]["portal_url"]
    assert "aduankonten" in channels
    assert "aduankonten.id" in channels["aduankonten"]["portal_url"]
    assert "cekrekening" in channels
    assert "7390118842" in channels["cekrekening"]["body"]


def test_check_takedown_effect_detects_nxdomain_isp_block_and_active():
    def doh_nxdomain(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"Status": 3})

    def probe_down(urls, settings):
        return [
            ProbeTelemetry(
                raw_url=urls[0],
                canonical_key="dead.example",
                submit_url="https://dead.example",
                valid=True,
                error="Could not resolve host",
                network_stage="dns",
                curl_code=6,
                http_status=0,
                primary_ip="",
                system_ips=[],
                doh_ips=[],
                isp_dns_mismatch=False,
                redirect_hops=[],
                final_url="",
                tls_issuer="",
                tls_subject="",
                latency_ms=10,
                body="",
            )
        ]

    with httpx.Client(transport=httpx.MockTransport(doh_nxdomain)) as client:
        res_nx = check_takedown_effect("dead.example", settings=Settings(), http_client=client, probe_runner=probe_down)
    assert res_nx["effect_status"] == "nxdomain"
    assert res_nx["suggested_item_code"] == "ACT_NXDOMAIN"

    def doh_ok(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "104.21.1.1"}]})

    def probe_blocked(urls, settings):
        return [
            ProbeTelemetry(
                raw_url=urls[0],
                canonical_key="blocked.example",
                submit_url="https://blocked.example",
                valid=True,
                error="",
                network_stage="ok",
                curl_code=0,
                http_status=200,
                primary_ip="127.0.0.1",
                system_ips=["127.0.0.1"],
                doh_ips=["104.21.1.1"],
                isp_dns_mismatch=True,
                redirect_hops=["https://lamanlabuh.aduankonten.id/"],
                final_url="https://lamanlabuh.aduankonten.id/",
                tls_issuer="",
                tls_subject="",
                latency_ms=15,
                body="<html><title>Situs Diblokir Komdigi</title></html>",
            )
        ]

    with httpx.Client(transport=httpx.MockTransport(doh_ok)) as client:
        res_blk = check_takedown_effect("blocked.example", settings=Settings(), http_client=client, probe_runner=probe_blocked)
    assert res_blk["effect_status"] == "isp_blocked"
    assert res_blk["suggested_item_code"] == "ACT_BLOCK"


def test_analysis_ranks_payment_and_domain_weakness_and_flags_cloudflare():
    ev = {
        "seed_domain": "bosgacor-sultan.com",
        "found_at": "2026-12-06T09:00:00+07:00",
        "http_status": 200,
        "a_records": ["104.21.41.171"],
        "ns_records": ["arturo.ns.cloudflare.com", "kristina.ns.cloudflare.com"],
        "response_headers": {"server": "cloudflare", "cf-ray": "abc123-SIN"},
        "registrar": "NameCheap, Inc.",
        "abuse_email": "abuse@namecheap.com",
        "quotes": ["Slot Gacor Maxwin Tiap Hari", "Deposit via QRIS Instan"],
        "mirror_domains": ["bosgacor.tech", "bosgacor-max.win"],
        "payments": {
            "banks": [
                {"bank": "BCA", "account": "7390118842", "owner": "PT Contoh"},
                {"bank": "BRI", "account": "5201123456", "owner": "PT Contoh"},
            ],
            "ewallets": [{"provider": "DANA", "number": "081288991122", "owner": "BOSGACOR"}],
            "qris_nmids": ["ID2024000111222"],
            "va_prefixes": ["3901"],
        },
        "deep_public": {"git": {"exposed": True, "url": "https://bosgacor-sultan.com/.git/config"}},
    }
    kit = build_takedown_kit(ev)
    analysis = kit["analysis"]
    ranked = analysis["ranked_rails"]
    rails = [c["rail"] for c in ranked]
    assert rails[0] == "payment_gateway"
    assert "registrar" in rails and "cekrekening" in rails and "cloudflare" in rails
    assert [c["weakness_rank"] for c in ranked] == list(range(1, len(ranked) + 1))
    reg = next(c for c in ranked if c["rail"] == "registrar")
    assert any("unsweepable" in r or "bocor" in r for r in reg["reasons"])
    cf = next(c for c in ranked if c["rail"] == "cloudflare")
    assert cf["reasons"]
    tg = analysis["targets"]
    assert tg["abuse_email"] == "abuse@namecheap.com"
    assert tg["network_owner"] == "cloudflare"
    assert tg["unique_pay_accounts"] == 3
    assert "ekor uang" in kit["headline"]


def test_analysis_without_active_evidence_still_returns_clean_structure():
    kit = build_takedown_kit({"seed_domain": "quiet.example"})
    analysis = kit["analysis"]
    assert analysis["targets"]["abuse_email"] == "-"
    assert isinstance(analysis["ranked_rails"], list)
    assert analysis["headline"]
