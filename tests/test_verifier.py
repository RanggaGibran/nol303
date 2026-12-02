import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx

from nol303.config import Settings
from nol303.normalizer import normalize_url
from nol303.storage import Database
from nol303.verifier import (
    ProbeTelemetry,
    classify_telemetry,
    is_isp_block_page,
    run_probe_binary,
    run_verification,
    score_page,
)


def _make_telemetry(**overrides) -> ProbeTelemetry:
    base = dict(
        raw_url="https://contoh.example",
        canonical_key="contoh.example",
        submit_url="https://contoh.example",
        valid=True,
        error="",
        network_stage="ok",
        curl_code=0,
        http_status=200,
        primary_ip="1.2.3.4",
        system_ips=["1.2.3.4"],
        doh_ips=["1.2.3.4"],
        isp_dns_mismatch=False,
        redirect_hops=[],
        final_url="https://contoh.example/",
        tls_issuer="Let's Encrypt",
        tls_subject="CN=contoh.example",
        latency_ms=42,
        body="",
    )
    base.update(overrides)
    return ProbeTelemetry(**base)


def test_is_isp_block_page_detects_komdigi_lamanlabuh():
    assert is_isp_block_page("https://lamanlabuh.aduankonten.id/", "Situs Diblokir", "")
    assert is_isp_block_page("https://internetpositif.uzone.id/", "Internet Positif", "Akses diblokir Kominfo")
    assert not is_isp_block_page("https://slotgacor88.example/", "Slot Gacor Maxwin", "Daftar RTP")


def test_score_page_separates_news_article_from_active_gambling():
    status_news, _, _, _ = score_page(
        "https://portalberita.id/komdigi-blokir-situs-slot-gacor",
        "Komdigi Blokir Ribuan Situs Slot Gacor dan Togel Online",
        "Berita nasional penindakan judi online oleh kementerian.",
        "Jakarta - Redaksi melaporkan langkah aparat memblokir judi slot gacor dan togel menurut siaran pers.",
    )
    assert status_news == "false_positive"

    status_judol, cat_judol, conf_judol, _ = score_page(
        "https://maxwin77.example/",
        "MAXWIN77 Situs Slot Gacor Hari Ini Daftar Login RTP Live",
        "Link alternatif daftar deposit pulsa qris tanpa potongan",
        "Login Daftar Deposit Minimal 10rb Withdraw Cepat Slot Gacor Maxwin Zeus Pragmatic RTP Live",
    )
    assert status_judol == "verified_positive"
    assert cat_judol == "judol"
    assert conf_judol >= 0.75


def test_classify_403_with_strong_domain_as_needs_review():
    tel = _make_telemetry(
        raw_url="https://slotgacor99.example",
        canonical_key="slotgacor99.example",
        submit_url="https://slotgacor99.example",
        http_status=403,
        final_url="https://slotgacor99.example/",
        body="<html><title>Just a moment...</title><body>Cloudflare</body></html>",
    )
    out = classify_telemetry(tel, Settings(), use_ai=False)
    assert out.status == "needs_review"
    assert out.http_status == 403


def test_classify_3xx_redirector_and_extracts_final_url():
    tel = _make_telemetry(
        raw_url="https://bridge.example",
        canonical_key="bridge.example",
        submit_url="https://bridge.example",
        http_status=200,
        redirect_hops=["https://slotbaru88.example/"],
        final_url="https://slotbaru88.example/",
        body="<html><title>SLOTBARU88 Daftar Login Slot Gacor Maxwin</title><body>Deposit QRIS RTP Live Withdraw</body></html>",
    )
    out = classify_telemetry(tel, Settings(), use_ai=False)
    assert out.is_redirector is True
    assert out.final_url == "https://slotbaru88.example/"
    assert "https://slotbaru88.example/" in out.discovered_links


def test_classify_isp_blocked_from_dns_or_block_page():
    tel = _make_telemetry(
        raw_url="https://terblokir.example",
        canonical_key="terblokir.example",
        submit_url="https://terblokir.example",
        isp_dns_mismatch=True,
        redirect_hops=["https://lamanlabuh.aduankonten.id/"],
        final_url="https://lamanlabuh.aduankonten.id/",
        body="<html><title>Situs Diblokir Komdigi</title></html>",
    )
    out = classify_telemetry(tel, Settings(), use_ai=False)
    assert out.isp_blocked is True
    assert out.is_redirector is False


def test_classify_uses_ai_when_ambiguous_and_configured():
    called = False

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        payload = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "status": "verified_positive",
                                "category": "pinjol",
                                "confidence": 0.88,
                                "reason": "penawaran pinjaman cepat ilegal",
                            }
                        )
                    }
                }
            ]
        }
        return httpx.Response(200, json=payload)

    tel = _make_telemetry(
        raw_url="https://solusikeuangan.example",
        canonical_key="solusikeuangan.example",
        submit_url="https://solusikeuangan.example",
        final_url="https://solusikeuangan.example/",
        body="<html><title>Solusi Keuangan</title><body>Ajukan pinjaman dengan bunga harian proses mudah.</body></html>",
    )
    settings = Settings(ai_base_url="https://api.ai.test/v1", ai_api_key="test-key", ai_model="deepseek")
    with httpx.Client(transport=httpx.MockTransport(handler)) as ai_client:
        out = classify_telemetry(tel, settings, use_ai=True, ai_client=ai_client)
    assert called is True
    assert out.status == "verified_positive"
    assert out.category == "pinjol"
    assert out.confidence >= 0.8


def test_real_cpp_probe_binary_integration():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<html><title>SLOT777 Gacor Maxwin</title><body>Daftar Login Deposit QRIS RTP Live</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()

    settings = Settings(probe_bin=Path("native/build/nol303-probe"))
    results = run_probe_binary([f"http://127.0.0.1:{port}/"], settings, allow_local=True)
    server.server_close()

    assert len(results) == 1
    tel = results[0]
    assert tel.network_stage == "ok"
    assert tel.http_status == 200
    assert tel.latency_ms >= 0

    out = classify_telemetry(tel, settings, use_ai=False)
    assert out.status == "verified_positive"
    assert out.category == "judol"


def test_run_verification_upserts_redirect_target_into_db(tmp_path: Path):
    db = Database(tmp_path / "v.db")
    db.init_schema()
    db.upsert_candidates([(normalize_url("https://bridge.example"), "manual", None)])

    def fake_probe(urls: list[str], settings: Settings) -> list[ProbeTelemetry]:
        return [
            _make_telemetry(
                raw_url=urls[0],
                canonical_key="bridge.example",
                submit_url="https://bridge.example",
                redirect_hops=["https://slotbaru88.example/"],
                final_url="https://slotbaru88.example/",
                body="<html><title>SLOTBARU88 Daftar Login Slot Gacor Maxwin</title><body>Deposit QRIS Withdraw</body></html>",
            )
        ]

    counts = run_verification(db, Settings(), limit=10, use_ai=False, probe_runner=fake_probe)
    assert sum(counts.values()) == 1
    assert db.get_candidate("slotbaru88.example") is not None
    rec = db.get_candidate("bridge.example")
    assert rec is not None
    assert rec.network_stage == "ok"
    assert rec.latency_ms == 42


def test_score_page_rejects_editorial_news_with_navbar_and_substrings():
    # Substring false positives: judicial, timeslot, rtp in technical doc + nav chrome
    st1, _, _, _ = score_page(
        "https://fh.kampus.ac.id/kajian-judicial-review",
        "Kajian Judicial Review Mahasiswa Hukum",
        "Fakultas Hukum Universitas",
        "Daftar Login Livechat Menu Utama Diskusi judicial review peraturan perundang-undangan.",
    )
    assert st1 == "false_positive"

    st2, _, _, _ = score_page(
        "https://docs.telko.id/voip-rtp-timeslot",
        "Konfigurasi RTP dan Timeslot pada VoIP",
        "Dokumentasi jaringan",
        "Penjelasan teknis alokasi timeslot dan protokol RTP pada jaringan VoIP.",
    )
    assert st2 == "false_positive"

    # News portal article reporting Komdigi blocking gambling with Daftar/Login/Livechat nav
    st3, _, _, _ = score_page(
        "https://newsportal.id/komdigi-blokir-judi-slot-gacor",
        "Komdigi Blokir Ribuan Situs Slot Gacor dan Togel",
        "Siaran pers penindakan judi online oleh kementerian.",
        "Daftar Login Livechat Redaksi melaporkan langkah aparat Komdigi memblokir situs judi slot gacor dan togel.",
    )
    assert st3 == "false_positive"


def test_classify_403_komdigi_block_page_prioritizes_isp_block():
    tel = _make_telemetry(
        raw_url="https://komdigiblok.example",
        canonical_key="komdigiblok.example",
        submit_url="https://komdigiblok.example",
        http_status=403,
        redirect_hops=["https://lamanlabuh.aduankonten.id/"],
        final_url="https://lamanlabuh.aduankonten.id/",
        body="<html><title>Situs Diblokir Komdigi</title></html>",
    )
    out = classify_telemetry(tel, Settings(), use_ai=False)
    assert out.isp_blocked is True
    assert out.reason == "redirected to Komdigi/ISP block page"


def test_run_probe_binary_handles_latin1_bytes_from_real_http_server():
    class Latin1Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<html><title>Test \xa9 2026</title><body>Daftar Login Slot Gacor Maxwin Deposit QRIS</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=iso-8859-1")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Latin1Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()

    settings = Settings(probe_bin=Path("native/build/nol303-probe"))
    results = run_probe_binary([f"http://127.0.0.1:{port}/"], settings, allow_local=True)
    server.server_close()

    assert len(results) == 1
    assert results[0].http_status == 200
    assert "Test" in results[0].body


def test_run_probe_binary_handles_unicode_line_separators():
    class SepHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = "<html><title>Test\u0085Line\u2028Sep\u2029End</title><body>Slot Gacor Maxwin Deposit QRIS</body></html>".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), SepHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()

    settings = Settings(probe_bin=Path("native/build/nol303-probe"))
    results = run_probe_binary([f"http://127.0.0.1:{port}/"], settings, allow_local=True)
    server.server_close()

    assert len(results) == 1
    assert results[0].http_status == 200
    assert "Test" in results[0].body


def test_score_page_rejects_static_asset_paths_and_non_indonesian_casino_blogs():
    st_img, _, _, _ = score_page(
        "https://togel1th.com/Mitratogel.webp",
        "Mitratogel",
        "",
        "Daftar Togel Toto Bandar Judi Slot Gacor",
    )
    assert st_img == "false_positive"

    st_map, _, _, _ = score_page(
        "https://1300inflate.com.au/sitemap",
        "Sitemap Slot",
        "",
        "Slot Gacor Deposit QRIS Pragmatic",
    )
    assert st_map == "false_positive"

    st_uk, _, _, _ = score_page(
        "https://britishicehockey.co.uk/non-gamstop-casinos",
        "Best Non-GamStop Casinos UK",
        "Top online casinos without gamstop restrictions",
        "Compare online casinos, baccarat, slot, pragmatic play, deposit bonus and rtp payout rates.",
    )
    assert st_uk == "false_positive"

    st_fr, _, _, _ = score_page(
        "https://cnrm-game.fr/casino-sans-kyc",
        "Meilleur Casino Sans KYC en Ligne",
        "",
        "Jouer au casino en ligne, baccarat, pragmatic play, slot et rtp eleve.",
    )
    assert st_fr == "false_positive"

    st_my, _, _, _ = score_page(
        "https://patek99.asia/",
        "PATEK99 | Trusted Online Casino Malaysia | Free Credit",
        "Log Masuk Dapatkan 688MYR",
        "Log Masuk slot casino baccarat pragmatic deposit rtp daftar kebajikan sukan.",
    )
    assert st_my == "false_positive"

    st_oma, cat_oma, _, _ = score_page(
        "https://omacuansedap.com/",
        "OmaCuan | Situs Betting Online dengan Game Terlengkap di Indonesia",
        "Selamat Datang di OmaCuan",
        "Beranda Daftar Live Chat Slot Casino Togel Deposit Withdraw",
    )
    assert st_oma == "verified_positive"
    assert cat_oma == "judol"

    st_hacked_id, cat_id, _, _ = score_page(
        "https://nastatku-usti.cz/",
        "Bandar Slot Gacor Terpercaya",
        "Situs judi online resmi Indonesia",
        "Daftar slot gacor maxwin deposit qris tanpa potongan pragmatic pgsoft togel.",
    )
    assert st_hacked_id == "verified_positive"
    assert cat_id == "judol"
