from pathlib import Path

import httpx
from PIL import Image

from nol303.config import Settings
from nol303.evidence import (
    capture_screenshot_with_banner,
    collect_seed_evidence,
    extract_html_intelligence,
    favicon_mmh3_hash,
    mmh3_hash32,
    probe_public_deep_paths,
)
from nol303.normalizer import normalize_url
from nol303.storage import Database
from nol303.verifier import ProbeTelemetry


def test_mmh3_hash32_and_favicon_hash_match_shodan_convention():
    assert mmh3_hash32(b"") == 0
    assert mmh3_hash32(b"hello") == 613153351
    h1 = favicon_mmh3_hash(b"PNGDATA_TEST_FAVICON")
    h2 = favicon_mmh3_hash(b"PNGDATA_TEST_FAVICON")
    assert isinstance(h1, int)
    assert h1 == h2


def test_extract_html_intelligence_finds_trackers_payments_quotes_and_mirrors():
    html = """
    <html>
      <head>
        <title>SLOT123 | Slot Gacor Maxwin Link Alternatif</title>
        <meta name="generator" content="WordPress 6.6">
        <link rel="icon" href="/favicon.ico">
        <script src="https://www.googletagmanager.com/gtag/js?id=G-7XK9QW2LMP"></script>
        <script src="https://www.googletagmanager.com/gtm.js?id=GTM-5TQ8ZRD"></script>
        <script data-ad-client="ca-pub-4192837561029384"></script>
        <script>fbq('init', '112233445566778');</script>
      </head>
      <body>
        <p>Slot Gacor Hari Ini WD Cepat 1 Menit Minimal Deposit Rp10.000 Pasaran Singapore Hongkong Sydney Pragmatic PG Soft</p>
        <a href="https://mirror-satu.net/daftar?clickid=7f31c8" rel="sponsored nofollow">Link Alternatif 1</a>
        <a href="https://mirror-dua.org/login?ref=slot123">Link Alternatif 2</a>
        <a href="https://d123.cloudfront.net/login">CDN</a>
        <a href="https://telegram.me/slot123">Telegram</a>
        <div>Bank BCA 7390118842 a/n PT Sinar Kemenangan</div>
        <div>DANA 0812-8899-1122</div>
        <div>QRIS NMID ID2024339812001 VA 3901 0812 8899 1122</div>
        <footer>Berlisensi resmi PAGCOR 18+ <a href="/terms">Syarat</a></footer>
      </body>
    </html>
    """
    intel = extract_html_intelligence("https://contoh-slot123.xyz/", html)
    assert intel["favicon_url"] == "https://contoh-slot123.xyz/favicon.ico"
    assert "G-7XK9QW2LMP" in intel["tracker_ids"]
    assert "GTM-5TQ8ZRD" in intel["tracker_ids"]
    assert "ca-pub-4192837561029384" in intel["tracker_ids"]
    assert "112233445566778" in intel["tracker_ids"]
    assert intel["adsense_ids"] == ["ca-pub-4192837561029384"]
    assert "slot" in intel["keywords"]
    assert "pragmatic" in intel["providers"]
    assert "singapore" in intel["pasaran"]
    assert set(intel["mirror_domains"]) == {"mirror-satu.net", "mirror-dua.org"}
    assert any("7390118842" in b["account"] for b in intel["payments"]["banks"])
    assert any("081288991122" in e["number"] for e in intel["payments"]["ewallets"])
    assert "ID2024339812001" in intel["payments"]["qris_nmids"]
    assert "3901" in intel["payments"]["va_prefixes"]
    assert intel["sponsored_links"] is True
    assert "ref" in intel["affiliate_params"]
    assert "clickid" in intel["affiliate_params"]
    assert intel["legal_claims"]
    assert intel["quotes"]


def test_probe_public_deep_paths_requires_real_signatures_not_soft_404():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/.git/config":
            return httpx.Response(200, text="[core]\n\trepositoryformatversion = 0\n")
        if req.url.path == "/.env":
            return httpx.Response(200, text="<html>Soft 404 Slot Page</html>")
        if req.url.path == "/storage/logs/laravel.log":
            return httpx.Response(200, text="[2026-12-05 06:58:12] production.ERROR: Bet failed user_id=12")
        if req.url.path == "/uploads/":
            return httpx.Response(200, text="<html><title>Index of /uploads/</title><h1>Index of /uploads/</h1></html>")
        if req.url.path == "/backup.sql":
            return httpx.Response(200, text="-- MySQL dump 10.13\nCREATE TABLE `users` (`id` int);\n")
        if req.url.path == "/app.js.map":
            return httpx.Response(200, text='{"version":3,"sources":["app.ts"],"mappings":"AAAA"}')
        if req.url.path == "/adminer.php":
            return httpx.Response(200, text="<html><title>Adminer 4.8</title><form><input name='auth[username]'></form></html>")
        return httpx.Response(404, text="Not Found")

    html = '<html><head><script src="/app.js"></script></head><body>ok</body></html>'
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = probe_public_deep_paths("https://target.example", html=html, client=client)
    assert res["git"]["exposed"] is True
    assert res["env"]["exposed"] is False
    assert res["log"]["exposed"] is True
    assert res["dirlist"]["exposed"] is True
    assert res["sql"]["exposed"] is True
    assert res["sourcemap"]["exposed"] is True
    assert res["pma"]["exposed"] is True


def test_collect_seed_evidence_combines_http_doh_rdap_and_signals(tmp_path: Path):
    def http_handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "dns-query" in url:
            rtype = req.url.params.get("type", "A")
            if rtype == "NS":
                return httpx.Response(200, json={"Answer": [{"data": "ns1.cf.net."}, {"data": "ns2.cf.net."}]})
            return httpx.Response(200, json={"Answer": [{"data": "104.21.1.1"}]})
        if "rdap.org" in url:
            return httpx.Response(
                200,
                json={
                    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Namecheap, Inc."]]]}],
                    "events": [{"eventAction": "registration", "eventDate": "2024-08-01T00:00:00Z"}],
                },
            )
        if "urlscan.io" in url:
            return httpx.Response(200, json={"results": [{"task": {"uuid": "scan-123"}}]})
        if "crt.sh" in url:
            return httpx.Response(200, json=[{"name_value": "contoh-slot123.xyz\nmirror-satu.net"}])
        if url.endswith("/favicon.ico"):
            return httpx.Response(200, content=b"FAKEICO")
        return httpx.Response(404, text="")

    main_html = """
    <html><head><title>SLOT123 Gacor Maxwin</title>
    <script src="https://www.googletagmanager.com/gtag/js?id=G-ABC12345"></script></head>
    <body>Slot Gacor Hari Ini Daftar Deposit QRIS NMID ID20240000111222
    <a href="https://mirror-satu.net">Alternatif 1</a>
    <a href="https://mirror-dua.net">Alternatif 2</a>
    </body></html>
    """

    def fake_probe(urls, settings):
        return [
            ProbeTelemetry(
                raw_url=urls[0],
                canonical_key="contoh-slot123.xyz",
                submit_url="https://contoh-slot123.xyz",
                valid=True,
                error="",
                network_stage="ok",
                curl_code=0,
                http_status=200,
                primary_ip="104.21.1.1",
                system_ips=["104.21.1.1"],
                doh_ips=["104.21.1.1"],
                isp_dns_mismatch=False,
                redirect_hops=[],
                final_url="https://contoh-slot123.xyz/",
                tls_issuer="Let's Encrypt",
                tls_subject="CN=contoh-slot123.xyz",
                latency_ms=40,
                body=main_html,
            )
        ]

    db = Database(tmp_path / "ev.db")
    db.init_schema()
    db.upsert_candidates([(normalize_url("https://contoh-slot123.xyz"), "urlscan", None)])
    with httpx.Client(transport=httpx.MockTransport(http_handler)) as client:
        ev = collect_seed_evidence(
            "https://www.Contoh-Slot123.xyz/login",
            settings=Settings(probe_bin=None),
            db=db,
            out_dir=tmp_path / "out",
            take_screenshots=False,
            http_client=client,
            probe_runner=fake_probe,
        )
    assert ev["seed_domain"] == "contoh-slot123.xyz"
    assert ev["registrar"] == "Namecheap, Inc."
    assert ev["ns_records"] == ["ns1.cf.net", "ns2.cf.net"]
    assert ev["urlscan_permalink"] == "https://urlscan.io/result/scan-123/"
    assert "mirror-satu.net" in ev["san_domains"]
    assert isinstance(ev["favicon_mmh3"], int)


def test_capture_screenshot_with_banner_handles_missing_browser_and_adds_banner(tmp_path: Path, monkeypatch):
    assert capture_screenshot_with_banner("https://a.example", tmp_path / "x.png", chromium_bin=tmp_path / "none") is None

    fake_bin = tmp_path / "fake-chrome"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

    def fake_run(cmd, **kwargs):
        for arg in cmd:
            if str(arg).startswith("--screenshot="):
                raw_path = Path(str(arg).split("=", 1)[1])
                Image.new("RGB", (640, 360), color=(240, 240, 240)).save(raw_path)

        class Res:
            returncode = 0

        return Res()

    monkeypatch.setattr("nol303.evidence.subprocess.run", fake_run)
    out = capture_screenshot_with_banner("https://a.example", tmp_path / "shot.png", chromium_bin=fake_bin)
    assert out is not None and out.is_file()
    with Image.open(out) as im:
        assert im.height > 360


def test_extract_html_intelligence_ignores_unrelated_login_or_daftar_links():
    html = """
    <html><head><title>Web Desa</title></head><body>
      <a href="https://fleursplace.com/login">Login Member</a>
      <a href="https://contoh-blog.org/daftar">Daftar Artikel</a>
      <a href="https://slot88-mirror.net/login">Login Slot</a>
      <a href="https://situs-alt.org/go">Link Alternatif</a>
    </body></html>
    """
    intel = extract_html_intelligence("https://target.example/", html)
    assert "fleursplace.com" not in intel["mirror_domains"]
    assert "contoh-blog.org" not in intel["mirror_domains"]
    assert set(intel["mirror_domains"]) == {"slot88-mirror.net", "situs-alt.org"}


def test_bot_challenge_and_dead_page_detectors():
    from nol303.evidence import is_bot_challenge, is_dead_page

    assert is_bot_challenge(403, "<html><title>Vercel Security Checkpoint</title></html>") is True
    assert is_bot_challenge(200, "<html><title>Just a moment...</title></html>") is True
    assert is_bot_challenge(200, "<html><title>SLOT88 Gacor</title></html>") is False

    assert is_dead_page(404, "The deployment could not be found on Vercel.\nDEPLOYMENT_NOT_FOUND") is True
    assert is_dead_page(200, "<html><title>404: NOT_FOUND</title></html>") is True
    assert is_dead_page(200, "<html><title>SLOT88</title><body>Slot Gacor Maxwin</body></html>") is False
