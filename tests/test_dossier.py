import json
from pathlib import Path

from PIL import Image
from pypdf import PdfReader

from nol303.dossier import OFFICIAL_ITEM_POINTS, build_submission_bundle
from nol303.storage import ClusterRecord


def test_build_submission_bundle_generates_synced_claims_and_text_pdf(tmp_path: Path):
    shot = tmp_path / "home.png"
    Image.new("RGB", (800, 450), color=(30, 40, 50)).save(shot)

    cluster = ClusterRecord(
        cluster_id="CL-0001",
        lead_domain="contoh-slot123.xyz",
        members=["contoh-slot123.xyz", "slot123-login.com", "slot123-rtp.net"],
        member_count=3,
        signal_classes=["content_tracker", "certificate", "infrastructure"],
        shared_evidence={"favicon_mmh3": [-1288473911], "trackers": ["G-7XK9QW2LMP"], "ns_pair": ["ns1.cf.net,ns2.cf.net"]},
        provisional_score=18,
        updated_at="2026-12-05T14:20:00+07:00",
    )

    evidence = {
        "seed_domain": "contoh-slot123.xyz",
        "category_claim": "judol",
        "found_at": "2026-12-05T14:20:00+07:00",
        "http_status": 200,
        "response_headers": {"server": "cloudflare", "content-type": "text/html"},
        "a_records": ["104.21.44.18"],
        "ns_records": ["dana.ns.cloudflare.com", "west.ns.cloudflare.com"],
        "tls_issuer": "Let's Encrypt",
        "registrar": "Namecheap, Inc.",
        "abuse_email": "abuse@namecheap.com",
        "urlscan_permalink": "https://urlscan.io/result/8f3c21a4/",
        "title": "SLOT123 | Slot Gacor Maxwin",
        "keywords": ["slot", "gacor", "maxwin", "rtp", "deposit", "withdraw"],
        "providers": ["pragmatic", "pg soft"],
        "pasaran": ["singapore", "hongkong"],
        "quotes": ["Slot Gacor Hari Ini WD Cepat 1 Menit", "Minimal Deposit Rp10.000"],
        "cms_hints": ["Cloudflare CDN"],
        "mirror_domains": ["slot123-login.com", "slot123-rtp.net"],
        "favicon_mmh3": -1288473911,
        "tracker_ids": ["G-7XK9QW2LMP", "ca-pub-4192837561029384"],
        "adsense_ids": ["ca-pub-4192837561029384"],
        "affiliate_params": ["clickid"],
        "sponsored_links": True,
        "redirect_hops": ["https://go.link/abc", "https://contoh-slot123.xyz/"],
        "san_domains": ["contoh-slot123.xyz", "slot123-login.com"],
        "payments": {
            "banks": [{"bank": "BCA", "account": "7390118842", "owner": "PT Sinar"}],
            "ewallets": [{"provider": "DANA", "number": "081288991122", "owner": "SLOT123"}],
            "qris_nmids": ["ID2024339812001"],
            "va_prefixes": ["3901"],
            "min_deposit": "Rp10.000",
        },
        "legal_claims": ["Berlisensi resmi PAGCOR", "18+"],
        "deep_public": {"git": {"exposed": False}, "env": {"exposed": False}},
        "isp_blocked": False,
        "screenshots": {"home": str(shot)},
        "cluster": cluster,
        "tools_used": ["nol303-probe", "crt.sh", "urlscan.io"],
        "ai_used": [],
        "abuse_tickets": [{"target": "Namecheap", "ref_id": "HS-2291-XYZ", "type": "ACT_TICKET"}],
    }

    res = build_submission_bundle(
        evidence,
        output_dir=tmp_path / "sub1",
        team="Garuda Null",
        contact="ketua@example.com",
        submission_id="SUB-000123",
    )

    claims_path = Path(res["claims_path"])
    pdf_path = Path(res["pdf_path"])
    assert claims_path.is_file() and pdf_path.is_file()
    assert pdf_path.stat().st_size <= 25 * 1024 * 1024

    claims_data = json.loads(claims_path.read_text(encoding="utf-8"))
    assert claims_data["submission_id"] == "SUB-000123"
    assert claims_data["seed_domain"] == "contoh-slot123.xyz"
    item_codes = {c["item_code"] for c in claims_data["claims"]}
    assert item_codes.issubset(set(OFFICIAL_ITEM_POINTS))
    assert "EVID_BASIC" in item_codes
    assert "KLASTER_SIG2" in item_codes
    assert "KLASTER_3" in item_codes
    assert "PAY_BANK" in item_codes
    assert "PAY_QRIS" in item_codes
    assert "PAY_VA" in item_codes
    assert "ADS_NETWORK" in item_codes
    assert "DEEP_ENV" not in item_codes
    assert res["capped_score"] == 20

    reader = PdfReader(str(pdf_path))
    assert len(reader.pages) >= 5
    page2_text = reader.pages[1].extract_text()
    assert "SUB-000123" in page2_text
    assert "contoh-slot123.xyz" in page2_text

    # Every claimed item's evidence_page must map to a valid PDF page containing its section content.
    for claim in claims_data["claims"]:
        pg = claim["evidence_page"]
        assert 1 <= pg <= len(reader.pages)
        page_text = reader.pages[pg - 1].extract_text()
        assert len(page_text.strip()) > 30


def test_build_submission_bundle_skips_ads_redirect_when_decoy_wikipedia(tmp_path: Path):
    ev = {
        "seed_domain": "decoy-slot.example",
        "category_claim": "judol",
        "found_at": "2026-12-05T10:00:00+07:00",
        "http_status": 403,
        "response_headers": {"server": "haproxy"},
        "a_records": ["1.2.3.4"],
        "redirect_hops": ["https://www.wikipedia.org/"],
        "tools_used": ["nol303-probe"],
        "ai_used": [],
    }
    res = build_submission_bundle(ev, output_dir=tmp_path / "decoy", submission_id="SUB-DECOY")
    codes = {c["item_code"] for c in res["claims_data"]["claims"]}
    assert "ADS_REDIRECT" not in codes


def test_build_submission_bundle_claims_new_deep_items_and_multirail_actions(tmp_path: Path):
    ev = {
        "seed_domain": "deep-target.xyz",
        "category_claim": "judol",
        "found_at": "2026-12-05T19:30:00+07:00",
        "http_status": 200,
        "response_headers": {"server": "nginx"},
        "a_records": ["1.2.3.4"],
        "keywords": ["slot", "gacor"],
        "quotes": ["Slot Gacor Hari Ini"],
        "deep_public": {
            "log": {"exposed": True, "url": "https://deep-target.xyz/storage/logs/laravel.log", "status": 200, "excerpt": "production.ERROR"},
            "dirlist": {"exposed": True, "url": "https://deep-target.xyz/uploads/", "status": 200, "excerpt": "Index of /uploads/"},
            "sourcemap": {"exposed": True, "url": "https://deep-target.xyz/app.js.map", "status": 200, "excerpt": '{"version":3}'},
            "sql": {"exposed": True, "url": "https://deep-target.xyz/backup.sql", "status": 200, "excerpt": "CREATE TABLE"},
            "pma": {"exposed": True, "url": "https://deep-target.xyz/adminer.php", "status": 200, "excerpt": "Adminer"},
        },
        "abuse_tickets": [{"target": "Namecheap", "ref_id": "NC-555"}],
        "aduan_refs": [{"target": "Komdigi", "ref_id": "AK-999"}],
        "tools_used": ["nol303-probe"],
        "ai_used": [],
    }
    res = build_submission_bundle(ev, output_dir=tmp_path / "deep_out", submission_id="SUB-DEEP")
    codes = {c["item_code"] for c in res["claims_data"]["claims"]}
    assert {"DEEP_LOG", "DEEP_DIRLIST", "DEEP_SOURCEMAP", "DEEP_SQL", "DEEP_PMA", "ACT_MULTIRAIL"}.issubset(codes)
    # Only highest milestone ACT_* should appear (ACT_MULTIRAIL, not both ACT_TICKET and ACT_ADUAN).
    assert "ACT_TICKET" not in codes
    assert "ACT_ADUAN" not in codes
    assert res["capped_score"] == 20


def test_build_submission_bundle_renders_identity_data_and_claimed_investigation_items(tmp_path: Path):
    ev = {
        "seed_domain": "bosgacor-sultan.com",
        "category_claim": "judol",
        "found_at": "2026-12-06T09:00:00+07:00",
        "http_status": 200,
        "response_headers": {"server": "cloudflare", "cf-ray": "abc-SIN"},
        "a_records": ["104.21.1.1"],
        "ns_records": ["arya.ns.cloudflare.com", "kai.ns.cloudflare.com"],
        "keywords": ["slot", "gacor"],
        "quotes": ["Slot Gacor Maxwin"],
        "mirror_domains": ["bosgacor.tech"],
        "deep_public": {"log": {"exposed": True, "url": "https://bosgacor-sultan.com/storage/logs/laravel.log", "status": 200, "excerpt": "stack trace"}},
        "investigation": {
            "identity": {
                "host": "bosgacor-sultan.com",
                "company": ["PT Sultan Hoki Abadi"],
                "npwp": ["01.234.567.8-901.000"],
                "email": ["admin@bosgacor-sultan.com"],
                "play_store": ["https://play.google.com/store/apps/details?id=com.bosgacor"],
                "registry": {"company": "https://ahu.go.id/pencarian/profil/PT%20Sultan", "play_store": "https://play.google.com/store/apps/details?id=com.bosgacor"},
            },
            "legal_inconsistency": {
                "licences": ["PAGCOR (Filipina)"],
                "inconsistent": True,
                "reasons": ["Situs berbahasa Indonesia mengklaim lisensi asing PAGCOR (Filipina)."],
            },
            "internal_data": {
                "laravel": {"exposed": True, "url": "https://bosgacor-sultan.com/telescope/requests", "status": 200, "engine": "laravel", "excerpt": '[{"method":"POST","uri":"/deposit"}]'},
            },
            "readable_records": ["laravel"],
        },
        "tools_used": ["nol303-probe"],
        "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh"],
    }
    res = build_submission_bundle(ev, output_dir=tmp_path / "inv_out", submission_id="SUB-INV")
    codes = {c["item_code"] for c in res["claims_data"]["claims"]}
    assert {"DEEP_DATA", "DEEP_SOURCE", "LEGAL_INCONSISTENT", "ADS_STORE"}.issubset(codes)
    assert res["claims_data"]["ai_used"] == ["deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh"]

    reader = PdfReader(str(res["pdf_path"]))
    full = "\n".join((p.extract_text() or "") for p in reader.pages)
    assert "PT Sultan Hoki Abadi" in full
    assert "PAGCOR" in full
    assert "telescope/requests" in full
    assert "deepseek/deepseek-v4.1-flash:uncensored" in full


def test_build_submission_bundle_skips_single_mirror_page_and_maps_internal_data_claims(tmp_path: Path):
    ev = {
        "seed_domain": "single-mirror.xyz",
        "category_claim": "judol",
        "found_at": "2026-12-06T09:00:00+07:00",
        "http_status": 200,
        "response_headers": {"server": "nginx"},
        "a_records": ["1.2.3.4"],
        "keywords": ["slot", "gacor"],
        "mirror_domains": ["fleursplace.com"],
        "investigation": {
            "identity": {},
            "legal_inconsistency": {"inconsistent": False, "reasons": [], "licences": []},
            "internal_data": {
                "laravel": {"exposed": True, "url": "https://single-mirror.xyz/telescope/requests", "status": 200, "engine": "laravel", "excerpt": '[{"uri":"/deposit"}]'},
            },
            "readable_records": ["laravel"],
        },
        "tools_used": ["nol303-probe"],
        "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh"],
    }
    res = build_submission_bundle(ev, output_dir=tmp_path / "single_mirror", submission_id="SUB-SM")
    codes = {c["item_code"] for c in res["claims_data"]["claims"]}
    assert "LINK_ALT" not in codes
    assert "DEEP_DATA" in codes
    assert "DEEP_SOURCE" in codes
    reader = PdfReader(str(res["pdf_path"]))
    full = "\n".join((p.extract_text() or "") for p in reader.pages)
    assert "Link Alternatif & Mirror Teridentifikasi" not in full
    assert "fleursplace.com" not in full


def test_validate_submission_bundle_enforces_portal_rules_and_redacts_secrets(tmp_path: Path):
    from datetime import datetime, timedelta, timezone
    from nol303.dossier import validate_submission_bundle

    now = datetime.now(timezone(timedelta(hours=7)))
    ev = {
        "seed_domain": "portal-test.xyz",
        "category_claim": "judol",
        "found_at": now.isoformat(timespec="seconds"),
        "http_status": 200,
        "response_headers": {"server": "nginx"},
        "a_records": ["1.2.3.4"],
        "keywords": ["slot", "gacor"],
        "payments": {
            "banks": [{"bank": "BCA", "account": "7390118842", "owner": "PT Sinar"}],
            "ewallets": [{"provider": "DANA", "number": "081288991122", "owner": "SLOT"}],
            "qris_nmids": ["ID2024339812001"],
            "va_prefixes": [],
        },
        "deep_public": {
            "env": {
                "exposed": True,
                "url": "https://portal-test.xyz/.env",
                "status": 200,
                "excerpt": "APP_ENV=production\nDB_DATABASE=slot_prod\nDB_PASSWORD=SuperSecret123\nNIK=3201234567890001\n",
            }
        },
        "investigation": {
            "identity": {
                "host": "portal-test.xyz",
                "company": ["PT Sinar Test"],
                "email": ["owner@portal-test.xyz"],
                "phone": ["081299998888"],
                "address": ["Jl. Sudirman No. 1 Jakarta"],
            },
            "legal_inconsistency": {"inconsistent": False, "reasons": [], "licences": []},
            "internal_data": {},
            "readable_records": [],
        },
        "tools_used": ["nol303-probe"],
        "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh"],
    }
    res = build_submission_bundle(ev, output_dir=tmp_path / "portal_ok", submission_id="SUB-PORTAL")
    pf = res["preflight"]
    assert pf["ready"] is True, pf["errors"]
    assert pf["warnings"] == []
    assert 0 < pf["claims_bytes"] <= 64 * 1024
    assert 0 < pf["pdf_bytes"] <= 25 * 1024 * 1024

    reader = PdfReader(str(res["pdf_path"]))
    full = "\n".join((p.extract_text() or "") for p in reader.pages)
    # Deposit payment owner & account MUST stay visible per portal rules, while secrets/NIK/address are redacted.
    assert "7390118842" in full
    assert "PT Sinar" in full
    assert "SuperSecret123" not in full
    assert "3201234567890001" not in full
    assert "Jl. Sudirman" not in full
    assert "owner@portal-test.xyz" not in full
    assert "081299998888" not in full

    # Negative test: stale found_at (>24h) fails preflight.
    stale_claims = json.loads(Path(res["claims_path"]).read_text(encoding="utf-8"))
    stale_claims["found_at"] = (now - timedelta(hours=30)).isoformat(timespec="seconds")
    stale_path = tmp_path / "stale_claims.json"
    stale_path.write_text(json.dumps(stale_claims), encoding="utf-8")
    pf_stale = validate_submission_bundle(stale_path, Path(res["pdf_path"]), now=now)
    assert pf_stale["ready"] is False
    assert any("24 jam" in e for e in pf_stale["errors"])


def test_dossier_renders_netra_ai_analysis_and_honest_integrity_note(tmp_path: Path):
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone(timedelta(hours=7)))
    ev = {
        "seed_domain": "netra-check.xyz",
        "category_claim": "judol",
        "found_at": now.isoformat(timespec="seconds"),
        "http_status": 200,
        "response_headers": {"server": "cloudflare"},
        "a_records": ["1.2.3.4"],
        "keywords": ["slot", "gacor"],
        "payments": {},
        "deep_public": {},
        "tools_used": ["nol303-probe"],
        "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via api.netraruntime.com"],
        "ai_analysis": "Teridentifikasi situs judi slot daring dengan pola mirror klaster.",
    }
    res = build_submission_bundle(ev, output_dir=tmp_path / "netra_ok", submission_id="SUB-NETRA")
    reader = PdfReader(str(res["pdf_path"]))
    full = "\n".join((p.extract_text() or "") for p in reader.pages)
    assert "Ringkasan Analis AI (Netra): Teridentifikasi situs judi slot daring" in full
    normalized = " ".join(full.split())
    assert "perenderan DOM browser read-only tanpa modifikasi isi" in normalized
    claims = json.loads(Path(res["claims_path"]).read_text(encoding="utf-8"))
    assert claims["ai_used"] == ["deepseek/deepseek-v4.1-flash:uncensored via api.netraruntime.com"]
