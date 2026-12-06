from pathlib import Path

from fastapi.testclient import TestClient

from nol303.normalizer import normalize_url
from nol303.server import create_app
from nol303.storage import Database


def test_server_claim_mark_release_and_404(tmp_path: Path):
    db_path = tmp_path / "srv.db"
    db = Database(db_path)
    db.init_schema()
    urls = [normalize_url(f"https://target{i}.example") for i in range(3)]
    db.upsert_candidates([(u, "manual", None) for u in urls])
    for u in urls:
        db.save_verification(
            u.canonical_key,
            status="verified_positive",
            category="judol",
            confidence=0.9,
            reason="ok",
            isp_blocked=False,
            is_redirector=False,
            network_stage="ok",
            http_status=200,
            final_url=u.submit_url,
        )

    client = TestClient(create_app(db_path))

    page = client.get("/")
    assert page.status_code == 200
    assert "Nol303" in page.text

    stats = client.get("/api/stats").json()
    assert stats["verified_positive"] == 3

    claim_resp = client.post("/api/batches/claim", json={"claimed_by": "andi", "size": 2})
    assert claim_resp.status_code == 200
    data = claim_resp.json()
    assert len(data["urls"]) == 2

    mark_resp = client.post(
        f"/api/batches/{data['batch_id']}/mark",
        json={
            "status": "partial",
            "duplicate_urls": [data["urls"][1]],
            "rejected_urls": [],
        },
    )
    assert mark_resp.status_code == 200

    claim_two = client.post("/api/batches/claim", json={"claimed_by": "budi", "size": 5}).json()
    assert len(claim_two["urls"]) == 1
    rel_resp = client.post(f"/api/batches/{claim_two['batch_id']}/release")
    assert rel_resp.status_code == 200
    assert rel_resp.json()["released"] == 1

    assert client.post("/api/batches/missing/mark", json={"status": "submitted"}).status_code == 404
    assert client.post("/api/batches/missing/release").status_code == 404
    assert client.post(f"/api/batches/{data['batch_id']}/mark", json={"status": "released"}).status_code == 422
    assert client.post(f"/api/batches/{data['batch_id']}/release").status_code == 409


def test_server_active_batches_ready_stats_and_scan_now(tmp_path: Path):
    db_path = tmp_path / "srv2.db"
    db = Database(db_path)
    db.init_schema()
    u1 = normalize_url("https://ready1.example")
    db.upsert_candidates([(u1, "manual", None)])
    db.save_verification(u1.canonical_key, status="verified_positive", category="judol", confidence=0.9, reason="ok", isp_blocked=False, is_redirector=False, network_stage="ok", http_status=200, final_url=u1.submit_url)

    def fake_scan(db_obj):
        u2 = normalize_url("https://scanned2.example")
        db_obj.upsert_candidates([(u2, "crtsh", None)])
        db_obj.save_verification(u2.canonical_key, status="verified_positive", category="judol", confidence=0.9, reason="ok", isp_blocked=False, is_redirector=False, network_stage="ok", http_status=200, final_url=u2.submit_url)
        return {"inserted": {"crtsh": 1}, "verified": {"verified_positive": 1}, "errors": []}

    client = TestClient(create_app(db_path, scan_runner=fake_scan))
    assert client.get("/api/stats").json()["ready_clean"] == 1

    claim = client.post("/api/batches/claim", json={"claimed_by": "solo", "size": 20}).json()
    active = client.get("/api/batches/active").json()["batches"]
    assert len(active) == 1
    assert active[0]["batch_id"] == claim["batch_id"]

    scan_resp = client.post("/api/scan-now")
    assert scan_resp.status_code == 200
    assert scan_resp.json()["status"] == "ok"
    assert client.get("/api/stats").json()["ready_clean"] == 1


def test_server_claim_deduplicates_same_host_across_batches(tmp_path: Path):
    db_path = tmp_path / "srv_host.db"
    db = Database(db_path)
    db.init_schema()
    u_root = normalize_url("https://samehost.example")
    u_reg = normalize_url("https://samehost.example/register")
    u_sub = normalize_url("https://sub.samehost.example")
    db.upsert_candidates([(u_root, "manual", None), (u_reg, "manual", None), (u_sub, "manual", None)])
    for u, conf in [(u_root, 0.90), (u_reg, 0.99), (u_sub, 0.95)]:
        db.save_verification(
            u.canonical_key,
            status="verified_positive",
            category="judol",
            confidence=conf,
            reason="ok",
            isp_blocked=False,
            is_redirector=False,
            network_stage="ok",
            http_status=200,
            final_url=u.submit_url,
        )

    client = TestClient(create_app(db_path))
    b1 = client.post("/api/batches/claim", json={"claimed_by": "solo", "size": 20}).json()
    assert set(b1["urls"]) == {"https://samehost.example", "https://sub.samehost.example"}

    b2 = client.post("/api/batches/claim", json={"claimed_by": "solo", "size": 20}).json()
    assert b2["urls"] == []


def test_server_clusters_and_dossier_endpoints(tmp_path: Path):
    from nol303.dossier import build_submission_bundle

    db_path = tmp_path / "srv_h303.db"
    db = Database(db_path)
    db.init_schema()
    db.upsert_domain_signal("alpha.xyz", seed_url="https://alpha.xyz", favicon_mmh3=-111, tracker_ids=["G-1"])
    db.upsert_domain_signal("beta.xyz", seed_url="https://beta.xyz", favicon_mmh3=-111, tracker_ids=["G-1"])
    db.upsert_domain_signal(
        "gamma.xyz", seed_url="https://gamma.xyz", favicon_mmh3=-111, san_domains=["alpha.xyz", "gamma.xyz"]
    )

    def fake_dossier_builder(db_obj, settings, seed_domain, out_dir, **kwargs):
        cl = db_obj.get_cluster_for_domain(seed_domain)
        ev = {
            "seed_domain": seed_domain,
            "category_claim": kwargs.get("category_claim") or "judol",
            "found_at": "2026-12-05T10:00:00+07:00",
            "http_status": 200,
            "response_headers": {"server": "cloudflare"},
            "a_records": ["1.2.3.4"],
            "keywords": ["slot", "gacor"],
            "quotes": ["Slot Gacor"],
            "mirror_domains": [],
            "tracker_ids": ["G-1"],
            "payments": {},
            "legal_claims": [],
            "deep_public": {},
            "isp_blocked": False,
            "screenshots": {},
            "cluster": cl,
            "tools_used": ["nol303-probe"],
            "ai_used": list(kwargs.get("ai_used") or []),
        }
        return build_submission_bundle(ev, output_dir=out_dir, submission_id=kwargs.get("submission_id"))

    client = TestClient(create_app(db_path, dossier_builder=fake_dossier_builder, output_root=tmp_path / "out"))

    reb = client.post("/api/clusters/rebuild", json={"min_size": 3})
    assert reb.status_code == 200
    assert len(reb.json()["clusters"]) == 1

    cls_resp = client.get("/api/clusters?min_size=2")
    assert cls_resp.status_code == 200
    assert cls_resp.json()["clusters"][0]["cluster_id"] == "CL-0001"
    assert cls_resp.json()["quota"]["full_point_remaining"] == 60

    gen = client.post("/api/dossier/generate", json={"seed_domain": "alpha.xyz", "take_screenshots": False, "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via api.netraruntime.com"]})
    assert gen.status_code == 200
    payload = gen.json()
    sub_id = payload["submission_id"]
    assert payload["seed_domain"] == "alpha.xyz"
    assert payload["capped_score"] >= 8

    claims_resp = client.get(f"/api/dossier/{sub_id}/claims.json")
    assert claims_resp.status_code == 200
    assert claims_resp.json()["ai_used"] == ["deepseek/deepseek-v4.1-flash:uncensored via api.netraruntime.com"]
    pdf_dl = client.get(f"/api/dossier/{sub_id}/dossier.pdf")
    assert pdf_dl.status_code == 200
    assert pdf_dl.content.startswith(b"%PDF")
    assert "preflight" in payload
    pf_resp = client.get(f"/api/dossier/{sub_id}/preflight")
    assert pf_resp.status_code == 200
    assert pf_resp.json()["pdf_pages"] >= 4

    mark_sub = client.post(f"/api/dossier/{sub_id}/submitted")
    assert mark_sub.status_code == 200
    assert client.get("/api/clusters").json()["quota"]["submitted_count"] == 1


def test_server_takedown_log_and_kit_endpoints(tmp_path: Path):
    db_path = tmp_path / "srv_td.db"
    db = Database(db_path)
    db.init_schema()
    db.upsert_domain_signal(
        "takedown1.xyz",
        seed_url="https://takedown1.xyz",
        ns_pair="ns1.cloudflare.com,ns2.cloudflare.com",
        ips=["104.21.1.1"],
        signals={
            "registrar": "NameCheap, Inc.",
            "abuse_email": "abuse@namecheap.com",
            "payments": {"banks": [{"bank": "BCA", "account": "12345678", "owner": "PT X"}], "ewallets": [], "qris_nmids": [], "va_prefixes": []},
            "quotes": ["Slot Gacor Maxwin"],
            "investigation": {
                "identity": {"company": ["PT Takdown Satu"], "npwp": [], "email": [], "phone": [], "play_store": []},
                "legal_inconsistency": {"inconsistent": True, "reasons": ["Klaim PAGCOR di situs Indonesia"], "licences": ["PAGCOR"]},
                "readable_records": ["laravel"],
            },
        },
    )

    client = TestClient(create_app(db_path))
    kit_resp = client.post("/api/takedown/kit", json={"seed_domain": "takedown1.xyz", "live_probe": False})
    assert kit_resp.status_code == 200
    kit_json = kit_resp.json()
    assert kit_json["seed_domain"] == "takedown1.xyz"
    assert any(r["channel"] == "registrar" for r in kit_json["rails"])
    assert kit_json["analysis"]["targets"]["abuse_email"] == "abuse@namecheap.com"
    assert any(c["rail"] == "registrar" for c in kit_json["analysis"]["ranked_rails"])
    assert kit_json["investigation"]["identity"]["company"] == ["PT Takdown Satu"]
    assert kit_json["investigation"]["legal_inconsistency"]["inconsistent"] is True

    log_resp = client.post(
        "/api/takedown/log",
        json={
            "seed_domain": "takedown1.xyz",
            "channel": "registrar",
            "target": "abuse@namecheap.com",
            "ref_id": "NC-8881",
            "status": "sent",
        },
    )
    assert log_resp.status_code == 200
    logs_list = client.get("/api/takedown/logs?seed_domain=takedown1.xyz").json()["logs"]
    assert len(logs_list) == 1
    assert logs_list[0]["ref_id"] == "NC-8881"
