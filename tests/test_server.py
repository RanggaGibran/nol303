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
