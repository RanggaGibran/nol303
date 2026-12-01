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
