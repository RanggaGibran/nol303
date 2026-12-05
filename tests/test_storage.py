from pathlib import Path

import pytest

from nol303.normalizer import normalize_url
from nol303.storage import Database


def test_upsert_deduplicates_by_canonical_key(tmp_path: Path):
    db = Database(tmp_path / "test.db")
    db.init_schema()
    u1 = normalize_url("https://www.SlotA.com/?a=1")
    u2 = normalize_url("http://slota.com/")
    inserted, skipped = db.upsert_candidates([(u1, "crtsh", None), (u2, "urlscan", None)])
    assert (inserted, skipped) == (1, 1)


def test_save_verification_persists_network_telemetry(tmp_path: Path):
    db = Database(tmp_path / "test.db")
    db.init_schema()
    u = normalize_url("https://slot123.example")
    db.upsert_candidates([(u, "crtsh", "kw:slot")])
    db.save_verification(
        u.canonical_key,
        status="verified_positive",
        category="judol",
        confidence=0.92,
        reason="active slot landing page",
        isp_blocked=False,
        is_redirector=False,
        network_stage="ok",
        http_status=200,
        final_url="https://slot123.example/",
        tls_issuer="Let's Encrypt",
        system_ips=["104.21.1.2"],
        doh_ips=["104.21.1.2"],
        latency_ms=145,
    )
    rec = db.get_candidate(u.canonical_key)
    assert rec is not None
    assert rec.network_stage == "ok"
    assert rec.tls_issuer == "Let's Encrypt"
    assert rec.system_ips == ["104.21.1.2"]
    assert rec.doh_ips == ["104.21.1.2"]
    assert rec.latency_ms == 145


def test_claim_batch_respects_max_per_root_and_no_overlap(tmp_path: Path):
    db = Database(tmp_path / "test.db")
    db.init_schema()
    urls = [normalize_url(f"https://kampus.ac.id/page{i}") for i in range(5)] + [
        normalize_url(f"https://judi{i}.xyz") for i in range(4)
    ]
    db.upsert_candidates([(u, "manual", None) for u in urls])
    for idx, u in enumerate(urls):
        db.save_verification(
            u.canonical_key,
            status="verified_positive",
            category="judol",
            confidence=0.95 - (idx * 0.01),
            reason="keyword match",
            isp_blocked=False,
            is_redirector=False,
            network_stage="ok",
            http_status=200,
            final_url=u.submit_url,
        )

    b1 = db.claim_batch("op1", size=5, max_per_root=2, max_per_host=0)
    b2 = db.claim_batch("op2", size=5, max_per_root=2, max_per_host=0)

    keys1 = {item.canonical_key for item in b1.items}
    keys2 = {item.canonical_key for item in b2.items}
    assert len(b1.items) == 5
    assert sum(1 for item in b1.items if item.root_domain == "kampus.ac.id") == 2
    assert keys1.isdisjoint(keys2)


def test_claim_filters_isp_blocked_redirectors_and_category(tmp_path: Path):
    db = Database(tmp_path / "test.db")
    db.init_schema()
    u_clean = normalize_url("https://aktif.example")
    u_pinjol = normalize_url("https://pinjol.example")
    u_blocked = normalize_url("https://blocked.example")
    u_redir = normalize_url("https://bridge.example")
    db.upsert_candidates(
        [(u_clean, "m", None), (u_pinjol, "m", None), (u_blocked, "m", None), (u_redir, "m", None)]
    )
    db.save_verification(
        u_clean.canonical_key,
        status="verified_positive",
        category="judol",
        confidence=0.9,
        reason="ok",
        isp_blocked=False,
        is_redirector=False,
        network_stage="ok",
        http_status=200,
        final_url=u_clean.submit_url,
    )
    db.save_verification(
        u_pinjol.canonical_key,
        status="verified_positive",
        category="pinjol",
        confidence=0.91,
        reason="ok",
        isp_blocked=False,
        is_redirector=False,
        network_stage="ok",
        http_status=200,
        final_url=u_pinjol.submit_url,
    )
    db.save_verification(
        u_blocked.canonical_key,
        status="verified_positive",
        category="judol",
        confidence=0.99,
        reason="blocked",
        isp_blocked=True,
        is_redirector=False,
        network_stage="ok",
        http_status=200,
        final_url=u_blocked.submit_url,
    )
    db.save_verification(
        u_redir.canonical_key,
        status="verified_positive",
        category="judol",
        confidence=0.99,
        reason="302",
        isp_blocked=False,
        is_redirector=True,
        network_stage="ok",
        http_status=302,
        final_url=u_clean.submit_url,
    )

    batch_judol = db.claim_batch("solo", size=20, category="judol")
    assert [i.canonical_key for i in batch_judol.items] == ["aktif.example"]

    batch_pinjol = db.claim_batch("solo", size=20, category="pinjol")
    assert [i.canonical_key for i in batch_pinjol.items] == ["pinjol.example"]

    batch_extra = db.claim_batch(
        "solo", size=20, include_isp_blocked=True, include_redirectors=True
    )
    assert {i.canonical_key for i in batch_extra.items} == {"blocked.example", "bridge.example"}


def test_mark_partial_batch_release_and_unknown_batch_error(tmp_path: Path):
    db = Database(tmp_path / "test.db")
    db.init_schema()
    items = [normalize_url(f"https://s{i}.example") for i in range(4)]
    db.upsert_candidates([(u, "m", None) for u in items])
    for u in items:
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

    b1 = db.claim_batch("op1", size=3)
    k0, k1, k2 = [i.canonical_key for i in b1.items]
    db.mark_batch(b1.batch_id, status="partial", duplicate_keys=[k1], rejected_keys=[k2], notes="1 dup 1 rej")
    assert db.get_candidate(k0).status == "submitted"
    assert db.get_candidate(k1).status == "duplicate_external"
    assert db.get_candidate(k2).status == "rejected"

    b2 = db.claim_batch("op2", size=5)
    released = db.release_batch(b2.batch_id)
    assert released == 1
    cand = db.get_candidate(b2.items[0].canonical_key)
    assert cand is not None
    assert cand.status == "verified_positive"
    assert cand.batch_id is None

    with pytest.raises(KeyError):
        db.mark_batch("missing-batch-id", status="submitted")
    with pytest.raises(KeyError):
        db.release_batch("missing-batch-id")


def test_scan_runs_and_stats(tmp_path: Path):
    db = Database(tmp_path / "test.db")
    db.init_schema()
    run_id = db.record_scan_run("crtsh", discovered_count=10, new_count=4, notes="test run")
    assert run_id > 0
    stats = db.get_stats()
    assert isinstance(stats, dict)


def test_claim_batch_does_not_starve_other_domains_beyond_200_rows(tmp_path: Path):
    db = Database(tmp_path / "starve.db")
    db.init_schema()
    spam_urls = [normalize_url(f"https://spam.ac.id/p{i}") for i in range(220)]
    other_urls = [normalize_url(f"https://other{i}.xyz") for i in range(10)]
    db.upsert_candidates([(u, "manual", None) for u in spam_urls + other_urls])
    for u in spam_urls:
        db.save_verification(
            u.canonical_key,
            status="verified_positive",
            category="judol",
            confidence=0.99,
            reason="ok",
            isp_blocked=False,
            is_redirector=False,
            network_stage="ok",
            http_status=200,
            final_url=u.submit_url,
        )
    for u in other_urls:
        db.save_verification(
            u.canonical_key,
            status="verified_positive",
            category="judol",
            confidence=0.70,
            reason="ok",
            isp_blocked=False,
            is_redirector=False,
            network_stage="ok",
            http_status=200,
            final_url=u.submit_url,
        )

    batch = db.claim_batch("op1", size=20, max_per_root=2, max_per_host=0)
    assert len(batch.items) == 12
    assert sum(1 for i in batch.items if i.root_domain == "spam.ac.id") == 2


def test_mark_and_release_reject_invalid_status_transitions(tmp_path: Path):
    db = Database(tmp_path / "state.db")
    db.init_schema()
    urls = [normalize_url(f"https://st{i}.example") for i in range(2)]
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

    b1 = db.claim_batch("op1", size=1)
    with pytest.raises(ValueError):
        db.mark_batch(b1.batch_id, status="released")

    db.mark_batch(b1.batch_id, status="submitted")
    with pytest.raises(ValueError):
        db.release_batch(b1.batch_id)

    b2 = db.claim_batch("op1", size=1)
    db.release_batch(b2.batch_id)
    with pytest.raises(ValueError):
        db.mark_batch(b2.batch_id, status="submitted")


def test_unexpanded_mirror_seeds_and_report_summary(tmp_path: Path):
    db = Database(tmp_path / "rep.db")
    db.init_schema()
    u1 = normalize_url("https://seed1.example")
    u2 = normalize_url("https://seed2.example")
    db.upsert_candidates([(u1, "crtsh", "slot"), (u2, "urlscan", "gacor")])
    db.save_verification(
        u1.canonical_key,
        status="verified_positive",
        category="judol",
        confidence=0.95,
        reason="ok",
        isp_blocked=False,
        is_redirector=False,
        network_stage="ok",
        http_status=200,
        final_url=u1.submit_url,
        tls_issuer="Let's Encrypt",
        latency_ms=100,
    )
    db.save_verification(
        u2.canonical_key,
        status="false_positive",
        category="benign",
        confidence=0.2,
        reason="news",
        isp_blocked=True,
        is_redirector=False,
        network_stage="ok",
        http_status=200,
        final_url=u2.submit_url,
        tls_issuer="DigiCert",
        latency_ms=200,
    )
    db.record_scan_run("crtsh", 5, 1, "ok")

    seeds = db.list_unexpanded_positive_urls(limit=5)
    assert seeds == ["https://seed1.example"]
    db.mark_mirror_checked([u1.canonical_key])
    assert db.list_unexpanded_positive_urls(limit=5) == []

    summary = db.get_report_summary()
    assert summary["by_status"]["verified_positive"] == 1
    assert summary["by_status"]["false_positive"] == 1
    assert summary["by_source"]["crtsh"]["total"] == 1
    assert summary["by_source"]["crtsh"]["verified_positive"] == 1
    assert summary["isp_blocked_count"] == 1
    assert summary["latency_ms"]["avg"] == 150.0
    assert summary["total_scan_runs"] == 1


def test_release_expired_batches_active_listing_and_ready_counts(tmp_path: Path):
    db = Database(tmp_path / "ttl.db")
    db.init_schema()
    u_clean = normalize_url("https://clean1.example")
    u_isp = normalize_url("https://isp1.example")
    u_red = normalize_url("https://red1.example")
    db.upsert_candidates([(u_clean, "m", None), (u_isp, "m", None), (u_red, "m", None)])
    db.save_verification(u_clean.canonical_key, status="verified_positive", category="judol", confidence=0.9, reason="ok", isp_blocked=False, is_redirector=False, network_stage="ok", http_status=200, final_url=u_clean.submit_url)
    db.save_verification(u_isp.canonical_key, status="verified_positive", category="judol", confidence=0.9, reason="isp", isp_blocked=True, is_redirector=False, network_stage="ok", http_status=200, final_url=u_isp.submit_url)
    db.save_verification(u_red.canonical_key, status="verified_positive", category="judol", confidence=0.9, reason="302", isp_blocked=False, is_redirector=True, network_stage="ok", http_status=302, final_url=u_clean.submit_url)

    stats = db.get_stats()
    assert stats["ready_clean"] == 1
    assert stats["ready_isp_blocked"] == 1
    assert stats["ready_redirector"] == 1

    b_expired = db.claim_batch("old_op", size=1, ttl_minutes=-5)
    assert len(b_expired.items) == 1
    assert db.get_stats()["ready_clean"] == 0

    # list_active_batches & claim_batch should auto-release expired batches.
    assert db.list_active_batches() == []
    assert db.get_candidate(u_clean.canonical_key).status == "verified_positive"

    b_fresh = db.claim_batch("new_op", size=1, ttl_minutes=30)
    active = db.list_active_batches()
    assert len(active) == 1
    assert active[0]["batch_id"] == b_fresh.batch_id
    assert active[0]["urls"] == ["https://clean1.example"]


def test_claim_batch_deduplicates_by_host_prefers_root_and_skips_held_hosts(tmp_path: Path):
    db = Database(tmp_path / "host_dedup.db")
    db.init_schema()
    urls = [
        (normalize_url("https://air1.mewah89.store"), 0.95),
        (normalize_url("https://air1.mewah89.store/register"), 0.99),
        (normalize_url("https://air2.mewah89.store"), 0.96),
        (normalize_url("https://hptoto146.com"), 0.97),
        (normalize_url("https://hptoto146.com/promotion"), 0.99),
    ]
    db.upsert_candidates([(u, "urlscan", None) for u, _ in urls])
    for u, conf in urls:
        db.save_verification(
            u.canonical_key,
            status="verified_positive",
            category="judol",
            confidence=conf,
            reason="judol",
            isp_blocked=False,
            is_redirector=False,
            network_stage="ok",
            http_status=200,
            final_url=u.submit_url,
        )

    b1 = db.claim_batch("solo", size=20, max_per_root=2)
    claimed_urls = [i.submit_url for i in b1.items]
    assert set(claimed_urls) == {
        "https://air1.mewah89.store",
        "https://air2.mewah89.store",
        "https://hptoto146.com",
    }

    # Releasing restores hosts to queue; marking submitted permanently blocks remaining host paths.
    db.mark_batch(b1.batch_id, status="submitted")
    b2 = db.claim_batch("solo", size=20, max_per_root=2)
    assert b2.items == []


def test_domain_signals_clusters_and_submission_quota(tmp_path: Path):
    from datetime import datetime, timedelta, timezone

    db = Database(tmp_path / "h303.db")
    db.init_schema()
    u1 = normalize_url("https://m.alfa-slot1.xyz")
    u2 = normalize_url("https://beta-slot1.xyz")
    db.upsert_candidates([(u1, "urlscan", None), (u2, "urlscan", None)])
    for u in (u1, u2):
        db.save_verification(
            u.canonical_key,
            status="verified_positive",
            category="judol",
            confidence=0.95,
            reason="judol",
            isp_blocked=False,
            is_redirector=False,
            network_stage="ok",
            http_status=200,
            final_url=u.submit_url,
        )

    pending = db.list_positive_roots_for_enrichment(limit=10)
    assert {p["root_domain"] for p in pending} == {"alfa-slot1.xyz", "beta-slot1.xyz"}

    db.upsert_domain_signal(
        "alfa-slot1.xyz",
        seed_url="https://m.alfa-slot1.xyz",
        category="judol",
        favicon_mmh3=-1288473911,
        tracker_ids=["G-TEST123"],
        san_domains=["alfa-slot1.xyz", "beta-slot1.xyz"],
        ns_pair="ns1.cf.net,ns2.cf.net",
        ips=["1.2.3.4"],
        mirror_domains=["beta-slot1.xyz"],
        signals={"keywords": ["gacor", "maxwin"]},
    )
    sig = db.get_domain_signal("alfa-slot1.xyz")
    assert sig is not None
    assert sig.favicon_mmh3 == -1288473911
    assert sig.tracker_ids == ["G-TEST123"]
    assert db.list_positive_roots_for_enrichment(limit=10) == [
        {"root_domain": "beta-slot1.xyz", "submit_url": "https://beta-slot1.xyz", "category": "judol", "isp_blocked": 0, "is_redirector": 0}
    ]

    sub_id = db.record_dossier_submission(
        "alfa-slot1.xyz",
        submission_id="SUB-000001",
        cluster_id="CL-0001",
        provisional_score=14,
        claims_path="output/claims.json",
        pdf_path="output/dossier.pdf",
    )
    now = datetime.now(timezone.utc)
    db.mark_dossier_submitted(sub_id, submitted_at=(now - timedelta(seconds=120)).isoformat(timespec="seconds"))
    quota = db.get_submission_quota_status(now_iso=now.isoformat(timespec="seconds"))
    assert quota["submitted_count"] == 1
    assert quota["full_point_remaining"] == 59
    assert 175 <= quota["cooldown_seconds_remaining"] <= 185

    log_id = db.record_takedown_log(
        "alfa-slot1.xyz",
        channel="registrar",
        target="abuse@namecheap.com",
        ref_id="NC-12345",
        status="sent",
        notes="Laporan dikirim via email tim",
    )
    db.record_takedown_log(
        "alfa-slot1.xyz",
        channel="aduankonten",
        target="https://aduankonten.id",
        ref_id="AK-77889",
        status="sent",
    )
    logs = db.list_takedown_logs("alfa-slot1.xyz")
    assert len(logs) == 2
    assert {x.ref_id for x in logs} == {"NC-12345", "AK-77889"}
    db.update_takedown_log_status(log_id, status="acked", notes="Balasan resmi diterima")
    updated_logs = db.list_takedown_logs("alfa-slot1.xyz")
    assert any(x.id == log_id and x.status == "acked" for x in updated_logs)
