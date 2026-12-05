import threading
from pathlib import Path

import httpx

from nol303.automation import (
    format_report,
    pick_rotating_slice,
    run_auto_cycle,
    run_auto_loop,
)
from nol303.config import Settings
from nol303.discovery import DiscoveryItem
from nol303.normalizer import normalize_url
from nol303.storage import Database


def test_pick_rotating_slice_wraps_cleanly():
    items = ["a", "b", "c", "d", "e"]
    s1, nxt = pick_rotating_slice(items, 0, 2)
    assert s1 == ["a", "b"]
    s2, nxt2 = pick_rotating_slice(items, nxt, 2)
    assert s2 == ["c", "d"]
    s3, nxt3 = pick_rotating_slice(items, nxt2, 2)
    assert s3 == ["e", "a"]
    assert nxt3 == 1


def test_run_auto_cycle_isolates_source_errors_and_marks_mirror_seeds(tmp_path: Path):
    db = Database(tmp_path / "auto.db")
    db.init_schema()
    seed = normalize_url("https://seedpos.example")
    db.upsert_candidates([(seed, "manual", None)])
    db.save_verification(
        seed.canonical_key,
        status="verified_positive",
        category="judol",
        confidence=0.95,
        reason="ok",
        isp_blocked=False,
        is_redirector=False,
        network_stage="ok",
        http_status=200,
        final_url=seed.submit_url,
    )

    seen_seeds: list[list[str]] = []

    def failing_crtsh(**kwargs):
        raise httpx.ReadTimeout("crt.sh timed out")

    def fake_urlscan(queries=None, size=25):
        return [DiscoveryItem("https://fresh-urlscan.example", "urlscan", queries[0] if queries else None)]

    def fake_mirrors(seeds):
        seen_seeds.append(seeds)
        return [DiscoveryItem("https://mirror-found.example", "mirrors", seeds[0])]

    def fake_verify(db_obj, settings, limit=100, use_ai=True):
        return {"verified_positive": 2}

    stats1 = run_auto_cycle(
        db,
        Settings(),
        cycle_index=0,
        crtsh_fn=failing_crtsh,
        urlscan_fn=fake_urlscan,
        mirrors_fn=fake_mirrors,
        verify_fn=fake_verify,
    )
    assert len(stats1.errors) == 1
    assert "crtsh" in stats1.errors[0]
    assert stats1.inserted_by_source["urlscan"] == 1
    assert stats1.inserted_by_source["mirrors"] == 1
    assert stats1.verified_counts == {"verified_positive": 2}
    assert seen_seeds == [["https://seedpos.example"]]

    # Second cycle should not re-crawl the already checked seed.
    run_auto_cycle(
        db,
        Settings(),
        cycle_index=1,
        crtsh_fn=lambda **kw: [],
        urlscan_fn=lambda **kw: [],
        mirrors_fn=fake_mirrors,
        verify_fn=fake_verify,
    )
    assert len(seen_seeds) == 1


def test_run_auto_loop_respects_max_cycles_and_formats_report(tmp_path: Path):
    db = Database(tmp_path / "loop.db")
    db.init_schema()
    stop_event = threading.Event()
    cycles = run_auto_loop(
        db,
        Settings(),
        interval_sec=0.0,
        max_cycles=2,
        stop_event=stop_event,
        crtsh_fn=lambda **kw: [DiscoveryItem("https://loop1.example", "crtsh", "gacor")],
        urlscan_fn=lambda **kw: [],
        mirrors_fn=lambda seeds: [],
        verify_fn=lambda db_obj, settings, limit=100, use_ai=True: {},
    )
    assert len(cycles) == 2

    report_md = format_report(db.get_report_summary())
    assert "Laporan Nol303" in report_md
    assert "crtsh" in report_md
    assert "\u2014" not in report_md


def test_run_auto_loop_drains_discovered_backlog_inside_cycle(tmp_path: Path):
    db = Database(tmp_path / "drain.db")
    db.init_schema()
    urls = [normalize_url(f"https://backlog{i}.example") for i in range(3)]
    db.upsert_candidates([(u, "manual", None) for u in urls])

    verify_calls = 0

    def fake_verify(db_obj, settings, limit=1, use_ai=True):
        nonlocal verify_calls
        verify_calls += 1
        pending = db_obj.list_candidates("discovered", limit=limit)
        for rec in pending:
            db_obj.save_verification(
                rec.canonical_key,
                status="verified_positive",
                category="judol",
                confidence=0.9,
                reason="ok",
                isp_blocked=False,
                is_redirector=False,
                network_stage="ok",
                http_status=200,
                final_url=rec.submit_url,
            )
        return {"verified_positive": len(pending)}

    run_auto_loop(
        db,
        Settings(),
        interval_sec=0.0,
        max_cycles=1,
        verify_limit=1,
        crtsh_fn=lambda **kw: [],
        urlscan_fn=lambda **kw: [],
        mirrors_fn=lambda seeds: [],
        verify_fn=fake_verify,
    )
    # 1 in run_auto_cycle + up to 2 drain passes = all 3 drained in 1 cycle.
    assert verify_calls == 3
    assert db.get_stats().get("discovered", 0) == 0
    assert db.get_stats()["verified_positive"] == 3


def test_run_auto_cycle_can_enrich_signals_and_rebuild_clusters(tmp_path: Path):
    db = Database(tmp_path / "auto_sig.db")
    db.init_schema()
    stats = run_auto_cycle(
        db,
        Settings(),
        signal_limit=5,
        crtsh_fn=lambda **kw: [],
        urlscan_fn=lambda **kw: [],
        mirrors_fn=lambda seeds: [],
        verify_fn=lambda db_obj, settings, limit=100, use_ai=True: {},
        signal_fn=lambda db_obj, settings, limit=5, include_crtsh=False: 4,
        cluster_fn=lambda db_obj, min_size=2: [object(), object()],
    )
    assert stats.signals_enriched == 4
    assert stats.clusters_built == 2
    assert stats.errors == []
