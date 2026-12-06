from pathlib import Path

import pytest

from nol303.cli import main
from nol303.storage import Database


def test_cli_full_batch_cycle(tmp_path: Path, capsys):
    db_path = tmp_path / "cli.db"
    seeds = tmp_path / "seeds.txt"
    seeds.write_text(
        "https://satu.example\nhttps://dua.example\nhttps://tiga.example\n",
        encoding="utf-8",
    )
    out_file = tmp_path / "batch.txt"

    assert main(["--db", str(db_path), "init-db"]) == 0
    assert main(["--db", str(db_path), "ingest", str(seeds)]) == 0

    db = Database(db_path)
    for key in ["satu.example", "dua.example", "tiga.example"]:
        db.save_verification(
            key,
            status="verified_positive",
            category="judol",
            confidence=0.9,
            reason="test",
            isp_blocked=False,
            is_redirector=False,
            network_stage="ok",
            http_status=200,
            final_url=f"https://{key}",
        )

    assert (
        main(
            [
                "--db",
                str(db_path),
                "export-batch",
                "--size",
                "2",
                "--by",
                "solo",
                "--out",
                str(out_file),
            ]
        )
        == 0
    )
    exported_lines = out_file.read_text(encoding="utf-8").splitlines()
    assert exported_lines == ["https://satu.example", "https://dua.example"]

    out_stdout = capsys.readouterr().out
    batch_id = [
        line.split(":", 1)[1].strip()
        for line in out_stdout.splitlines()
        if line.lower().startswith("batch_id:")
    ][0]

    assert (
        main(
            [
                "--db",
                str(db_path),
                "mark-batch",
                batch_id,
                "--status",
                "partial",
                "--duplicate-url",
                "https://dua.example",
            ]
        )
        == 0
    )
    assert db.get_candidate("satu.example").status == "submitted"
    assert db.get_candidate("dua.example").status == "duplicate_external"

    assert main(["--db", str(db_path), "export-batch", "--size", "2", "--by", "solo"]) == 0
    out2 = capsys.readouterr().out
    batch2_id = [
        line.split(":", 1)[1].strip()
        for line in out2.splitlines()
        if line.lower().startswith("batch_id:")
    ][0]
    assert main(["--db", str(db_path), "release-batch", batch2_id]) == 0
    assert db.get_candidate("tiga.example").status == "verified_positive"

    assert main(["--db", str(db_path), "stats"]) == 0
    stats_out = capsys.readouterr().out
    assert "submitted: 1" in stats_out
    assert main(["--db", str(db_path), "release-batch", "does-not-exist"]) == 1
    with pytest.raises(SystemExit):
        main(["--db", str(db_path), "mark-batch", batch_id, "--status", "released"])


def test_cli_report_and_auto_once(tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch):
    import nol303.cli as cli_mod

    db_path = tmp_path / "auto_cli.db"
    report_path = tmp_path / "report.md"

    called = {}

    def fake_loop(db, settings, **kwargs):
        called["max_cycles"] = kwargs.get("max_cycles")
        called["interval_sec"] = kwargs.get("interval_sec")
        return []

    monkeypatch.setattr(cli_mod, "run_auto_loop", fake_loop)
    assert main(["--db", str(db_path), "auto", "--once", "--no-ai", "--interval", "60"]) == 0
    assert called["max_cycles"] == 1
    assert called["interval_sec"] == 60.0

    assert main(["--db", str(db_path), "report", "--out", str(report_path)]) == 0
    assert "Laporan Nol303" in report_path.read_text(encoding="utf-8")

    assert main(["--db", str(db_path), "report", "--json"]) == 0
    out_json = capsys.readouterr().out
    assert '"total_scan_runs"' in out_json


def test_cli_clusters_and_dossier_generation(tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch):
    import nol303.cli as cli_mod

    db_path = tmp_path / "cli_h303.db"
    out_dir = tmp_path / "dossier_out"
    db = Database(db_path)
    db.init_schema()
    db.upsert_domain_signal(
        "seed1.xyz",
        seed_url="https://seed1.xyz",
        favicon_mmh3=-12345,
        tracker_ids=["G-AAA111"],
        san_domains=["seed1.xyz", "seed2.xyz", "seed3.xyz"],
    )
    db.upsert_domain_signal(
        "seed2.xyz",
        seed_url="https://seed2.xyz",
        favicon_mmh3=-12345,
        tracker_ids=["G-AAA111"],
        san_domains=["seed1.xyz", "seed2.xyz", "seed3.xyz"],
    )
    db.upsert_domain_signal(
        "seed3.xyz",
        seed_url="https://seed3.xyz",
        favicon_mmh3=-12345,
        tracker_ids=[],
        san_domains=["seed1.xyz", "seed2.xyz", "seed3.xyz"],
    )

    assert main(["--db", str(db_path), "clusters", "--min-size", "3"]) == 0
    cl_out = capsys.readouterr().out
    assert "CL-0001" in cl_out
    assert "seed1.xyz" in cl_out

    def fake_collect(seed, **kwargs):
        return {
            "seed_domain": "seed1.xyz",
            "category_claim": "judol",
            "found_at": "2026-12-05T10:00:00+07:00",
            "http_status": 200,
            "response_headers": {"server": "cloudflare"},
            "a_records": ["1.2.3.4"],
            "ns_records": ["ns1.cf.net"],
            "keywords": ["slot", "gacor"],
            "quotes": ["Slot Gacor Hari Ini"],
            "mirror_domains": [],
            "tracker_ids": ["G-AAA111"],
            "payments": {},
            "legal_claims": [],
            "deep_public": {},
            "isp_blocked": False,
            "screenshots": {},
            "cluster": db.get_cluster_for_domain("seed1.xyz"),
            "tools_used": ["nol303-probe"],
            "ai_used": [],
        }

    monkeypatch.setattr(cli_mod, "collect_seed_evidence", fake_collect)
    assert main(["--db", str(db_path), "dossier", "seed1.xyz", "--out-dir", str(out_dir), "--no-screenshot"]) == 0
    dos_out = capsys.readouterr().out
    assert "SUB-" in dos_out
    assert "portal_ready:" in dos_out
    assert (out_dir / "claims.json").is_file()
    assert (out_dir / "dossier.pdf").is_file()
    assert main(["validate", str(out_dir / "claims.json"), str(out_dir / "dossier.pdf"), "--json"]) in (0, 2)


def test_cli_takedown_commands(tmp_path: Path, monkeypatch, capsys):
    import json
    from nol303.storage import Database

    db_path = tmp_path / "cli_td.db"
    db = Database(db_path)
    db.init_schema()
    db.upsert_domain_signal(
        "tdtest.xyz",
        seed_url="https://tdtest.xyz",
        ns_pair="ns1.cloudflare.com,ns2.cloudflare.com",
        ips=["104.21.1.1"],
        signals={"registrar": "NameCheap", "abuse_email": "abuse@namecheap.com"},
    )

    assert main(["--db", str(db_path), "takedown-kit", "tdtest.xyz", "--json"]) == 0
    kit = json.loads(capsys.readouterr().out)
    assert kit["seed_domain"] == "tdtest.xyz"
    assert any(r["channel"] == "registrar" for r in kit["rails"])

    assert (
        main(
            [
                "--db",
                str(db_path),
                "takedown-log",
                "tdtest.xyz",
                "--channel",
                "registrar",
                "--target",
                "NameCheap",
                "--ref-id",
                "NC-999",
            ]
        )
        == 0
    )
    assert "ref_id=NC-999" in capsys.readouterr().out

    monkeypatch.setattr(
        "nol303.cli.check_takedown_effect",
        lambda seed, settings, db=None: {
            "seed_domain": "tdtest.xyz",
            "effect_status": "nxdomain",
            "doh_rcode": 3,
            "doh_ips": [],
            "http_status": 0,
            "isp_blocked": False,
            "final_url": "",
            "suggested_item_code": "ACT_NXDOMAIN",
        },
    )
    assert main(["--db", str(db_path), "takedown-check", "tdtest.xyz", "--json"]) == 0
    chk = json.loads(capsys.readouterr().out)
    assert chk["effect_status"] == "nxdomain"
    assert chk["suggested_item_code"] == "ACT_NXDOMAIN"


def test_cli_netra_retry_defers_on_503_then_refreshes_and_becomes_idle(tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch):
    import json
    from datetime import datetime, timedelta, timezone
    from nol303.dossier import build_submission_bundle
    from nol303.storage import Database

    db_path = tmp_path / "retry.db"
    db = Database(db_path)
    db.init_schema()
    out_dir = tmp_path / "SUB-R1"
    now = datetime.now(timezone(timedelta(hours=7))).isoformat(timespec="seconds")
    ev0 = {
        "seed_domain": "slot-retry.xyz",
        "category_claim": "judol",
        "found_at": now,
        "http_status": 200,
        "response_headers": {"server": "cloudflare"},
        "a_records": ["1.2.3.4"],
        "keywords": ["slot", "gacor"],
        "payments": {},
        "deep_public": {},
        "tools_used": ["nol303-probe"],
        "ai_used": [],
    }
    b0 = build_submission_bundle(ev0, output_dir=out_dir, submission_id="SUB-R1")
    db.record_dossier_submission(
        "slot-retry.xyz",
        submission_id="SUB-R1",
        provisional_score=int(b0["capped_score"]),
        claims_path=str(b0["claims_path"]),
        pdf_path=str(b0["pdf_path"]),
        status="draft",
    )

    monkeypatch.setenv("AI_BASE_URL", "https://api.netraruntime.com/v1")
    monkeypatch.setenv("AI_API_KEY", "sk_test_retry")
    monkeypatch.setenv("AI_MODEL", "deepseek/deepseek-v4.1-flash:uncensored")

    # 1) Capacity 503 -> deferred without touching existing dossier
    monkeypatch.setattr("nol303.investigation.probe_netra_capacity", lambda settings, client=None: (False, "http_503"))
    assert main(["--db", str(db_path), "netra-retry", "--no-screenshot", "--json"]) == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["status"] == "deferred"
    assert out1["reason"] == "http_503"
    assert out1["pending"] == 1
    assert out1["refreshed"] == 0

    # 2) Capacity 200 -> refreshes draft dossier with Netra ai_used and ai_analysis
    monkeypatch.setattr("nol303.investigation.probe_netra_capacity", lambda settings, client=None: (True, "ok"))

    def fake_collect(seed, *, settings, db=None, out_dir=None, **kwargs):
        return {
            **ev0,
            "seed_domain": seed,
            "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via api.netraruntime.com"],
            "ai_analysis": "Teridentifikasi situs judol klaster aktif.",
        }

    monkeypatch.setattr("nol303.evidence.collect_seed_evidence", fake_collect)
    assert main(["--db", str(db_path), "netra-retry", "--no-screenshot", "--json"]) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["status"] == "refreshed"
    assert out2["refreshed"] == 1
    claims_after = json.loads(Path(b0["claims_path"]).read_text(encoding="utf-8"))
    assert claims_after["ai_used"] == ["deepseek/deepseek-v4.1-flash:uncensored via api.netraruntime.com"]

    # 3) Second run skips already-ready drafts -> idle (no wasted Netra calls)
    assert main(["--db", str(db_path), "netra-retry", "--no-screenshot", "--json"]) == 0
    out3 = json.loads(capsys.readouterr().out)
    assert out3["status"] == "idle"
    assert out3["pending"] == 0
