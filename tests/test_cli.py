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
