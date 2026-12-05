from pathlib import Path

from nol303.clustering import build_clusters_from_signals, rebuild_clusters
from nol303.storage import Database, DomainSignalRecord


def _sig(
    root: str,
    *,
    fav: int | None = None,
    trackers: list[str] | None = None,
    sans: list[str] | None = None,
    ns: str | None = "ns1.cf.net,ns2.cf.net",
    ips: list[str] | None = None,
    mirrors: list[str] | None = None,
) -> DomainSignalRecord:
    return DomainSignalRecord(
        root_domain=root,
        seed_url=f"https://{root}",
        category="judol",
        favicon_mmh3=fav,
        tracker_ids=trackers or [],
        san_domains=sans or [],
        ns_pair=ns,
        ips=ips or ["104.21.1.1"],
        mirror_domains=mirrors or [],
        signals={},
        updated_at="2026-12-05T08:00:00+00:00",
    )


def test_cluster_requires_strong_signal_and_never_merges_by_ns_or_ip_only():
    s1 = _sig("indep1.xyz", fav=None, trackers=[], sans=[], ns="ns1.cf.net,ns2.cf.net", ips=["104.21.1.1"])
    s2 = _sig("indep2.xyz", fav=None, trackers=[], sans=[], ns="ns1.cf.net,ns2.cf.net", ips=["104.21.1.1"])
    clusters = build_clusters_from_signals([s1, s2], min_size=2)
    assert clusters == []


def test_cluster_merges_across_independent_classes_and_computes_score(tmp_path: Path):
    db = Database(tmp_path / "cl.db")
    db.init_schema()
    db.upsert_domain_signal(
        "slotA.xyz",
        seed_url="https://slotA.xyz",
        favicon_mmh3=-999111,
        tracker_ids=["G-CLUSTER1"],
        san_domains=["slotA.xyz", "slotB.xyz"],
        ns_pair="ns1.op.net,ns2.op.net",
        ips=["103.1.2.3"],
        mirror_domains=["slotC.xyz"],
        signals={"payments": {"banks": [{"bank": "BCA", "account": "12345678"}], "ewallets": [], "qris_nmids": [], "va_prefixes": []}},
    )
    db.upsert_domain_signal(
        "slotB.xyz",
        seed_url="https://slotB.xyz",
        favicon_mmh3=-999111,
        tracker_ids=["G-CLUSTER1"],
        san_domains=["slotA.xyz", "slotB.xyz"],
        ns_pair="ns1.op.net,ns2.op.net",
        ips=["103.1.2.3"],
    )
    db.upsert_domain_signal(
        "slotC.xyz",
        seed_url="https://slotC.xyz",
        favicon_mmh3=-999111,
        tracker_ids=[],
        san_domains=[],
        ns_pair="ns1.op.net,ns2.op.net",
        ips=["103.1.2.3"],
    )

    built = rebuild_clusters(db, min_size=3)
    assert len(built) == 1
    cl = built[0]
    assert cl.member_count == 3
    assert set(cl.members) == {"slota.xyz", "slotb.xyz", "slotc.xyz"}
    assert "content_tracker" in cl.signal_classes
    assert "certificate" in cl.signal_classes
    assert cl.provisional_score <= 20
    assert db.get_cluster_for_domain("slotb.xyz") is not None
