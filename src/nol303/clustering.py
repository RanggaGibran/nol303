from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone

from nol303.storage import ClusterRecord, Database, DomainSignalRecord


class _UnionFind:
    def __init__(self, nodes: list[str]) -> None:
        self.parent = {n: n for n in nodes}

    def find(self, x: str) -> str:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


def _shared_items(buckets: dict[str, list[str]], members: set[str], min_shared: int = 2) -> list[str]:
    found: list[str] = []
    for token, doms in sorted(buckets.items()):
        overlap = sum(1 for d in doms if d in members)
        if overlap >= min_shared:
            found.append(token)
    return found


def _estimate_cluster_score(
    records: list[DomainSignalRecord], signal_classes: list[str], member_count: int
) -> int:
    # Advisory Lampiran A score estimate capped at 20 points per cluster.
    score = 4  # EVID_BASIC + EVID_ACTIVE + EVID_KEYWORD + EVID_FINGERPRINT
    if len(signal_classes) >= 2:
        score += 2  # KLASTER_SIG2
    elif signal_classes:
        score += 1  # KLASTER_SIG1
    if member_count >= 3 and len(signal_classes) >= 2:
        score += 3  # KLASTER_3
    if member_count >= 10 and len(signal_classes) >= 2:
        score += 3  # KLASTER_10

    all_trackers = [t for r in records for t in r.tracker_ids]
    if all_trackers:
        score += 3  # ADS_NETWORK
    if any(r.mirror_domains for r in records):
        score += 2  # LINK_ALT candidate

    payments = [r.signals.get("payments") or {} for r in records if isinstance(r.signals, dict)]
    if any(p.get("banks") for p in payments if isinstance(p, dict)):
        score += 4  # PAY_BANK
    if any(p.get("qris_nmids") for p in payments if isinstance(p, dict)):
        score += 4  # PAY_QRIS
    if any(p.get("va_prefixes") for p in payments if isinstance(p, dict)):
        score += 4  # PAY_VA
    return min(20, score)


def _pick_lead_domain(records: list[DomainSignalRecord]) -> str:
    def rank_key(r: DomainSignalRecord) -> tuple[int, int, int, str]:
        has_pay = int(
            bool(isinstance(r.signals, dict) and isinstance(r.signals.get("payments"), dict) and any(r.signals["payments"].values()))
        )
        sig_cnt = len(r.tracker_ids) + len(r.mirror_domains) + (1 if r.favicon_mmh3 is not None else 0)
        is_sub = 1 if r.seed_url.count(".") > r.root_domain.count(".") else 0
        return (-has_pay, is_sub, -sig_cnt, r.root_domain)

    return min(records, key=rank_key).root_domain


def build_clusters_from_signals(
    signals: list[DomainSignalRecord], min_size: int = 2
) -> list[ClusterRecord]:
    """Group distinct root_domains into multi-class clusters requiring >=1 strong shared signal."""
    by_root = {s.root_domain: s for s in signals}
    nodes = sorted(by_root)
    if not nodes:
        return []

    uf = _UnionFind(nodes)
    fav_buckets: dict[str, list[str]] = defaultdict(list)
    tracker_buckets: dict[str, list[str]] = defaultdict(list)
    san_buckets: dict[str, list[str]] = defaultdict(list)
    ns_buckets: dict[str, list[str]] = defaultdict(list)
    ip_buckets: dict[str, list[str]] = defaultdict(list)
    mirror_edges: set[tuple[str, str]] = set()

    for root in nodes:
        rec = by_root[root]
        if rec.favicon_mmh3 is not None:
            fav_buckets[str(rec.favicon_mmh3)].append(root)
        for trk in rec.tracker_ids:
            tracker_buckets[trk].append(root)
        for san in rec.san_domains:
            if san in by_root:
                san_buckets[san].append(root)
        if rec.ns_pair:
            ns_buckets[rec.ns_pair].append(root)
        for ip in rec.ips:
            ip_buckets[ip].append(root)
        for m in rec.mirror_domains:
            if m in by_root and m != root:
                edge = (min(root, m), max(root, m))
                mirror_edges.add(edge)

    # Strong class edges only: NEVER merge purely via weak NS pair or shared IP.
    for buckets in (fav_buckets, tracker_buckets, san_buckets):
        for doms in buckets.values():
            unique = sorted(set(doms))
            if len(unique) >= 2:
                first = unique[0]
                for other in unique[1:]:
                    uf.union(first, other)

    for a, b in sorted(mirror_edges):
        uf.union(a, b)

    components: dict[str, list[str]] = defaultdict(list)
    for root in nodes:
        components[uf.find(root)].append(root)

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    raw_clusters: list[tuple[tuple[int, int, int, str], list[DomainSignalRecord], list[str], dict[str, object], int]] = []

    for comp_roots in components.values():
        unique_roots = sorted(set(comp_roots))
        if len(unique_roots) < min_size:
            continue
        member_set = set(unique_roots)
        recs = [by_root[r] for r in unique_roots]

        shared_favs = _shared_items(fav_buckets, member_set)
        shared_trackers = _shared_items(tracker_buckets, member_set)
        shared_sans = _shared_items(san_buckets, member_set)
        shared_ns = _shared_items(ns_buckets, member_set)
        shared_ips = _shared_items(ip_buckets, member_set)
        has_mirror = any(a in member_set and b in member_set for a, b in mirror_edges)

        signal_classes: list[str] = []
        if shared_favs or shared_trackers:
            signal_classes.append("content_tracker")
        if shared_sans:
            signal_classes.append("certificate")
        if has_mirror:
            signal_classes.append("mirror_link")
        if shared_ns or shared_ips:
            signal_classes.append("infrastructure")

        if not any(c != "infrastructure" for c in signal_classes):
            continue

        provisional = _estimate_cluster_score(recs, signal_classes, len(unique_roots))
        shared_ev = {
            "favicon_mmh3": shared_favs,
            "trackers": shared_trackers,
            "san_domains": shared_sans[:20],
            "ns_pair": shared_ns[:5],
            "ips": shared_ips[:5],
            "has_mirror_link": has_mirror,
        }
        sort_key = (-provisional, -len(signal_classes), -len(unique_roots), unique_roots[0])
        raw_clusters.append((sort_key, recs, signal_classes, shared_ev, provisional))

    raw_clusters.sort(key=lambda item: item[0])
    results: list[ClusterRecord] = []
    for idx, (_, recs, sig_classes, shared_ev, provisional) in enumerate(raw_clusters, start=1):
        members = [r.root_domain for r in recs]
        results.append(
            ClusterRecord(
                cluster_id=f"CL-{idx:04d}",
                lead_domain=_pick_lead_domain(recs),
                members=members,
                member_count=len(members),
                signal_classes=sig_classes,
                shared_evidence=shared_ev,
                provisional_score=provisional,
                updated_at=now,
            )
        )
    return results


def rebuild_clusters(db: Database, min_size: int = 2) -> list[ClusterRecord]:
    """Compute clusters from domain_signals and persist them cleanly into SQLite."""
    signals = db.list_domain_signals(limit=5000)
    built = build_clusters_from_signals(signals, min_size=min_size)
    db.save_clusters(built)
    return built
