from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from typing import Callable

from nol303.clustering import rebuild_clusters
from nol303.config import Settings
from nol303.discovery import (
    DEFAULT_CRTSH_KEYWORDS,
    DEFAULT_SEARCH_QUERIES,
    DEFAULT_URLSCAN_QUERIES,
    DiscoveryItem,
    discover_crtsh,
    discover_search_api,
    discover_urlscan,
    expand_mirrors,
    ingest_items,
)
from nol303.evidence import harvest_domain_signals
from nol303.normalizer import urls_to_canonical_keys
from nol303.storage import Database
from nol303.verifier import run_verification


@dataclass(frozen=True)
class CycleStats:
    """Result summary from one automated discovery and verification cycle."""

    cycle: int
    inserted_by_source: dict[str, int] = field(default_factory=dict)
    verified_counts: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    signals_enriched: int = 0
    clusters_built: int = 0


def pick_rotating_slice(
    items: list[str], offset: int, count: int
) -> tuple[list[str], int]:
    """Select count items round-robin from items starting at offset."""
    if not items or count <= 0:
        return ([], 0)
    n = len(items)
    take = min(count, n)
    start = offset % n
    selected = [items[(start + i) % n] for i in range(take)]
    return (selected, (start + take) % n)


def run_auto_cycle(
    db: Database,
    settings: Settings,
    *,
    cycle_index: int = 0,
    crtsh_limit: int = 40,
    urlscan_limit: int = 25,
    mirror_limit: int = 10,
    verify_limit: int = 100,
    signal_limit: int = 0,
    use_ai: bool = True,
    crtsh_fn: Callable[..., list[DiscoveryItem]] | None = None,
    urlscan_fn: Callable[..., list[DiscoveryItem]] | None = None,
    mirrors_fn: Callable[..., list[DiscoveryItem]] | None = None,
    search_fn: Callable[..., list[DiscoveryItem]] | None = None,
    verify_fn: Callable[..., dict[str, int]] | None = None,
    signal_fn: Callable[..., int] | None = None,
    cluster_fn: Callable[..., list[object]] | None = None,
) -> CycleStats:
    """Execute one fault-isolated OSINT discovery + C++ probe verification cycle."""
    db.release_expired_batches()
    inserted_by_source: dict[str, int] = {}
    errors: list[str] = []

    run_crtsh = crtsh_fn or discover_crtsh
    run_urlscan = urlscan_fn or discover_urlscan
    run_mirrors = mirrors_fn or expand_mirrors
    run_search = search_fn or discover_search_api
    run_verify = verify_fn or run_verification

    crt_kws, _ = pick_rotating_slice(DEFAULT_CRTSH_KEYWORDS, cycle_index, 1)
    try:
        crt_items = run_crtsh(keywords=crt_kws, limit_per_keyword=crtsh_limit)
        crt_summary = ingest_items(db, crt_items, source_label="crtsh")
        inserted_by_source["crtsh"] = crt_summary.inserted
    except Exception as exc:
        errors.append(f"crtsh: {exc}")

    url_qs, _ = pick_rotating_slice(DEFAULT_URLSCAN_QUERIES, cycle_index * 2, 2)
    try:
        us_items = run_urlscan(queries=url_qs, size=urlscan_limit)
        us_summary = ingest_items(db, us_items, source_label="urlscan")
        inserted_by_source["urlscan"] = us_summary.inserted
    except Exception as exc:
        errors.append(f"urlscan: {exc}")

    seeds = db.list_unexpanded_positive_urls(limit=mirror_limit)
    if seeds:
        try:
            mirror_items = run_mirrors(seeds)
            mirror_summary = ingest_items(db, mirror_items, source_label="mirrors")
            inserted_by_source["mirrors"] = mirror_summary.inserted
            db.mark_mirror_checked(urls_to_canonical_keys(seeds))
        except Exception as exc:
            errors.append(f"mirrors: {exc}")

    if settings.search_api_provider and settings.search_api_key:
        search_qs, _ = pick_rotating_slice(DEFAULT_SEARCH_QUERIES, cycle_index * 2, 2)
        try:
            s_items = run_search(
                search_qs, settings.search_api_provider, settings.search_api_key
            )
            s_summary = ingest_items(
                db, s_items, source_label=f"search:{settings.search_api_provider}"
            )
            inserted_by_source["search"] = s_summary.inserted
        except Exception as exc:
            errors.append(f"search: {exc}")

    verified_counts: dict[str, int] = {}
    try:
        verified_counts = run_verify(db, settings, limit=verify_limit, use_ai=use_ai)
    except Exception as exc:
        errors.append(f"verify: {exc}")

    signals_enriched = 0
    clusters_built = 0
    if signal_limit > 0 or signal_fn is not None:
        run_signal = signal_fn or harvest_domain_signals
        run_cluster = cluster_fn or rebuild_clusters
        try:
            signals_enriched = run_signal(db, settings, limit=max(1, signal_limit), include_crtsh=False)
            if signals_enriched > 0:
                clusters_built = len(run_cluster(db, min_size=2))
        except Exception as exc:
            errors.append(f"signals: {exc}")

    return CycleStats(
        cycle=cycle_index + 1,
        inserted_by_source=inserted_by_source,
        verified_counts=verified_counts,
        errors=errors,
        signals_enriched=signals_enriched,
        clusters_built=clusters_built,
    )


def run_auto_loop(
    db: Database,
    settings: Settings,
    *,
    interval_sec: float = 300.0,
    max_cycles: int | None = None,
    stop_event: threading.Event | None = None,
    on_cycle: Callable[[CycleStats], None] | None = None,
    crtsh_limit: int = 40,
    urlscan_limit: int = 25,
    mirror_limit: int = 10,
    verify_limit: int = 100,
    signal_limit: int = 0,
    use_ai: bool = True,
    crtsh_fn: Callable[..., list[DiscoveryItem]] | None = None,
    urlscan_fn: Callable[..., list[DiscoveryItem]] | None = None,
    mirrors_fn: Callable[..., list[DiscoveryItem]] | None = None,
    search_fn: Callable[..., list[DiscoveryItem]] | None = None,
    verify_fn: Callable[..., dict[str, int]] | None = None,
    signal_fn: Callable[..., int] | None = None,
    cluster_fn: Callable[..., list[object]] | None = None,
) -> list[CycleStats]:
    """Run automated discovery and verification cycles until stopped or max_cycles reached."""
    stopper = stop_event if stop_event is not None else threading.Event()
    history: list[CycleStats] = []
    idx = 0

    run_verify = verify_fn or run_verification
    while not stopper.is_set():
        stats = run_auto_cycle(
            db,
            settings,
            cycle_index=idx,
            crtsh_limit=crtsh_limit,
            urlscan_limit=urlscan_limit,
            mirror_limit=mirror_limit,
            verify_limit=verify_limit,
            signal_limit=signal_limit,
            use_ai=use_ai,
            crtsh_fn=crtsh_fn,
            urlscan_fn=urlscan_fn,
            mirrors_fn=mirrors_fn,
            search_fn=search_fn,
            verify_fn=verify_fn,
            signal_fn=signal_fn,
            cluster_fn=cluster_fn,
        )
        # Drain pending discovered queue quickly without sleeping if backlog remains.
        for _ in range(2):
            if stopper.is_set():
                break
            if db.get_stats().get("discovered", 0) <= 0:
                break
            try:
                extra = run_verify(db, settings, limit=verify_limit, use_ai=use_ai)
                for k, v in extra.items():
                    stats.verified_counts[k] = stats.verified_counts.get(k, 0) + v
            except Exception as exc:
                stats.errors.append(f"verify_drain: {exc}")
                break

        history.append(stats)
        if on_cycle is not None:
            on_cycle(stats)
        idx += 1
        if max_cycles is not None and idx >= max_cycles:
            break
        if interval_sec > 0 and stopper.wait(timeout=interval_sec):
            break

    return history


def format_report(summary: dict[str, object], as_json: bool = False) -> str:
    """Format SQLite metrics into JSON or clean Markdown summary for write-up."""
    if as_json:
        return json.dumps(summary, indent=2)

    by_status = summary.get("by_status") or {}
    by_category = summary.get("by_category") or {}
    by_source = summary.get("by_source") or {}
    http_counts = summary.get("http_status_counts") or {}
    tls_issuers = summary.get("top_tls_issuers") or []
    lat = summary.get("latency_ms") or {}
    batches = summary.get("batches_by_status") or {}

    lines = [
        "# Laporan Nol303",
        "",
        f"Total scan runs: {summary.get('total_scan_runs', 0)}",
        f"ISP blocked flags: {summary.get('isp_blocked_count', 0)}",
        f"Redirector bridges: {summary.get('redirector_count', 0)}",
        "",
        "## Status Kandidat",
    ]
    if by_status:
        for k, v in sorted(by_status.items()):
            lines.append(f"- {k}: {v}")
    else:
        lines.append("- (kosong)")

    lines.extend(["", "## Kategori"])
    if by_category:
        for k, v in sorted(by_category.items()):
            lines.append(f"- {k}: {v}")
    else:
        lines.append("- (kosong)")

    lines.extend(["", "## Yield per Sumber Discovery"])
    if by_source:
        for src, info in by_source.items():
            lines.append(
                f"- {src}: total={info['total']}, verified_positive={info['verified_positive']}, submitted={info['submitted']}"
            )
    else:
        lines.append("- (kosong)")

    lines.extend(["", "## Telemetri Probe C++20"])
    lines.append(
        f"- Latency (ms): min={lat.get('min')}, avg={lat.get('avg')}, max={lat.get('max')}"
    )
    if http_counts:
        http_str = ", ".join(f"{code}={cnt}" for code, cnt in http_counts.items())
        lines.append(f"- HTTP status: {http_str}")
    if tls_issuers:
        lines.append("- Top TLS issuers:")
        for item in tls_issuers:
            lines.append(f"  - {item['issuer']}: {item['count']}")

    lines.extend(["", "## Batch Submit"])
    if batches:
        for k, v in sorted(batches.items()):
            lines.append(f"- {k}: {v}")
    else:
        lines.append("- (belum ada batch)")

    return "\n".join(lines) + "\n"
