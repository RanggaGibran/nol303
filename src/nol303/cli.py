from __future__ import annotations

import argparse
import signal
import sys
import threading
from pathlib import Path

import uvicorn

from nol303.automation import CycleStats, format_report, run_auto_loop
from nol303.config import load_settings
from nol303.discovery import (
    discover_crtsh,
    discover_search_api,
    discover_urlscan,
    expand_mirrors,
    ingest_items,
    parse_url_file,
)
from nol303.normalizer import urls_to_canonical_keys
from nol303.server import create_app
from nol303.storage import Database
from nol303.verifier import run_verification


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nol303", description="Nol303 pipeline CLI")
    parser.add_argument("--db", type=Path, default=None, help="Path to SQLite database")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="Initialize SQLite schema")

    p_ingest = sub.add_parser("ingest", help="Import raw URLs from .txt or .csv")
    p_ingest.add_argument("file", type=Path)
    p_ingest.add_argument("--source", default="manual")

    p_disc = sub.add_parser("discover", help="Run passive OSINT discovery")
    p_disc.add_argument("--source", required=True, choices=["crtsh", "urlscan", "mirrors", "search"])
    p_disc.add_argument("--query", action="append", default=[])
    p_disc.add_argument("--limit", type=int, default=100)

    p_verify = sub.add_parser("verify", help="Probe and classify discovered URLs")
    p_verify.add_argument("--limit", type=int, default=50)
    p_verify.add_argument("--no-ai", action="store_true")

    p_exp = sub.add_parser("export-batch", help="Claim up to 20 URLs for submission")
    p_exp.add_argument("--size", type=int, default=20)
    p_exp.add_argument("--by", default="solo")
    p_exp.add_argument("--category", default="all")
    p_exp.add_argument("--max-per-root", type=int, default=2)
    p_exp.add_argument("--max-per-host", type=int, default=1)
    p_exp.add_argument("--include-isp-blocked", action="store_true")
    p_exp.add_argument("--include-redirectors", action="store_true")
    p_exp.add_argument("--out", type=Path, default=None)

    p_mark = sub.add_parser("mark-batch", help="Mark batch outcome")
    p_mark.add_argument("batch_id")
    p_mark.add_argument("--status", default="submitted", choices=["submitted", "partial"])
    p_mark.add_argument("--duplicate-url", action="append", default=[])
    p_mark.add_argument("--rejected-url", action="append", default=[])
    p_mark.add_argument("--notes", default=None)

    p_rel = sub.add_parser("release-batch", help="Return claimed batch URLs to queue")
    p_rel.add_argument("batch_id")

    sub.add_parser("stats", help="Show candidate counts by status")

    p_srv = sub.add_parser("serve", help="Run thin team batch claim server")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8080)

    p_auto = sub.add_parser("auto", help="Run automated discovery and verification loop")
    p_auto.add_argument("--interval", type=float, default=300.0)
    p_auto.add_argument("--crtsh-limit", type=int, default=40)
    p_auto.add_argument("--urlscan-limit", type=int, default=25)
    p_auto.add_argument("--mirror-limit", type=int, default=10)
    p_auto.add_argument("--verify-limit", type=int, default=100)
    p_auto.add_argument("--once", action="store_true")
    p_auto.add_argument("--no-ai", action="store_true")

    p_rep = sub.add_parser("report", help="Generate factual summary report from SQLite")
    p_rep.add_argument("--json", action="store_true")
    p_rep.add_argument("--out", type=Path, default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = load_settings()
    db_path = args.db if args.db is not None else settings.db_path
    db = Database(db_path)

    if args.command == "init-db":
        db.init_schema()
        print(f"Database initialized at {db_path}")
        return 0

    if args.command == "ingest":
        items = parse_url_file(args.file, source=args.source)
        summary = ingest_items(db, items, source_label=args.source)
        print(
            f"seen={summary.total_seen} inserted={summary.inserted} "
            f"duplicates={summary.duplicates} invalid={summary.invalid}"
        )
        return 0

    if args.command == "discover":
        queries = args.query or None
        try:
            if args.source == "crtsh":
                items = discover_crtsh(keywords=queries, limit_per_keyword=args.limit)
            elif args.source == "urlscan":
                items = discover_urlscan(queries=queries, size=args.limit)
            elif args.source == "mirrors":
                seeds = queries or [r.submit_url for r in db.list_candidates("verified_positive", limit=args.limit)]
                items = expand_mirrors(seeds)
            else:
                if not settings.search_api_provider or not settings.search_api_key:
                    print("SEARCH_API_PROVIDER and SEARCH_API_KEY are required for search source", file=sys.stderr)
                    return 1
                if not queries:
                    print("Provide at least one --query for search source", file=sys.stderr)
                    return 1
                items = discover_search_api(queries, settings.search_api_provider, settings.search_api_key)
        except Exception as exc:
            print(f"Discovery error: {exc}", file=sys.stderr)
            return 1

        summary = ingest_items(db, items, source_label=args.source)
        print(
            f"seen={summary.total_seen} inserted={summary.inserted} "
            f"duplicates={summary.duplicates} invalid={summary.invalid}"
        )
        return 0

    if args.command == "verify":
        try:
            counts = run_verification(db, settings, limit=args.limit, use_ai=not args.no_ai)
        except Exception as exc:
            print(f"Verification error: {exc}", file=sys.stderr)
            return 1
        print("verified:", counts)
        return 0

    if args.command == "export-batch":
        res = db.claim_batch(
            claimed_by=args.by,
            size=args.size,
            category=args.category,
            max_per_root=args.max_per_root,
            max_per_host=args.max_per_host,
            include_isp_blocked=args.include_isp_blocked,
            include_redirectors=args.include_redirectors,
        )
        if not res.items:
            print("No eligible verified_positive candidates.")
            return 0
        lines = [item.submit_url for item in res.items]
        print(f"batch_id: {res.batch_id}")
        for url in lines:
            print(url)
        if args.out is not None:
            args.out.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return 0

    if args.command == "mark-batch":
        try:
            db.mark_batch(
                args.batch_id,
                status=args.status,
                duplicate_keys=urls_to_canonical_keys(args.duplicate_url),
                rejected_keys=urls_to_canonical_keys(args.rejected_url),
                notes=args.notes,
            )
        except (KeyError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(f"Batch {args.batch_id} marked {args.status}")
        return 0

    if args.command == "release-batch":
        try:
            count = db.release_batch(args.batch_id)
        except (KeyError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(f"Released {count} candidates from batch {args.batch_id}")
        return 0

    if args.command == "stats":
        stats = db.get_stats()
        if not stats:
            print("empty: 0")
            return 0
        for status, count in sorted(stats.items()):
            print(f"{status}: {count}")
        return 0

    if args.command == "serve":
        app = create_app(db_path, settings=settings)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0

    if args.command == "auto":
        db.init_schema()
        stop_event = threading.Event()
        prev_handler = signal.getsignal(signal.SIGTERM)

        def _handle_sigterm(signum, frame):
            stop_event.set()

        signal.signal(signal.SIGTERM, _handle_sigterm)

        def _print_cycle(cs: CycleStats) -> None:
            print(
                f"[cycle {cs.cycle}] inserted={cs.inserted_by_source} "
                f"verified={cs.verified_counts} errors={len(cs.errors)}",
                flush=True,
            )
            for err in cs.errors:
                print(f"  warning: {err}", file=sys.stderr, flush=True)

        try:
            run_auto_loop(
                db,
                settings,
                interval_sec=args.interval,
                max_cycles=1 if args.once else None,
                stop_event=stop_event,
                on_cycle=_print_cycle,
                crtsh_limit=args.crtsh_limit,
                urlscan_limit=args.urlscan_limit,
                mirror_limit=args.mirror_limit,
                verify_limit=args.verify_limit,
                use_ai=not args.no_ai,
            )
        except KeyboardInterrupt:
            stop_event.set()
        finally:
            signal.signal(signal.SIGTERM, prev_handler)
        return 0

    if args.command == "report":
        db.init_schema()
        rendered = format_report(db.get_report_summary(), as_json=args.json)
        if args.out is not None:
            args.out.write_text(rendered, encoding="utf-8")
        print(rendered, end="" if rendered.endswith("\n") else "\n")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
