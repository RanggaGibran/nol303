from __future__ import annotations

import argparse
import signal
import sys
import threading
from pathlib import Path

import uvicorn

from nol303.automation import CycleStats, format_report, run_auto_loop
from nol303.clustering import rebuild_clusters
from nol303.config import load_settings
from nol303.discovery import (
    discover_crtsh,
    discover_search_api,
    discover_urlscan,
    expand_mirrors,
    ingest_items,
    parse_url_file,
)
import json

from nol303.dossier import build_submission_bundle, refresh_pending_dossiers_with_netra, validate_submission_bundle
from nol303.evidence import collect_seed_evidence, harvest_domain_signals
from nol303.normalizer import normalize_seed_domain, urls_to_canonical_keys
from nol303.takedown import build_cached_evidence, build_takedown_kit, check_takedown_effect
from nol303.server import create_app
from nol303.storage import Database
from nol303.verifier import run_verification


def _format_investigation(investigation: dict) -> str:
    identity = investigation.get("identity") or {}
    legal = investigation.get("legal_inconsistency") or {}
    readable = investigation.get("readable_records") or []
    lines = ["\n### Investigasi Operator & Bukti Bobol ###"]
    company = identity.get("company") or []
    npwp = identity.get("npwp") or []
    contacts = [*identity.get("email", []), *identity.get("phone", [])]
    if company:
        lines.append(f"Entitas: {', '.join(str(c) for c in company[:3])}")
    if npwp:
        lines.append(f"NPWP: {', '.join(str(n) for n in npwp[:3])}")
    if contacts:
        lines.append(f"Kontak: {', '.join(str(c) for c in contacts[:4])}")
    if identity.get("play_store"):
        lines.append(f"Store: {identity['play_store'][0]}")
    if not (company or npwp or contacts or identity.get("play_store")):
        lines.append("Identitas: belum ada entitas/PT terpampang di halaman publik.")
    if legal.get("inconsistent"):
        lines.append("Inkonsistensi legal terdeteksi:")
        for reason in legal.get("reasons") or []:
            lines.append(f"  - {reason}")
    if readable:
        lines.append(f"Data internal terbaca (read-only, PII disamarkan): {', '.join(str(r) for r in readable)}")
    else:
        lines.append("Data internal: belum ada engine terbuka; coba --live ulang atau cek /telescope, Adminer, phpMyAdmin.")
    return "\n".join(lines)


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
    p_auto.add_argument("--signal-limit", type=int, default=10)
    p_auto.add_argument("--once", action="store_true")
    p_auto.add_argument("--no-ai", action="store_true")

    p_rep = sub.add_parser("report", help="Generate factual summary report from SQLite")
    p_rep.add_argument("--json", action="store_true")
    p_rep.add_argument("--out", type=Path, default=None)

    p_enr = sub.add_parser("enrich-signals", help="Harvest cluster signals (favicon, trackers, DNS, SAN) from positive roots")
    p_enr.add_argument("--limit", type=int, default=50)
    p_enr.add_argument("--no-crtsh", action="store_true")
    p_enr.add_argument("--min-cluster-size", type=int, default=2)

    p_cls = sub.add_parser("clusters", help="Rebuild and list multi-class operator clusters")
    p_cls.add_argument("--min-size", type=int, default=2)
    p_cls.add_argument("--limit", type=int, default=20)
    p_cls.add_argument("--no-rebuild", action="store_true")

    p_dos = sub.add_parser("dossier", help="Collect fresh <=24h evidence and generate claims.json + dossier.pdf")
    p_dos.add_argument("seed_domain", help="Domain or URL to package")
    p_dos.add_argument("--out-dir", type=Path, default=None)
    p_dos.add_argument("--category", default=None, choices=["judol", "penipuan", "ilegal_lain", "tidak_yakin"])
    p_dos.add_argument("--team", default=None)
    p_dos.add_argument("--contact", default=None)
    p_dos.add_argument("--abuse-ticket", action="append", default=[])
    p_dos.add_argument("--aduan-ref", action="append", default=[])
    p_dos.add_argument("--ai-used", action="append", default=[], help="Catat model AI yang benar-benar digunakan")
    p_dos.add_argument("--no-screenshot", action="store_true")
    p_dos.add_argument("--submit", action="store_true")

    p_val = sub.add_parser("validate", help="Cek bundle claims.json + dossier.pdf terhadap aturan portal upload")
    p_val.add_argument("claims_json", type=Path)
    p_val.add_argument("dossier_pdf", type=Path)
    p_val.add_argument("--json", action="store_true")

    p_tkit = sub.add_parser("takedown-kit", help="Buat draft laporan legal (registrar/Cloudflare/Komdigi/CekRekening)")
    p_tkit.add_argument("seed_domain")
    p_tkit.add_argument("--team", default=None)
    p_tkit.add_argument("--contact", default=None)
    p_tkit.add_argument("--live", action="store_true", help="Kumpulkan bukti live terlebih dahulu")
    p_tkit.add_argument("--json", action="store_true")

    p_tlog = sub.add_parser("takedown-log", help="Catat nomor tiket abuse / aduan Komdigi ke database")
    p_tlog.add_argument("seed_domain")
    p_tlog.add_argument("--channel", required=True, help="registrar|hosting|cloudflare|aduankonten|cekrekening|other")
    p_tlog.add_argument("--target", required=True, help="Nama registrar / provider / portal")
    p_tlog.add_argument("--ref-id", required=True, help="Nomor tiket / aduan")
    p_tlog.add_argument("--status", default="sent", choices=["draft", "sent", "ack", "blocked", "nxdomain"])
    p_tlog.add_argument("--notes", default=None)

    p_tchk = sub.add_parser("takedown-check", help="Cek status DNS/HTTP domain untuk verifikasi efek takedown")
    p_tchk.add_argument("seed_domain")
    p_tchk.add_argument("--json", action="store_true")

    p_nretry = sub.add_parser("netra-retry", help="Probe Netra dan regenerate draft dossier yang belum memiliki ai_used")
    p_nretry.add_argument("--limit", type=int, default=50)
    p_nretry.add_argument("--submission-id", default=None)
    p_nretry.add_argument("--all-drafts", action="store_true")
    p_nretry.add_argument("--no-screenshot", action="store_true")
    p_nretry.add_argument("--force", action="store_true")
    p_nretry.add_argument("--json", action="store_true")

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
                f"verified={cs.verified_counts} signals={cs.signals_enriched} clusters={cs.clusters_built} errors={len(cs.errors)}",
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
                signal_limit=args.signal_limit,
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

    if args.command == "enrich-signals":
        db.init_schema()
        enriched = harvest_domain_signals(db, settings, limit=args.limit, include_crtsh=not args.no_crtsh)
        built = rebuild_clusters(db, min_size=args.min_cluster_size)
        print(f"signals_enriched={enriched} clusters={len(built)}")
        return 0

    if args.command == "clusters":
        db.init_schema()
        if not args.no_rebuild:
            rebuild_clusters(db, min_size=args.min_size)
        clusters = db.list_clusters(min_size=args.min_size, limit=args.limit)
        if not clusters:
            print("Belum ada klaster multi-sinyal terdeteksi. Jalankan enrich-signals terlebih dahulu.")
            return 0
        for cl in clusters:
            preview = ", ".join(cl.members[:5])
            print(
                f"{cl.cluster_id} | score~{cl.provisional_score} | domains={cl.member_count} | "
                f"lead={cl.lead_domain} | classes={','.join(cl.signal_classes)} | sample=[{preview}]"
            )
        return 0

    if args.command == "dossier":
        db.init_schema()
        seed = normalize_seed_domain(args.seed_domain)
        out_dir = args.out_dir or (Path("output") / "dossiers" / seed)
        tickets = [{"target": "Abuse Desk", "ref_id": t} for t in args.abuse_ticket if t.strip()]
        aduans = [{"target": "Komdigi", "ref_id": a} for a in args.aduan_ref if a.strip()]
        ai_used = [a.strip() for a in args.ai_used if a and a.strip()]
        evidence = collect_seed_evidence(
            seed,
            settings=settings,
            db=db,
            out_dir=out_dir,
            take_screenshots=not args.no_screenshot,
            category_claim=args.category,
            abuse_tickets=tickets,
            aduan_refs=aduans,
            ai_used=ai_used or None,
        )
        res = build_submission_bundle(
            evidence,
            output_dir=out_dir,
            team=args.team or settings.team_name,
            contact=args.contact if args.contact is not None else settings.team_contact,
        )
        cluster = evidence.get("cluster")
        db.record_dossier_submission(
            seed,
            submission_id=res["submission_id"],
            cluster_id=cluster.cluster_id if cluster else None,
            provisional_score=int(res["capped_score"]),
            claims_path=str(res["claims_path"]),
            pdf_path=str(res["pdf_path"]),
            status="submitted" if args.submit else "draft",
        )
        print(f"submission_id: {res['submission_id']}")
        print(f"seed_domain: {res['seed_domain']}")
        print(f"score: raw={res['raw_score']} capped={res['capped_score']}")
        print(f"claims_json: {res['claims_path']}")
        print(f"dossier_pdf: {res['pdf_path']} ({res['pdf_bytes']} bytes)")
        pf = res.get("preflight") or validate_submission_bundle(Path(res["claims_path"]), Path(res["pdf_path"]))
        print(f"portal_ready: {pf['ready']} (claims={pf['claims_bytes']}/65536 B, pages={pf['pdf_pages']})")
        for err in pf.get("errors") or []:
            print(f"  ERROR: {err}")
        for warn in pf.get("warnings") or []:
            print(f"  WARN: {warn}")
        return 0

    if args.command == "validate":
        pf = validate_submission_bundle(args.claims_json, args.dossier_pdf)
        if args.json:
            print(json.dumps(pf, ensure_ascii=False, indent=2))
        else:
            print(f"ready={pf['ready']} claims_bytes={pf['claims_bytes']}/65536 pdf_bytes={pf['pdf_bytes']} pages={pf['pdf_pages']}")
            for chk in pf["checks"]:
                mark = "OK" if chk["ok"] else "FAIL"
                print(f"  [{mark}] {chk['name']}: {chk['detail']}")
        return 0 if pf["ready"] else 2

    if args.command == "takedown-kit":
        db.init_schema()
        seed = normalize_seed_domain(args.seed_domain)
        if args.live:
            evidence = collect_seed_evidence(seed, settings=settings, db=db, take_screenshots=False)
        else:
            evidence = build_cached_evidence(db, seed)
        kit = build_takedown_kit(
            evidence,
            team=args.team or settings.team_name,
            contact=args.contact if args.contact is not None else settings.team_contact,
        )
        if args.json:
            print(json.dumps(kit, ensure_ascii=False, indent=2))
        else:
            print(f"seed_domain: {kit['seed_domain']} (cluster_domains={len(kit['cluster_members'])})")
            analysis = kit.get("analysis") or {}
            if analysis:
                print(f"\n### Titik Lemah Prioritas ###\n{analysis.get('headline', '')}")
                for cand in analysis.get("ranked_rails") or []:
                    print(
                        f"  {cand['weakness_rank']}. [{cand['rail']}] score={cand['raw_score']} "
                        f"-> {cand['summary']}"
                    )
                    print(f"     Aksi: {cand['action']}")
                    for reason in cand.get("reasons") or []:
                        print(f"     - {reason}")
            investigation = kit.get("investigation") or {}
            if investigation:
                print(_format_investigation(investigation))
            for rail in kit["rails"]:
                print(f"\n=== [{rail['channel']}] {rail['title']} ===")
                print(f"To: {rail['to']}")
                if rail["portal_url"]:
                    print(f"Portal: {rail['portal_url']}")
                print(f"Subject: {rail['subject']}")
                print(rail["body"])
        return 0

    if args.command == "takedown-log":
        db.init_schema()
        seed = normalize_seed_domain(args.seed_domain)
        log_id = db.record_takedown_log(
            seed,
            channel=args.channel.strip().lower(),
            target=args.target.strip(),
            ref_id=args.ref_id.strip(),
            status=args.status,
            notes=args.notes,
        )
        print(f"logged id={log_id} domain={seed} channel={args.channel.strip().lower()} ref_id={args.ref_id.strip()} status={args.status}")
        return 0

    if args.command == "takedown-check":
        db.init_schema()
        res = check_takedown_effect(args.seed_domain, settings=settings, db=db)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(
                f"domain={res['seed_domain']} effect={res['effect_status']} "
                f"doh_rcode={res['doh_rcode']} ips={','.join(res['doh_ips']) or '-'} "
                f"http={res['http_status']} isp_blocked={res['isp_blocked']} "
                f"claim={res['suggested_item_code'] or '-'}"
            )
        return 0

    if args.command == "netra-retry":
        db.init_schema()
        res = refresh_pending_dossiers_with_netra(
            db,
            settings,
            limit=args.limit,
            submission_id=args.submission_id,
            all_drafts=args.all_drafts,
            take_screenshots=not args.no_screenshot,
            force=args.force,
        )
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(
                f"status={res['status']} reason={res['reason']} "
                f"pending={res['pending']} refreshed={res['refreshed']}"
            )
            for item in res.get("items") or []:
                print(
                    f"  - {item.get('submission_id')} ({item.get('seed_domain')}): "
                    f"{item.get('status') or item.get('pending_reason')}"
                )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
