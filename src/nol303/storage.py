from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from nol303.normalizer import NormalizedURL


_HOST_KEY_SQL = (
    "CASE WHEN instr(canonical_key, '/') > 0 "
    "THEN substr(canonical_key, 1, instr(canonical_key, '/') - 1) "
    "ELSE canonical_key END"
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class CandidateRecord:
    """Stored candidate URL with network probe telemetry and verification state."""

    canonical_key: str
    root_domain: str
    submit_url: str
    source: str
    seed_ref: str | None
    status: str
    category: str | None
    confidence: float
    reason: str | None
    isp_blocked: bool
    is_redirector: bool
    network_stage: str | None
    http_status: int | None
    final_url: str | None
    tls_issuer: str | None
    system_ips: list[str]
    doh_ips: list[str]
    latency_ms: int | None
    batch_id: str | None
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class BatchResult:
    """Result of claiming or inspecting a submission batch."""

    batch_id: str
    claimed_by: str
    items: list[CandidateRecord]


@dataclass(frozen=True)
class DomainSignalRecord:
    """Harvested passive OSINT signals and evidence metadata per root_domain."""

    root_domain: str
    seed_url: str
    category: str
    favicon_mmh3: int | None
    tracker_ids: list[str]
    san_domains: list[str]
    ns_pair: str | None
    ips: list[str]
    mirror_domains: list[str]
    signals: dict[str, object]
    updated_at: str


@dataclass(frozen=True)
class ClusterRecord:
    """Multi-class domain cluster grouping distinct root domains."""

    cluster_id: str
    lead_domain: str
    members: list[str]
    member_count: int
    signal_classes: list[str]
    shared_evidence: dict[str, object]
    provisional_score: int
    updated_at: str


@dataclass(frozen=True)
class SubmissionRecord:
    """Generated or submitted Hackathon 303 dossier entry."""

    submission_id: str
    seed_domain: str
    cluster_id: str | None
    status: str
    provisional_score: int
    claims_path: str | None
    pdf_path: str | None
    created_at: str
    submitted_at: str | None


@dataclass(frozen=True)
class TakedownLogRecord:
    """Logged abuse report or Komdigi aduan tracking record."""

    id: int
    seed_domain: str
    channel: str
    target: str
    ref_id: str
    status: str
    notes: str | None
    created_at: str
    updated_at: str


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS batches (
    batch_id TEXT PRIMARY KEY,
    claimed_by TEXT NOT NULL,
    claimed_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    size INTEGER NOT NULL,
    status TEXT NOT NULL,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS candidates (
    canonical_key TEXT PRIMARY KEY,
    root_domain TEXT NOT NULL,
    submit_url TEXT NOT NULL,
    source TEXT NOT NULL,
    seed_ref TEXT,
    status TEXT NOT NULL,
    category TEXT,
    confidence REAL NOT NULL DEFAULT 0.0,
    reason TEXT,
    isp_blocked INTEGER NOT NULL DEFAULT 0,
    is_redirector INTEGER NOT NULL DEFAULT 0,
    network_stage TEXT,
    http_status INTEGER,
    final_url TEXT,
    tls_issuer TEXT,
    system_ips TEXT NOT NULL DEFAULT '[]',
    doh_ips TEXT NOT NULL DEFAULT '[]',
    latency_ms INTEGER,
    mirror_checked INTEGER NOT NULL DEFAULT 0,
    batch_id TEXT REFERENCES batches(batch_id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_candidates_status_conf
    ON candidates(status, confidence DESC, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_candidates_root
    ON candidates(root_domain);

CREATE INDEX IF NOT EXISTS idx_candidates_batch
    ON candidates(batch_id);

CREATE TABLE IF NOT EXISTS scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    discovered_count INTEGER NOT NULL,
    new_count INTEGER NOT NULL,
    notes TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domain_signals (
    root_domain TEXT PRIMARY KEY,
    seed_url TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'judol',
    favicon_mmh3 INTEGER,
    tracker_ids_json TEXT NOT NULL DEFAULT '[]',
    san_domains_json TEXT NOT NULL DEFAULT '[]',
    ns_pair TEXT,
    ips_json TEXT NOT NULL DEFAULT '[]',
    mirror_domains_json TEXT NOT NULL DEFAULT '[]',
    signals_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS clusters (
    cluster_id TEXT PRIMARY KEY,
    lead_domain TEXT NOT NULL,
    members_json TEXT NOT NULL,
    member_count INTEGER NOT NULL,
    signal_classes_json TEXT NOT NULL,
    shared_evidence_json TEXT NOT NULL,
    provisional_score INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dossier_submissions (
    submission_id TEXT PRIMARY KEY,
    seed_domain TEXT NOT NULL,
    cluster_id TEXT,
    status TEXT NOT NULL DEFAULT 'draft',
    provisional_score INTEGER NOT NULL DEFAULT 0,
    claims_path TEXT,
    pdf_path TEXT,
    created_at TEXT NOT NULL,
    submitted_at TEXT
);

CREATE TABLE IF NOT EXISTS takedown_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    seed_domain TEXT NOT NULL,
    channel TEXT NOT NULL,
    target TEXT NOT NULL,
    ref_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'sent',
    notes TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def _row_to_domain_signal(row: sqlite3.Row) -> DomainSignalRecord:
    return DomainSignalRecord(
        root_domain=str(row["root_domain"]),
        seed_url=str(row["seed_url"]),
        category=str(row["category"] or "judol"),
        favicon_mmh3=int(row["favicon_mmh3"]) if row["favicon_mmh3"] is not None else None,
        tracker_ids=json.loads(row["tracker_ids_json"] or "[]"),
        san_domains=json.loads(row["san_domains_json"] or "[]"),
        ns_pair=row["ns_pair"],
        ips=json.loads(row["ips_json"] or "[]"),
        mirror_domains=json.loads(row["mirror_domains_json"] or "[]"),
        signals=json.loads(row["signals_json"] or "{}"),
        updated_at=str(row["updated_at"]),
    )


def _row_to_cluster(row: sqlite3.Row) -> ClusterRecord:
    return ClusterRecord(
        cluster_id=str(row["cluster_id"]),
        lead_domain=str(row["lead_domain"]),
        members=json.loads(row["members_json"] or "[]"),
        member_count=int(row["member_count"]),
        signal_classes=json.loads(row["signal_classes_json"] or "[]"),
        shared_evidence=json.loads(row["shared_evidence_json"] or "{}"),
        provisional_score=int(row["provisional_score"] or 0),
        updated_at=str(row["updated_at"]),
    )


def _row_to_submission(row: sqlite3.Row) -> SubmissionRecord:
    return SubmissionRecord(
        submission_id=str(row["submission_id"]),
        seed_domain=str(row["seed_domain"]),
        cluster_id=row["cluster_id"],
        status=str(row["status"]),
        provisional_score=int(row["provisional_score"] or 0),
        claims_path=row["claims_path"],
        pdf_path=row["pdf_path"],
        created_at=str(row["created_at"]),
        submitted_at=row["submitted_at"],
    )


def _row_to_takedown_log(row: sqlite3.Row) -> TakedownLogRecord:
    return TakedownLogRecord(
        id=int(row["id"]),
        seed_domain=str(row["seed_domain"]),
        channel=str(row["channel"]),
        target=str(row["target"]),
        ref_id=str(row["ref_id"]),
        status=str(row["status"]),
        notes=row["notes"],
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
    )


def _row_to_candidate(row: sqlite3.Row) -> CandidateRecord:
    return CandidateRecord(
        canonical_key=row["canonical_key"],
        root_domain=row["root_domain"],
        submit_url=row["submit_url"],
        source=row["source"],
        seed_ref=row["seed_ref"],
        status=row["status"],
        category=row["category"],
        confidence=float(row["confidence"]),
        reason=row["reason"],
        isp_blocked=bool(row["isp_blocked"]),
        is_redirector=bool(row["is_redirector"]),
        network_stage=row["network_stage"],
        http_status=row["http_status"],
        final_url=row["final_url"],
        tls_issuer=row["tls_issuer"],
        system_ips=json.loads(row["system_ips"] or "[]"),
        doh_ips=json.loads(row["doh_ips"] or "[]"),
        latency_ms=row["latency_ms"],
        batch_id=row["batch_id"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


class Database:
    """SQLite WAL storage backing candidate deduplication, telemetry, and batch claims."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)

    @contextmanager
    def _connect(self, isolation_level: str | None = "") -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=isolation_level)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
            if isolation_level == "":
                conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(candidates)").fetchall()
            }
            if "mirror_checked" not in cols:
                conn.execute(
                    "ALTER TABLE candidates ADD COLUMN mirror_checked INTEGER NOT NULL DEFAULT 0"
                )

    def upsert_candidates(
        self, items: list[tuple[NormalizedURL, str, str | None]]
    ) -> tuple[int, int]:
        if not items:
            return (0, 0)
        now = _utc_now()
        inserted = 0
        skipped = 0
        with self._connect() as conn:
            for norm, source, seed_ref in items:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO candidates (
                        canonical_key, root_domain, submit_url, source, seed_ref,
                        status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'discovered', ?, ?)
                    """,
                    (norm.canonical_key, norm.root_domain, norm.submit_url, source, seed_ref, now, now),
                )
                if cur.rowcount == 1:
                    inserted += 1
                else:
                    skipped += 1
        return (inserted, skipped)

    def list_candidates(self, status: str, limit: int = 100) -> list[CandidateRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM candidates
                WHERE status = ?
                ORDER BY confidence DESC, created_at ASC
                LIMIT ?
                """,
                (status, limit),
            ).fetchall()
        return [_row_to_candidate(r) for r in rows]

    def get_candidate(self, canonical_key: str) -> CandidateRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM candidates WHERE canonical_key = ?",
                (canonical_key,),
            ).fetchone()
        return _row_to_candidate(row) if row is not None else None

    def save_verification(
        self,
        canonical_key: str,
        *,
        status: str,
        category: str,
        confidence: float,
        reason: str,
        isp_blocked: bool,
        is_redirector: bool,
        http_status: int | None,
        final_url: str | None,
        network_stage: str = "ok",
        tls_issuer: str | None = None,
        system_ips: list[str] | None = None,
        doh_ips: list[str] | None = None,
        latency_ms: int | None = None,
    ) -> None:
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE candidates
                SET status = ?,
                    category = ?,
                    confidence = ?,
                    reason = ?,
                    isp_blocked = ?,
                    is_redirector = ?,
                    network_stage = ?,
                    http_status = ?,
                    final_url = ?,
                    tls_issuer = ?,
                    system_ips = ?,
                    doh_ips = ?,
                    latency_ms = ?,
                    updated_at = ?
                WHERE canonical_key = ?
                """,
                (
                    status,
                    category,
                    float(confidence),
                    reason,
                    int(isp_blocked),
                    int(is_redirector),
                    network_stage,
                    http_status,
                    final_url,
                    tls_issuer,
                    json.dumps(system_ips or []),
                    json.dumps(doh_ips or []),
                    latency_ms,
                    now,
                    canonical_key,
                ),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Unknown candidate: {canonical_key}")

    def claim_batch(
        self,
        claimed_by: str,
        size: int = 20,
        category: str = "all",
        max_per_root: int = 2,
        max_per_host: int = 1,
        include_isp_blocked: bool = False,
        include_redirectors: bool = False,
        ttl_minutes: int = 30,
    ) -> BatchResult:
        clamped_size = max(1, min(20, size))
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat(timespec="seconds")
        expires = (now_dt + timedelta(minutes=ttl_minutes)).isoformat(timespec="seconds")

        clauses = ["status = 'verified_positive'"]
        params: list[object] = []
        if category != "all":
            clauses.append("category = ?")
            params.append(category)
        if not include_isp_blocked:
            clauses.append("isp_blocked = 0")
        if not include_redirectors:
            clauses.append("is_redirector = 0")

        where_sql = " AND ".join(clauses)
        is_path_expr = "CASE WHEN instr(canonical_key, '/') = 0 THEN 0 ELSE 1 END"

        with self._connect(isolation_level=None) as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._release_expired_in_tx(conn, now)
            rows = conn.execute(
                f"""
                WITH eligible AS (
                    SELECT *,
                           {_HOST_KEY_SQL} AS host_key,
                           {is_path_expr} AS is_path
                    FROM candidates
                    WHERE {where_sql}
                ),
                held_hosts AS (
                    SELECT {_HOST_KEY_SQL} AS h, COUNT(*) AS held_cnt
                    FROM candidates
                    WHERE status IN ('claimed', 'submitted')
                    GROUP BY h
                ),
                host_ranked AS (
                    SELECT e.*,
                           COALESCE(hh.held_cnt, 0) AS held_cnt,
                           ROW_NUMBER() OVER (
                               PARTITION BY e.host_key
                               ORDER BY e.is_path ASC, e.confidence DESC, e.created_at ASC
                           ) AS host_rn
                    FROM eligible e
                    LEFT JOIN held_hosts hh ON hh.h = e.host_key
                ),
                host_filtered AS (
                    SELECT * FROM host_ranked
                    WHERE (? <= 0) OR (held_cnt + host_rn <= ?)
                ),
                root_ranked AS (
                    SELECT *,
                           ROW_NUMBER() OVER (
                               PARTITION BY root_domain
                               ORDER BY is_path ASC, confidence DESC, created_at ASC
                           ) AS root_rn
                    FROM host_filtered
                )
                SELECT * FROM root_ranked
                WHERE (? <= 0) OR (root_rn <= ?)
                ORDER BY confidence DESC, is_path ASC, created_at ASC
                LIMIT ?
                """,
                (*params, max_per_host, max_per_host, max_per_root, max_per_root, clamped_size),
            ).fetchall()

            picked_keys = [row["canonical_key"] for row in rows]

            if not picked_keys:
                conn.commit()
                return BatchResult(batch_id="", claimed_by=claimed_by, items=[])

            batch_id = uuid.uuid4().hex[:12]
            conn.execute(
                """
                INSERT INTO batches (batch_id, claimed_by, claimed_at, expires_at, size, status, notes)
                VALUES (?, ?, ?, ?, ?, 'claimed', NULL)
                """,
                (batch_id, claimed_by, now, expires, len(picked_keys)),
            )
            placeholders = ",".join("?" for _ in picked_keys)
            conn.execute(
                f"""
                UPDATE candidates
                SET status = 'claimed', batch_id = ?, updated_at = ?
                WHERE canonical_key IN ({placeholders})
                """,
                (batch_id, now, *picked_keys),
            )
            updated_rows = conn.execute(
                """
                SELECT * FROM candidates
                WHERE batch_id = ?
                ORDER BY confidence DESC, created_at ASC
                """,
                (batch_id,),
            ).fetchall()
            conn.commit()

        return BatchResult(
            batch_id=batch_id,
            claimed_by=claimed_by,
            items=[_row_to_candidate(r) for r in updated_rows],
        )

    def get_batch(self, batch_id: str) -> BatchResult | None:
        with self._connect() as conn:
            batch_row = conn.execute(
                "SELECT batch_id, claimed_by FROM batches WHERE batch_id = ?",
                (batch_id,),
            ).fetchone()
            if batch_row is None:
                return None
            rows = conn.execute(
                "SELECT * FROM candidates WHERE batch_id = ? ORDER BY confidence DESC, created_at ASC",
                (batch_id,),
            ).fetchall()
        return BatchResult(
            batch_id=batch_row["batch_id"],
            claimed_by=batch_row["claimed_by"],
            items=[_row_to_candidate(r) for r in rows],
        )

    def mark_batch(
        self,
        batch_id: str,
        *,
        status: str = "submitted",
        duplicate_keys: list[str] | None = None,
        rejected_keys: list[str] | None = None,
        notes: str | None = None,
    ) -> None:
        if status not in ("submitted", "partial"):
            raise ValueError(f"Invalid mark status: {status}")
        now = _utc_now()
        dup_set = set(duplicate_keys or [])
        rej_set = set(rejected_keys or [])

        with self._connect(isolation_level=None) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT status FROM batches WHERE batch_id = ?",
                (batch_id,),
            ).fetchone()
            if row is None:
                conn.rollback()
                raise KeyError(f"Unknown batch: {batch_id}")
            if row["status"] not in ("claimed", "partial", "submitted"):
                conn.rollback()
                raise ValueError(f"Cannot mark batch in status: {row['status']}")

            for key in dup_set:
                conn.execute(
                    """
                    UPDATE candidates SET status = 'duplicate_external', updated_at = ?
                    WHERE batch_id = ? AND canonical_key = ?
                    """,
                    (now, batch_id, key),
                )
            for key in rej_set:
                conn.execute(
                    """
                    UPDATE candidates SET status = 'rejected', updated_at = ?
                    WHERE batch_id = ? AND canonical_key = ?
                    """,
                    (now, batch_id, key),
                )

            conn.execute(
                """
                UPDATE candidates SET status = 'submitted', updated_at = ?
                WHERE batch_id = ? AND status = 'claimed'
                """,
                (now, batch_id),
            )
            conn.execute(
                "UPDATE batches SET status = ?, notes = COALESCE(?, notes) WHERE batch_id = ?",
                (status, notes, batch_id),
            )
            conn.commit()

    def release_batch(self, batch_id: str) -> int:
        now = _utc_now()
        with self._connect(isolation_level=None) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT status FROM batches WHERE batch_id = ?",
                (batch_id,),
            ).fetchone()
            if row is None:
                conn.rollback()
                raise KeyError(f"Unknown batch: {batch_id}")
            if row["status"] != "claimed":
                conn.rollback()
                raise ValueError(f"Cannot release batch in status: {row['status']}")

            cur = conn.execute(
                """
                UPDATE candidates
                SET status = 'verified_positive', batch_id = NULL, updated_at = ?
                WHERE batch_id = ? AND status = 'claimed'
                """,
                (now, batch_id),
            )
            released = cur.rowcount
            conn.execute(
                "UPDATE batches SET status = 'released' WHERE batch_id = ?",
                (batch_id,),
            )
            conn.commit()
        return released

    def record_scan_run(
        self, source: str, discovered_count: int, new_count: int, notes: str = ""
    ) -> int:
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scan_runs (source, discovered_count, new_count, notes, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (source, discovered_count, new_count, notes, now),
            )
            return int(cur.lastrowid or 0)

    def _release_expired_in_tx(self, conn: sqlite3.Connection, now_iso: str) -> int:
        expired_rows = conn.execute(
            """
            SELECT batch_id FROM batches
            WHERE status = 'claimed' AND expires_at <= ?
            """,
            (now_iso,),
        ).fetchall()
        if not expired_rows:
            return 0
        expired_ids = [str(r["batch_id"]) for r in expired_rows]
        placeholders = ",".join("?" for _ in expired_ids)
        cur = conn.execute(
            f"""
            UPDATE candidates
            SET status = 'verified_positive', batch_id = NULL, updated_at = ?
            WHERE status = 'claimed' AND batch_id IN ({placeholders})
            """,
            (now_iso, *expired_ids),
        )
        conn.execute(
            f"""
            UPDATE batches
            SET status = 'released', notes = COALESCE(notes, 'auto-expired')
            WHERE batch_id IN ({placeholders})
            """,
            (*expired_ids,),
        )
        return int(cur.rowcount)

    def release_expired_batches(self, now_iso: str | None = None) -> int:
        now = now_iso or _utc_now()
        with self._connect(isolation_level=None) as conn:
            conn.execute("BEGIN IMMEDIATE")
            released = self._release_expired_in_tx(conn, now)
            conn.commit()
        return released

    def list_active_batches(self, limit: int = 20) -> list[dict[str, object]]:
        self.release_expired_batches()
        with self._connect() as conn:
            batch_rows = conn.execute(
                """
                SELECT batch_id, claimed_by, claimed_at, expires_at, size
                FROM batches
                WHERE status = 'claimed'
                ORDER BY claimed_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            out: list[dict[str, object]] = []
            for row in batch_rows:
                url_rows = conn.execute(
                    """
                    SELECT submit_url FROM candidates
                    WHERE batch_id = ? AND status = 'claimed'
                    ORDER BY confidence DESC, created_at ASC
                    """,
                    (row["batch_id"],),
                ).fetchall()
                urls = [str(u["submit_url"]) for u in url_rows]
                if not urls:
                    continue
                out.append(
                    {
                        "batch_id": str(row["batch_id"]),
                        "claimed_by": str(row["claimed_by"]),
                        "claimed_at": str(row["claimed_at"]),
                        "expires_at": str(row["expires_at"]),
                        "size": len(urls),
                        "urls": urls,
                    }
                )
        return out

    def get_stats(self) -> dict[str, int]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM candidates GROUP BY status"
            ).fetchall()
            ready_row = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN isp_blocked = 0 AND is_redirector = 0 THEN 1 ELSE 0 END) AS ready_clean,
                    SUM(CASE WHEN isp_blocked = 1 THEN 1 ELSE 0 END) AS ready_isp_blocked,
                    SUM(CASE WHEN isp_blocked = 0 AND is_redirector = 1 THEN 1 ELSE 0 END) AS ready_redirector
                FROM candidates
                WHERE status = 'verified_positive'
                """
            ).fetchone()
            host_row = conn.execute(
                f"""
                SELECT COUNT(DISTINCT {_HOST_KEY_SQL}) AS ready_clean_hosts
                FROM candidates
                WHERE status = 'verified_positive'
                  AND isp_blocked = 0
                  AND is_redirector = 0
                  AND {_HOST_KEY_SQL} NOT IN (
                      SELECT DISTINCT {_HOST_KEY_SQL}
                      FROM candidates
                      WHERE status IN ('claimed', 'submitted')
                  )
                """
            ).fetchone()
        stats = {row["status"]: int(row["cnt"]) for row in rows}
        stats["ready_clean"] = int((ready_row["ready_clean"] or 0) if ready_row else 0)
        stats["ready_clean_hosts"] = int((host_row["ready_clean_hosts"] or 0) if host_row else 0)
        stats["ready_isp_blocked"] = int((ready_row["ready_isp_blocked"] or 0) if ready_row else 0)
        stats["ready_redirector"] = int((ready_row["ready_redirector"] or 0) if ready_row else 0)
        return stats

    def list_unexpanded_positive_urls(self, limit: int = 10) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT submit_url FROM candidates
                WHERE status = 'verified_positive' AND mirror_checked = 0 AND is_redirector = 0
                ORDER BY confidence DESC, created_at ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [str(row["submit_url"]) for row in rows]

    def mark_mirror_checked(self, keys: list[str]) -> None:
        if not keys:
            return
        now = _utc_now()
        with self._connect() as conn:
            placeholders = ",".join("?" for _ in keys)
            conn.execute(
                f"""
                UPDATE candidates
                SET mirror_checked = 1, updated_at = ?
                WHERE canonical_key IN ({placeholders})
                """,
                (now, *keys),
            )

    def get_report_summary(self) -> dict[str, object]:
        with self._connect() as conn:
            status_rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM candidates GROUP BY status"
            ).fetchall()
            cat_rows = conn.execute(
                "SELECT COALESCE(category, 'unknown') AS cat, COUNT(*) AS cnt FROM candidates GROUP BY cat"
            ).fetchall()
            source_rows = conn.execute(
                """
                SELECT source,
                       COUNT(*) AS total,
                       SUM(CASE WHEN status IN ('verified_positive', 'claimed', 'submitted') THEN 1 ELSE 0 END) AS verified_positive,
                       SUM(CASE WHEN status = 'submitted' THEN 1 ELSE 0 END) AS submitted
                FROM candidates
                GROUP BY source
                ORDER BY total DESC
                """
            ).fetchall()
            flags_row = conn.execute(
                """
                SELECT SUM(CASE WHEN isp_blocked = 1 THEN 1 ELSE 0 END) AS isp_blocked_count,
                       SUM(CASE WHEN is_redirector = 1 THEN 1 ELSE 0 END) AS redirector_count
                FROM candidates
                """
            ).fetchone()
            lat_row = conn.execute(
                """
                SELECT MIN(latency_ms) AS min_ms,
                       AVG(latency_ms) AS avg_ms,
                       MAX(latency_ms) AS max_ms
                FROM candidates
                WHERE latency_ms IS NOT NULL
                """
            ).fetchone()
            http_rows = conn.execute(
                """
                SELECT http_status, COUNT(*) AS cnt
                FROM candidates
                WHERE http_status IS NOT NULL
                GROUP BY http_status
                ORDER BY cnt DESC
                LIMIT 10
                """
            ).fetchall()
            tls_rows = conn.execute(
                """
                SELECT tls_issuer, COUNT(*) AS cnt
                FROM candidates
                WHERE tls_issuer IS NOT NULL AND tls_issuer != ''
                GROUP BY tls_issuer
                ORDER BY cnt DESC
                LIMIT 5
                """
            ).fetchall()
            batch_rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM batches GROUP BY status"
            ).fetchall()
            scan_row = conn.execute("SELECT COUNT(*) AS cnt FROM scan_runs").fetchone()

        return {
            "by_status": {r["status"]: int(r["cnt"]) for r in status_rows},
            "by_category": {r["cat"]: int(r["cnt"]) for r in cat_rows},
            "by_source": {
                r["source"]: {
                    "total": int(r["total"]),
                    "verified_positive": int(r["verified_positive"] or 0),
                    "submitted": int(r["submitted"] or 0),
                }
                for r in source_rows
            },
            "isp_blocked_count": int((flags_row["isp_blocked_count"] or 0) if flags_row else 0),
            "redirector_count": int((flags_row["redirector_count"] or 0) if flags_row else 0),
            "http_status_counts": {str(r["http_status"]): int(r["cnt"]) for r in http_rows},
            "top_tls_issuers": [
                {"issuer": str(r["tls_issuer"]), "count": int(r["cnt"])} for r in tls_rows
            ],
            "latency_ms": {
                "min": int(lat_row["min_ms"]) if lat_row and lat_row["min_ms"] is not None else None,
                "avg": round(float(lat_row["avg_ms"]), 1) if lat_row and lat_row["avg_ms"] is not None else None,
                "max": int(lat_row["max_ms"]) if lat_row and lat_row["max_ms"] is not None else None,
            },
            "batches_by_status": {r["status"]: int(r["cnt"]) for r in batch_rows},
            "total_scan_runs": int(scan_row["cnt"] if scan_row else 0),
        }

    def upsert_domain_signal(
        self,
        root_domain: str,
        *,
        seed_url: str,
        category: str = "judol",
        favicon_mmh3: int | None = None,
        tracker_ids: list[str] | None = None,
        san_domains: list[str] | None = None,
        ns_pair: str | None = None,
        ips: list[str] | None = None,
        mirror_domains: list[str] | None = None,
        signals: dict[str, object] | None = None,
    ) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO domain_signals (
                    root_domain, seed_url, category, favicon_mmh3,
                    tracker_ids_json, san_domains_json, ns_pair, ips_json,
                    mirror_domains_json, signals_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(root_domain) DO UPDATE SET
                    seed_url = excluded.seed_url,
                    category = excluded.category,
                    favicon_mmh3 = COALESCE(excluded.favicon_mmh3, domain_signals.favicon_mmh3),
                    tracker_ids_json = excluded.tracker_ids_json,
                    san_domains_json = excluded.san_domains_json,
                    ns_pair = COALESCE(excluded.ns_pair, domain_signals.ns_pair),
                    ips_json = excluded.ips_json,
                    mirror_domains_json = excluded.mirror_domains_json,
                    signals_json = excluded.signals_json,
                    updated_at = excluded.updated_at
                """,
                (
                    root_domain.lower().strip(),
                    seed_url,
                    category,
                    favicon_mmh3,
                    json.dumps(sorted(set(tracker_ids or []))),
                    json.dumps(sorted({d.lower().strip() for d in (san_domains or []) if d})),
                    ns_pair.lower().strip() if ns_pair else None,
                    json.dumps(sorted(set(ips or []))),
                    json.dumps(sorted({d.lower().strip() for d in (mirror_domains or []) if d})),
                    json.dumps(signals or {}),
                    now,
                ),
            )

    def get_domain_signal(self, root_domain: str) -> DomainSignalRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM domain_signals WHERE root_domain = ?",
                (root_domain.lower().strip(),),
            ).fetchone()
        return _row_to_domain_signal(row) if row is not None else None

    def list_domain_signals(self, limit: int = 5000) -> list[DomainSignalRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM domain_signals ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [_row_to_domain_signal(r) for r in rows]

    def list_positive_roots_for_enrichment(
        self, limit: int = 100, refresh_hours: int = 24
    ) -> list[dict[str, object]]:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=refresh_hours)).isoformat(timespec="seconds")
        with self._connect() as conn:
            rows = conn.execute(
                """
                WITH ranked AS (
                    SELECT root_domain,
                           submit_url,
                           COALESCE(category, 'judol') AS category,
                           isp_blocked,
                           is_redirector,
                           confidence,
                           ROW_NUMBER() OVER (
                               PARTITION BY root_domain
                               ORDER BY isp_blocked ASC,
                                        is_redirector ASC,
                                        CASE WHEN instr(canonical_key, '/') = 0 THEN 0 ELSE 1 END ASC,
                                        confidence DESC,
                                        created_at ASC
                           ) AS rn
                    FROM candidates
                    WHERE status = 'verified_positive'
                )
                SELECT r.root_domain, r.submit_url, r.category, r.isp_blocked, r.is_redirector
                FROM ranked r
                LEFT JOIN domain_signals ds ON ds.root_domain = r.root_domain
                WHERE r.rn = 1
                  AND (ds.root_domain IS NULL OR ds.updated_at < ?)
                ORDER BY r.isp_blocked ASC, r.is_redirector ASC, r.confidence DESC, r.root_domain ASC
                LIMIT ?
                """,
                (cutoff, limit),
            ).fetchall()
        return [
            {
                "root_domain": str(row["root_domain"]),
                "submit_url": str(row["submit_url"]),
                "category": str(row["category"]),
                "isp_blocked": int(row["isp_blocked"]),
                "is_redirector": int(row["is_redirector"]),
            }
            for row in rows
        ]

    def save_clusters(self, cluster_list: list[ClusterRecord]) -> int:
        with self._connect(isolation_level=None) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM clusters")
            for cl in cluster_list:
                conn.execute(
                    """
                    INSERT INTO clusters (
                        cluster_id, lead_domain, members_json, member_count,
                        signal_classes_json, shared_evidence_json, provisional_score, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cl.cluster_id,
                        cl.lead_domain,
                        json.dumps(cl.members),
                        cl.member_count,
                        json.dumps(cl.signal_classes),
                        json.dumps(cl.shared_evidence),
                        cl.provisional_score,
                        cl.updated_at,
                    ),
                )
            conn.commit()
        return len(cluster_list)

    def list_clusters(self, min_size: int = 1, limit: int = 50) -> list[ClusterRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM clusters
                WHERE member_count >= ?
                ORDER BY provisional_score DESC, member_count DESC, cluster_id ASC
                LIMIT ?
                """,
                (min_size, limit),
            ).fetchall()
        return [_row_to_cluster(r) for r in rows]

    def get_cluster_for_domain(self, root_domain: str) -> ClusterRecord | None:
        target = root_domain.lower().strip()
        for cl in self.list_clusters(min_size=1, limit=500):
            if target in cl.members:
                return cl
        return None

    def record_dossier_submission(
        self,
        seed_domain: str,
        *,
        submission_id: str | None = None,
        cluster_id: str | None = None,
        provisional_score: int = 0,
        claims_path: str | None = None,
        pdf_path: str | None = None,
        status: str = "draft",
    ) -> str:
        now = _utc_now()
        sub_id = submission_id or f"SUB-{uuid.uuid4().hex[:6].upper()}"
        submitted_at = now if status == "submitted" else None
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO dossier_submissions (
                    submission_id, seed_domain, cluster_id, status,
                    provisional_score, claims_path, pdf_path, created_at, submitted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(submission_id) DO UPDATE SET
                    seed_domain = excluded.seed_domain,
                    cluster_id = excluded.cluster_id,
                    status = excluded.status,
                    provisional_score = excluded.provisional_score,
                    claims_path = excluded.claims_path,
                    pdf_path = excluded.pdf_path,
                    submitted_at = COALESCE(excluded.submitted_at, dossier_submissions.submitted_at)
                """,
                (
                    sub_id,
                    seed_domain.lower().strip(),
                    cluster_id,
                    status,
                    provisional_score,
                    claims_path,
                    pdf_path,
                    now,
                    submitted_at,
                ),
            )
        return sub_id

    def mark_dossier_submitted(self, submission_id: str, submitted_at: str | None = None) -> None:
        ts = submitted_at or _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE dossier_submissions
                SET status = 'submitted', submitted_at = ?
                WHERE submission_id = ?
                """,
                (ts, submission_id),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Unknown dossier submission: {submission_id}")

    def list_dossier_submissions(self, limit: int = 50) -> list[SubmissionRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM dossier_submissions ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [_row_to_submission(r) for r in rows]

    def get_submission_quota_status(self, now_iso: str | None = None) -> dict[str, int]:
        now_dt = datetime.fromisoformat(now_iso) if now_iso else datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        with self._connect() as conn:
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM dossier_submissions WHERE status = 'submitted'"
            ).fetchone()
            last_row = conn.execute(
                """
                SELECT submitted_at FROM dossier_submissions
                WHERE status = 'submitted' AND submitted_at IS NOT NULL
                ORDER BY submitted_at DESC LIMIT 1
                """
            ).fetchone()
        submitted_count = int(cnt_row["cnt"] if cnt_row else 0)
        cooldown_left = 0
        if last_row and last_row["submitted_at"]:
            last_dt = datetime.fromisoformat(str(last_row["submitted_at"]))
            if last_dt.tzinfo is None:
                last_dt = last_dt.replace(tzinfo=timezone.utc)
            elapsed = (now_dt - last_dt).total_seconds()
            cooldown_left = max(0, int(300 - elapsed))
        return {
            "submitted_count": submitted_count,
            "full_point_limit": 60,
            "full_point_remaining": max(0, 60 - submitted_count),
            "cooldown_seconds_remaining": cooldown_left,
        }

    def record_takedown_log(
        self,
        seed_domain: str,
        *,
        channel: str,
        target: str,
        ref_id: str,
        status: str = "sent",
        notes: str | None = None,
    ) -> int:
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO takedown_logs (seed_domain, channel, target, ref_id, status, notes, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (seed_domain.lower().strip(), channel.lower().strip(), target.strip(), ref_id.strip(), status, notes, now, now),
            )
            return int(cur.lastrowid or 0)

    def update_takedown_log_status(
        self, log_id: int, *, status: str, notes: str | None = None
    ) -> None:
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE takedown_logs
                SET status = ?, notes = COALESCE(?, notes), updated_at = ?
                WHERE id = ?
                """,
                (status, notes, now, log_id),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Unknown takedown log id: {log_id}")

    def list_takedown_logs(self, seed_domain: str | None = None, limit: int = 100) -> list[TakedownLogRecord]:
        with self._connect() as conn:
            if seed_domain:
                rows = conn.execute(
                    "SELECT * FROM takedown_logs WHERE seed_domain = ? ORDER BY id DESC LIMIT ?",
                    (seed_domain.lower().strip(), limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM takedown_logs ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [_row_to_takedown_log(r) for r in rows]
