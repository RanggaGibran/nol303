from __future__ import annotations

from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from nol303.normalizer import urls_to_canonical_keys
from nol303.storage import Database


class ClaimRequest(BaseModel):
    claimed_by: str = Field(default="team", min_length=1, max_length=40)
    size: int = Field(default=20, ge=1, le=20)
    category: str = "all"
    max_per_root: int = Field(default=2, ge=0, le=20)
    include_isp_blocked: bool = False
    include_redirectors: bool = False


class MarkRequest(BaseModel):
    status: Literal["submitted", "partial"] = "submitted"
    duplicate_urls: list[str] = Field(default_factory=list)
    rejected_urls: list[str] = Field(default_factory=list)
    notes: str | None = None


_INDEX_HTML = """<!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Nol303 Batch Queue</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 760px; margin: 24px auto; padding: 0 16px; color: #18181b; background: #fafafa; }
    h1 { font-size: 1.35rem; margin-bottom: 4px; }
    .muted { color: #52525b; font-size: 0.9rem; margin-bottom: 16px; }
    .card { background: #fff; border: 1px solid #e4e4e7; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
    .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 10px; }
    input, select, button, textarea { font: inherit; padding: 8px 10px; border: 1px solid #d4d4d8; border-radius: 6px; }
    button { background: #18181b; color: #fff; border: none; cursor: pointer; }
    button.secondary { background: #52525b; }
    button.warn { background: #b91c1c; }
    textarea { width: 100%; box-sizing: border-box; font-family: ui-monospace, monospace; font-size: 0.88rem; }
    pre { background: #f4f4f5; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 0.85rem; }
  </style>
</head>
<body>
  <h1>Tim Nol303 - Antrean Batch</h1>
  <p class="muted">Ambil maksimal 20 URL terverifikasi per kiriman tanpa bentrok antar anggota tim.</p>

  <div class="card">
    <div class="row">
      <strong>Status Antrean</strong>
      <button class="secondary" onclick="loadStats()">Refresh</button>
    </div>
    <pre id="stats">memuat...</pre>
  </div>

  <div class="card">
    <div class="row">
      <input id="operator" placeholder="Nama anggota" value="solo">
      <select id="category">
        <option value="all">Semua kategori</option>
        <option value="judol">Judol</option>
        <option value="pinjol">Pinjol</option>
        <option value="scam">Scam</option>
      </select>
      <button onclick="claimBatch()">Ambil 20 Link</button>
    </div>
    <div class="muted" id="batchInfo">Belum ada batch aktif.</div>
    <textarea id="urlsBox" rows="10" readonly placeholder="URL siap tempel akan muncul di sini..."></textarea>
    <div class="row" style="margin-top: 10px;">
      <button class="secondary" onclick="copyUrls()">Salin Semua</button>
      <button onclick="markBatch('submitted')">Tandai Submitted</button>
      <button class="warn" onclick="releaseBatch()">Lepas Batch</button>
    </div>
    <textarea id="dupBox" rows="3" placeholder="Opsional: tempel URL yang ditolak sebagai duplikat di form (1 per baris) lalu klik Simpan Partial"></textarea>
    <div class="row" style="margin-top: 8px;">
      <button class="secondary" onclick="markPartial()">Simpan Partial (Ada Duplikat)</button>
    </div>
  </div>

  <script>
    let activeBatchId = "";
    async function loadStats() {
      const r = await fetch("/api/stats");
      const data = await r.json();
      document.getElementById("stats").textContent = JSON.stringify(data, null, 2);
    }
    async function claimBatch() {
      const operator = document.getElementById("operator").value || "team";
      const category = document.getElementById("category").value;
      const r = await fetch("/api/batches/claim", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({claimed_by: operator, size: 20, category})
      });
      const data = await r.json();
      activeBatchId = data.batch_id || "";
      document.getElementById("urlsBox").value = (data.urls || []).join("\\n");
      document.getElementById("batchInfo").textContent = activeBatchId
        ? `Batch ${activeBatchId} (${data.urls.length} link) diklaim oleh ${data.claimed_by}`
        : "Belum ada kandidat verified_positive yang tersedia.";
      loadStats();
    }
    async function copyUrls() {
      const text = document.getElementById("urlsBox").value;
      if (text) await navigator.clipboard.writeText(text);
    }
    async function markBatch(status) {
      if (!activeBatchId) return;
      await fetch(`/api/batches/${activeBatchId}/mark`, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({status, duplicate_urls: [], rejected_urls: []})
      });
      activeBatchId = "";
      document.getElementById("urlsBox").value = "";
      document.getElementById("batchInfo").textContent = "Batch ditandai selesai.";
      loadStats();
    }
    async function markPartial() {
      if (!activeBatchId) return;
      const dups = document.getElementById("dupBox").value.split(/\\r?\\n/).map(s => s.trim()).filter(Boolean);
      await fetch(`/api/batches/${activeBatchId}/mark`, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({status: "partial", duplicate_urls: dups, rejected_urls: []})
      });
      activeBatchId = "";
      document.getElementById("urlsBox").value = "";
      document.getElementById("dupBox").value = "";
      document.getElementById("batchInfo").textContent = "Status partial tersimpan.";
      loadStats();
    }
    async function releaseBatch() {
      if (!activeBatchId) return;
      await fetch(`/api/batches/${activeBatchId}/release`, {method: "POST"});
      activeBatchId = "";
      document.getElementById("urlsBox").value = "";
      document.getElementById("batchInfo").textContent = "Batch dikembalikan ke antrean.";
      loadStats();
    }
    loadStats();
  </script>
</body>
</html>
"""


def create_app(db_path: Path) -> FastAPI:
    """Create thin FastAPI application sharing the local SQLite queue."""
    db = Database(db_path)
    db.init_schema()
    app = FastAPI(title="Nol303 Batch Queue", version="0.1.0")

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return HTMLResponse(_INDEX_HTML)

    @app.get("/api/stats")
    def stats() -> dict[str, int]:
        return db.get_stats()

    @app.post("/api/batches/claim")
    def claim_batch(req: ClaimRequest) -> dict[str, object]:
        res = db.claim_batch(
            claimed_by=req.claimed_by,
            size=req.size,
            category=req.category,
            max_per_root=req.max_per_root,
            include_isp_blocked=req.include_isp_blocked,
            include_redirectors=req.include_redirectors,
        )
        return {
            "batch_id": res.batch_id,
            "claimed_by": res.claimed_by,
            "urls": [item.submit_url for item in res.items],
            "items": [
                {
                    "canonical_key": item.canonical_key,
                    "submit_url": item.submit_url,
                    "category": item.category,
                    "confidence": item.confidence,
                    "reason": item.reason,
                }
                for item in res.items
            ],
        }

    @app.post("/api/batches/{batch_id}/mark")
    def mark_batch(batch_id: str, req: MarkRequest) -> dict[str, object]:
        dup_keys = urls_to_canonical_keys(req.duplicate_urls)
        rej_keys = urls_to_canonical_keys(req.rejected_urls)
        try:
            db.mark_batch(
                batch_id,
                status=req.status,
                duplicate_keys=dup_keys,
                rejected_keys=rej_keys,
                notes=req.notes,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"batch_id": batch_id, "status": req.status}

    @app.post("/api/batches/{batch_id}/release")
    def release_batch(batch_id: str) -> dict[str, object]:
        try:
            released = db.release_batch(batch_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"batch_id": batch_id, "released": released}

    return app
