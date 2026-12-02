from __future__ import annotations

import threading
from pathlib import Path
from typing import Callable, Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from nol303.automation import run_auto_cycle
from nol303.config import Settings, load_settings
from nol303.normalizer import urls_to_canonical_keys
from nol303.storage import Database


class ClaimRequest(BaseModel):
    claimed_by: str = Field(default="team", min_length=1, max_length=40)
    size: int = Field(default=20, ge=1, le=20)
    category: str = "all"
    max_per_root: int = Field(default=2, ge=0, le=20)
    max_per_host: int = Field(default=1, ge=0, le=20)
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
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 820px; margin: 24px auto; padding: 0 16px; color: #18181b; background: #fafafa; }
    h1 { font-size: 1.35rem; margin-bottom: 4px; }
    h2 { font-size: 1.05rem; margin: 0 0 10px 0; }
    .muted { color: #52525b; font-size: 0.9rem; margin-bottom: 12px; }
    .err { color: #b91c1c; font-size: 0.9rem; margin-bottom: 10px; }
    .card { background: #fff; border: 1px solid #e4e4e7; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; margin-bottom: 10px; }
    .stat-box { background: #f4f4f5; border-radius: 6px; padding: 10px; }
    .stat-val { font-size: 1.35rem; font-weight: 700; }
    .stat-lbl { font-size: 0.8rem; color: #52525b; }
    .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 10px; }
    label.chk { display: flex; align-items: center; gap: 6px; font-size: 0.88rem; color: #3f3f46; }
    input[type=text], select, button, textarea { font: inherit; padding: 8px 10px; border: 1px solid #d4d4d8; border-radius: 6px; }
    button { background: #18181b; color: #fff; border: none; cursor: pointer; }
    button:disabled { opacity: 0.5; cursor: wait; }
    button.secondary { background: #52525b; }
    button.warn { background: #b91c1c; }
    textarea { width: 100%; box-sizing: border-box; font-family: ui-monospace, monospace; font-size: 0.86rem; }
    .batch-item { border-top: 1px solid #e4e4e7; padding: 8px 0; display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 0.88rem; }
  </style>
</head>
<body>
  <h1>Tim Nol303 - Antrean Batch</h1>
  <p class="muted">Pencarian otomatis terus berjalan di latar belakang. Unik 1 link per host, maksimal 20 URL per kiriman.</p>

  <div class="card">
    <div class="row">
      <strong style="margin-right:auto;">Ringkasan Antrean</strong>
      <button id="scanBtn" class="secondary" onclick="scanNow()">Scan &amp; Verifikasi Sekarang</button>
      <button class="secondary" onclick="refreshAll()">Refresh</button>
    </div>
    <div class="grid">
      <div class="stat-box"><div class="stat-val" id="sClean">0</div><div class="stat-lbl">Siap Klaim Bersih</div></div>
      <div class="stat-box"><div class="stat-val" id="sDisc">0</div><div class="stat-lbl">Antre Verifikasi</div></div>
      <div class="stat-box"><div class="stat-val" id="sClaimed">0</div><div class="stat-lbl">Sedang Diklaim</div></div>
      <div class="stat-box"><div class="stat-val" id="sIsp">0</div><div class="stat-lbl">Terblokir ISP</div></div>
      <div class="stat-box"><div class="stat-val" id="sRedir">0</div><div class="stat-lbl">Redirector</div></div>
      <div class="stat-box"><div class="stat-val" id="sSub">0</div><div class="stat-lbl">Sudah Submitted</div></div>
    </div>
    <div class="muted" id="scanMsg"></div>
  </div>

  <div class="card">
    <h2>Ambil Batch Baru</h2>
    <div class="row">
      <input type="text" id="operator" placeholder="Nama anggota" value="solo">
      <select id="category">
        <option value="all">Semua kategori</option>
        <option value="judol">Judol</option>
        <option value="pinjol">Pinjol</option>
        <option value="scam">Scam</option>
      </select>
      <button onclick="claimBatch()">Ambil 20 Link</button>
    </div>
    <div class="row">
      <label class="chk"><input type="checkbox" id="incIsp"> Sertakan yang terblokir ISP</label>
      <label class="chk"><input type="checkbox" id="incRedir"> Sertakan redirector</label>
    </div>
    <div class="muted" id="batchInfo">Belum ada batch dimuat.</div>
    <div class="err" id="errInfo"></div>
    <textarea id="urlsBox" rows="9" readonly placeholder="URL siap tempel akan muncul di sini..."></textarea>
    <div class="row" style="margin-top: 10px;">
      <button class="secondary" onclick="copyUrls()">Salin Semua</button>
      <button onclick="markBatch('submitted')">Tandai Submitted</button>
      <button class="warn" onclick="releaseBatch(activeBatchId)">Lepas Batch</button>
    </div>
    <div class="grid" style="grid-template-columns: 1fr 1fr; margin-top: 8px;">
      <textarea id="dupBox" rows="3" placeholder="URL duplikat dari form panitia (1 per baris)"></textarea>
      <textarea id="rejBox" rows="3" placeholder="URL ditolak dari form panitia (1 per baris)"></textarea>
    </div>
    <div class="row">
      <button class="secondary" onclick="markPartial()">Simpan Partial</button>
    </div>
  </div>

  <div class="card">
    <h2>Batch Aktif (Otomatis lepas setelah 30 menit)</h2>
    <div id="activeList" class="muted">Memuat...</div>
  </div>

  <script>
    let activeBatchId = "";
    let activeBatches = {};

    function setErr(msg) {
      document.getElementById("errInfo").textContent = msg || "";
    }

    async function apiJson(url, opts) {
      const r = await fetch(url, opts);
      const data = await r.json().catch(() => ({}));
      if (!r.ok) {
        throw new Error(data.detail || `HTTP ${r.status}`);
      }
      return data;
    }

    async function loadStats() {
      const s = await apiJson("/api/stats");
      document.getElementById("sClean").textContent = s.ready_clean_hosts ?? s.ready_clean ?? 0;
      document.getElementById("sDisc").textContent = s.discovered || 0;
      document.getElementById("sClaimed").textContent = s.claimed || 0;
      document.getElementById("sIsp").textContent = s.ready_isp_blocked || 0;
      document.getElementById("sRedir").textContent = s.ready_redirector || 0;
      document.getElementById("sSub").textContent = s.submitted || 0;
    }

    async function loadActiveBatches() {
      const data = await apiJson("/api/batches/active");
      const list = data.batches || [];
      activeBatches = {};
      const box = document.getElementById("activeList");
      if (!list.length) {
        box.textContent = "Tidak ada batch yang sedang diklaim.";
        return;
      }
      box.innerHTML = "";
      for (const b of list) {
        activeBatches[b.batch_id] = b;
        const row = document.createElement("div");
        row.className = "batch-item";
        row.innerHTML = `<span><strong>${b.batch_id}</strong> (${b.size} link, oleh ${b.claimed_by})</span>`;
        const btns = document.createElement("div");
        btns.className = "row";
        btns.style.marginBottom = "0";
        const loadBtn = document.createElement("button");
        loadBtn.className = "secondary";
        loadBtn.textContent = "Muat";
        loadBtn.onclick = () => loadBatchIntoBox(b.batch_id);
        const relBtn = document.createElement("button");
        relBtn.className = "warn";
        relBtn.textContent = "Lepas";
        relBtn.onclick = () => releaseBatch(b.batch_id);
        btns.appendChild(loadBtn);
        btns.appendChild(relBtn);
        row.appendChild(btns);
        box.appendChild(row);
      }
    }

    function loadBatchIntoBox(batchId) {
      const b = activeBatches[batchId];
      if (!b) return;
      activeBatchId = b.batch_id;
      document.getElementById("urlsBox").value = (b.urls || []).join("\\n");
      document.getElementById("batchInfo").textContent = `Batch ${b.batch_id} (${b.size} link) dimuat ke kotak.`;
      setErr("");
    }

    async function refreshAll() {
      setErr("");
      try {
        await Promise.all([loadStats(), loadActiveBatches()]);
      } catch (e) {
        setErr(e.message);
      }
    }

    async function scanNow() {
      const btn = document.getElementById("scanBtn");
      const msg = document.getElementById("scanMsg");
      btn.disabled = true;
      msg.textContent = "Menjalankan 1 siklus scan dan probe C++...";
      setErr("");
      try {
        const res = await apiJson("/api/scan-now", { method: "POST" });
        if (res.status === "busy") {
          msg.textContent = "Scan sedang berjalan, tunggu sebentar.";
        } else {
          msg.textContent = `Selesai: baru=${JSON.stringify(res.inserted || {})}, verifikasi=${JSON.stringify(res.verified || {})}`;
        }
        await refreshAll();
      } catch (e) {
        setErr(e.message);
      } finally {
        btn.disabled = false;
      }
    }

    async function claimBatch() {
      setErr("");
      const operator = document.getElementById("operator").value || "team";
      const category = document.getElementById("category").value;
      const include_isp_blocked = document.getElementById("incIsp").checked;
      const include_redirectors = document.getElementById("incRedir").checked;
      try {
        const data = await apiJson("/api/batches/claim", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({
            claimed_by: operator,
            size: 20,
            category,
            include_isp_blocked,
            include_redirectors
          })
        });
        activeBatchId = data.batch_id || "";
        document.getElementById("urlsBox").value = (data.urls || []).join("\\n");
        document.getElementById("batchInfo").textContent = activeBatchId
          ? `Batch ${activeBatchId} (${data.urls.length} link) diklaim oleh ${data.claimed_by}`
          : "Belum ada kandidat siap klaim yang cocok dengan filter saat ini.";
        await refreshAll();
      } catch (e) {
        setErr(e.message);
      }
    }

    async function copyUrls() {
      const text = document.getElementById("urlsBox").value;
      if (text) await navigator.clipboard.writeText(text);
    }

    async function markBatch(status) {
      if (!activeBatchId) return;
      setErr("");
      try {
        await apiJson(`/api/batches/${activeBatchId}/mark`, {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({status, duplicate_urls: [], rejected_urls: []})
        });
        activeBatchId = "";
        document.getElementById("urlsBox").value = "";
        document.getElementById("batchInfo").textContent = "Batch ditandai submitted.";
        await refreshAll();
      } catch (e) {
        setErr(e.message);
      }
    }

    async function markPartial() {
      if (!activeBatchId) return;
      setErr("");
      const dups = document.getElementById("dupBox").value.split(/\\r?\\n/).map(s => s.trim()).filter(Boolean);
      const rejs = document.getElementById("rejBox").value.split(/\\r?\\n/).map(s => s.trim()).filter(Boolean);
      try {
        await apiJson(`/api/batches/${activeBatchId}/mark`, {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({status: "partial", duplicate_urls: dups, rejected_urls: rejs})
        });
        activeBatchId = "";
        document.getElementById("urlsBox").value = "";
        document.getElementById("dupBox").value = "";
        document.getElementById("rejBox").value = "";
        document.getElementById("batchInfo").textContent = "Status partial tersimpan.";
        await refreshAll();
      } catch (e) {
        setErr(e.message);
      }
    }

    async function releaseBatch(batchId) {
      if (!batchId) return;
      setErr("");
      try {
        await apiJson(`/api/batches/${batchId}/release`, {method: "POST"});
        if (activeBatchId === batchId) {
          activeBatchId = "";
          document.getElementById("urlsBox").value = "";
          document.getElementById("batchInfo").textContent = "Batch dikembalikan ke antrean.";
        }
        await refreshAll();
      } catch (e) {
        setErr(e.message);
      }
    }

    refreshAll();
  </script>
</body>
</html>
"""


def create_app(
    db_path: Path,
    settings: Settings | None = None,
    scan_runner: Callable[[Database], dict[str, object]] | None = None,
) -> FastAPI:
    """Create thin FastAPI application sharing the local SQLite queue."""
    db = Database(db_path)
    db.init_schema()
    app_settings = settings if settings is not None else load_settings()
    scan_lock = threading.Lock()
    app = FastAPI(title="Nol303 Batch Queue", version="0.1.0")

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return HTMLResponse(_INDEX_HTML)

    @app.get("/api/stats")
    def stats() -> dict[str, int]:
        return db.get_stats()

    @app.get("/api/batches/active")
    def active_batches() -> dict[str, object]:
        return {"batches": db.list_active_batches()}

    @app.post("/api/scan-now")
    def scan_now() -> dict[str, object]:
        if not scan_lock.acquire(blocking=False):
            return {"status": "busy"}
        try:
            if scan_runner is not None:
                res = scan_runner(db)
                return {"status": "ok", **res}
            cycle = run_auto_cycle(
                db,
                app_settings,
                crtsh_limit=15,
                urlscan_limit=15,
                mirror_limit=5,
                verify_limit=30,
                use_ai=bool(app_settings.ai_base_url and app_settings.ai_api_key),
            )
            return {
                "status": "ok",
                "inserted": cycle.inserted_by_source,
                "verified": cycle.verified_counts,
                "errors": cycle.errors,
            }
        finally:
            scan_lock.release()

    @app.post("/api/batches/claim")
    def claim_batch(req: ClaimRequest) -> dict[str, object]:
        res = db.claim_batch(
            claimed_by=req.claimed_by,
            size=req.size,
            category=req.category,
            max_per_root=req.max_per_root,
            max_per_host=req.max_per_host,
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
