from __future__ import annotations

import threading
import uuid
from pathlib import Path
from typing import Any, Callable, Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

from nol303.automation import run_auto_cycle
from nol303.clustering import rebuild_clusters
from nol303.config import Settings, load_settings
from nol303.dossier import build_submission_bundle, validate_submission_bundle
from nol303.evidence import collect_seed_evidence, harvest_domain_signals
from nol303.normalizer import InvalidURLError, normalize_seed_domain, urls_to_canonical_keys
from nol303.storage import ClusterRecord, Database
from nol303.takedown import build_cached_evidence, build_takedown_kit, check_takedown_effect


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


class RebuildClustersRequest(BaseModel):
    min_size: int = Field(default=2, ge=2, le=50)
    enrich_limit: int = Field(default=0, ge=0, le=100)


class GenerateDossierRequest(BaseModel):
    seed_domain: str = Field(min_length=3, max_length=255)
    category_claim: Literal["judol", "penipuan", "ilegal_lain", "tidak_yakin"] | None = None
    take_screenshots: bool = True
    abuse_ticket: str | None = None
    aduan_ref: str | None = None
    team: str | None = None
    contact: str | None = None
    ai_used: list[str] | None = None


class TakedownKitRequest(BaseModel):
    seed_domain: str = Field(min_length=3, max_length=255)
    live_probe: bool = False
    team: str | None = None
    contact: str | None = None


class TakedownLogRequest(BaseModel):
    seed_domain: str = Field(min_length=3, max_length=255)
    channel: str = Field(min_length=1, max_length=40)
    target: str = Field(min_length=1, max_length=200)
    ref_id: str = Field(min_length=1, max_length=120)
    status: Literal["draft", "sent", "ack", "blocked", "nxdomain"] = "sent"
    notes: str | None = None


class TakedownCheckRequest(BaseModel):
    seed_domain: str = Field(min_length=3, max_length=255)


_INDEX_HTML = """<!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Nol303 - Hackathon 303 Dossier &amp; Klaster</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 920px; margin: 24px auto; padding: 0 16px; color: #18181b; background: #fafafa; }
    h1 { font-size: 1.4rem; margin-bottom: 4px; }
    h2 { font-size: 1.05rem; margin: 0 0 10px 0; }
    .muted { color: #52525b; font-size: 0.88rem; margin-bottom: 10px; }
    .note { background: #fef3c7; border: 1px solid #f59e0b; color: #78350f; border-radius: 6px; padding: 10px 12px; font-size: 0.86rem; margin-bottom: 12px; }
    .err { color: #b91c1c; font-size: 0.9rem; margin: 8px 0; }
    .card { background: #fff; border: 1px solid #e4e4e7; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(138px, 1fr)); gap: 10px; margin-bottom: 10px; }
    .stat-box { background: #f4f4f5; border-radius: 6px; padding: 10px; }
    .stat-val { font-size: 1.25rem; font-weight: 700; }
    .stat-lbl { font-size: 0.78rem; color: #52525b; }
    .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 10px; }
    label.chk { display: flex; align-items: center; gap: 6px; font-size: 0.86rem; color: #3f3f46; }
    input[type=text], select, button, textarea, a.btn { font: inherit; padding: 8px 10px; border: 1px solid #d4d4d8; border-radius: 6px; text-decoration: none; }
    button, a.btn { background: #18181b; color: #fff; border: none; cursor: pointer; display: inline-block; font-size: 0.88rem; }
    button:disabled { opacity: 0.5; cursor: wait; }
    button.secondary, a.btn.secondary { background: #52525b; }
    button.warn { background: #b91c1c; }
    textarea { width: 100%; box-sizing: border-box; font-family: ui-monospace, monospace; font-size: 0.85rem; }
    table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
    th, td { text-align: left; padding: 7px 6px; border-bottom: 1px solid #e4e4e7; vertical-align: top; }
    .mono { font-family: ui-monospace, monospace; }
    .batch-item { border-top: 1px solid #e4e4e7; padding: 8px 0; display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 0.88rem; }
  </style>
</head>
<body>
  <h1>Tim Nol303 - Workstation Hackathon 303</h1>
  <p class="muted">Pengumpulan sinyal klaster &amp; verifikasi C++20 berjalan otomatis di UNO Q. Siapkan paket <code>claims.json</code> + <code>dossier.pdf</code> (ber-text layer, maks 25 MB).</p>

  <div class="note">
    <strong>Pengingat Handbook 303:</strong> jeda submit <strong>5 menit</strong> antar domain baru, maks <strong>60 submission</strong> penuh, cap <strong>20 poin/klaster</strong> (4 klaster penuh), dan wajib ada bukti pemakaian <strong>DeepSeek Uncensored via Netra</strong> sebelum upload final.
  </div>

  <div class="card">
    <div class="row">
      <strong style="margin-right:auto;">Status Antrean &amp; Klaster</strong>
      <button id="scanBtn" class="secondary" onclick="scanNow()">Scan &amp; Verifikasi Sekarang</button>
      <button id="rebuildBtn" class="secondary" onclick="rebuildClusters(10)">Panen Sinyal + Rebuild Klaster</button>
      <button class="secondary" onclick="refreshAll()">Refresh</button>
    </div>
    <div class="grid">
      <div class="stat-box"><div class="stat-val" id="sClean">0</div><div class="stat-lbl">Host Bersih Aktif</div></div>
      <div class="stat-box"><div class="stat-val" id="sSignals">0</div><div class="stat-lbl">Sinyal Dipanen</div></div>
      <div class="stat-box"><div class="stat-val" id="sClusters">0</div><div class="stat-lbl">Klaster Multi-Sinyal</div></div>
      <div class="stat-box"><div class="stat-val" id="sQuota">0 / 60</div><div class="stat-lbl">Submission Penuh</div></div>
      <div class="stat-box"><div class="stat-val" id="sCooldown">Siap</div><div class="stat-lbl">Jeda Submit 5 Menit</div></div>
      <div class="stat-box"><div class="stat-val" id="sDisc">0</div><div class="stat-lbl">Antre Verifikasi</div></div>
    </div>
    <div class="muted" id="scanMsg"></div>
    <div class="err" id="errInfo"></div>
  </div>

  <div class="card">
    <h2>Generator Dossier (claims.json + dossier.pdf)</h2>
    <div class="row">
      <input type="text" id="seedInput" placeholder="contoh-slot123.xyz" style="min-width: 240px;">
      <select id="dosCat">
        <option value="">Kategori otomatis</option>
        <option value="judol">judol</option>
        <option value="penipuan">penipuan</option>
        <option value="ilegal_lain">ilegal_lain</option>
        <option value="tidak_yakin">tidak_yakin</option>
      </select>
      <input type="text" id="ticketInput" placeholder="No. Tiket Abuse (opsional)">
      <input type="text" id="aduanInput" placeholder="No. Aduan Komdigi (opsional)">
    </div>
    <div class="row">
      <label class="chk"><input type="checkbox" id="takeShots" checked> Ambil screenshot headless Chromium</label>
      <button id="genBtn" onclick="generateDossier()">Generate Dossier PDF + JSON</button>
    </div>
    <div id="dossierOut" class="muted">Pilih seed dari klaster di bawah atau ketik domain lalu klik Generate.</div>
  </div>

  <div class="card">
    <h2>Top Klaster Operator (Lintas Kelas Sinyal)</h2>
    <div id="clustersBox" class="muted">Memuat klaster...</div>
  </div>

  <div class="card">
    <h2>Pusat Takedown Legal (Registrar / Cloudflare / Kemkomdigi / CekRekening)</h2>
    <div class="muted" style="margin-bottom: 8px;">Buat draf laporan abuse berbasis bukti real domain dan klaster, catat tiket atau aduan resmi, lalu verifikasi apakah domain sudah NXDOMAIN atau terblokir ISP.</div>
    <div class="row">
      <input id="tdSeedInput" placeholder="Domain target (kosongkan = pakai domain Generator Dossier)" style="flex: 1; min-width: 240px;" />
      <label style="display: flex; align-items: center; gap: 6px; font-size: 13px;"><input type="checkbox" id="tdLiveCheck" /> Probe live (+)</label>
      <button id="tdKitBtn" onclick="loadTakedownKit()">Ambil Draft Takedown</button>
      <button id="tdEffectBtn" onclick="checkTakedownEffect()">Cek Efek Takedown</button>
    </div>
    <div id="tdStatusBox" class="muted" style="margin-top: 8px;">Masukkan domain lalu klik Ambil Draft Takedown atau Cek Efek Takedown.</div>
    <div id="tdKitBox" style="margin-top: 10px;"></div>
    <div style="margin-top: 14px; font-weight: 600; font-size: 14px;">Catat Nomor Tiket / Aduan Resmi</div>
    <div class="row" style="margin-top: 6px;">
      <select id="tdChannel">
        <option value="registrar">Registrar Abuse</option>
        <option value="cloudflare">Cloudflare Abuse</option>
        <option value="aduankonten">Aduan Konten Kemkomdigi</option>
        <option value="cekrekening">CekRekening.id</option>
        <option value="hosting">Hosting / ASN Abuse</option>
        <option value="other">Lainnya</option>
      </select>
      <input id="tdTarget" placeholder="Target (mis. NameCheap / Komdigi)" style="min-width: 170px;" />
      <input id="tdRefId" placeholder="Ref Tiket / Aduan (mis. NC-77120)" style="min-width: 170px;" />
      <select id="tdLogStatus">
        <option value="sent">sent</option>
        <option value="ack">ack</option>
        <option value="blocked">blocked</option>
        <option value="nxdomain">nxdomain</option>
        <option value="draft">draft</option>
      </select>
      <button id="tdLogBtn" onclick="saveTakedownLog()">Catat Log</button>
    </div>
    <div style="margin-top: 12px; display: flex; justify-content: space-between; align-items: center;">
      <span style="font-weight: 600; font-size: 14px;">Riwayat Tiket &amp; Efek Takedown</span>
      <button onclick="loadTakedownLogs()">Segarkan Log</button>
    </div>
    <div id="tdLogsBox" class="muted" style="margin-top: 6px;">Memuat log takedown...</div>
  </div>

  <div class="card">
    <h2>Riwayat Submission Dossier</h2>
    <div id="subBox" class="muted">Memuat riwayat...</div>
  </div>

  <details class="card">
    <summary style="cursor:pointer; font-weight:600;">Antrean Batch Cepat (Mode 20 URL)</summary>
    <div style="margin-top: 12px;">
      <div class="grid">
        <div class="stat-box"><div class="stat-val" id="sClaimed">0</div><div class="stat-lbl">Sedang Diklaim</div></div>
        <div class="stat-box"><div class="stat-val" id="sIsp">0</div><div class="stat-lbl">Terblokir ISP</div></div>
        <div class="stat-box"><div class="stat-val" id="sRedir">0</div><div class="stat-lbl">Redirector</div></div>
        <div class="stat-box"><div class="stat-val" id="sSub">0</div><div class="stat-lbl">Batch Submitted</div></div>
      </div>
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
      <textarea id="urlsBox" rows="7" readonly placeholder="URL siap tempel..."></textarea>
      <div class="row" style="margin-top: 8px;">
        <button class="secondary" onclick="copyUrls()">Salin Semua</button>
        <button onclick="markBatch('submitted')">Tandai Submitted</button>
        <button class="warn" onclick="releaseBatch(activeBatchId)">Lepas Batch</button>
      </div>
      <div class="grid" style="grid-template-columns: 1fr 1fr;">
        <textarea id="dupBox" rows="2" placeholder="URL duplikat"></textarea>
        <textarea id="rejBox" rows="2" placeholder="URL ditolak"></textarea>
      </div>
      <button class="secondary" onclick="markPartial()">Simpan Partial</button>
      <h3 style="font-size:0.95rem; margin:12px 0 6px;">Batch Aktif</h3>
      <div id="activeList" class="muted">Memuat...</div>
    </div>
  </details>

  <script>
    let activeBatchId = "";
    let activeBatches = {};
    let cooldownLeft = 0;

    setInterval(() => {
      if (cooldownLeft > 0) {
        cooldownLeft -= 1;
        renderCooldown();
      }
    }, 1000);

    function renderCooldown() {
      const el = document.getElementById("sCooldown");
      if (cooldownLeft <= 0) {
        el.textContent = "Siap";
      } else {
        const m = Math.floor(cooldownLeft / 60);
        const s = cooldownLeft % 60;
        el.textContent = `${m}m ${String(s).padStart(2, "0")}s`;
      }
    }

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

    async function loadClustersAndSubmissions() {
      const [clData, subData] = await Promise.all([
        apiJson("/api/clusters?min_size=2&limit=25"),
        apiJson("/api/dossier/submissions"),
      ]);
      const q = clData.quota || {};
      document.getElementById("sSignals").textContent = clData.signals_count || 0;
      document.getElementById("sClusters").textContent = (clData.clusters || []).length;
      document.getElementById("sQuota").textContent = `${q.submitted_count || 0} / ${q.full_point_limit || 60}`;
      cooldownLeft = q.cooldown_seconds_remaining || 0;
      renderCooldown();

      const cBox = document.getElementById("clustersBox");
      const list = clData.clusters || [];
      if (!list.length) {
        cBox.textContent = "Belum ada klaster >=2 domain. Klik 'Panen Sinyal + Rebuild Klaster' untuk mengumpulkan sinyal.";
      } else {
        const tbl = document.createElement("table");
        const hdr = tbl.insertRow();
        ["Klaster", "Lead Domain", "Anggota", "Sinyal", "Skor ~", "Aksi"].forEach(h => {
          const th = document.createElement("th");
          th.textContent = h;
          hdr.appendChild(th);
        });
        for (const cl of list) {
          const tr = tbl.insertRow();
          const c0 = tr.insertCell(); c0.className = "mono"; c0.textContent = cl.cluster_id;
          const c1 = tr.insertCell(); c1.className = "mono"; c1.textContent = cl.lead_domain;
          const c2 = tr.insertCell(); c2.textContent = `${cl.member_count} domain`;
          const c3 = tr.insertCell(); c3.textContent = (cl.signal_classes || []).join(", ");
          const c4 = tr.insertCell(); c4.textContent = `${cl.provisional_score} / 20`;
          const c5 = tr.insertCell();
          const btn = document.createElement("button");
          btn.className = "secondary";
          btn.textContent = "Pakai Seed";
          btn.onclick = () => {
            document.getElementById("seedInput").value = cl.lead_domain;
            document.getElementById("seedInput").scrollIntoView({ behavior: "smooth", block: "center" });
          };
          c5.appendChild(btn);
        }
        cBox.innerHTML = "";
        cBox.appendChild(tbl);
      }

      const sBox = document.getElementById("subBox");
      const subs = subData.submissions || [];
      if (!subs.length) {
        sBox.textContent = "Belum ada dossier dibuat.";
      } else {
        const tbl = document.createElement("table");
        const hdr = tbl.insertRow();
        ["ID", "Seed Domain", "Skor ~", "Status", "Berkas / Aksi"].forEach(h => {
          const th = document.createElement("th");
          th.textContent = h;
          hdr.appendChild(th);
        });
        for (const sub of subs) {
          const tr = tbl.insertRow();
          tr.insertCell().textContent = sub.submission_id;
          const sd = tr.insertCell(); sd.className = "mono"; sd.textContent = sub.seed_domain;
          tr.insertCell().textContent = `${sub.provisional_score}`;
          tr.insertCell().textContent = sub.status;
          const act = tr.insertCell();
          act.className = "row";
          act.style.marginBottom = "0";
          const aJson = document.createElement("a");
          aJson.className = "btn secondary";
          aJson.href = `/api/dossier/${sub.submission_id}/claims.json`;
          aJson.download = `${sub.submission_id}-claims.json`;
          aJson.textContent = "JSON";
          const aPdf = document.createElement("a");
          aPdf.className = "btn secondary";
          aPdf.href = `/api/dossier/${sub.submission_id}/dossier.pdf`;
          aPdf.download = `${sub.submission_id}-dossier.pdf`;
          aPdf.textContent = "PDF";
          act.appendChild(aJson);
          act.appendChild(aPdf);
          if (sub.status !== "submitted") {
            const mBtn = document.createElement("button");
            mBtn.textContent = "Tandai Disubmit";
            mBtn.onclick = () => markDossierSubmitted(sub.submission_id);
            act.appendChild(mBtn);
          }
        }
        sBox.innerHTML = "";
        sBox.appendChild(tbl);
      }
    }

    async function rebuildClusters(enrichLimit) {
      const btn = document.getElementById("rebuildBtn");
      const msg = document.getElementById("scanMsg");
      btn.disabled = true;
      msg.textContent = "Memanen sinyal favicon/tracker/DNS & menyusun klaster...";
      setErr("");
      try {
        const res = await apiJson("/api/clusters/rebuild", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({ min_size: 2, enrich_limit: enrichLimit })
        });
        msg.textContent = `Sinyal baru: ${res.enriched || 0}, total klaster (>=2 domain): ${(res.clusters || []).length}`;
        await loadClustersAndSubmissions();
      } catch (e) {
        setErr(e.message);
      } finally {
        btn.disabled = false;
      }
    }

    async function generateDossier() {
      const btn = document.getElementById("genBtn");
      const out = document.getElementById("dossierOut");
      const seed = (document.getElementById("seedInput").value || "").trim();
      if (!seed) {
        setErr("Masukkan seed_domain terlebih dahulu.");
        return;
      }
      setErr("");
      btn.disabled = true;
      out.textContent = `Mengumpulkan bukti pasif terbaru (<24 jam) & menyusun dossier PDF untuk ${seed}...`;
      try {
        const res = await apiJson("/api/dossier/generate", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({
            seed_domain: seed,
            category_claim: document.getElementById("dosCat").value || null,
            take_screenshots: document.getElementById("takeShots").checked,
            abuse_ticket: (document.getElementById("ticketInput").value || "").trim() || null,
            aduan_ref: (document.getElementById("aduanInput").value || "").trim() || null
          })
        });
        const items = (res.claims_data?.claims || []).map(c => `${c.item_code} (Hal.${c.evidence_page})`).join(", ");
        out.innerHTML = `<div><strong>${res.submission_id}</strong> untuk <span class="mono">${res.seed_domain}</span> siap! Estimasi skor: <strong>${res.capped_score} / 20</strong> (mentah ${res.raw_score}), ukuran PDF: ${(res.pdf_bytes / 1024).toFixed(1)} KB.<br>Klaim: ${items}</div>`;
        const pf = res.preflight || {};
        const pfBox = document.createElement("div");
        pfBox.style.cssText = "margin-top: 8px; padding: 8px 10px; border-radius: 6px; font-size: 12px; border: 1px solid " + (pf.ready ? "rgba(22,163,74,0.5)" : "rgba(220,38,38,0.5)") + ";";
        const pfState = pf.ready ? "LOLOS CEK PORTAL" : "PERLU PERBAIKAN";
        pfBox.textContent = `${pfState} | claims.json ${pf.claims_bytes || 0}/65536 B | PDF ${pf.pdf_pages || 0} hal (${((pf.pdf_bytes || 0) / 1024).toFixed(1)} KB)`;
        for (const err of (pf.errors || [])) {
          const line = document.createElement("div");
          line.style.color = "#ef4444";
          line.textContent = `Error: ${err}`;
          pfBox.appendChild(line);
        }
        for (const warn of (pf.warnings || [])) {
          const line = document.createElement("div");
          line.className = "muted";
          line.textContent = `Catatan: ${warn}`;
          pfBox.appendChild(line);
        }
        out.appendChild(pfBox);
        const links = document.createElement("div");
        links.className = "row";
        links.style.marginTop = "8px";
        const dJ = document.createElement("a"); dJ.className = "btn"; dJ.href = res.claims_url; dJ.download = "claims.json"; dJ.textContent = "Download claims.json";
        const cJ = document.createElement("button"); cJ.type = "button"; cJ.className = "secondary"; cJ.textContent = "Salin claims.json (Tempel isi)";
        cJ.onclick = () => copyTakedownText(JSON.stringify(res.claims_data || {}, null, 2), cJ);
        const dP = document.createElement("a"); dP.className = "btn"; dP.href = res.pdf_url; dP.download = "dossier.pdf"; dP.textContent = "Download dossier.pdf";
        const mB = document.createElement("button"); mB.className = "secondary"; mB.textContent = "Tandai Sudah Disubmit (Mulai 5m)"; mB.onclick = () => markDossierSubmitted(res.submission_id);
        links.appendChild(dJ); links.appendChild(cJ); links.appendChild(dP); links.appendChild(mB);
        out.appendChild(links);
        await loadClustersAndSubmissions();
      } catch (e) {
        setErr(e.message);
        out.textContent = "Gagal membuat dossier.";
      } finally {
        btn.disabled = false;
      }
    }

    async function markDossierSubmitted(subId) {
      setErr("");
      try {
        await apiJson(`/api/dossier/${subId}/submitted`, { method: "POST" });
        await loadClustersAndSubmissions();
      } catch (e) {
        setErr(e.message);
      }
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
        const span = document.createElement("span");
        span.textContent = `${b.batch_id} (${b.size} link, oleh ${b.claimed_by})`;
        row.appendChild(span);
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
        await Promise.all([loadStats(), loadActiveBatches(), loadClustersAndSubmissions()]);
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
          body: JSON.stringify({ claimed_by: operator, size: 20, category, include_isp_blocked, include_redirectors })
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
    async function copyTakedownText(text, btn) {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        } else {
          const ta = document.createElement("textarea");
          ta.value = text;
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          document.body.removeChild(ta);
        }
        if (btn) {
          const prev = btn.textContent;
          btn.textContent = "Tersalin";
          setTimeout(() => { btn.textContent = prev; }, 1200);
        }
      } catch (_err) {
        // Ignore clipboard errors in headless environments
      }
    }

    function resolveTakedownSeed() {
      const tdEl = document.getElementById("tdSeedInput");
      const genEl = document.getElementById("seedInput");
      const val = ((tdEl && tdEl.value) || (genEl && genEl.value) || "").trim();
      if (tdEl && !tdEl.value.trim() && val) tdEl.value = val;
      return val;
    }

    async function loadTakedownKit() {
      const seed = resolveTakedownSeed();
      const statusBox = document.getElementById("tdStatusBox");
      const kitBox = document.getElementById("tdKitBox");
      if (!seed) {
        statusBox.textContent = "Isi domain target terlebih dahulu.";
        return;
      }
      const liveProbe = Boolean(document.getElementById("tdLiveCheck")?.checked);
      const btn = document.getElementById("tdKitBtn");
      btn.disabled = true;
      statusBox.textContent = liveProbe ? `Mengumpulkan bukti live untuk ${seed}...` : `Menyusun draf takedown dari sinyal tersimpan untuk ${seed}...`;
      try {
        const res = await apiJson("/api/takedown/kit", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ seed_domain: seed, live_probe: liveProbe }),
        });
        kitBox.replaceChildren();
        statusBox.textContent = `Draf siap untuk ${res.seed_domain} (${(res.cluster_members || []).length} domain klaster, ${(res.rails || []).length} kanal resmi).`;
        const analysis = res.analysis || {};
        if (analysis.headline) {
          const weak = document.createElement("div");
          weak.style.cssText = "border: 1px solid rgba(220,38,38,0.5); border-radius: 8px; padding: 10px; margin-bottom: 12px;";
          const weakHead = document.createElement("div");
          weakHead.style.cssText = "font-weight: 600; margin-bottom: 6px;";
          weakHead.textContent = "Prioritas Titik Lemah (heuristik)";
          weak.appendChild(weakHead);
          const weakLine = document.createElement("div");
          weakLine.style.cssText = "font-size: 13px; margin-bottom: 6px;";
          weakLine.textContent = analysis.headline;
          weak.appendChild(weakLine);
          for (const cand of (analysis.ranked_rails || [])) {
            const row = document.createElement("div");
            row.style.cssText = "font-size: 12px; margin: 4px 0 0 0;";
            const title = document.createElement("div");
            title.textContent = `${cand.weakness_rank}. [${cand.rail}] skor ${cand.raw_score} - ${cand.summary}`;
            row.appendChild(title);
            const act = document.createElement("div");
            act.className = "muted";
            act.textContent = `Aksi: ${cand.action}`;
            row.appendChild(act);
            for (const reason of (cand.reasons || [])) {
              const li = document.createElement("div");
              li.className = "muted";
              li.style.paddingLeft = "12px";
              li.textContent = `- ${reason}`;
              row.appendChild(li);
            }
            weak.appendChild(row);
          }
          kitBox.appendChild(weak);
        }
        const inv = res.investigation || {};
        if (inv && (inv.identity || inv.legal_inconsistency || inv.readable_records)) {
          const idBox = document.createElement("div");
          idBox.style.cssText = "border: 1px solid rgba(37,99,235,0.45); border-radius: 8px; padding: 10px; margin-bottom: 12px;";
          const idHead = document.createElement("div");
          idHead.style.cssText = "font-weight: 600; margin-bottom: 6px;";
          idHead.textContent = "Investigasi Operator & Bukti Bobol";
          idBox.appendChild(idHead);
          const ident = inv.identity || {};
          const legal = inv.legal_inconsistency || {};
          const add = (text) => {
            const line = document.createElement("div");
            line.style.cssText = "font-size: 12px; margin: 3px 0;";
            line.textContent = text;
            idBox.appendChild(line);
          };
          if (ident.company && ident.company.length) add(`Entitas: ${ident.company.join(", ")}`);
          if (ident.npwp && ident.npwp.length) add(`NPWP: ${ident.npwp.join(", ")}`);
          const contacts = [...(ident.email || []), ...(ident.phone || [])];
          if (contacts.length) add(`Kontak: ${contacts.slice(0, 4).join(", ")}`);
          if (ident.play_store && ident.play_store.length) add(`Store: ${ident.play_store[0]}`);
          if (ident.registry && ident.registry.company) add(`Cek AHU: ${ident.registry.company}`);
          if (legal.inconsistent) {
            for (const reason of (legal.reasons || [])) add(`Inkonsisten: ${reason}`);
          }
          const readable = inv.readable_records || [];
          if (readable.length) add(`Data internal terbaca (read-only, PII disamarkan): ${readable.join(", ")}`);
          kitBox.appendChild(idBox);
        }
        for (const rail of (res.rails || [])) {
          const box = document.createElement("div");
          box.style.cssText = "border: 1px solid rgba(128,128,128,0.35); border-radius: 8px; padding: 10px; margin-bottom: 10px;";

          const head = document.createElement("div");
          head.style.cssText = "font-weight: 600; margin-bottom: 4px;";
          head.textContent = `[${rail.channel}] ${rail.title}`;
          box.appendChild(head);

          const meta = document.createElement("div");
          meta.className = "muted";
          meta.style.marginBottom = "6px";
          meta.textContent = `Kepada: ${rail.to} | Subjek: ${rail.subject}`;
          box.appendChild(meta);

          const ta = document.createElement("textarea");
          ta.readOnly = true;
          ta.rows = 6;
          ta.style.cssText = "width: 100%; font-family: monospace; font-size: 12px; box-sizing: border-box;";
          ta.value = rail.body || "";
          box.appendChild(ta);

          const actions = document.createElement("div");
          actions.className = "row";
          actions.style.marginTop = "6px";

          const cpBody = document.createElement("button");
          cpBody.type = "button";
          cpBody.textContent = "Salin Isi";
          cpBody.onclick = () => copyTakedownText(rail.body || "", cpBody);
          actions.appendChild(cpBody);

          const cpSubj = document.createElement("button");
          cpSubj.type = "button";
          cpSubj.textContent = "Salin Subjek";
          cpSubj.onclick = () => copyTakedownText(rail.subject || "", cpSubj);
          actions.appendChild(cpSubj);

          const fillBtn = document.createElement("button");
          fillBtn.type = "button";
          fillBtn.textContent = "Isi Form Log";
          fillBtn.onclick = () => {
            document.getElementById("tdChannel").value = rail.channel || "other";
            document.getElementById("tdTarget").value = rail.to || rail.title || "";
            document.getElementById("tdRefId").focus();
          };
          actions.appendChild(fillBtn);

          if (rail.mailto_uri && String(rail.mailto_uri).startsWith("mailto:")) {
            const ml = document.createElement("a");
            ml.href = rail.mailto_uri;
            ml.textContent = "Buka Email";
            ml.style.cssText = "align-self: center; font-size: 13px;";
            actions.appendChild(ml);
          }
          if (rail.portal_url && (rail.portal_url.startsWith("https://") || rail.portal_url.startsWith("http://"))) {
            const pl = document.createElement("a");
            pl.href = rail.portal_url;
            pl.target = "_blank";
            pl.rel = "noopener noreferrer";
            pl.textContent = "Buka Portal";
            pl.style.cssText = "align-self: center; font-size: 13px;";
            actions.appendChild(pl);
          }

          box.appendChild(actions);
          kitBox.appendChild(box);
        }
      } catch (err) {
        statusBox.textContent = `Gagal membuat draf: ${err.message || err}`;
      } finally {
        btn.disabled = false;
      }
    }

    async function saveTakedownLog() {
      const seed = resolveTakedownSeed();
      const statusBox = document.getElementById("tdStatusBox");
      const channel = document.getElementById("tdChannel").value;
      const target = document.getElementById("tdTarget").value.trim();
      const refId = document.getElementById("tdRefId").value.trim();
      const status = document.getElementById("tdLogStatus").value;
      if (!seed || !target || !refId) {
        statusBox.textContent = "Domain, Target, dan Ref Tiket wajib diisi untuk mencatat log.";
        return;
      }
      const btn = document.getElementById("tdLogBtn");
      btn.disabled = true;
      try {
        const res = await apiJson("/api/takedown/log", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ seed_domain: seed, channel, target, ref_id: refId, status }),
        });
        statusBox.textContent = `Tercatat #${res.id}: ${res.seed_domain} [${res.channel}] ref=${res.ref_id} (${res.status}).`;
        document.getElementById("tdRefId").value = "";
        await loadTakedownLogs();
      } catch (err) {
        statusBox.textContent = `Gagal menyimpan log: ${err.message || err}`;
      } finally {
        btn.disabled = false;
      }
    }

    async function checkTakedownEffect() {
      const seed = resolveTakedownSeed();
      const statusBox = document.getElementById("tdStatusBox");
      if (!seed) {
        statusBox.textContent = "Isi domain target terlebih dahulu untuk cek efek.";
        return;
      }
      const btn = document.getElementById("tdEffectBtn");
      btn.disabled = true;
      statusBox.textContent = `Mengecek DNS/HTTP live untuk ${seed}...`;
      try {
        const res = await apiJson("/api/takedown/check", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ seed_domain: seed }),
        });
        const ips = (res.doh_ips || []).join(", ") || "-";
        statusBox.textContent = `Efek ${res.seed_domain}: status=${res.effect_status} | DoH rcode=${res.doh_rcode} | IP=${ips} | HTTP=${res.http_status} | ISP Blocked=${res.isp_blocked ? "YA" : "TIDAK"} | Klaim=${res.suggested_item_code || "-"}`;
        await loadTakedownLogs();
      } catch (err) {
        statusBox.textContent = `Gagal cek efek: ${err.message || err}`;
      } finally {
        btn.disabled = false;
      }
    }

    async function loadTakedownLogs() {
      const box = document.getElementById("tdLogsBox");
      try {
        const res = await apiJson("/api/takedown/logs?limit=30");
        const logs = res.logs || [];
        if (!logs.length) {
          box.textContent = "Belum ada tiket abuse atau aduan tercatat.";
          return;
        }
        const tbl = document.createElement("table");
        tbl.style.cssText = "width: 100%; border-collapse: collapse; font-size: 13px;";
        const thead = document.createElement("thead");
        const hrow = document.createElement("tr");
        for (const h of ["Domain", "Kanal", "Target", "Ref Tiket", "Status", "Diperbarui"]) {
          const th = document.createElement("th");
          th.style.cssText = "text-align: left; padding: 6px; border-bottom: 1px solid rgba(128,128,128,0.35);";
          th.textContent = h;
          hrow.appendChild(th);
        }
        thead.appendChild(hrow);
        tbl.appendChild(thead);

        const tbody = document.createElement("tbody");
        for (const rec of logs) {
          const tr = document.createElement("tr");
          for (const val of [rec.seed_domain, rec.channel, rec.target, rec.ref_id, rec.status, rec.updated_at]) {
            const td = document.createElement("td");
            td.style.cssText = "padding: 6px; border-bottom: 1px solid rgba(128,128,128,0.2);";
            td.textContent = String(val ?? "");
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
        }
        tbl.appendChild(tbody);
        box.replaceChildren(tbl);
      } catch (err) {
        box.textContent = `Gagal memuat log: ${err.message || err}`;
      }
    }

    setTimeout(loadTakedownLogs, 100);
  </script>
</body>
</html>
"""


def _cluster_to_dict(cl: ClusterRecord) -> dict[str, Any]:
    return {
        "cluster_id": cl.cluster_id,
        "lead_domain": cl.lead_domain,
        "members": cl.members,
        "member_count": cl.member_count,
        "signal_classes": cl.signal_classes,
        "shared_evidence": cl.shared_evidence,
        "provisional_score": cl.provisional_score,
        "updated_at": cl.updated_at,
    }


def create_app(
    db_path: Path,
    settings: Settings | None = None,
    scan_runner: Callable[[Database], dict[str, object]] | None = None,
    dossier_builder: Callable[..., dict[str, Any]] | None = None,
    output_root: Path | None = None,
) -> FastAPI:
    """Create thin FastAPI application sharing the local SQLite queue and Hackathon 303 dossier builder."""
    db = Database(db_path)
    db.init_schema()
    app_settings = settings if settings is not None else load_settings()
    dossier_root = Path(output_root) if output_root is not None else Path("output/dossiers")
    scan_lock = threading.Lock()
    app = FastAPI(title="Nol303 Batch Queue & Hackathon 303 Dossier", version="0.2.0")

    def _find_submission(sub_id: str):
        for s in db.list_dossier_submissions(limit=200):
            if s.submission_id == sub_id:
                return s
        return None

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
                signal_limit=8,
                use_ai=bool(app_settings.ai_base_url and app_settings.ai_api_key),
            )
            return {
                "status": "ok",
                "inserted": cycle.inserted_by_source,
                "verified": cycle.verified_counts,
                "signals_enriched": cycle.signals_enriched,
                "clusters_built": cycle.clusters_built,
                "errors": cycle.errors,
            }
        finally:
            scan_lock.release()

    @app.get("/api/clusters")
    def list_clusters(min_size: int = 2, limit: int = 30) -> dict[str, object]:
        clusters = [_cluster_to_dict(c) for c in db.list_clusters(min_size=min_size, limit=limit)]
        return {
            "clusters": clusters,
            "signals_count": len(db.list_domain_signals(limit=5000)),
            "quota": db.get_submission_quota_status(),
        }

    @app.post("/api/clusters/rebuild")
    def api_rebuild_clusters(req: RebuildClustersRequest) -> dict[str, object]:
        enriched = 0
        if req.enrich_limit > 0:
            enriched = harvest_domain_signals(db, app_settings, limit=req.enrich_limit, include_crtsh=False)
        built = rebuild_clusters(db, min_size=req.min_size)
        return {
            "enriched": enriched,
            "clusters": [_cluster_to_dict(c) for c in built],
            "quota": db.get_submission_quota_status(),
        }

    @app.get("/api/dossier/submissions")
    def list_submissions(limit: int = 50) -> dict[str, object]:
        subs = [
            {
                "submission_id": s.submission_id,
                "seed_domain": s.seed_domain,
                "cluster_id": s.cluster_id,
                "status": s.status,
                "provisional_score": s.provisional_score,
                "created_at": s.created_at,
                "submitted_at": s.submitted_at,
            }
            for s in db.list_dossier_submissions(limit=limit)
        ]
        return {"submissions": subs, "quota": db.get_submission_quota_status()}

    @app.post("/api/dossier/generate")
    def generate_dossier(req: GenerateDossierRequest) -> dict[str, object]:
        try:
            seed = normalize_seed_domain(req.seed_domain)
        except InvalidURLError as exc:
            raise HTTPException(status_code=422, detail=f"Domain tidak valid: {exc}") from exc

        sub_id = f"SUB-{uuid.uuid4().hex[:6].upper()}"
        out_dir = dossier_root / sub_id
        tickets = [{"target": "Abuse Desk", "ref_id": req.abuse_ticket.strip()}] if req.abuse_ticket else []
        aduans = [{"target": "Komdigi", "ref_id": req.aduan_ref.strip()}] if req.aduan_ref else []
        ai_used = [a.strip() for a in (req.ai_used or []) if isinstance(a, str) and a.strip()] or None

        if dossier_builder is not None:
            res = dossier_builder(
                db,
                app_settings,
                seed,
                out_dir,
                category_claim=req.category_claim,
                take_screenshots=req.take_screenshots,
                abuse_tickets=tickets,
                aduan_refs=aduans,
                ai_used=ai_used,
                submission_id=sub_id,
            )
        else:
            ev = collect_seed_evidence(
                seed,
                settings=app_settings,
                db=db,
                out_dir=out_dir,
                take_screenshots=req.take_screenshots,
                category_claim=req.category_claim,
                abuse_tickets=tickets,
                aduan_refs=aduans,
                ai_used=ai_used,
            )
            res = build_submission_bundle(
                ev,
                output_dir=out_dir,
                team=req.team or app_settings.team_name,
                contact=req.contact if req.contact is not None else app_settings.team_contact,
                submission_id=sub_id,
            )

        cl = db.get_cluster_for_domain(seed)
        db.record_dossier_submission(
            seed,
            submission_id=res["submission_id"],
            cluster_id=cl.cluster_id if cl else None,
            provisional_score=int(res["capped_score"]),
            claims_path=str(res["claims_path"]),
            pdf_path=str(res["pdf_path"]),
            status="draft",
        )
        return {
            "submission_id": res["submission_id"],
            "seed_domain": res["seed_domain"],
            "raw_score": res["raw_score"],
            "capped_score": res["capped_score"],
            "pdf_bytes": res["pdf_bytes"],
            "claims_data": res["claims_data"],
            "claims_url": f"/api/dossier/{res['submission_id']}/claims.json",
            "pdf_url": f"/api/dossier/{res['submission_id']}/dossier.pdf",
            "preflight": res.get("preflight")
            or validate_submission_bundle(Path(res["claims_path"]), Path(res["pdf_path"])),
        }

    @app.get("/api/dossier/{submission_id}/preflight")
    def preflight_submission(submission_id: str) -> dict[str, object]:
        sub = _find_submission(submission_id)
        if sub is None or not sub.claims_path or not sub.pdf_path:
            raise HTTPException(status_code=404, detail="Submission tidak ditemukan")
        return validate_submission_bundle(Path(sub.claims_path), Path(sub.pdf_path))

    @app.get("/api/dossier/{submission_id}/claims.json")
    def download_claims(submission_id: str) -> FileResponse:
        sub = _find_submission(submission_id)
        if sub is None or not sub.claims_path or not Path(sub.claims_path).is_file():
            raise HTTPException(status_code=404, detail="claims.json tidak ditemukan")
        return FileResponse(sub.claims_path, media_type="application/json", filename=f"{submission_id}-claims.json")

    @app.get("/api/dossier/{submission_id}/dossier.pdf")
    def download_pdf(submission_id: str) -> FileResponse:
        sub = _find_submission(submission_id)
        if sub is None or not sub.pdf_path or not Path(sub.pdf_path).is_file():
            raise HTTPException(status_code=404, detail="dossier.pdf tidak ditemukan")
        return FileResponse(sub.pdf_path, media_type="application/pdf", filename=f"{submission_id}-dossier.pdf")

    @app.post("/api/dossier/{submission_id}/submitted")
    def mark_dossier_submitted(submission_id: str) -> dict[str, object]:
        try:
            db.mark_dossier_submitted(submission_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"submission_id": submission_id, "status": "submitted", "quota": db.get_submission_quota_status()}

    @app.post("/api/takedown/kit")
    def takedown_kit(req: TakedownKitRequest) -> dict[str, object]:
        try:
            seed = normalize_seed_domain(req.seed_domain)
        except InvalidURLError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        active_settings = settings or load_settings()
        evidence = (
            collect_seed_evidence(seed, settings=active_settings, db=db, take_screenshots=False)
            if req.live_probe
            else build_cached_evidence(db, seed)
        )
        return build_takedown_kit(
            evidence,
            team=req.team or active_settings.team_name,
            contact=req.contact if req.contact is not None else active_settings.team_contact,
        )

    @app.post("/api/takedown/log")
    def takedown_log(req: TakedownLogRequest) -> dict[str, object]:
        try:
            seed = normalize_seed_domain(req.seed_domain)
        except InvalidURLError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        channel = req.channel.strip().lower()
        target = req.target.strip()
        ref_id = req.ref_id.strip()
        log_id = db.record_takedown_log(
            seed,
            channel=channel,
            target=target,
            ref_id=ref_id,
            status=req.status,
            notes=req.notes,
        )
        return {
            "ok": True,
            "id": log_id,
            "seed_domain": seed,
            "channel": channel,
            "target": target,
            "ref_id": ref_id,
            "status": req.status,
        }

    @app.get("/api/takedown/logs")
    def takedown_logs(seed_domain: str | None = None, limit: int = 100) -> dict[str, object]:
        seed: str | None = None
        if seed_domain and seed_domain.strip():
            try:
                seed = normalize_seed_domain(seed_domain)
            except InvalidURLError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        records = db.list_takedown_logs(seed, limit=max(1, min(limit, 500)))
        return {
            "logs": [
                {
                    "id": rec.id,
                    "seed_domain": rec.seed_domain,
                    "channel": rec.channel,
                    "target": rec.target,
                    "ref_id": rec.ref_id,
                    "status": rec.status,
                    "notes": rec.notes,
                    "created_at": rec.created_at,
                    "updated_at": rec.updated_at,
                }
                for rec in records
            ]
        }

    @app.post("/api/takedown/check")
    def takedown_check(req: TakedownCheckRequest) -> dict[str, object]:
        try:
            seed = normalize_seed_domain(req.seed_domain)
        except InvalidURLError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return check_takedown_effect(seed, settings=settings or load_settings(), db=db)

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
