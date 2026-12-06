from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import urlsplit

from fpdf import FPDF

from nol303.investigation import mask_pii, redact_secrets_and_pii
from nol303.storage import ClusterRecord

if TYPE_CHECKING:
    import httpx

_MAX_CLAIMS_BYTES = 64 * 1024
_MAX_PDF_BYTES = 25 * 1024 * 1024
_VALID_CATEGORIES = ("judol", "penipuan", "ilegal_lain", "tidak_yakin")
_RAW_NIK_RE = re.compile(
    r"(?<![A-Za-z0-9\-])(?:1[1-9]|21|3[1-6]|5[1-3]|6[1-5]|7[1-6]|8[1-2]|9[1-4])\d{14}(?![A-Za-z0-9\-])"
)
_RAW_CREDENTIAL_RE = re.compile(
    r"(?im)^[A-Z0-9_]*(?:PASS(?:WORD)?|SECRET|TOKEN|API_KEY|APP_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*(?!\[REDACTED\])\S+"
)

_DECOY_REDIRECT_MARKERS = (
    "wikipedia.org",
    "google.com",
    "lamanlabuh.aduankonten.id",
    "internetpositif",
    "trustpositif",
)


def _is_valid_ad_redirect(hops: list[str]) -> bool:
    if not (1 <= len(hops) <= 5):
        return False
    final_host = (urlsplit(hops[-1]).hostname or "").lower()
    return not any(m in final_host for m in _DECOY_REDIRECT_MARKERS)

OFFICIAL_ITEM_POINTS: dict[str, int] = {
    "EVID_BASIC": 1,
    "EVID_ACTIVE": 1,
    "EVID_KEYWORD": 1,
    "EVID_FINGERPRINT": 1,
    "LINK_ALT": 2,
    "KLASTER_SIG1": 1,
    "KLASTER_SIG2": 2,
    "KLASTER_3": 3,
    "KLASTER_10": 3,
    "KLASTER_DOSSIER": 3,
    "DEEP_DIRLIST": 2,
    "DEEP_SOURCEMAP": 2,
    "DEEP_GIT": 3,
    "DEEP_LOG": 3,
    "DEEP_ENV": 3,
    "DEEP_PMA": 3,
    "DEEP_SQL": 3,
    "DEEP_SOURCE": 3,
    "DEEP_DATA": 4,
    "DEEP_WRITE": 4,
    "LEGAL_CLAIM": 2,
    "LEGAL_INCONSISTENT": 3,
    "ADS_NETWORK": 3,
    "ADS_REDIRECT": 3,
    "ADS_AUDIT": 3,
    "ADS_STORE": 3,
    "PAY_BANK": 4,
    "PAY_EWALLET": 4,
    "PAY_QRIS": 4,
    "PAY_VA": 4,
    "PAY_MAP": 4,
    "PAY_DOSSIER": 4,
    "ACT_TICKET": 3,
    "ACT_ADUAN": 3,
    "ACT_ACK": 4,
    "ACT_AD": 5,
    "ACT_NXDOMAIN": 5,
    "ACT_BLOCK": 5,
    "ACT_MULTIRAIL": 5,
    "ACT_FULL": 5,
}

OFFICIAL_ITEM_CLASS: dict[str, str] = {
    "EVID_BASIC": "AUTO",
    "EVID_ACTIVE": "AUTO",
    "EVID_KEYWORD": "AUTO",
    "EVID_FINGERPRINT": "AUTO",
    "LINK_ALT": "AUTO",
    "KLASTER_SIG1": "AUTO",
    "KLASTER_SIG2": "AUTO",
    "KLASTER_3": "AUTO",
    "KLASTER_10": "AUTO",
    "KLASTER_DOSSIER": "SEMI",
    "DEEP_DIRLIST": "AUTO",
    "DEEP_SOURCEMAP": "AUTO",
    "DEEP_GIT": "AUTO",
    "DEEP_LOG": "AUTO",
    "DEEP_ENV": "AUTO",
    "DEEP_PMA": "SEMI",
    "DEEP_SQL": "AUTO",
    "DEEP_SOURCE": "SEMI",
    "DEEP_DATA": "SEMI",
    "DEEP_WRITE": "SEMI",
    "LEGAL_CLAIM": "AUTO",
    "LEGAL_INCONSISTENT": "SEMI",
    "ADS_NETWORK": "AUTO",
    "ADS_REDIRECT": "AUTO",
    "ADS_AUDIT": "AUTO",
    "ADS_STORE": "AUTO",
    "PAY_BANK": "SEMI",
    "PAY_EWALLET": "SEMI",
    "PAY_QRIS": "SEMI",
    "PAY_VA": "AUTO",
    "PAY_MAP": "SEMI",
    "PAY_DOSSIER": "JURI",
    "ACT_TICKET": "SEMI",
    "ACT_ADUAN": "SEMI",
    "ACT_ACK": "SEMI",
    "ACT_AD": "JURI",
    "ACT_NXDOMAIN": "AUTO",
    "ACT_BLOCK": "AUTO",
    "ACT_MULTIRAIL": "SEMI",
    "ACT_FULL": "JURI",
}


def _pdf_safe(text: object) -> str:
    raw = str(text if text is not None else "")
    replacements = {
        "\u2014": "-",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "-",
        "\u2265": ">=",
        "\u2264": "<=",
        "\u00a0": " ",
        "\t": "  ",
    }
    for src, dst in replacements.items():
        raw = raw.replace(src, dst)
    # Keep latin-1 printable characters supported by built-in PDF Helvetica/Courier fonts.
    return raw.encode("latin-1", errors="ignore").decode("latin-1")


class _DossierPDF(FPDF):
    def __init__(self, sub_id: str, seed_domain: str, team: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self._sub_id = _pdf_safe(sub_id)
        self._seed = _pdf_safe(seed_domain)
        self._team = _pdf_safe(team)
        self.set_margins(15, 16, 15)
        self.set_auto_page_break(auto=True, margin=15)
        self.alias_nb_pages()

    def header(self) -> None:
        if self.page_no() <= 1:
            return
        self.set_font("Helvetica", "", 8)
        self.set_text_color(100, 100, 110)
        self.cell(0, 5, f"{self._sub_id} | {self._seed}", align="L")
        self.cell(0, 5, self._team, align="R", new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(210, 210, 215)
        self.line(15, 13, 195, 13)
        self.ln(2)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(110, 110, 120)
        self.cell(0, 5, f"Hackathon 303 | Tim Nol303 | Hal. {self.page_no()} / {{nb}}", align="R")

    def section_heading(self, title: str) -> None:
        self.set_font("Helvetica", "B", 12)
        self.set_text_color(24, 24, 27)
        self.set_x(self.l_margin)
        self.multi_cell(0, 6, _pdf_safe(title), new_x="LMARGIN", new_y="NEXT")
        self.ln(1)

    def body_para(self, text: str, mono: bool = False, size: int = 9) -> None:
        self.set_font("Courier" if mono else "Helvetica", "", size)
        self.set_text_color(39, 39, 42)
        self.set_x(self.l_margin)
        self.multi_cell(0, 4.5, _pdf_safe(text), new_x="LMARGIN", new_y="NEXT")
        self.ln(1)

    def kv_table(self, rows: list[tuple[str, str]], key_w: float = 45.0) -> None:
        val_w = self.epw - key_w
        for k, v in rows:
            self.set_x(self.l_margin)
            y_before = self.get_y()
            if y_before > 265:
                self.add_page()
                y_before = self.get_y()
            self.set_font("Helvetica", "B", 8.5)
            self.set_text_color(24, 24, 27)
            self.cell(key_w, 5, _pdf_safe(k)[:32])
            self.set_font("Helvetica", "", 8.5)
            self.set_text_color(39, 39, 42)
            self.multi_cell(val_w, 4.5, _pdf_safe(v), new_x="LMARGIN", new_y="NEXT")
            self.set_draw_color(235, 235, 240)
            self.line(self.l_margin, self.get_y(), self.l_margin + self.epw, self.get_y())
            self.ln(0.6)

    def embed_image(self, image_path: str | None, caption: str) -> None:
        if not image_path:
            self.body_para(f"[Screenshot belum diambil: {caption}]")
            return
        p = Path(image_path)
        if not p.is_file():
            self.body_para(f"[Screenshot tidak ditemukan: {p.name}]")
            return
        if self.get_y() > 175:
            self.add_page()
        self.image(str(p), x=self.l_margin, w=self.epw)
        self.ln(1)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(90, 90, 100)
        self.multi_cell(0, 4, _pdf_safe(caption), new_x="LMARGIN", new_y="NEXT")
        self.ln(2)


_DEEP_CLAIM_MAP = {
    "git": "DEEP_GIT",
    "env": "DEEP_ENV",
    "log": "DEEP_LOG",
    "dirlist": "DEEP_DIRLIST",
    "sourcemap": "DEEP_SOURCEMAP",
    "pma": "DEEP_PMA",
    "sql": "DEEP_SQL",
}

# Internal tools and data readers proved during the live investigation.
_INVESTIGATION_CLAIM_MAP: dict[str, str] = {
    "adminer": "DEEP_PMA",
    "phpmyadmin": "DEEP_PMA",
    "laravel": "DEEP_SOURCE",
    "debugbar": "DEEP_SOURCE",
}


def _derive_claims(
    evidence: dict[str, Any],
    pages: dict[str, int],
) -> tuple[list[dict[str, Any]], int, int]:
    claims: list[dict[str, Any]] = []

    def add_claim(code: str, page_key: str, ref_id: str | None = None) -> None:
        if code not in OFFICIAL_ITEM_POINTS:
            return
        entry: dict[str, Any] = {"item_code": code, "evidence_page": pages[page_key]}
        if ref_id:
            entry["ref_id"] = ref_id
        claims.append(entry)

    if evidence.get("http_status") or evidence.get("a_records") or evidence.get("isp_blocked"):
        add_claim("EVID_BASIC", "active")
    if (
        evidence.get("response_headers")
        or evidence.get("a_records")
        or evidence.get("ns_records")
        or evidence.get("urlscan_permalink")
    ):
        add_claim("EVID_ACTIVE", "active")
    if (
        evidence.get("keywords")
        or evidence.get("providers")
        or evidence.get("pasaran")
        or evidence.get("quotes")
    ):
        add_claim("EVID_KEYWORD", "active")
    if (
        evidence.get("cms_hints")
        or (evidence.get("response_headers") or {}).get("server")
        or evidence.get("registrar")
        or evidence.get("tls_issuer")
    ):
        add_claim("EVID_FINGERPRINT", "active")

    if len(evidence.get("mirror_domains") or []) >= 2 and "alt" in pages:
        add_claim("LINK_ALT", "alt")

    cluster = evidence.get("cluster")
    if isinstance(cluster, ClusterRecord) and cluster.member_count >= 2 and "cluster" in pages:
        n_classes = len(cluster.signal_classes)
        has_strong = any(c != "infrastructure" for c in cluster.signal_classes)
        if has_strong:
            if n_classes >= 2:
                add_claim("KLASTER_SIG2", "cluster")
            else:
                add_claim("KLASTER_SIG1", "cluster")
            if cluster.member_count >= 3 and n_classes >= 2:
                add_claim("KLASTER_3", "cluster")
                add_claim("KLASTER_DOSSIER", "cluster")
            if cluster.member_count >= 10 and n_classes >= 2:
                add_claim("KLASTER_10", "cluster")

    payments = evidence.get("payments") or {}
    if "payments" in pages:
        if payments.get("banks"):
            add_claim("PAY_BANK", "payments")
        if payments.get("ewallets"):
            add_claim("PAY_EWALLET", "payments")
        if payments.get("qris_nmids"):
            add_claim("PAY_QRIS", "payments")
        if payments.get("va_prefixes"):
            add_claim("PAY_VA", "payments")
        if evidence.get("legal_claims"):
            add_claim("LEGAL_CLAIM", "payments")

    if "ads" in pages:
        if evidence.get("adsense_ids") or evidence.get("tracker_ids"):
            add_claim("ADS_NETWORK", "ads")
        if evidence.get("tracker_ids") and (evidence.get("affiliate_params") or evidence.get("sponsored_links")):
            add_claim("ADS_AUDIT", "ads")
        hops = evidence.get("redirect_hops") or []
        if _is_valid_ad_redirect(hops):
            add_claim("ADS_REDIRECT", "ads")

    deep = evidence.get("deep_public") or {}
    if "deep" in pages:
        for key, code in _DEEP_CLAIM_MAP.items():
            if isinstance(deep.get(key), dict) and deep[key].get("exposed"):
                add_claim(code, "deep")

    investigation = evidence.get("investigation") or {}
    internal = investigation.get("internal_data") or {}
    if "data" in pages:
        for engine in internal:
            code = _INVESTIGATION_CLAIM_MAP.get(str(engine))
            if code:
                add_claim(code, "data")
    if "identity" in pages:
        legal = investigation.get("legal_inconsistency") or {}
        identity = investigation.get("identity") or {}
        if legal.get("inconsistent"):
            add_claim("LEGAL_INCONSISTENT", "identity")
        if identity.get("play_store"):
            add_claim("ADS_STORE", "identity")
    if "data" in pages and investigation.get("readable_records"):
        add_claim("DEEP_DATA", "data")

    has_p1_4 = any(1 <= OFFICIAL_ITEM_POINTS[c["item_code"]] <= 4 for c in claims)
    tickets = [t for t in (evidence.get("abuse_tickets") or []) if t.get("ref_id")]
    aduans = [a for a in (evidence.get("aduan_refs") or []) if a.get("ref_id")]
    effect_status = str(evidence.get("effect_status") or "")
    if "actions" in pages:
        if effect_status == "nxdomain" and has_p1_4:
            add_claim("ACT_NXDOMAIN", "actions", ref_id=str(tickets[0]["ref_id"]) if tickets else None)
        elif tickets and aduans and has_p1_4:
            add_claim("ACT_MULTIRAIL", "actions", ref_id=str(tickets[0]["ref_id"]))
        elif (evidence.get("isp_blocked") or effect_status == "isp_blocked") and has_p1_4:
            add_claim("ACT_BLOCK", "actions")
        elif any(t.get("status") == "acked" for t in tickets):
            acked = next(t for t in tickets if t.get("status") == "acked")
            add_claim("ACT_ACK", "actions", ref_id=str(acked["ref_id"]))
        elif tickets:
            add_claim("ACT_TICKET", "actions", ref_id=str(tickets[0]["ref_id"]))
        elif aduans:
            add_claim("ACT_ADUAN", "actions", ref_id=str(aduans[0]["ref_id"]))

    # Ensure JURI items are never submitted without at least one valid AUTO item.
    has_auto = any(OFFICIAL_ITEM_CLASS.get(c["item_code"]) == "AUTO" for c in claims)
    if not has_auto:
        claims = [c for c in claims if OFFICIAL_ITEM_CLASS.get(c["item_code"]) != "JURI"]

    raw_total = sum(OFFICIAL_ITEM_POINTS[c["item_code"]] for c in claims)
    capped_total = min(20, raw_total)
    return (claims, raw_total, capped_total)


def _render_evidence_sections(pdf: _DossierPDF, evidence: dict[str, Any]) -> dict[str, int]:
    pages: dict[str, int] = {}
    shots = evidence.get("screenshots") or {}
    sec = 2

    # Active site proof + Gambling elements (starts after front matter)
    pdf.add_page()
    pages["active"] = pdf.page_no()
    pdf.section_heading(f"{sec}. Bukti Situs Aktif & Elemen Web Ilegal")
    sec += 1
    headers_str = ", ".join(f"{k}: {v}" for k, v in (evidence.get("response_headers") or {}).items()) or "-"
    pdf.kv_table(
        [
            ("Seed Domain", str(evidence.get("seed_domain", ""))),
            ("HTTP Status", str(evidence.get("http_status", 0))),
            ("Header Ringkas", headers_str),
            ("DNS A Record", ", ".join(evidence.get("a_records") or []) or "-"),
            ("DNS NS Record", ", ".join(evidence.get("ns_records") or []) or "-"),
            ("TLS Issuer", str(evidence.get("tls_issuer") or "-")),
            ("Registrar / Abuse", f"{evidence.get('registrar') or '-'} | {evidence.get('abuse_email') or '-'}"),
            ("Arsip urlscan.io", str(evidence.get("urlscan_permalink") or "-")),
            ("Judul Halaman", str(evidence.get("title") or "-")),
            ("Kata Kunci / Provider", f"{', '.join(evidence.get('keywords') or [])} | {', '.join(evidence.get('providers') or [])}"),
            ("Pasaran Togel", ", ".join(evidence.get('pasaran') or []) or "-"),
            ("CMS / CDN Hints", ", ".join(evidence.get("cms_hints") or []) or "-"),
        ]
    )
    quotes = evidence.get("quotes") or []
    if quotes:
        pdf.body_para("Kutipan Teks Mentah Terverifikasi:")
        for q in quotes[:5]:
            pdf.body_para(f'  - "{q}"', mono=True, size=8)
    pdf.embed_image(
        shots.get("home"),
        f"Screenshot Halaman Utama | https://{evidence.get('seed_domain', '')} | {evidence.get('found_at', '')}",
    )

    # Mirror / Link Alternatif (optional)
    mirrors = evidence.get("mirror_domains") or []
    if len(mirrors) >= 2:
        pdf.add_page()
        pages["alt"] = pdf.page_no()
        pdf.section_heading(f"{sec}. Link Alternatif & Mirror Teridentifikasi")
        sec += 1
        pdf.body_para(f"Ditemukan {len(mirrors)} domain mirror keluar dari halaman publik:")
        for m in mirrors[:20]:
            pdf.body_para(f"  - {m}", mono=True, size=8.5)
        if shots.get("alt"):
            pdf.embed_image(shots.get("alt"), "Screenshot Halaman Link Alternatif")

    # Cluster analysis (optional)
    cluster = evidence.get("cluster")
    if isinstance(cluster, ClusterRecord) and cluster.member_count >= 2:
        pdf.add_page()
        pages["cluster"] = pdf.page_no()
        pdf.section_heading(f"{sec}. Analisis Klaster Operator ({cluster.cluster_id})")
        sec += 1
        sh = cluster.shared_evidence or {}
        pdf.kv_table(
            [
                ("Lead Domain", cluster.lead_domain),
                ("Jumlah Domain Unik", f"{cluster.member_count} domain terdaftar (eTLD+1)"),
                ("Kelas Sinyal Independen", ", ".join(cluster.signal_classes)),
                ("Favicon mmh3", ", ".join(str(x) for x in (sh.get("favicon_mmh3") or [])) or "-"),
                ("Tracker IDs", ", ".join(sh.get("trackers") or []) or "-"),
                ("SAN Sertifikat", ", ".join(sh.get("san_domains") or []) or "-"),
                ("NS / IP (Pendukung)", f"NS: {', '.join(sh.get('ns_pair') or ['-'])} | IP: {', '.join(sh.get('ips') or ['-'])}"),
            ]
        )
        pdf.body_para(
            "Peringatan metodologis: NS pair dan IP dipakai sebagai sinyal kelas lemah pendukung, bukan bukti tunggal."
        )
        pdf.body_para("Daftar Anggota Klaster (Root Domain):")
        for dom in cluster.members[:25]:
            pdf.body_para(f"  - {dom}", mono=True, size=8.5)

    # Public Payments & Legal Claims (optional)
    payments = evidence.get("payments") or {}
    legal = evidence.get("legal_claims") or []
    has_pay = any(payments.get(k) for k in ("banks", "ewallets", "qris_nmids", "va_prefixes"))
    if has_pay or legal:
        pdf.add_page()
        pages["payments"] = pdf.page_no()
        pdf.section_heading(f"{sec}. Instrumen Pembayaran Publik & Klaim Legal")
        sec += 1
        pay_rows: list[tuple[str, str]] = []
        for b in (payments.get("banks") or [])[:5]:
            pay_rows.append((f"Bank {b['bank']}", f"{b['account']} (a/n {b.get('owner') or '-'})"))
        for e in (payments.get("ewallets") or [])[:5]:
            pay_rows.append((f"E-Wallet {e['provider']}", f"{e['number']} (a/n {e.get('owner') or '-'})"))
        if payments.get("qris_nmids"):
            pay_rows.append(("QRIS NMID", ", ".join(payments["qris_nmids"])))
        if payments.get("va_prefixes"):
            pay_rows.append(("Prefix VA", ", ".join(payments["va_prefixes"])))
        if payments.get("min_deposit"):
            pay_rows.append(("Minimal Deposit", str(payments["min_deposit"])))
        if legal:
            pay_rows.append(("Klaim Legal Footer", ", ".join(legal)))
        pdf.kv_table(pay_rows)
        if shots.get("deposit"):
            pdf.embed_image(shots.get("deposit"), "Screenshot Halaman Deposit Publik")

    # Ads, Trackers & Redirects (optional)
    trackers = evidence.get("tracker_ids") or []
    hops = evidence.get("redirect_hops") or []
    valid_hops = hops if _is_valid_ad_redirect(hops) else []
    if trackers or valid_hops:
        pdf.add_page()
        pages["ads"] = pdf.page_no()
        pdf.section_heading(f"{sec}. Jaringan Iklan, Pelacak & Rantai Redirect")
        sec += 1
        pdf.kv_table(
            [
                ("Tracker IDs", ", ".join(trackers) or "-"),
                ("AdSense IDs", ", ".join(evidence.get("adsense_ids") or []) or "-"),
                ("Parameter Afiliasi", ", ".join(evidence.get("affiliate_params") or []) or "-"),
                ("Link rel=sponsored", "Ya" if evidence.get("sponsored_links") else "Tidak"),
                ("Redirect Hops", f"{len(valid_hops)} hop: " + " -> ".join(valid_hops) if valid_hops else "-"),
            ]
        )

    # Deep public paths (only render when claimable DEEP_* exposure found)
    deep = evidence.get("deep_public") or {}
    investigation = evidence.get("investigation") or {}

    # Identity & legal inconsistency (who is behind this, and which claims do not hold up)
    identity = investigation.get("identity") or {}
    legal = investigation.get("legal_inconsistency") or {}
    if any(identity.get(k) for k in ("company", "npwp", "email", "phone", "address", "play_store")) or legal.get(
        "inconsistent"
    ):
        pdf.add_page()
        pages["identity"] = pdf.page_no()
        pdf.section_heading(f"{sec}. Identitas Operator & Inkonsistensi Klaim Legal")
        sec += 1
        rows: list[tuple[str, str]] = [("Host", str(identity.get("host") or evidence.get("seed_domain", "")))]
        for key, label in (
            ("company", "Entitas (PT/CV)"),
            ("npwp", "Nomor NPWP"),
            ("email", "Email resmi"),
            ("phone", "Telepon/WhatsApp"),
            ("address", "Alamat"),
            ("play_store", "Listing Store"),
        ):
            values = identity.get(key) or []
            if values:
                if key in ("email", "phone"):
                    cleaned = [mask_pii(str(v)) for v in values[:4]]
                elif key == "address":
                    cleaned = ["[REDACTED - alamat diredaksi]"]
                else:
                    cleaned = [str(v) for v in values[:4]]
                rows.append((label, ", ".join(cleaned)))
        if legal.get("licences"):
            rows.append(("Klaim lisensi", ", ".join(str(v) for v in legal["licences"])))
        pdf.kv_table(rows)
        if legal.get("reasons"):
            pdf.body_para("Inkonsistensi yang terbukti dari halaman publik:")
            for reason in legal["reasons"]:
                pdf.body_para(f"  - {reason}")
        if identity.get("registry"):
            reg = identity["registry"]
            if reg.get("company"):
                pdf.body_para(f"Registry entitas (AHU): {reg['company']}", mono=True, size=8)
            if reg.get("play_store"):
                pdf.body_para(f"Listing Play Store: {reg['play_store']}", mono=True, size=8)

    # Internal data access (the "we can read their data, not just look at their front page" page)
    internal = investigation.get("internal_data") or {}
    readable = [name for name, info in internal.items() if isinstance(info, dict) and info.get("exposed")]
    if readable:
        pdf.add_page()
        pages["data"] = pdf.page_no()
        pdf.section_heading(f"{sec}. Akses Internal & Data Terbaca (Read-Only)")
        sec += 1
        for name in readable:
            info = internal[name]
            pdf.kv_table(
                [
                    (f"Engine {name}", str(info.get("engine") or name)),
                    ("URL", str(info.get("url", ""))),
                    ("HTTP Status", str(info.get("status", ""))),
                ]
            )
            excerpt = str(info.get("excerpt", ""))
            if excerpt:
                pdf.body_para("Kutipan data (PII disamarkan):", size=8)
                pdf.body_para(excerpt[:400], mono=True, size=8)
        pdf.body_para(
            "Catatan: seluruh akses bersifat read-only dari halaman publik; tidak ada data yang diubah. "
            "NIK, nomor HP, dan email disamarkan agar tidak melanggar aturan privasi handbook.",
            size=8,
        )

    exposed_deep = [
        (k, v)
        for k, v in deep.items()
        if k in _DEEP_CLAIM_MAP and isinstance(v, dict) and v.get("exposed")
    ]
    if exposed_deep:
        pdf.add_page()
        pages["deep"] = pdf.page_no()
        pdf.section_heading(f"{sec}. Pemeriksaan Berkas Publik Terbuka")
        sec += 1
        for name, info in exposed_deep:
            pdf.kv_table([(f"Target {name}", str(info.get("url", ""))), ("HTTP Status", str(info.get("status")))])
            pdf.body_para(redact_secrets_and_pii(str(info.get("excerpt", "")))[:400], mono=True, size=8)

    # Actions / Abuse / Indonesian ISP Block (optional)
    tickets = evidence.get("abuse_tickets") or []
    aduans = evidence.get("aduan_refs") or []
    if tickets or aduans or evidence.get("isp_blocked"):
        pdf.add_page()
        pages["actions"] = pdf.page_no()
        pdf.section_heading(f"{sec}. Status Blokir & Laporan Tindakan")
        sec += 1
        rows: list[tuple[str, str]] = []
        if evidence.get("isp_blocked"):
            rows.append(("Blokir Jaringan ID", "Terdeteksi mismatch DNS/laman blokir Komdigi saat probe"))
        for t in tickets:
            rows.append((f"Abuse ({t.get('target', 'Abuse Desk')})", str(t.get("ref_id", ""))))
        for a in aduans:
            rows.append((f"Aduan ({a.get('target', 'Komdigi')})", str(a.get("ref_id", ""))))
        pdf.kv_table(rows)

    # Closing page
    pdf.add_page()
    pages["closing"] = pdf.page_no()
    pdf.section_heading(f"{sec}. Metode, Penggunaan AI & Pernyataan Penutup")
    ai_used = evidence.get("ai_used") or []
    ai_note = (
        f"Model AI tercatat pada claims.json: {', '.join(ai_used)}."
        if ai_used
        else "Catatan pra-submit: ai_used kosong pada draf ini. Netra (DeepSeek Uncensored) wajib tercatat di claims.json sebelum upload final sesuai Handbook Bagian 4."
    )
    pdf.body_para(ai_note)
    ai_analysis = str(evidence.get("ai_analysis") or "").strip()
    if ai_analysis:
        pdf.body_para(f"Ringkasan Analis AI (Netra): {ai_analysis}", size=8.5)
    pdf.body_para(
        "Pernyataan Integritas: Seluruh bukti direkam secara pasif dari sumber publik dan perenderan DOM browser read-only tanpa modifikasi isi, tanpa data pribadi korban, dan dapat diverifikasi ulang dari respons HTTP mentah."
    )
    return pages


def _render_complete_pdf(
    sub_id: str,
    seed: str,
    team: str,
    evidence: dict[str, Any],
    claims_data: dict[str, Any],
    claims_text: str,
    raw_total: int,
    capped_total: int,
) -> tuple[_DossierPDF, dict[str, int]]:
    cluster = evidence.get("cluster")
    pdf = _DossierPDF(sub_id, seed, team)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(24, 24, 27)
    pdf.cell(0, 8, "HACKATHON 303 - DOSSIER TEMUAN", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(82, 82, 91)
    pdf.cell(0, 6, _pdf_safe(seed), align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    cluster_lbl = (
        f"{cluster.cluster_id} ({cluster.member_count} domain)"
        if isinstance(cluster, ClusterRecord)
        else "Tunggal / Mirror"
    )
    pdf.kv_table(
        [
            ("Submission ID", sub_id),
            ("Tim", team),
            ("Seed Domain", seed),
            ("Kategori", str(claims_data["category_claim"])),
            ("Waktu Temuan", str(claims_data["found_at"])),
            ("Klaster", cluster_lbl),
            ("Klasifikasi Data", "Publik (data pribadi korban/pengguna & kredensial diredaksi)"),
        ]
    )
    kw_preview = ", ".join((evidence.get("keywords") or [])[:5])
    pay = evidence.get("payments") or {}
    has_pay = any(pay.get(k) for k in ("banks", "ewallets", "qris_nmids", "va_prefixes"))
    summary_parts = [
        f"Situs {seed} (HTTP {evidence.get('http_status', 0)}) diklasifikasikan sebagai {claims_data['category_claim']}.",
    ]
    if kw_preview:
        summary_parts.append(f"Terdeteksi elemen: {kw_preview}.")
    if isinstance(cluster, ClusterRecord) and cluster.member_count >= 2:
        summary_parts.append(f"Tergabung dalam klaster {cluster.cluster_id} ({cluster.member_count} domain).")
    if has_pay:
        summary_parts.append("Instrumen pembayaran publik terekam pada halaman deposit.")
    pdf.ln(1)
    pdf.body_para(" ".join(summary_parts))
    pdf.ln(2)
    pdf.section_heading("Ringkasan Klaim Item")
    for c in claims_data["claims"]:
        pts = OFFICIAL_ITEM_POINTS.get(c["item_code"], 0)
        cls = OFFICIAL_ITEM_CLASS.get(c["item_code"], "AUTO")
        ref = f" (ref: {c['ref_id']})" if c.get("ref_id") else ""
        pdf.body_para(f"- {c['item_code']} [{cls}, {pts} poin] -> Hal. {c['evidence_page']}{ref}", mono=True, size=8.5)
    pdf.body_para(f"Total klaim mentah: {raw_total} | Estimasi skor setelah cap klaster (maks 20): {capped_total}")

    pdf.add_page()
    pdf.section_heading("1. Blok Klaim Terstruktur (claims.json)")
    pdf.body_para(claims_text, mono=True, size=8)

    actual_pages = _render_evidence_sections(pdf, evidence)
    return (pdf, actual_pages)


def build_submission_bundle(
    evidence: dict[str, Any],
    *,
    output_dir: Path,
    team: str = "Tim Nol303",
    contact: str = "",
    submission_id: str | None = None,
) -> dict[str, Any]:
    """Build synchronized claims.json and searchable text-layer dossier.pdf (<=25 MB)."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    sub_id = submission_id or f"SUB-{uuid.uuid4().hex[:6].upper()}"
    seed = str(evidence["seed_domain"]).lower().strip()

    pass1 = _DossierPDF(sub_id, seed, team)
    pass1.add_page()
    pass1.add_page()
    pages = _render_evidence_sections(pass1, evidence)

    cluster = evidence.get("cluster")
    cluster_claim: list[str] = []
    if isinstance(cluster, ClusterRecord):
        cluster_claim = [m for m in cluster.members if m != seed][:15]
    elif len(evidence.get("mirror_domains") or []) >= 2:
        cluster_claim = [str(m) for m in evidence["mirror_domains"] if m != seed][:15]

    pdf: _DossierPDF | None = None
    claims_data: dict[str, Any] = {}
    claims_text = ""
    raw_total = 0
    capped_total = 0

    for _ in range(3):
        claims, raw_total, capped_total = _derive_claims(evidence, pages)
        claims_data = {
            "submission_id": sub_id,
            "team": team,
            "seed_domain": seed,
            "category_claim": str(evidence.get("category_claim") or "judol"),
            "found_at": str(evidence["found_at"]),
            "claims": claims,
            "cluster_claim": cluster_claim,
            "tools_used": list(evidence.get("tools_used") or ["nol303-probe"]),
            "ai_used": list(evidence.get("ai_used") or []),
            "contact": contact,
        }
        claims_text = json.dumps(claims_data, indent=2)
        pdf, actual_pages = _render_complete_pdf(
            sub_id, seed, team, evidence, claims_data, claims_text, raw_total, capped_total
        )
        if actual_pages == pages:
            break
        pages = actual_pages

    assert pdf is not None
    claims_path = out_dir / "claims.json"
    claims_path.write_text(claims_text + "\n", encoding="utf-8")

    pdf_path = out_dir / "dossier.pdf"
    pdf.output(str(pdf_path))
    pdf_bytes = pdf_path.stat().st_size
    preflight = validate_submission_bundle(claims_path, pdf_path)

    return {
        "submission_id": sub_id,
        "seed_domain": seed,
        "claims_path": str(claims_path),
        "pdf_path": str(pdf_path),
        "claims_data": claims_data,
        "raw_score": raw_total,
        "capped_score": capped_total,
        "pdf_bytes": pdf_bytes,
        "preflight": preflight,
    }


def validate_submission_bundle(
    claims_path: Path,
    pdf_path: Path,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify a claims.json + dossier.pdf bundle satisfies every portal upload and Handbook rule."""
    c_path = Path(claims_path)
    p_path = Path(pdf_path)
    errors: list[str] = []
    warnings: list[str] = []
    checks: list[dict[str, Any]] = []

    def record(name: str, ok: bool, detail: str, *, warn_only: bool = False) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok:
            if warn_only:
                warnings.append(detail)
            else:
                errors.append(detail)

    claims_bytes = c_path.stat().st_size if c_path.is_file() else 0
    pdf_bytes = p_path.stat().st_size if p_path.is_file() else 0
    record("claims_exists", c_path.is_file(), f"claims.json ada ({claims_bytes} bytes)")
    record("claims_size_64kb", 0 < claims_bytes <= _MAX_CLAIMS_BYTES, f"claims.json {claims_bytes}/{_MAX_CLAIMS_BYTES} bytes (maks 64 KB)")
    record("pdf_exists", p_path.is_file(), f"dossier.pdf ada ({pdf_bytes} bytes)")
    record("pdf_size_25mb", 0 < pdf_bytes <= _MAX_PDF_BYTES, f"dossier.pdf {pdf_bytes}/{_MAX_PDF_BYTES} bytes (maks 25 MB)")

    claims_data: dict[str, Any] = {}
    if c_path.is_file():
        try:
            raw_obj = json.loads(c_path.read_text(encoding="utf-8"))
            if isinstance(raw_obj, dict):
                claims_data = raw_obj
                record("claims_json_valid", True, "JSON valid")
            else:
                record("claims_json_valid", False, "claims.json harus berupa JSON object")
        except (OSError, ValueError) as exc:
            record("claims_json_valid", False, f"claims.json gagal diparse: {exc}")

    seed = str(claims_data.get("seed_domain") or "")
    seed_ok = bool(seed) and seed == seed.lower() and not seed.startswith("www.") and "://" not in seed and "/" not in seed and ":" not in seed
    record("seed_domain_normalized", seed_ok, f"seed_domain normal: {seed or '-'}")

    cat = str(claims_data.get("category_claim") or "")
    record("category_valid", cat in _VALID_CATEGORIES, f"category_claim valid: {cat or '-'}")

    found_raw = str(claims_data.get("found_at") or "")
    found_ok = False
    found_msg = "found_at kosong atau bukan ISO-8601"
    if found_raw:
        try:
            dt = datetime.fromisoformat(found_raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone(timedelta(hours=7)))
            ref_now = now or datetime.now(timezone(timedelta(hours=7)))
            age_hours = (ref_now - dt).total_seconds() / 3600.0
            if -0.5 <= age_hours <= 24.0:
                found_ok = True
                found_msg = f"found_at fresh ({age_hours:.1f} jam lalu)"
            else:
                found_msg = f"found_at di luar jendela <= 24 jam ({age_hours:.1f} jam)"
        except ValueError as exc:
            found_msg = f"found_at invalid: {exc}"
    record("found_at_fresh_24h", found_ok, found_msg)

    claim_list = claims_data.get("claims") if isinstance(claims_data.get("claims"), list) else []
    valid_codes = bool(claim_list) and all(
        isinstance(c, dict) and str(c.get("item_code")) in OFFICIAL_ITEM_POINTS for c in claim_list
    )
    record("claims_codes_valid", valid_codes, f"{len(claim_list)} item_code resmi terdaftar")
    has_auto = any(OFFICIAL_ITEM_CLASS.get(str(c.get("item_code"))) == "AUTO" for c in claim_list if isinstance(c, dict))
    record("has_auto_item", has_auto, "Minimal satu item AUTO tersedia")

    has_five = any(OFFICIAL_ITEM_POINTS.get(str(c.get("item_code")), 0) == 5 for c in claim_list if isinstance(c, dict))
    has_p1_4 = any(1 <= OFFICIAL_ITEM_POINTS.get(str(c.get("item_code")), 0) <= 4 for c in claim_list if isinstance(c, dict))
    record("five_point_rule", (not has_five) or has_p1_4, "Aturan poin 5 (didampingi item 1..4) terpenuhi")

    ai_used = claims_data.get("ai_used") if isinstance(claims_data.get("ai_used"), list) else []
    record("ai_used_present", len(ai_used) > 0, "ai_used tercatat (wajib sebelum submit final)", warn_only=True)

    pdf_pages = 0
    if p_path.is_file():
        try:
            from pypdf import PdfReader

            reader = PdfReader(str(p_path))
            pdf_pages = len(reader.pages)
            page_texts = [(page.extract_text() or "") for page in reader.pages]
            total_chars = sum(len(t.strip()) for t in page_texts)
            record("pdf_text_layer", pdf_pages > 0 and total_chars > 80, f"PDF text layer terbaca ({pdf_pages} halaman, {total_chars} karakter)")

            bad_pages: list[str] = []
            for c in claim_list:
                if not isinstance(c, dict):
                    continue
                pg = c.get("evidence_page")
                if not isinstance(pg, int) or not (1 <= pg <= pdf_pages) or len(page_texts[pg - 1].strip()) < 20:
                    bad_pages.append(f"{c.get('item_code')}->Hal.{pg}")
            record("evidence_pages_synced", not bad_pages, "Semua evidence_page sinkron dengan halaman PDF" if not bad_pages else f"Halaman tidak valid: {', '.join(bad_pages)}")

            full_pdf_text = "\n".join(page_texts)
            raw_niks = _RAW_NIK_RE.findall(full_pdf_text)
            raw_creds = _RAW_CREDENTIAL_RE.findall(full_pdf_text)
            record(
                "redaction_clean",
                not raw_niks and not raw_creds,
                "Tidak ada NIK 16-digit atau kredensial mentah di PDF"
                if (not raw_niks and not raw_creds)
                else f"Terdeteksi potensi NIK/kredensial belum diredaksi (nik={len(raw_niks)}, cred={len(raw_creds)})",
            )
        except Exception as exc:
            record("pdf_text_layer", False, f"Gagal membaca PDF: {exc}")

    return {
        "ready": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "checks": checks,
        "claims_bytes": claims_bytes,
        "pdf_bytes": pdf_bytes,
        "pdf_pages": pdf_pages,
    }


def _needs_netra_refresh(claims_path: Path, *, max_age_hours: float = 20.0, now: datetime | None = None) -> tuple[bool, str]:
    if not claims_path.is_file():
        return True, "claims_missing"
    try:
        data = json.loads(claims_path.read_text(encoding="utf-8"))
    except Exception:
        return True, "claims_invalid"
    ai_used = data.get("ai_used") if isinstance(data.get("ai_used"), list) else []
    if not ai_used:
        return True, "ai_used_empty"
    found_raw = str(data.get("found_at") or "").strip()
    if not found_raw:
        return True, "found_at_missing"
    try:
        found_dt = datetime.fromisoformat(found_raw)
        if found_dt.tzinfo is None:
            found_dt = found_dt.replace(tzinfo=timezone(timedelta(hours=7)))
        cur = now if now is not None else datetime.now(timezone(timedelta(hours=7)))
        if cur.tzinfo is None:
            cur = cur.replace(tzinfo=timezone(timedelta(hours=7)))
        age_hours = (cur - found_dt).total_seconds() / 3600.0
        if age_hours > max_age_hours or age_hours < -0.5:
            return True, "stale_evidence"
    except ValueError:
        return True, "found_at_invalid"
    return False, "already_ready"


def refresh_pending_dossiers_with_netra(
    db: Any,
    settings: Any,
    *,
    limit: int = 50,
    submission_id: str | None = None,
    all_drafts: bool = False,
    take_screenshots: bool = True,
    force: bool = False,
    http_client: httpx.Client | None = None,
    sleep_fn: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    """Retry Netra analysis and regenerate pending draft dossiers once Netra has free capacity."""
    import time
    from nol303.evidence import collect_seed_evidence
    from nol303.investigation import probe_netra_capacity

    subs = db.list_dossier_submissions(limit=limit)
    drafts = [s for s in subs if s.status != "submitted"]
    if submission_id:
        drafts = [s for s in drafts if s.submission_id == submission_id]

    selected = []
    seen_seeds: set[str] = set()
    for s in drafts:
        if not all_drafts and not submission_id and s.seed_domain in seen_seeds:
            continue
        seen_seeds.add(s.seed_domain)
        c_path = Path(s.claims_path) if s.claims_path else Path("output/dossiers") / s.submission_id / "claims.json"
        needs, reason = (True, "forced") if force else _needs_netra_refresh(c_path)
        if needs:
            selected.append((s, c_path, reason))

    if not selected:
        return {
            "status": "idle",
            "reason": "no_pending_drafts",
            "pending": 0,
            "refreshed": 0,
            "items": [],
        }

    ok, probe_reason = probe_netra_capacity(settings, client=http_client)
    if not ok:
        return {
            "status": "deferred",
            "reason": probe_reason,
            "pending": len(selected),
            "refreshed": 0,
            "items": [
                {"submission_id": s.submission_id, "seed_domain": s.seed_domain, "pending_reason": reason}
                for s, _, reason in selected
            ],
        }

    rpm = max(1, int(getattr(settings, "netra_rpm_limit", 30) or 30))
    delay_sec = max(60.0 / float(rpm), 2.1)
    sleeper = sleep_fn or time.sleep

    results: list[dict[str, Any]] = []
    refreshed_count = 0
    for idx, (s, c_path, pending_reason) in enumerate(selected):
        if idx > 0 and delay_sec > 0:
            sleeper(delay_sec)
        out_dir = c_path.parent
        existing_cat = None
        existing_tickets: list[dict[str, str]] = []
        existing_aduans: list[dict[str, str]] = []
        if c_path.is_file():
            try:
                old_claims = json.loads(c_path.read_text(encoding="utf-8"))
                existing_cat = old_claims.get("category_claim")
            except Exception:
                pass
        ev = collect_seed_evidence(
            s.seed_domain,
            settings=settings,
            db=db,
            out_dir=out_dir,
            take_screenshots=take_screenshots,
            http_client=http_client,
            category_claim=existing_cat if existing_cat in ("judol", "penipuan", "ilegal_lain", "tidak_yakin") else None,
            abuse_tickets=existing_tickets,
            aduan_refs=existing_aduans,
        )
        ai_used = list(ev.get("ai_used") or [])
        if not ai_used:
            results.append({
                "submission_id": s.submission_id,
                "seed_domain": s.seed_domain,
                "status": "netra_still_unavailable",
                "pending_reason": pending_reason,
            })
            continue

        bundle = build_submission_bundle(
            ev,
            output_dir=out_dir,
            team=getattr(settings, "team_name", "Tim Nol303"),
            contact=getattr(settings, "team_contact", ""),
            submission_id=s.submission_id,
        )
        cl = ev.get("cluster")
        db.record_dossier_submission(
            s.seed_domain,
            submission_id=s.submission_id,
            cluster_id=cl.cluster_id if cl else s.cluster_id,
            provisional_score=int(bundle["capped_score"]),
            claims_path=str(bundle["claims_path"]),
            pdf_path=str(bundle["pdf_path"]),
            status=s.status,
        )
        refreshed_count += 1
        results.append({
            "submission_id": s.submission_id,
            "seed_domain": s.seed_domain,
            "status": "refreshed",
            "ai_used": ai_used,
            "capped_score": int(bundle["capped_score"]),
            "portal_ready": bool((bundle.get("preflight") or {}).get("ready")),
        })

    return {
        "status": "refreshed" if refreshed_count > 0 else "deferred",
        "reason": "ok" if refreshed_count > 0 else "netra_exhausted_during_run",
        "pending": len(selected),
        "refreshed": refreshed_count,
        "items": results,
    }
