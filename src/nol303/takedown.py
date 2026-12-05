from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import quote

import httpx

from nol303.config import Settings
from nol303.evidence import query_doh_records
from nol303.normalizer import extract_root_domain, normalize_seed_domain
from nol303.storage import ClusterRecord, Database
from nol303.verifier import ProbeTelemetry, is_isp_block_page, run_probe_binary

_WIB = timezone(timedelta(hours=7))

_NS_OPERATOR_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\.ns\.cloudflare\.com$|^[a-z-]+\.ns\.cloudflare\.com$"), "Cloudflare"),
    (re.compile(r"\.domaincontrol\.com$"), "GoDaddy"),
    (re.compile(r"\.registrar-servers\.com$"), "Namecheap"),
    (re.compile(r"\.hichina\.com$"), "Alibaba Cloud (Aliyun)"),
    (re.compile(r"\.awsdns-[0-9]+\.(com|net|org|co\.uk)$"), "AWS Route 53"),
    (re.compile(r"\.digitalocean\.com$"), "DigitalOcean"),
    (re.compile(r"\.hetzner\.(com|de)$"), "Hetzner"),
    (re.compile(r"\.linode\.com$"), "Akamai Linode"),
    (re.compile(r"\.vultr\.com$"), "Vultr"),
    (re.compile(r"\.ovh\.(net|com)$"), "OVH"),
    (re.compile(r"\.gandi\.net$"), "Gandi"),
    (re.compile(r"\.porkbun\.com$"), "Porkbun"),
    (re.compile(r"\.wixdns\.net$|\.squarespace\.com$"), "Wix / Squarespace"),
    (re.compile(r"\.vercel-dns\.com$"), "Vercel"),
    (re.compile(r"\.nsone\.net$"), "NS1"),
    (re.compile(r"\.dnsmadeeasy\.com$"), "DNS Made Easy"),
    (re.compile(r"\.ultradns\.(net|com)$"), "UltraDNS"),
    (re.compile(r"\.id$"), "Reseller NS .id (PANDI)"),
)

_RAIL_PROFILE: dict[str, dict[str, object]] = {
    "registrar": {"base": 4.5, "effort": 1, "latency_days": 5, "operator_pain": 4},
    "cloudflare": {"base": 3.0, "effort": 2, "latency_days": 7, "operator_pain": 3},
    "aduankonten": {"base": 4.0, "effort": 2, "latency_days": 5, "operator_pain": 4},
    "cekrekening": {"base": 5.0, "effort": 2, "latency_days": 7, "operator_pain": 5},
    "hosting": {"base": 5.5, "effort": 2, "latency_days": 2, "operator_pain": 5},
    "payment_gateway": {"base": 6.0, "effort": 3, "latency_days": 3, "operator_pain": 5},
}

_PAYMENT_GATEWAYS: tuple[tuple[str, str], ...] = (
    ("xendit", "https://www.xendit.co/en/contact-us/"),
    ("midtrans", "https://midtrans.com/kontak"),
    ("nicepay", "https://www.nicepay.co.id/"),
    ("duitku", "https://duitku.com/contact-us/"),
    ("tripay", "https://tripay.co.id/"),
    ("ipaymu", "https://ipaymu.com/"),
    ("oy!", "https://www.oyindonesia.com/"),
)

_BIG_REGISTRARS: tuple[str, ...] = (
    "namecheap",
    "godaddy",
    "name.com",
    "gandi",
    "porkbun",
    "alibaba",
    "aliyun",
    "cloudflare",
    "tucows",
    "dynadot",
    "enom",
)

_CDN_OWNER_MAP: dict[str, tuple[str, ...]] = {
    "google": ("1.32.0", "34.", "35.", "104.196", "104.197", "104.198", "130.211", "142.250", "142.251", "172.217"),
    "aws": ("3.", "13.", "15.", "18.", "52.", "54.", "35.180", "99.84"),
    "cloudflare": ("104.16", "104.17", "104.18", "104.19", "104.2", "104.21", "104.22", "104.23", "104.24", "104.25", "104.26", "104.27", "172.64", "172.66", "172.67", "172.68", "172.69", "172.70", "172.71", "188.114", "162.158", "162.159", "173.245", "103.21", "103.22", "103.31", "197.234", "198.41"),
    "digitalocean": ("138.197", "143.198", "159.65", "159.89", "161.35", "164.90", "165.227", "167.71", "167.172", "167.99", "174.138", "178.62", "178.128", "188.166", "206.189", "209.97"),
    "hetzner": ("5.9.", "65.108", "65.109", "78.46", "88.99", "116.202", "116.203", "128.140", "136.243", "138.201", "142.132", "144.76", "148.251", "159.69", "167.235", "168.119", "176.9.", "178.63", "188.40", "213.239"),
    "vultr": ("45.32", "45.76", "45.77", "64.176", "66.42", "95.179", "108.160", "136.244", "139.180", "141.164", "144.202", "149.28", "155.138", "167.179", "173.199", "207.246", "216.128"),
    "linode": ("45.33", "45.56", "45.79", "45.118", "50.116", "66.228", "69.164", "72.14", "96.126", "139.144", "139.162", "170.187", "172.104", "172.105", "173.230", "173.255", "192.155", "198.58"),
    "contabo": ("5.189", "38.242", "62.171", "144.91", "161.97", "173.212", "194.164", "207.180", "213.136"),
    "hostinger": ("31.220", "31.170", "145.14", "153.92", "156.67", "191.96"),
}



def _uses_cloudflare(evidence: dict[str, Any]) -> bool:
    ns = " ".join(evidence.get("ns_records") or []).lower()
    headers = evidence.get("response_headers") or {}
    server = str(headers.get("server") or "").lower()
    return "cloudflare" in ns or "cloudflare" in server or "cf-ray" in headers


def build_cached_evidence(db: Database, seed_domain_or_url: str) -> dict[str, Any]:
    """Assemble lightweight evidence from cached DB signals & clusters without live network calls."""
    seed = normalize_seed_domain(seed_domain_or_url)
    root = extract_root_domain(seed)
    sig = db.get_domain_signal(seed) or (db.get_domain_signal(root) if root != seed else None)
    cluster = db.get_cluster_for_domain(seed) or (db.get_cluster_for_domain(root) if root != seed else None)
    extras = sig.signals if sig else {}
    raw_ns = sig.ns_pair or "" if sig else ""
    ns_records = [p.strip() for p in raw_ns.replace("|", ",").replace("+", ",").split(",") if p.strip()]
    return {
        "seed_domain": seed,
        "root_domain": root,
        "found_at": sig.updated_at if sig else datetime.now(_WIB).isoformat(timespec="seconds"),
        "http_status": 200,
        "response_headers": {},
        "a_records": list(sig.ips) if sig else [],
        "ns_records": ns_records,
        "registrar": str(extras.get("registrar") or ""),
        "abuse_email": str(extras.get("abuse_email") or ""),
        "urlscan_permalink": str(extras.get("urlscan_permalink") or ""),
        "quotes": list(extras.get("quotes") or []) if isinstance(extras.get("quotes"), list) else [],
        "deep_public": dict(extras.get("deep_public") or {}) if isinstance(extras.get("deep_public"), dict) else {},
        "payments": dict(extras.get("payments") or {}) if isinstance(extras.get("payments"), dict) else {},
        "mirror_domains": list(sig.mirror_domains) if sig else [],
        "cluster": cluster,
    }


def _normalize_ips(evidence: dict[str, Any]) -> list[str]:
    raw = list(evidence.get("a_records") or [])
    tel_ips = evidence.get("system_ips") or []
    raw.extend(str(ip) for ip in tel_ips)
    out: list[str] = []
    for ip in raw:
        clean = str(ip).strip()
        if clean and clean not in out:
            out.append(clean)
    return out


def _detect_network_owner(evidence: dict[str, Any], ips: list[str]) -> str:
    headers = {str(k).lower(): str(v).lower() for k, v in (evidence.get("response_headers") or {}).items()}
    if "cf-ray" in headers or "cloudflare" in headers.get("server", ""):
        return "cloudflare"
    for ip in ips:
        for owner, prefixes in _CDN_OWNER_MAP.items():
            if any(ip == p or ip.startswith(p) for p in prefixes):
                return owner
    return ""


def _detect_nameserver_operator(ns_records: list[str]) -> str:
    for raw in ns_records:
        host = raw.lower().strip().rstrip(".")
        if not host:
            continue
        for pattern, label in _NS_OPERATOR_PATTERNS:
            if pattern.search(host):
                return label
    return ""


def _detect_payment_rails(evidence: dict[str, Any]) -> list[str]:
    payments = evidence.get("payments") or {}
    rails: list[str] = []
    if payments.get("banks"):
        rails.append("Transfer Bank")
    if payments.get("ewallets"):
        rails.append("E-Wallet")
    if payments.get("qris_nmids"):
        rails.append("QRIS")
    if payments.get("va_prefixes"):
        rails.append("Virtual Account")
    blob = " ".join(
        [
            str(evidence.get("title") or ""),
            str(evidence.get("meta_desc") or ""),
            " ".join(str(x) for x in (evidence.get("keywords") or [])),
            " ".join(str(x) for x in (evidence.get("quotes") or [])),
        ]
    ).lower()
    for gateway, _ in _PAYMENT_GATEWAYS:
        if gateway.strip("!").lower() in blob and gateway not in rails:
            rails.append(gateway)
    return rails


def _count_unique_bank_accounts(evidence: dict[str, Any]) -> int:
    payments = evidence.get("payments") or {}
    accounts = {(str(b.get("bank")), str(b.get("account"))) for b in payments.get("banks") or []}
    accounts |= {(str(e.get("provider")), str(e.get("number"))) for e in payments.get("ewallets") or []}
    return len(accounts)


def _rail(candidate: list[dict[str, Any]], profile_key: str, score: float, summary: str, reasons: list[str], action: str) -> None:
    base = float(_RAIL_PROFILE[profile_key]["base"])
    candidate.append(
        {
            "rail": profile_key,
            "raw_score": round(base + score, 2),
            "summary": summary,
            "reasons": [r for r in reasons if r],
            "action": action,
        }
    )


def analyze_takedown_candidates(
    evidence: dict[str, Any],
    kit: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Rank takedown channels by where the operator is weakest (cheapest to prove, costliest to ignore).

    Heuristic only. Every signal here is derived from passive public evidence already in the dossier; the
    scores are a prioritization aid for the team, never a claim submitted to the jury by itself.
    """
    kit = kit or build_takedown_kit(evidence)
    channels = {str(r.get("channel")): r for r in kit.get("rails") or []}
    ips = _normalize_ips(evidence)
    ns_owner = _detect_nameserver_operator(list(evidence.get("ns_records") or []))
    network_owner = _detect_network_owner(evidence, ips)
    payments = evidence.get("payments") or {}
    pay_rails = _detect_payment_rails(evidence)
    unique_accounts = _count_unique_bank_accounts(evidence)
    deep = evidence.get("deep_public") or {}
    exposed_paths = [
        str(info.get("url"))
        for k, info in deep.items()
        if k not in ("sitemap", "dirlist") and isinstance(info, dict) and info.get("exposed") and info.get("url")
    ]
    cluster = evidence.get("cluster")
    members = list(cluster.members) if isinstance(cluster, ClusterRecord) else list(kit.get("cluster_members") or [])
    cluster_size = len(set(members))
    registrar = str(evidence.get("registrar") or "").strip()
    abuse_email = str(evidence.get("abuse_email") or "").strip()
    behind_cloudflare = network_owner == "cloudflare"

    candidates: list[dict[str, Any]] = []

    if "registrar" in channels:
        reasons: list[str] = []
        score = 0.0
        if abuse_email:
            reasons.append("Email abuse resmi tersedia langsung dari RDAP, tanpa akun portal.")
            score += 0.4
        if registrar and any(b in registrar.lower() for b in _BIG_REGISTRARS):
            reasons.append(f"Registrar enterprise ({registrar}) punya kebijakan AUP tertulis dan SLA tiket.")
            score += 0.3
        if exposed_paths:
            reasons.append(f"Bukti technical unsweepable: {len(exposed_paths)} jalur publik bocor (mis. .git/.env).")
            score += 0.6
        if cluster_size >= 3:
            reasons.append(f"Pelanggaran sistematis lintas klaster {cluster_size} domain, bukan domain satupan.")
            score += 0.4
        if behind_cloudflare:
            score -= 1.0
            reasons.append("Namespace di belakang Cloudflare: suspensi registrar efektif, tapi CDN proxy bisa tetap hidup.")
        if not evidence.get("ns_records"):
            reasons.append("Menunggu kalibrasi: NS belum terpetakan, pantau respons DNS untuk konfirmasi tindakan.")
        _rail(
            candidates,
            "registrar",
            score,
            f"Abuse desk registrar {registrar or '(?)'}",
            reasons,
            "Kirim email abuse sebelum jam kerja WIB (rantai eskalasi lebih cepat) dan simpan nomor tiket.",
        )

    if "cloudflare" in channels or behind_cloudflare:
        reasons = ["Cloudflare hanya produsen proxy: takedown penuh butuh origin action (registrar / aduan / hosting)."]
        score = 0.0
        if ns_owner == "Cloudflare" and network_owner == "cloudflare":
            score += 0.2
            reasons.append("Konfirmasi ganda: NS dan respons edge sama-sama Cloudflare.")
        if exposed_paths:
            score += 0.3
            reasons.append("Konten ilegal belum di-cache: origin override masih murni milik operator asli.")
        _rail(
            candidates,
            "cloudflare",
            score,
            "Cloudflare Trust & Safety",
            reasons,
            "Pakai sebagai pelengkap; jangan andalkan sebagai satu-satunya kanal penutup.",
        )

    if "aduankonten" in channels:
        reasons = ["Kanal domestik Komdigi: alamat CTRL+F per ISP Indonesia tercatat resmi."]
        score = 0.0
        if cluster_size >= 10:
            reasons.append(f"Klaster {cluster_size} domain cocok dibuka sebagai satu laporan agregat.")
            score += 0.5
        if not behind_cloudflare:
            reasons.append("Origin tanpa shield CDN besar: lebih mudah diverifikasi petugas.")
            score += 0.3
        else:
            score -= 0.3
            reasons.append("Seluruh klaster di depan Cloudflare: butuh keputusan origin di sisi ISP.")
        _rail(
            candidates,
            "aduankonten",
            score,
            "Portal Aduan Konten Kemkomdigi",
            reasons,
            "Kirim laporan agar blokir ISP mulai bergulir meski takedown origin belum selesai.",
        )

    if "cekrekening" in channels:
        reasons = [f"{len(pay_rails)} jenis kanal bayar terpampang publik ({', '.join(pay_rails)})."]
        score = 0.0
        if unique_accounts >= 2:
            reasons.append(f"{unique_accounts} rekening penerima unik: operator tidak bisa bebas mengganti lagi.")
            score += 0.5
        if payments.get("qris_nmids"):
            reasons.append("QRIS punya NMID tunggal: satu resi NMID cukup mematikan channel QRIS.")
            score += 0.3
        if payments.get("va_prefixes"):
            reasons.append(f"Prefix VA {', '.join(payments['va_prefixes'])} memetakan ke bank penyeleggara deposito.")
            score += 0.2
        _rail(
            candidates,
            "cekrekening",
            score,
            "Cekrekening.id (Rekening/Dompet Deposit)",
            reasons,
            "Laporkan semua rekening unik sekaligus; ini titik ekor dari seluruh klaster.",
        )

    if network_owner and network_owner != "cloudflare":
        reasons = [f"Origin IP {ips[0] if ips else '-'} milik {network_owner}."]
        score = 0.0
        if exposed_paths:
            score += 0.6
            reasons.append("Konfigurasi origin setengah beres: tim abuse hosting bisa memverifikasi tanpa menebak.")
        _rail(
            candidates,
            "hosting",
            score,
            f"Abuse hosting origin {network_owner}",
            reasons,
            "Buka tiket hosting abuse; respons biasanya lebih cepat daripada jalur registrar.",
        )

    if payments.get("va_prefixes") or any("xendit" in r.lower() or "midtrans" in r.lower() for r in pay_rails):
        reasons = ["Gateway pembayaran menerima aliran dana dari entitas yang diawasi regulator (OJK)."]
        score = 0.0
        if payments.get("va_prefixes"):
            score += 0.5
            reasons.append(f"Prefix VA {', '.join(payments['va_prefixes'])} menunjukkan jalur sattlemen gateway.")
        if cluster_size >= 3:
            score += 0.4
            reasons.append(f"Klaster {cluster_size} domain berbagi rekening: motif fraud konsisten untuk KYC review.")
        _rail(
            candidates,
            "payment_gateway",
            score,
            "Payment Gateway / PSP",
            reasons,
            "Ajukan review merchant lewat gateway; usir operator dari jalur uang, bukan hanya dari DOM.",
        )

    base_order = {k: float(v["base"]) for k, v in _RAIL_PROFILE.items()}
    ranked = sorted(
        candidates,
        key=lambda c: (float(c["raw_score"]), base_order.get(str(c["rail"]), 0.0)),
        reverse=True,
    )
    for idx, cand in enumerate(ranked, start=1):
        cand["weakness_rank"] = idx

    targets = {
        "registrar": registrar or "-",
        "ns_operator": ns_owner or "-",
        "network_owner": network_owner or "-",
        "abuse_email": abuse_email or "-",
        "nameservers": list(evidence.get("ns_records") or []),
        "origin_ips": ips,
        "payment_rails": pay_rails,
        "unique_pay_accounts": unique_accounts,
        "qris_nmids": list(payments.get("qris_nmids") or []),
        "exposed_paths": exposed_paths,
        "cluster_size": cluster_size,
    }
    primary = ranked[0] if ranked else None
    if not primary:
        headline = "Belum ada sinyal yang cukup di cache; jalankan takedown-kit --live untuk mengumpulkan bukti."
    elif primary["rail"] == "payment_gateway":
        headline = f"Titik lemah utama: ekor uang ({primary['summary']}). Serang jalur pembayaran sambil paralel ke registrar."
    elif primary["rail"] == "registrar" and abuse_email:
        headline = f"Titik lemah utama: kontrol domain ({primary['summary']}). Jalur paling cepat dipicu sekarang."
    elif primary["rail"] == "cekrekening":
        headline = f"Titik lemah utama: aliran dana publik ({primary['summary']})."
    else:
        headline = f"Titik lemah utama: {primary['summary']}."

    return {
        "headline": headline,
        "targets": targets,
        "ranked_rails": ranked,
        "notes": [
            "Skor bersifat heuristik dari bukti publik pasif; jangan ubah menjadi klaim tanpa ref_id.",
            "Eskalasi berlapis (registrar -> CDN -> gateway/hosting) lebih tahan tarik-ulur daripada satu email.",
        ],
    }


def build_takedown_kit(
    evidence: dict[str, Any],
    *,
    team: str = "Tim Nol303",
    contact: str = "",
) -> dict[str, Any]:
    """Build ready-to-send official takedown report kits from collected real evidence."""
    seed = str(evidence["seed_domain"]).lower().strip()
    root = extract_root_domain(seed)
    found_at = str(evidence.get("found_at") or datetime.now(_WIB).isoformat(timespec="seconds"))
    cluster = evidence.get("cluster")
    cluster_members = (
        list(cluster.members)
        if isinstance(cluster, ClusterRecord)
        else sorted({seed, root, *(str(m) for m in (evidence.get("mirror_domains") or []))})
    )
    a_str = ", ".join(evidence.get("a_records") or []) or "-"
    ns_str = ", ".join(evidence.get("ns_records") or []) or "-"
    urlscan_link = str(evidence.get("urlscan_permalink") or "").strip()
    quotes = [f'"{q}"' for q in (evidence.get("quotes") or [])[:3]]
    deep = evidence.get("deep_public") or {}
    exposed_urls = [
        str(info["url"])
        for k, info in deep.items()
        if k != "sitemap" and isinstance(info, dict) and info.get("exposed") and info.get("url")
    ]
    payments = evidence.get("payments") or {}
    banks = payments.get("banks") or []
    ewallets = payments.get("ewallets") or []
    qris = payments.get("qris_nmids") or []

    rails: list[dict[str, str]] = []

    # Rail 1: Domain Registrar Abuse Desk (RDAP)
    abuse_email = str(evidence.get("abuse_email") or "").strip()
    registrar = str(evidence.get("registrar") or "").strip() or "Domain Registrar"
    subject = f"Abuse Report - Illegal Online Gambling Website: {seed}"
    reg_lines = [
        f"Dear {registrar} Abuse Team,",
        "",
        f"We are reporting the active domain {seed} ({root}) for operating an illegal online gambling service targeting Indonesia (violating Indonesian ITE Law & Criminal Code Art. 303).",
        "",
        "Observed Technical Facts:",
        f"- Domain: {seed} (HTTP {evidence.get('http_status', 200)}, Observed: {found_at})",
        f"- DNS A Records: {a_str}",
        f"- DNS NS Records: {ns_str}",
    ]
    if urlscan_link:
        reg_lines.append(f"- Public Archive: {urlscan_link}")
    if len(cluster_members) > 1:
        reg_lines.append(f"- Associated Operator Domains ({len(cluster_members)}): {', '.join(cluster_members[:15])}")
    if quotes:
        reg_lines.append(f"- Unlawful Content Excerpts: {'; '.join(quotes)}")
    if exposed_urls:
        reg_lines.append(f"- Public Misconfiguration / Exposed Paths: {', '.join(exposed_urls)}")
    reg_lines.extend(
        [
            "",
            "Please review and suspend this domain according to your Acceptable Use Policy and reply with a ticket reference number for confirmation.",
            "",
            f"Regards,\n{team}" + (f"\n{contact}" if contact else ""),
        ]
    )
    reg_body = "\n".join(reg_lines)
    mailto_uri = (
        f"mailto:{quote(abuse_email, safe='@._+-')}?subject={quote(subject)}&body={quote(reg_body)}"
        if abuse_email
        else ""
    )
    rails.append(
        {
            "channel": "registrar",
            "title": f"Email Abuse Registrar ({registrar})",
            "to": abuse_email or "(cek RDAP / portal registrar manual)",
            "portal_url": "",
            "subject": subject,
            "body": reg_body,
            "mailto_uri": mailto_uri,
        }
    )

    # Rail 2: Cloudflare / CDN Abuse Portal (when detected)
    if _uses_cloudflare(evidence):
        cf_body = "\n".join(
            [
                f"Target URL: https://{seed}",
                f"Category: Illegal Online Gambling / Fraudulent Activity targeting Indonesia (Observed: {found_at})",
                f"DNS / Edge IPs: {a_str} | NS: {ns_str}",
                f"Related Mirrors: {', '.join(cluster_members[:10])}",
                f"Evidence Excerpts: {'; '.join(quotes) if quotes else 'Active online slot/togel gambling portal.'}",
            ]
        )
        rails.append(
            {
                "channel": "cloudflare",
                "title": "Cloudflare Trust & Safety Abuse Portal",
                "to": "Cloudflare Abuse Form",
                "portal_url": "https://www.cloudflare.com/trust-hub/reporting-abuse/",
                "subject": f"Abuse Report: https://{seed}",
                "body": cf_body,
                "mailto_uri": "",
            }
        )

    # Rail 3: Kemkomdigi Aduan Konten Indonesia
    id_lines = [
        f"URL Target: https://{seed}",
        f"Kategori: Perjudian Online / Web Ilegal ({found_at})",
        f"Domain Klaster / Mirror ({len(cluster_members)}): {', '.join(cluster_members[:15])}",
        f"Bukti Konten: {'; '.join(quotes) if quotes else 'Halaman aktif judi online slot/togel Indonesia.'}",
    ]
    if exposed_urls:
        id_lines.append(f"Berkas Publik Terbuka: {', '.join(exposed_urls)}")
    id_lines.append("Kanal alternatif Kemkomdigi: WA Pengaduan 0811-9224-545 | WA Chatbot Stop Judol 0811-1001-5080")
    rails.append(
        {
            "channel": "aduankonten",
            "title": "Portal Aduan Konten Kemkomdigi RI",
            "to": "https://aduankonten.id",
            "portal_url": "https://aduankonten.id",
            "subject": f"Laporan Situs Judol {seed}",
            "body": "\n".join(id_lines),
            "mailto_uri": "",
        }
    )

    # Rail 4: Cekrekening.id (only when public deposit payment accounts were observed)
    if banks or ewallets or qris:
        pay_lines = [
            f"Rekening/Dompet Digital Deposit Terpampang Publik pada https://{seed} ({found_at}):",
        ]
        for b in banks[:5]:
            pay_lines.append(f"- Bank {b['bank']}: {b['account']} (a/n {b.get('owner') or '-'})")
        for e in ewallets[:5]:
            pay_lines.append(f"- E-Wallet {e['provider']}: {e['number']} (a/n {e.get('owner') or '-'})")
        for nmid in qris[:3]:
            pay_lines.append(f"- QRIS NMID: {nmid}")
        rails.append(
            {
                "channel": "cekrekening",
                "title": "Laporan Rekening Terindikasi Judol (Cekrekening.id)",
                "to": "https://cekrekening.id",
                "portal_url": "https://cekrekening.id",
                "subject": f"Rekening Deposit Situs Judol {seed}",
                "body": "\n".join(pay_lines),
                "mailto_uri": "",
            }
        )

    kit: dict[str, Any] = {
        "seed_domain": seed,
        "found_at": found_at,
        "cluster_members": cluster_members,
        "rails": rails,
    }
    analysis = analyze_takedown_candidates(evidence, kit)
    kit["analysis"] = analysis
    kit["headline"] = analysis["headline"]
    return kit


def check_takedown_effect(
    seed_domain_or_url: str,
    *,
    settings: Settings,
    db: Database | None = None,
    http_client: httpx.Client | None = None,
    probe_runner: Callable[[list[str], Settings], list[ProbeTelemetry]] | None = None,
) -> dict[str, Any]:
    """Re-probe a domain to verify live takedown effects (NXDOMAIN, 5xx/451, or ID ISP block)."""
    seed = normalize_seed_domain(seed_domain_or_url)
    target_url = f"https://{seed}"
    checked_at = datetime.now(_WIB).isoformat(timespec="seconds")

    owns = http_client is None
    client = http_client if http_client is not None else httpx.Client(timeout=settings.http_timeout)
    try:
        doh_status = 0
        doh_ips: list[str] = []
        try:
            resp = client.get(
                settings.doh_url,
                params={"name": seed, "type": "A"},
                headers={"Accept": "application/dns-json"},
                timeout=6.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                doh_status = int(data.get("Status", 0) or 0)
                doh_ips = [str(a.get("data", "")).strip() for a in (data.get("Answer") or []) if a.get("data")]
        except (httpx.HTTPError, ValueError):
            doh_ips = query_doh_records(seed, "A", client=client, doh_url=settings.doh_url)

        runner = probe_runner if probe_runner is not None else (run_probe_binary if settings.probe_bin else None)
        tel: ProbeTelemetry | None = None
        if runner is not None:
            tels = runner([target_url], settings)
            if tels:
                tel = tels[0]

        http_status = tel.http_status if tel else 0
        isp_blocked = bool(tel and (tel.isp_dns_mismatch or is_isp_block_page(tel.final_url or target_url, "", tel.body)))
        effect_status = "still_active"
        suggested_code: str | None = None

        if doh_status == 3 or (not doh_ips and tel is not None and tel.network_stage == "dns"):
            effect_status = "nxdomain"
            suggested_code = "ACT_NXDOMAIN"
        elif isp_blocked or http_status == 451:
            effect_status = "isp_blocked"
            suggested_code = "ACT_BLOCK"
        elif http_status >= 500 or (tel is not None and http_status == 0 and tel.network_stage != "ok"):
            effect_status = "down_or_5xx"
            suggested_code = "ACT_NXDOMAIN"

        if db is not None and effect_status in ("nxdomain", "isp_blocked"):
            mapped = "nxdomain" if effect_status == "nxdomain" else "blocked"
            for log in db.list_takedown_logs(seed):
                db.update_takedown_log_status(log.id, status=mapped)

        return {
            "seed_domain": seed,
            "checked_at": checked_at,
            "doh_rcode": doh_status,
            "doh_ips": doh_ips,
            "http_status": http_status,
            "isp_blocked": isp_blocked,
            "final_url": tel.final_url if tel else "",
            "effect_status": effect_status,
            "suggested_item_code": suggested_code,
        }
    finally:
        if owns:
            client.close()
