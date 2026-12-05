from __future__ import annotations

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

    return {
        "seed_domain": seed,
        "found_at": found_at,
        "cluster_members": cluster_members,
        "rails": rails,
    }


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
