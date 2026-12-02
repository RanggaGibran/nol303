from pathlib import Path

import httpx
import pytest

from nol303.discovery import (
    DEFAULT_URLSCAN_QUERIES,
    DiscoveryItem,
    discover_crtsh,
    discover_search_api,
    discover_urlscan,
    expand_mirrors,
    ingest_items,
    parse_url_file,
)
from nol303.storage import Database


def test_parse_url_file_supports_txt_and_csv(tmp_path: Path):
    txt = tmp_path / "seeds.txt"
    txt.write_text("# comment\nhttps://a.example\n\nhttp://b.example/slot\n", encoding="utf-8")
    csv_file = tmp_path / "seeds.csv"
    csv_file.write_text("url,note\nhttps://c.example,test\n", encoding="utf-8")

    assert [i.raw_url for i in parse_url_file(txt)] == [
        "https://a.example",
        "http://b.example/slot",
    ]
    assert [i.raw_url for i in parse_url_file(csv_file)] == ["https://c.example"]


def test_discover_crtsh_parses_wildcards_and_dedups():
    data = [
        {"name_value": "*.slotgacor123.xyz\nslotgacor123.xyz"},
        {"name_value": "m.slotgacor123.xyz"},
    ]
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json=data))
    with httpx.Client(transport=transport) as client:
        items = discover_crtsh(["slotgacor"], client=client)
    urls = {i.raw_url for i in items}
    assert "https://slotgacor123.xyz" in urls
    assert "https://m.slotgacor123.xyz" in urls
    assert all("*" not in u for u in urls)


def test_discover_urlscan_extracts_page_urls():
    payload = {
        "results": [
            {"page": {"url": "https://togel88.example/daftar"}},
            {"task": {"url": "https://gacor77.example"}},
        ]
    }
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json=payload))
    with httpx.Client(transport=transport) as client:
        items = discover_urlscan(["domain:togel"], client=client)
    assert [i.raw_url for i in items] == [
        "https://togel88.example/daftar",
        "https://gacor77.example",
    ]


def test_expand_mirrors_extracts_external_links_and_skips_social_shorteners():
    html = """
    <html><body>
      <a href="https://mirror1.example/login">Link Alternatif 1</a>
      <a href="https://t.me/channeljudol">Telegram</a>
      <a href="https://wa.me/628123">WA</a>
      <a href="https://bit.ly/slot">Short</a>
      <a href="/promo">Internal</a>
    </body></html>
    """
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text=html))
    with httpx.Client(transport=transport) as client:
        items = expand_mirrors(["https://utama.example"], client=client)
    assert [i.raw_url for i in items] == ["https://mirror1.example/login"]


def test_discover_search_api_supports_serper_and_brave():
    serper_payload = {"organic": [{"link": "https://inj.ac.id/slot-gacor"}]}
    with httpx.Client(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json=serper_payload))
    ) as client:
        items = discover_search_api(
            ['site:.ac.id "slot gacor"'], provider="serper", api_key="k", client=client
        )
    assert [i.raw_url for i in items] == ["https://inj.ac.id/slot-gacor"]

    brave_payload = {"web": {"results": [{"url": "https://inj2.ac.id/togel"}]}}
    with httpx.Client(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json=brave_payload))
    ) as client:
        items2 = discover_search_api(
            ['site:.ac.id "togel"'], provider="brave", api_key="k", client=client
        )
    assert [i.raw_url for i in items2] == ["https://inj2.ac.id/togel"]

    with pytest.raises(ValueError):
        discover_search_api(["q"], provider="unknown", api_key="k")


def test_ingest_items_records_scan_run_and_skips_invalid(tmp_path: Path):
    db = Database(tmp_path / "test.db")
    db.init_schema()
    summary = ingest_items(
        db,
        [
            DiscoveryItem("https://valid.example", "manual", None),
            DiscoveryItem("http://localhost/bad", "manual", None),
            DiscoveryItem("https://www.valid.example/", "manual", None),
        ],
        source_label="manual",
    )
    assert summary.total_seen == 3
    assert summary.invalid == 1
    assert summary.inserted == 1
    assert summary.duplicates == 1


def test_default_urlscan_queries_avoid_broken_domain_or_leading_wildcards():
    assert DEFAULT_URLSCAN_QUERIES
    for q in DEFAULT_URLSCAN_QUERIES:
        assert not q.startswith("domain:")
        assert ":*" not in q


def test_discover_urlscan_and_expand_mirrors_skip_static_assets_and_sitemaps():
    payload = {
        "results": [
            {"page": {"url": "https://togel88.example/daftar"}},
            {"page": {"url": "https://togel88.example/banner.webp"}},
            {"page": {"url": "https://togel88.example/sitemap"}},
            {"page": {"url": "https://togel88.example/sitemap.xml"}},
        ]
    }
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, json=payload))) as client:
        us_items = discover_urlscan(["page.title:togel"], client=client)
    assert [i.raw_url for i in us_items] == ["https://togel88.example/daftar"]

    html = """
    <html><body>
      <a href="https://mirror1.example/login">Mirror</a>
      <a href="https://mirror1.example/logo.webp">Img</a>
      <a href="https://mirror1.example/app.css">CSS</a>
      <a href="https://mirror1.example/sitemap">Sitemap</a>
    </body></html>
    """
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, text=html))) as client:
        m_items = expand_mirrors(["https://utama.example"], client=client)
    assert [i.raw_url for i in m_items] == ["https://mirror1.example/login"]
