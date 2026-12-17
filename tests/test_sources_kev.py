"""KEV CISA et KEV ENISA / EUVD, sur des extraits réels des deux services."""
from __future__ import annotations

import copy
from pathlib import Path

import pytest

from secveille.sources import _common as c
from secveille.sources import kev
from sources_testkit import FakeNet, fixture_bytes, fixture_json, install, NOW


def ctx_for(tmp_path: Path, sid: str, url: str, **extra) -> c.Ctx:
    cfg = c.SourceConfig.from_dict({"id": sid, "kind": "kev", "url": url, **extra})
    return c.Ctx(root=tmp_path, cfg=cfg, cache=None, now=NOW)


def test_kev_cisa_format_normalise(tmp_path, monkeypatch):
    net = FakeNet().add("known_exploited", fixture_bytes("kev-cisa.json"))
    install(monkeypatch, net)
    res = kev.fetch_cisa_kev(ctx_for(tmp_path, "kev-cisa", "https://www.cisa.gov/x/known_exploited_vulnerabilities.json"))
    assert res.error is None and len(res.records) == 3
    by_id = {r["id"]: r for r in res.records}
    pan = by_id["CVE-2024-3400"]
    assert pan["source_ids"] == {"kev-cisa": "CVE-2024-3400"}
    assert pan["exploited"]["kev_cisa"] is True and pan["exploited"]["date_added"] == "2024-04-12"
    assert pan["affected"][0]["vendor"] == "paloaltonetworks"
    assert pan["affected"][0]["product"] == "pan-os"
    assert pan["published"] == "2024-04-12T00:00:00Z" and pan["cvss"] is None and pan["epss"] is None
    assert any(r["url"].startswith("https://nvd.nist.gov/vuln/detail/") for r in pan["references"])
    assert any(r["exploited"]["ransomware"] for r in res.records)  # entrée « Known » du jeu de test
    assert res.meta["catalog_version"]


def test_kev_cisa_refuse_un_format_inattendu(tmp_path, monkeypatch):
    install(monkeypatch, FakeNet().add("cisa.gov", {"autre": 1}))
    with pytest.raises(c.FetchError):
        kev.fetch_cisa_kev(ctx_for(tmp_path, "kev-cisa", "https://www.cisa.gov/kev.json"))


def test_euvd_url_de_recherche_derivee_de_la_config():
    cfg = c.SourceConfig.from_dict({"id": "kev-enisa", "url": "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities"})
    assert kev.euvd_search_url(cfg) == "https://euvdservices.enisa.europa.eu/api/search"
    cfg2 = c.SourceConfig.from_dict({"id": "kev-enisa", "url": "https://x.test/api/exploitedvulnerabilities",
                                     "search_url": "https://y.test/api/search"})
    assert kev.euvd_search_url(cfg2) == "https://y.test/api/search"


def test_enisa_conversion_reelle(tmp_path, monkeypatch):
    net = FakeNet().add("/api/search", fixture_bytes("euvd-search.json"))
    install(monkeypatch, net)
    res = kev.fetch_enisa_kev(ctx_for(tmp_path, "kev-enisa", "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities"))
    assert res.error is None and len(res.records) == 3
    call = net.calls[0]["url"]
    assert "exploited=true" in call and "size=100" in call and "page=0" in call
    rec = res.records[0]
    assert rec["id"].startswith("CVE-") and rec["source_ids"]["kev-enisa"].startswith("EUVD-")
    assert rec["exploited"]["kev_enisa"] is True and rec["exploited"]["date_added"] == "2026-12-16"
    assert rec["cvss"] == {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:U/RL:O/RC:C", "version": "3.1"}
    assert rec["published"] == "2026-12-08T17:52:34Z"
    ws2022 = next(a for a in rec["affected"] if a["product"] == "windows_server_2022")
    assert ws2022["vendor"] == "microsoft"
    assert ws2022["ranges"] == [c.make_range(start_incl="10.0.20348.0", end_excl="10.0.20348.6016")]
    assert rec["epss"] is None  # EPSS vient de la source epss


def test_enisa_pagination(tmp_path, monkeypatch):
    template = fixture_json("euvd-search.json")["items"][0]
    pages: dict[int, list] = {}
    for p in range(2):
        items = []
        for i in range(100 if p == 0 else 30):
            it = copy.deepcopy(template)
            it["id"] = f"EUVD-2026-{p * 100 + i}"
            it["aliases"] = f"CVE-2026-{p * 100 + i + 1000}\n"
            items.append(it)
        pages[p] = items
    served = []

    def route(url: str):
        page = int(url.split("page=")[1].split("&")[0])
        served.append(page)
        return {"items": pages[page], "total": 130}

    install(monkeypatch, FakeNet().add("/api/search", route))
    res = kev.fetch_enisa_kev(ctx_for(tmp_path, "kev-enisa", "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities"))
    assert served == [0, 1] and len(res.records) == 130


def test_enisa_sans_cve_garde_l_identifiant_euvd():
    item = fixture_json("euvd-search.json")["items"][0]
    item = {**item, "aliases": "GHSA-xxxx-yyyy-zzzz\n"}
    recs = kev.convert_euvd(item)
    assert [r["id"] for r in recs] == [item["id"]] and recs[0]["aliases"] == []


def test_enisa_liste_vide_est_une_erreur(tmp_path, monkeypatch):
    install(monkeypatch, FakeNet().add("/api/search", {"items": [], "total": 0}))
    with pytest.raises(c.FetchError):
        kev.fetch_enisa_kev(ctx_for(tmp_path, "kev-enisa", "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities"))


def test_enisa_ancien_format_liste(tmp_path, monkeypatch):
    install(monkeypatch, FakeNet().add("/api/other", fixture_bytes("euvd-exploitedvulnerabilities.json")))
    res = kev.fetch_enisa_kev(ctx_for(tmp_path, "kev-enisa", "https://euvdservices.enisa.europa.eu/api/other"))
    assert len(res.records) == 2
