"""CERT-FR (RSS) et EPSS (FIRST, par lots)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from secveille.sources import _common as c
from secveille.sources import certfr, epss
from sources_testkit import NOW, FakeNet, fixture_bytes, fixture_json, install


@pytest.mark.parametrize("title,expected", [
    ("Multiples vulnérabilités dans les produits Mitel (19 novembre 2026)", "Mitel"),
    ("Multiples vulnérabilités dans Node.js (09 décembre 2026)", "Node.js"),
    ("[MàJ] Vulnérabilité dans Roundcube (05 juin 2025)", "Roundcube"),
    ("Vulnérabilité dans Apple Mac OS X (24 juillet 2015)", "Apple Mac OS X"),
    ("Exploitations de vulnérabilités dans Ivanti Cloud Services Appliance (CSA) (22 octobre 2024)", "Ivanti Cloud Services Appliance (CSA)"),
    ("Multiples vulnérabilités sur l'interface d'administration des équipements Palo Alto Networks (15 novembre 2024)", "Palo Alto Networks"),
    ("Incidents de sécurité dans les pare-feux SonicWall (05 août 2025)", None),
])
def test_produit_depuis_le_titre(title, expected):
    assert certfr.product_from_title(title) == expected


def test_certfr_flux_reels(tmp_path, monkeypatch):
    net = FakeNet()
    net.add("/avis/", fixture_bytes("certfr-avis.xml"))
    net.add("/alerte/", fixture_bytes("certfr-alertes.xml"))
    install(monkeypatch, net)
    cfg = c.SourceConfig.from_dict({"id": "certfr", "kind": "rss", "window_days": 1000, "urls": [
        "https://cert.cyber.gouv.fr/alerte/feed/", "https://cert.cyber.gouv.fr/avis/feed/"]})
    res = certfr.fetch(c.Ctx(root=tmp_path, cfg=cfg, cache=None, now=NOW))
    assert res.error is None
    ids = {r["id"] for r in res.records}
    assert "CERTFR-2026-AVI-1569" in ids and "CERTFR-2024-ALE-013" in ids
    assert "CERTFR-2015-ALE-009" not in ids  # hors fenêtre de 1000 jours
    mitel = next(r for r in res.records if r["id"] == "CERTFR-2026-AVI-1569")
    assert mitel["affected"][0]["vendor"] == "mitel" and mitel["published"] == "2026-11-19T00:00:00Z"
    assert mitel["aliases"] == [] and mitel["cvss"] is None and mitel["references"][0]["url"].startswith("https://")


def test_certfr_un_flux_en_echec_garde_l_autre(tmp_path, monkeypatch):
    net = FakeNet().add("/avis/", fixture_bytes("certfr-avis.xml")).add("/alerte/", b"", 500)
    install(monkeypatch, net)
    cfg = c.SourceConfig.from_dict({"id": "certfr", "kind": "rss", "urls": [
        "https://cert.cyber.gouv.fr/alerte/feed/", "https://cert.cyber.gouv.fr/avis/feed/"]})
    res = certfr.fetch(c.Ctx(root=tmp_path, cfg=cfg, cache=None, now=NOW))
    assert res.error and res.progress and len(res.records) == 4


def test_certfr_xml_illisible():
    with pytest.raises(c.FetchError):
        certfr.parse_feed(b"<html>pas du xml")


def write_feed(root: Path, sid: str, records: list[dict]) -> None:
    c.write_json_atomic(root / "data" / "feeds" / f"{sid}.json", {"source": sid, "ok": True, "records": records})


def epss_ctx(root: Path, cache=None) -> c.Ctx:
    cfg = c.SourceConfig.from_dict({"id": "epss", "kind": "epss", "url": "https://api.first.org/data/v1/epss"})
    return c.Ctx(root=root, cfg=cfg, cache=cache, now=NOW)


def test_epss_seulement_les_cve_des_autres_sources(tmp_path, monkeypatch):
    write_feed(tmp_path, "kev-cisa", [c.new_record("CVE-2024-3400", "kev-cisa")])
    write_feed(tmp_path, "certfr", [c.new_record("CERTFR-2026-AVI-1", "certfr", aliases=["CVE-2022-32793"])])
    write_feed(tmp_path, "epss", [c.new_record("CVE-1999-0001", "epss")])  # ne compte pas : c'est EPSS lui-même
    assert epss.collect_cves(tmp_path / "data" / "feeds", {"epss"}) == ["CVE-2022-32793", "CVE-2024-3400"]
    net = FakeNet().add("api.first.org", fixture_bytes("epss.json"))
    install(monkeypatch, net)
    res = epss.fetch(epss_ctx(tmp_path), full=True)
    assert "cve=CVE-2022-32793%2CCVE-2024-3400" in net.calls[0]["url"]
    by_id = {r["id"]: r for r in res.records}
    assert set(by_id) == {"CVE-2022-32793", "CVE-2024-3400"}  # CVE-2021-44228 non demandée : écartée
    assert by_id["CVE-2022-32793"]["epss"] == {"score": 0.0119, "percentile": 0.69458}


def test_epss_par_lots_de_100(tmp_path, monkeypatch):
    write_feed(tmp_path, "nvd", [c.new_record(f"CVE-2024-{1000 + i}", "nvd") for i in range(250)])

    def route(url: str):
        cves = url.split("cve=")[1].split("&")[0].replace("%2C", ",").split(",")
        return {"data": [{"cve": x, "epss": "0.5", "percentile": "0.9", "date": "2026-12-16"} for x in cves]}

    net = FakeNet().add("api.first.org", route)
    install(monkeypatch, net)
    res = epss.fetch(epss_ctx(tmp_path), full=True)
    assert len(net.calls) == 3 and len(res.records) == 250


def test_epss_incremental_ne_demande_que_les_cve_manquantes(tmp_path, monkeypatch):
    write_feed(tmp_path, "kev-cisa", [c.new_record("CVE-2024-3400", "kev-cisa"), c.new_record("CVE-2022-32793", "kev-cisa")])
    old = epss.convert_row({"cve": "CVE-2024-3400", "epss": "0.9", "percentile": "0.99", "date": "2026-12-15"})
    cache = {"records": [old], "meta": {}}
    net = FakeNet().add("api.first.org", fixture_bytes("epss.json"))
    install(monkeypatch, net)
    res = epss.fetch(epss_ctx(tmp_path, cache), full=False)
    assert "cve=CVE-2022-32793&" in net.calls[0]["url"] and "CVE-2024-3400" not in net.calls[0]["url"]
    assert {r["id"] for r in res.records} == {"CVE-2022-32793", "CVE-2024-3400"}


def test_epss_rien_a_faire_et_cve_non_notees(tmp_path, monkeypatch):
    write_feed(tmp_path, "kev-cisa", [c.new_record("CVE-2024-3400", "kev-cisa"), c.new_record("CVE-2099-0001", "kev-cisa")])
    net = FakeNet().add("api.first.org", fixture_bytes("epss.json"))
    install(monkeypatch, net)
    first = epss.fetch(epss_ctx(tmp_path), full=True)
    assert first.meta["not_scored"] == ["CVE-2099-0001"]
    net.calls.clear()
    assert epss.fetch(epss_ctx(tmp_path, {"records": first.records, "meta": first.meta}), full=False) is None
    assert net.calls == []  # la CVE inconnue de FIRST n'est pas redemandée à chaque passage
