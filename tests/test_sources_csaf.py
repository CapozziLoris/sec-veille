"""Avis CSAF 2.0 (CISA ICS et fournisseur générique) sur des avis CISA réels."""
from __future__ import annotations

from pathlib import Path

import pytest

from secveille.sources import _common as c
from secveille.sources import csaf
from sources_testkit import NOW, FakeNet, fixture_bytes, fixture_json, install

RAW = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/"


def ctx_for(tmp_path: Path, cache=None, sid="cisa-ics", **extra) -> c.Ctx:
    cfg = c.SourceConfig.from_dict({"id": sid, "kind": "csaf", "url": "https://github.com/cisagov/CSAF", **extra})
    return c.Ctx(root=tmp_path, cfg=cfg, cache=cache, now=NOW)


def cisa_net() -> FakeNet:
    net = FakeNet()
    net.add("cisa-csaf-ot-feed-tlp-white.json", fixture_bytes("csaf-rolie-feed.json"))
    net.add("icsa-26-349-02.json", fixture_bytes("csaf-icsa-26-349-02.json"))
    net.add("icsa-26-349-18.json", fixture_bytes("csaf-icsa-26-349-18.json"))
    net.add("icsa-25-035-01.json", fixture_bytes("csaf-icsa-25-035-01.json"))
    return net


def test_avis_open_range_et_remediations():
    recs = csaf.convert_advisory(fixture_json("csaf-icsa-26-349-02.json"), "cisa-ics")
    assert [r["id"] for r in recs] == ["CVE-2026-128787"]
    r = recs[0]
    assert r["source_ids"] == {"cisa-ics": "ICSA-26-349-02"}
    assert r["cvss"] == {"score": 8.8, "vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", "version": "3.1"}
    a = r["affected"][0]
    assert a["vendor"] == "mitsubishielectric" and a["product"] == "gx_works3"
    assert a["ranges"] == [c.make_range()]  # vers:all/* : toutes versions
    assert any("no plans" in m.lower() for m in r["mitigations"])  # no_fix_planned
    assert any("firewall" in m.lower() for m in r["mitigations"])
    assert r["published"] == "2026-12-15T00:00:00Z" and r["modified"] == "2026-12-15T07:00:00Z"
    assert any(x["url"].endswith("icsa-26-349-02") for x in r["references"])


def test_avis_plage_inferieure_a_et_correctif():
    r = csaf.convert_advisory(fixture_json("csaf-icsa-26-349-18.json"), "cisa-ics")[0]
    assert r["id"] == "CVE-2026-137897" and r["title"] != r["id"]  # le titre de la CVE n'est que son identifiant
    a = r["affected"][0]
    assert a["vendor"] == "siemens" and a["product"] == "debsbom"
    assert a["ranges"] == [c.make_range(end_excl="0.11.0")]
    assert r["fixed_in"] == ["0.11.0"]


def test_avis_plusieurs_produits_et_borne_incluse():
    r = csaf.convert_advisory(fixture_json("csaf-icsa-25-035-01.json"), "cisa-ics")[0]
    assert r["id"] == "CVE-2025-0630" and len(r["affected"]) == 3
    assert all(a["vendor"] == "wti" for a in r["affected"])
    assert all(a["ranges"] == [c.make_range(end_incl="6.62")] for a in r["affected"])
    assert r["cvss"]["score"] == 6.5 and any("8.06" in m for m in r["mitigations"])


def test_avis_sans_cve_porte_l_identifiant_de_l_avis():
    doc = fixture_json("csaf-icsa-26-349-18.json")
    doc["vulnerabilities"][0].pop("cve")
    recs = csaf.convert_advisory(doc, "cisa-ics")
    assert [r["id"] for r in recs] == ["ICSA-26-349-18"] and recs[0]["aliases"] == []


def test_url_de_decouverte_cisa_et_generique():
    cfg = c.SourceConfig.from_dict({"id": "cisa-ics", "url": "https://github.com/cisagov/CSAF"})
    assert csaf.discovery_url(cfg).endswith("cisa-csaf-ot-feed-tlp-white.json")
    cfg = c.SourceConfig.from_dict({"id": "cisa-ics", "url": "https://github.com/cisagov/CSAF", "feed_url": "https://x.test/f.json"})
    assert csaf.discovery_url(cfg) == "https://x.test/f.json"
    cfg = c.SourceConfig.from_dict({"id": "csaf-siemens", "url": "https://psirt.example.test"})
    assert csaf.discovery_url(cfg) == "https://psirt.example.test/.well-known/csaf/provider-metadata.json"
    cfg = c.SourceConfig.from_dict({"id": "csaf-x", "url": "https://x.test/p/provider-metadata.json"})
    assert csaf.discovery_url(cfg) == "https://x.test/p/provider-metadata.json"
    with pytest.raises(c.FetchError):
        csaf.discovery_url(c.SourceConfig.from_dict({"id": "csaf-x", "url": ""}))


def test_fenetre_glissante_et_premier_passage(tmp_path, monkeypatch):
    net = cisa_net()
    install(monkeypatch, net)
    res = csaf.fetch(ctx_for(tmp_path))  # fenêtre par défaut de 2 ans
    assert res.error is None
    fetched = net.urls("/icsa-")
    assert len(fetched) == 3 and not any("icsa-17-012-01" in u for u in fetched)  # avis de 2017 : hors fenêtre
    assert {r["id"] for r in res.records} == {"CVE-2026-128787", "CVE-2026-137897", "CVE-2025-0630"}
    assert res.meta["advisories_in_window"] == 3
    res_small = csaf.fetch(ctx_for(tmp_path, window_days=30))
    assert {r["id"] for r in res_small.records} == {"CVE-2026-128787", "CVE-2026-137897"}


def test_incremental_ne_retelecharge_que_le_nouveau(tmp_path, monkeypatch):
    net = cisa_net()
    install(monkeypatch, net)
    first = csaf.fetch(ctx_for(tmp_path))
    cache = {"records": first.records, "meta": first.meta}
    net.calls.clear()
    second = csaf.fetch(ctx_for(tmp_path, cache=cache))
    assert net.urls("/icsa-") == [] and len(second.records) == len(first.records)
    # un avis mis à jour dans le flux est retéléchargé, les autres non
    feed = fixture_json("csaf-rolie-feed.json")
    for e in feed["feed"]["entry"]:
        if e["id"] == "ICSA-25-035-01":
            e["updated"] = "2026-12-16T00:00:00.000000Z"
    net.routes.insert(0, (lambda u: "cisa-csaf-ot-feed" in u, feed, 200))
    third = csaf.fetch(ctx_for(tmp_path, cache={"records": second.records, "meta": second.meta}))
    assert [u.rsplit("/", 1)[1] for u in net.urls("/icsa-")] == ["icsa-25-035-01.json"]
    assert len(third.records) == len(first.records)  # remplacé, pas dupliqué


def test_avis_sorti_de_la_fenetre_est_retire(tmp_path, monkeypatch):
    net = cisa_net()
    install(monkeypatch, net)
    first = csaf.fetch(ctx_for(tmp_path))
    cache = {"records": first.records, "meta": first.meta}
    later = csaf.fetch(c.Ctx(root=tmp_path, cfg=ctx_for(tmp_path, window_days=60).cfg, cache=cache, now=NOW))
    assert "CVE-2025-0630" not in {r["id"] for r in later.records}


def test_avis_en_echec_ne_bloque_pas_les_autres(tmp_path, monkeypatch):
    net = FakeNet()
    net.add("cisa-csaf-ot-feed-tlp-white.json", fixture_bytes("csaf-rolie-feed.json"))
    net.add("icsa-26-349-02.json", b"", 404)
    net.add("icsa-26-349-18.json", fixture_bytes("csaf-icsa-26-349-18.json"))
    net.add("icsa-25-035-01.json", b"pas du json")
    install(monkeypatch, net)
    res = csaf.fetch(ctx_for(tmp_path))
    assert res.error is None and [r["id"] for r in res.records] == ["CVE-2026-137897"]
    assert res.meta["failed_this_run"] == 2


def test_reseau_coupe_en_cours_de_route_garde_le_progres(tmp_path, monkeypatch):
    net = FakeNet()
    net.add("cisa-csaf-ot-feed-tlp-white.json", fixture_bytes("csaf-rolie-feed.json"))
    net.add("icsa-26-349-02.json", fixture_bytes("csaf-icsa-26-349-02.json"))
    net.add("/icsa-", c.NetworkError("coupé"))
    install(monkeypatch, net)
    res = csaf.fetch(ctx_for(tmp_path))
    assert res.error and res.progress and [r["id"] for r in res.records] == ["CVE-2026-128787"]


def test_fournisseur_generique_provider_metadata_rolie(tmp_path, monkeypatch):
    net = FakeNet()
    net.add("psirt.example.test/provider-metadata.json", {
        "distributions": [{"rolie": {"feeds": [{"url": "https://psirt.example.test/feed.json"}]}}]})
    net.add("psirt.example.test/feed.json", fixture_bytes("csaf-rolie-feed.json"))
    net.add("icsa-26-349-18.json", fixture_bytes("csaf-icsa-26-349-18.json"))
    net.add("/icsa-", b"", 404)
    install(monkeypatch, net)
    cfg = c.SourceConfig.from_dict({"id": "csaf-siemens", "kind": "csaf", "enabled": True,
                                    "url": "https://psirt.example.test/provider-metadata.json"})
    res = csaf.fetch(c.Ctx(root=tmp_path, cfg=cfg, cache=None, now=NOW))
    rec = next(r for r in res.records if r["id"] == "CVE-2026-137897")
    assert rec["source_ids"] == {"csaf-siemens": "ICSA-26-349-18"}
    assert rec["references"][0]["source"] == "csaf-siemens"


def test_fournisseur_generique_directory_url_changes_csv(tmp_path, monkeypatch):
    net = FakeNet()
    net.add("p.example.test/.well-known/csaf/provider-metadata.json", {
        "distributions": [{"directory_url": "https://p.example.test/.well-known/csaf/white/"}]})
    net.add("white/changes.csv", '"2026/ssa-1.json","2026-12-10T00:00:00Z"\n"2019/old.json","2019-01-01T00:00:00Z"\n')
    net.add("2026/ssa-1.json", fixture_bytes("csaf-icsa-26-349-18.json"))
    install(monkeypatch, net)
    cfg = c.SourceConfig.from_dict({"id": "csaf-x", "kind": "csaf", "url": "https://p.example.test"})
    res = csaf.fetch(c.Ctx(root=tmp_path, cfg=cfg, cache=None, now=NOW))
    assert [r["id"] for r in res.records] == ["CVE-2026-137897"]
    assert not any("old.json" in u for u in net.urls())


def test_flux_non_reconnu(tmp_path, monkeypatch):
    install(monkeypatch, FakeNet().add("feed", {"foo": 1}))
    with pytest.raises(c.FetchError):
        csaf.discover(ctx_for(tmp_path, feed_url="https://x.test/feed.json"))
