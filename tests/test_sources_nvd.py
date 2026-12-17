"""NVD : unités d'interrogation par produit, incrémental, débit, conversion (extraits réels)."""
from __future__ import annotations

from pathlib import Path

from secveille.sources import _common as c
from secveille.sources import nvd
from sources_testkit import ASSETS_YML, NOW, FakeNet, fixture_bytes, fixture_json, install, make_root


def ctx_for(root: Path, cache=None, **extra) -> c.Ctx:
    cfg = c.SourceConfig.from_dict({"id": "nvd", "kind": "nvd", "url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
                                    "api_key_env": "NVD_API_KEY", **extra})
    return c.Ctx(root=root, cfg=cfg, cache=cache, now=NOW)


def test_unites_par_produit(tmp_path):
    root = make_root(tmp_path)
    units = {u["key"]: u for u in nvd.load_targets(root)}
    # version inconnue : toutes versions ; version connue : cpeName ; vendor/product nuls : ignorés
    assert set(units) == {"b:microsoft:windows_server", "e:a:elastic:elasticsearch:7.17.0", "b:webmin:webmin"}
    assert units["e:a:elastic:elasticsearch:7.17.0"]["mode"] == "exact"


def test_cpe_explicite_prioritaire(tmp_path):
    assets = """assets:
  - id: x
    name: x
    site: paris-1
    kind: plc
    criticality: 3
    patchable: unknown
    components:
      - { id: fw, type: firmware, vendor: foo, product: bar, version: "1", cpe: "cpe:2.3:o:siemens:simatic_s7-1500_firmware:2.9.4:*:*:*:*:*:*:*", source: docs, confidence: declared }
      - { id: fw2, type: firmware, vendor: null, product: null, version: null, cpe: "cpe:2.3:o:moxa:nport_5150:*:*:*:*:*:*:*:*", source: docs, confidence: declared }
"""
    units = {u["key"]: u for u in nvd.load_targets(make_root(tmp_path, assets_yml=assets))}
    assert "e:o:siemens:simatic_s7-1500_firmware:2.9.4" in units
    assert "b:moxa:nport_5150" in units and len(units) == 2


def test_interrogation_et_conversion(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    net = FakeNet()
    net.add("services.nvd.nist.gov", lambda url: fixture_bytes("nvd-elasticsearch.json"))
    install(monkeypatch, net)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    res = nvd.fetch(ctx_for(root))
    assert res.error is None
    urls = net.urls()
    assert len(urls) == 3
    assert any("virtualMatchString=cpe%3A2.3%3A%2A%3Awebmin%3Awebmin" in u for u in urls)
    assert any("cpeName=cpe%3A2.3%3Aa%3Aelastic%3Aelasticsearch%3A7.17.0" in u for u in urls)
    assert all("lastModStartDate" not in u for u in urls)  # premier passage : pas d'incrémental
    assert all("apiKey" not in x["headers"] for x in net.calls)
    assert all(x["headers"]["User-Agent"].startswith("sec-veille/") for x in net.calls)
    assert res.records and all(r["source_ids"]["nvd"] == r["id"] for r in res.records)
    assert set(res.meta["units"]) == {"b:microsoft:windows_server", "e:a:elastic:elasticsearch:7.17.0", "b:webmin:webmin"}


def test_incremental_apres_le_premier_passage(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    net = FakeNet().add("services.nvd.nist.gov", lambda url: fixture_bytes("nvd-elasticsearch.json"))
    install(monkeypatch, net)
    first = nvd.fetch(ctx_for(root))
    net.calls.clear()
    cache = {"records": first.records, "meta": first.meta}
    second = nvd.fetch(c.Ctx(root=root, cfg=ctx_for(root).cfg, cache=cache, now=NOW.replace(hour=14)))
    assert all("lastModStartDate=2026-12-17T09%3A55%3A00.000" in u and "lastModEndDate=2026-12-17T14%3A00%3A00.000" in u
               for u in net.urls())
    assert {r["id"] for r in second.records} == {r["id"] for r in first.records}


def test_passage_complet_si_dernier_passage_trop_ancien(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    net = FakeNet().add("services.nvd.nist.gov", lambda url: fixture_bytes("nvd-elasticsearch.json"))
    install(monkeypatch, net)
    old = {"units": {"b:webmin:webmin": {"queried_at": "2026-06-01T00:00:00Z"}}}
    nvd.fetch(ctx_for(root, cache={"records": [], "meta": old}))
    webmin = [u for u in net.urls() if "webmin" in u][0]
    assert "lastModStartDate" not in webmin  # plus de 120 jours : l'API refuserait la fenêtre


def test_debit_sans_cle_5_requetes_par_30_secondes(tmp_path, monkeypatch):
    assets = "assets:\n  - id: a\n    name: a\n    site: paris-1\n    kind: server\n    criticality: 3\n    patchable: true\n    components:\n"
    for i in range(7):
        assets += f"      - {{ id: c{i}, type: application, vendor: v{i}, product: p{i}, version: null, source: docs, confidence: assumed }}\n"
    root = make_root(tmp_path, assets_yml=assets)
    net = FakeNet().add("services.nvd.nist.gov", {"totalResults": 0, "vulnerabilities": []})
    sleeps = install(monkeypatch, net)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    nvd.fetch(ctx_for(root))
    assert len(net.calls) == 7
    assert sum(1 for s in sleeps if s > 20) == 1  # une attente de fenêtre avant la 6e requête


def test_avec_cle_api_en_tete_et_debit_50(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    net = FakeNet().add("services.nvd.nist.gov", {"totalResults": 0, "vulnerabilities": []})
    sleeps = install(monkeypatch, net)
    monkeypatch.setenv("NVD_API_KEY", "cle-de-test")
    res = nvd.fetch(ctx_for(root))
    assert all(x["headers"].get("apiKey") == "cle-de-test" for x in net.calls)
    assert res.meta["api_key"] is True and sleeps == []


def test_cpe_inconnu_404_repli_sur_toutes_versions(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    net = FakeNet()
    net.add(lambda u: "cpeName" in u, b"", 404)
    net.add("services.nvd.nist.gov", lambda url: fixture_bytes("nvd-elasticsearch.json"))
    install(monkeypatch, net)
    res = nvd.fetch(ctx_for(root))
    assert res.error is None
    assert any("virtualMatchString=cpe%3A2.3%3A%2A%3Aelastic%3Aelasticsearch" in u for u in net.urls())


def test_limitation_de_debit_arrete_et_garde_le_cache(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    old_rec = c.new_record("CVE-2020-0001", "nvd", affected=[{"vendor": "webmin", "product": "webmin", "versions": [], "ranges": [], "text": ""}])
    net = FakeNet().add("services.nvd.nist.gov", b"", 429)
    sleeps = install(monkeypatch, net)
    res = nvd.fetch(ctx_for(root, cache={"records": [old_rec], "meta": {}}))
    assert res.error and "429" in res.error and res.progress is False
    assert [r["id"] for r in res.records] == ["CVE-2020-0001"]
    assert len(net.calls) == 3 and len(sleeps) == 2  # 1 essai + 2 nouvelles tentatives, puis arrêt


def test_enregistrements_hors_inventaire_elagues(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    stranger = c.new_record("CVE-2019-9999", "nvd", affected=[{"vendor": "autre", "product": "chose", "versions": [], "ranges": [], "text": ""}])
    install(monkeypatch, FakeNet().add("services.nvd.nist.gov", {"totalResults": 0, "vulnerabilities": []}))
    res = nvd.fetch(ctx_for(root, cache={"records": [stranger], "meta": {}}))
    assert res.records == []


def test_convert_cve_reelle_avec_kev_et_cvss():
    item = fixture_json("nvd-cve-2024-3400.json")["vulnerabilities"][0]
    rec = nvd.convert_cve(item)
    assert rec["id"] == "CVE-2024-3400" and rec["published"] == "2024-04-12T08:15:06Z"
    assert rec["cvss"]["score"] == 10.0 and rec["cvss"]["version"] == "3.1" and rec["cvss"]["vector"].startswith("CVSS:3.1/")
    assert rec["exploited"] == {"kev_cisa": True, "date_added": "2024-04-12"}
    pan = next(a for a in rec["affected"] if a["product"] == "pan-os")
    assert pan["vendor"] == "paloaltonetworks" and "10.2.0" in pan["versions"]
    assert pan["cpe"].startswith("cpe:2.3:o:paloaltonetworks:pan-os:*")
    assert rec["epss"] is None


def test_convert_cve_plages_de_versions():
    item = fixture_json("nvd-elasticsearch.json")["vulnerabilities"][0]
    rec = nvd.convert_cve(item)
    ranges = [r for a in rec["affected"] for r in a["ranges"]]
    assert ranges, "les bornes versionStart/End de la configuration doivent remplir ranges"
    ends = {r["end_excl"] for r in ranges if r["end_excl"]}
    assert ends and ends <= set(rec["fixed_in"])


def test_convert_cve_rejetee_ignoree():
    assert nvd.convert_cve({"cve": {"id": "CVE-2020-1", "vulnStatus": "Rejected"}}) is None


def test_inventaire_sans_composant_identifie(tmp_path, monkeypatch):
    assets = "assets:\n  - id: a\n    name: a\n    site: paris-1\n    kind: plc\n    criticality: 3\n    patchable: unknown\n    components:\n      - { id: fw, type: firmware, vendor: null, product: null, version: null, source: docs, confidence: assumed }\n"
    root = make_root(tmp_path, assets_yml=assets)
    net = FakeNet()
    install(monkeypatch, net)
    res = nvd.fetch(ctx_for(root))
    assert res.records == [] and net.calls == [] and res.error is None
