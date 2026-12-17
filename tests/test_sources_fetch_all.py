"""fetch_all : ordre, fraîcheur, échecs, hors ligne, état status.json (réseau simulé)."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

from secveille import sources
from secveille.sources import _common as c
from sources_testkit import NOW, FakeNet, SOURCES_YML, full_net, install, make_root

FEEDS = "data/feeds"


def feed(root, sid):
    return json.loads((root / FEEDS / f"{sid}.json").read_text(encoding="utf-8"))


def status_file(root):
    return json.loads((root / FEEDS / "status.json").read_text(encoding="utf-8"))


def test_passage_complet(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    net = full_net()
    install(monkeypatch, net, NOW)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    status = sources.fetch_all(root)
    assert set(status["sources"]) == {"kev-cisa", "kev-enisa", "nvd", "cisa-ics", "certfr", "epss"}  # csaf-siemens désactivée
    assert status == status_file(root)
    for sid, st in status["sources"].items():
        assert st["ok"] is True and st["error"] is None and st["stale"] is False and st["age_hours"] == 0.0, sid
        doc = feed(root, sid)
        assert doc["source"] == sid and doc["ok"] is True and doc["count"] == len(doc["records"]) == st["count"]
        assert doc["fetched_at"] == "2026-12-17T10:00:00Z"
        for rec in doc["records"]:
            assert {"id", "aliases", "source_ids", "title", "summary", "published", "modified", "cvss", "exploited",
                    "epss", "affected", "fixed_in", "mitigations", "references"} <= set(rec)
    assert status["generated_at"] == "2026-12-17T10:00:00Z"
    # EPSS en dernier : il n'interroge que des CVE déjà collectées
    assert "api.first.org" in net.calls[-1]["url"]
    assert "CVE-2024-3400" in net.calls[-1]["url"] and "CVE-2026-128787" in net.calls[-1]["url"]
    assert feed(root, "epss")["count"] == 2  # CVE-2022-32793 absente des autres sources du jeu de test : non demandée
    assert all(x["headers"]["User-Agent"].startswith("sec-veille/") for x in net.calls)


def test_ordre_epss_en_dernier_meme_si_declare_en_premier(tmp_path, monkeypatch):
    yml = SOURCES_YML.replace("sources:\n", "sources:\n  - id: epss\n    kind: epss\n    url: \"https://api.first.org/data/v1/epss\"\n", 1)
    yml = yml.replace('''  - id: epss
    kind: epss
    enabled: true
    url: "https://api.first.org/data/v1/epss"
    refresh_hours: 24
    stale_after_hours: 72
''', "")
    cfgs = sources.load_sources(make_root(tmp_path, sources_yml=yml))
    assert cfgs[-1].id == "epss" and [x.id for x in cfgs][0] == "kev-cisa"


def test_refresh_hours_pas_de_retelechargement(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    net = full_net()
    install(monkeypatch, net, NOW)
    sources.fetch_all(root)
    n = len(net.calls)
    install(monkeypatch, net, NOW + timedelta(hours=5))  # < 6 h : rien n'est périmé
    status = sources.fetch_all(root)
    assert len(net.calls) == n
    assert status["sources"]["kev-cisa"]["age_hours"] == 5.0 and status["sources"]["kev-cisa"]["stale"] is False
    install(monkeypatch, net, NOW + timedelta(hours=7))  # nvd (6 h) et certfr (6 h) repartent, pas kev-cisa (12 h)
    sources.fetch_all(root)
    assert net.urls("known_exploited") == net.urls("known_exploited")[:1]
    assert len(net.urls("services.nvd.nist.gov")) == 6 and len(net.urls("cert.cyber.gouv.fr")) == 4


def test_stale_calcule_depuis_stale_after_hours(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    install(monkeypatch, full_net(), NOW)
    sources.fetch_all(root)
    install(monkeypatch, None, NOW + timedelta(hours=40))
    status = sources.fetch_all(root, offline=True)
    assert status["sources"]["nvd"]["stale"] is True and status["sources"]["nvd"]["age_hours"] == 40.0  # seuil 36 h
    assert status["sources"]["kev-cisa"]["stale"] is False  # seuil 48 h


def test_echec_conserve_le_cache_valide(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    install(monkeypatch, full_net(), NOW)
    sources.fetch_all(root)
    before = (root / FEEDS / "kev-cisa.json").read_bytes()
    broken = full_net()
    broken.routes.insert(0, (lambda u: "known_exploited" in u, c.NetworkError("coupé"), 200))
    install(monkeypatch, broken, NOW + timedelta(hours=13))
    status = sources.fetch_all(root)
    st = status["sources"]["kev-cisa"]
    assert st["ok"] is False and "coupé" in st["error"] and st["count"] == 3
    assert st["fetched_at"] == "2026-12-17T10:00:00Z" and st["age_hours"] == 13.0  # âge du dernier succès
    assert (root / FEEDS / "kev-cisa.json").read_bytes() == before  # ancien fichier intact
    assert status["sources"]["kev-enisa"]["ok"] is True  # les autres sources ne sont pas touchées
    # le prochain passage réessaie sans attendre refresh_hours, puis se rétablit
    healthy = full_net()
    install(monkeypatch, healthy, NOW + timedelta(hours=14))
    status = sources.fetch_all(root)
    assert status["sources"]["kev-cisa"]["ok"] is True and len(healthy.urls("known_exploited")) == 1


def test_echec_sans_cache_ecrit_un_fichier_vide_en_echec(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    net = FakeNet().add("known_exploited", b"", 500)
    install(monkeypatch, net, NOW)
    status = sources.fetch_all(root, only=["kev-cisa"])
    st = status["sources"]["kev-cisa"]
    assert st["ok"] is False and st["count"] == 0 and st["stale"] is True and "500" in st["error"]
    doc = feed(root, "kev-cisa")
    assert doc["ok"] is False and doc["records"] == [] and doc["count"] == 0


def test_echec_inattendu_d_une_source_n_arrete_pas_les_autres(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    net = full_net()
    net.routes.insert(0, (lambda u: "known_exploited" in u, {"vulnerabilities": [1, 2, {"cveID": None}], "x": "y"}, 200))
    net.routes.insert(0, (lambda u: "euvdservices" in u, {"items": "oups"}, 200))
    install(monkeypatch, net, NOW)
    status = sources.fetch_all(root)
    assert status["sources"]["kev-enisa"]["ok"] is False and "EUVD" in status["sources"]["kev-enisa"]["error"]
    assert status["sources"]["certfr"]["ok"] is True


def test_hors_ligne_aucun_acces_reseau(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    install(monkeypatch, full_net(), NOW)
    sources.fetch_all(root, only=["kev-cisa"])
    net = FakeNet()
    install(monkeypatch, net, NOW + timedelta(hours=100))
    status = sources.fetch_all(root, offline=True)
    assert net.calls == []
    assert status["sources"]["kev-cisa"]["ok"] is True and status["sources"]["kev-cisa"]["stale"] is True
    assert status["sources"]["nvd"]["ok"] is False and status["sources"]["nvd"]["count"] == 0  # cache absent
    assert "cache" in status["sources"]["nvd"]["error"]
    assert not (root / FEEDS / "nvd.json").exists()  # le hors ligne n'écrit pas de fichier de source


def test_option_only_limite_les_telechargements(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    net = full_net()
    install(monkeypatch, net, NOW)
    status = sources.fetch_all(root, only=["certfr"])
    assert net.urls("known_exploited") == [] and net.urls("api.first.org") == []
    assert status["sources"]["certfr"]["ok"] is True and status["sources"]["kev-cisa"]["ok"] is False  # jamais téléchargée
    assert "kev-cisa" in status["sources"]  # status.json couvre toutes les sources activées


def test_only_conserve_l_echec_precedent_des_autres_sources(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    net = full_net()
    net.routes.insert(0, (lambda u: "known_exploited" in u, b"", 503))
    install(monkeypatch, net, NOW)
    sources.fetch_all(root)
    status = sources.fetch_all(root, only=["certfr"])
    assert status["sources"]["kev-cisa"]["ok"] is False and "503" in status["sources"]["kev-cisa"]["error"]


def test_source_csaf_generique_activee(tmp_path, monkeypatch):
    yml = SOURCES_YML.replace('''  - id: csaf-siemens
    kind: csaf
    enabled: false
    url: ""''', '''  - id: csaf-siemens
    kind: csaf
    enabled: true
    url: "https://psirt.example.test/provider-metadata.json"''')
    root = make_root(tmp_path, sources_yml=yml)
    net = full_net()
    net.routes.insert(0, (lambda u: "psirt.example.test/provider-metadata.json" in u, {
        "distributions": [{"rolie": {"feeds": [{"url": "https://psirt.example.test/feed.json"}]}}]}, 200))
    net.routes.insert(1, (lambda u: "psirt.example.test/feed.json" in u, json.loads(
        (tmp_path.parent / "x").read_text()) if False else None, 200))
    from sources_testkit import fixture_bytes
    net.routes[1] = (lambda u: "psirt.example.test/feed.json" in u, fixture_bytes("csaf-rolie-feed.json"), 200)
    install(monkeypatch, net, NOW)
    status = sources.fetch_all(root, only=["csaf-siemens"])
    assert status["sources"]["csaf-siemens"]["ok"] is True and status["sources"]["csaf-siemens"]["count"] == 3
    assert feed(root, "csaf-siemens")["records"][0]["source_ids"].keys() == {"csaf-siemens"}


def test_type_de_source_inconnu_est_une_erreur_isolee(tmp_path, monkeypatch):
    yml = SOURCES_YML + "  - id: mystere\n    kind: inconnu\n    enabled: true\n    url: \"https://x.test/\"\n"
    root = make_root(tmp_path, sources_yml=yml)
    install(monkeypatch, full_net(), NOW)
    status = sources.fetch_all(root)
    assert status["sources"]["mystere"]["ok"] is False and "non pris en charge" in status["sources"]["mystere"]["error"]
    assert status["sources"]["kev-cisa"]["ok"] is True


def test_parametre_http_get_remplace_le_transport(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    install(monkeypatch)
    net = full_net()
    status = sources.fetch_all(root, only=["kev-cisa"], _http_get=net)
    assert status["sources"]["kev-cisa"]["ok"] is True and len(net.calls) == 1
    assert c._transport is not net  # transport restauré


def test_configuration_absente_ou_invalide(tmp_path):
    with pytest.raises(FileNotFoundError):
        sources.fetch_all(tmp_path)
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "sources.yml").write_text("sources: 3\n", encoding="utf-8")
    with pytest.raises(ValueError):
        sources.fetch_all(tmp_path)


def test_le_code_n_ecrit_que_dans_data_feeds(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    before = {p for p in root.rglob("*") if p.is_file()}
    install(monkeypatch, full_net(), NOW)
    sources.fetch_all(root)
    new = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()} - {p.relative_to(root).as_posix() for p in before}
    assert new and all(n.startswith("data/feeds/") for n in new)
    assert not list((root / FEEDS).glob("*.tmp"))
