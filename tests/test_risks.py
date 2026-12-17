"""Matrice des risques : calcul, export CSV et page (hors ligne, sur tests/fixtures/risques et tests/fixtures/site)."""
from __future__ import annotations

import html
import json
import re
import shutil
from html.parser import HTMLParser
from pathlib import Path

import pytest

from secveille.site import build
from secveille.site.csvexport import RISK_COLUMNS, risks_to_csv
from secveille.site.model import build_model
from secveille.site.risks import DEFAULT_THRESHOLDS, build_risks, level_of

REPO = Path(__file__).resolve().parents[1]
FIX = Path(__file__).parent / "fixtures" / "risques"
SITE_FIX = Path(__file__).parent / "fixtures" / "site"
REAL_DIRS = ("config", "inventory", "cti", "remediation", "docs", "schemas")


@pytest.fixture(autouse=True)
def strict_templates(monkeypatch):
    monkeypatch.setenv("SECVEILLE_SITE_STRICT", "1")


def copy_fix(dest: Path) -> Path:
    shutil.copytree(FIX, dest)
    return dest


@pytest.fixture(scope="module")
def risks() -> dict:
    return build_model(FIX)["risks"]


def by_id(risks: dict) -> dict[str, dict]:
    return {s["id"]: s for s in risks["scenarios"]}


def text_of(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def visible_text(page: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))


# --------------------------------------------------------------------------- niveaux et seuils


@pytest.mark.parametrize("score,level", [
    (25, "critique"), (20, "critique"), (15, "critique"), (14, "eleve"), (10, "eleve"),
    (9, "moyen"), (5, "moyen"), (4, "faible"), (1, "faible"),
])
def test_level_of_aux_bornes_par_defaut(score, level):
    assert level_of(score, DEFAULT_THRESHOLDS) == level


def test_level_of_seuils_personnalises():
    thr = {"critique": 20, "eleve": 12, "moyen": 6}
    assert [level_of(s, thr) for s in (20, 19, 12, 11, 6, 5)] == ["critique", "eleve", "eleve", "moyen", "moyen", "faible"]


# --------------------------------------------------------------------------- probabilité, impact, risque


def test_probabilite_derivee_du_max_des_acteurs(risks):
    r01 = by_id(risks)["R01"]
    assert r01["probability"] == 4 and r01["probability_origin"] == "derivee"
    assert r01["probability_derived"] == 4 and r01["probability_imposed"] is None
    assert [a["id"] for a in r01["probability_drivers"]] == ["a-high"]
    assert r01["risk"] == 20 and r01["level"] == "critique"
    assert r01["probability_label"] == "Probable" and r01["impact_label"] == "Critique"


def test_probabilite_imposee_prime_sur_la_derivee(risks):
    r02 = by_id(risks)["R02"]
    assert r02["probability_derived"] == 2 and r02["probability_imposed"] == 5
    assert r02["probability"] == 5 and r02["probability_origin"] == "imposee"
    assert r02["risk"] == 10 and r02["level"] == "eleve"


def test_probabilite_imposee_sans_acteur(risks):
    r04 = by_id(risks)["R04"]
    assert r04["actors"] == [] and r04["probability"] == 1 and r04["probability_derived"] is None


def test_niveaux_aux_bornes_des_scenarios(risks):
    s = by_id(risks)
    assert (s["R06"]["risk"], s["R06"]["level"]) == (15, "critique")   # 3 x 5, borne du seuil critique
    assert (s["R02"]["risk"], s["R02"]["level"]) == (10, "eleve")      # 5 x 2, borne du seuil élevé
    assert (s["R03"]["risk"], s["R03"]["level"]) == (9, "moyen")       # juste sous élevé
    assert (s["R04"]["risk"], s["R04"]["level"]) == (5, "moyen")       # 1 x 5, borne du seuil moyen
    assert (s["R05"]["risk"], s["R05"]["level"]) == (4, "faible")      # juste sous moyen
    assert risks["counts"] == {"critique": 2, "eleve": 1, "moyen": 2, "faible": 2}


def test_tri_par_risque_decroissant(risks):
    assert [s["id"] for s in risks["scenarios"]] == ["R01", "R06", "R02", "R03", "R04", "R05", "R07"]


def test_acteurs_lies_avec_statut_et_acteur_inconnu_tolere(risks):
    s = by_id(risks)
    assert [(a["id"], a["status"]) for a in s["R01"]["actors"]] == [("a-high", "validated"), ("a-low", "draft")]
    assert s["R01"]["actors"][0]["href"] == "acteurs/a-high.html"
    r07 = s["R07"]
    assert [(a["id"], a["known"]) for a in r07["actors"]] == [("a-inconnu", False), ("a-low", True)]
    assert r07["actors"][0]["href"] is None
    assert r07["probability"] == 2 and r07["risk"] == 4  # l'acteur inconnu est ignoré pour la dérivation


# --------------------------------------------------------------------------- périmètre et comptages


def test_perimetre_union_sans_doublon(risks):
    s = by_id(risks)
    assert [a["id"] for a in s["R01"]["assets"]] == ["fw1", "srv1", "srv2"]  # type server + équipement désigné
    assert [a["id"] for a in s["R06"]["assets"]] == ["fw1", "srv1", "srv2"]  # équipement + type + zone se recoupent
    assert s["R06"]["n_assets"] == 3
    assert [a["id"] for a in s["R02"]["assets"]] == ["hmi1", "plc1", "plc2"]  # zone
    assert [a["id"] for a in s["R03"]["assets"]] == ["hmi1"]                 # type
    assert s["R07"]["n_assets"] == 0 and s["R07"]["assets"] == []


def test_detections_ouvertes_par_priorite_et_exploitees(risks):
    s = by_id(risks)
    # R01 : srv1 (critique KEV, moyenne planifiée), srv2 (corrigée : exclue), fw1 (élevée KEV ENISA)
    assert s["R01"]["n_open"] == 3
    assert s["R01"]["open_by_prio"] == {"critique": 1, "elevee": 1, "moyenne": 1, "faible": 0}
    assert s["R01"]["n_kev"] == 2
    # R02 : plc1 (critique KEV ; faible acceptée : exclue), plc2 (moyenne atténuée : reste ouverte), hmi1 (faible ; non applicable : exclue)
    assert s["R02"]["n_open"] == 3
    assert s["R02"]["open_by_prio"] == {"critique": 1, "elevee": 0, "moyenne": 1, "faible": 1}
    assert s["R02"]["n_kev"] == 1
    assert (s["R03"]["n_open"], s["R03"]["n_kev"]) == (1, 0)
    assert (s["R04"]["n_open"], s["R04"]["n_kev"]) == (1, 1)
    assert (s["R05"]["n_open"], s["R05"]["n_kev"]) == (0, 0)  # seule détection corrigée
    assert (s["R07"]["n_open"], s["R07"]["n_kev"]) == (0, 0)
    assert [f["id"] for f in s["R01"]["open_findings"]] == ["CVE-1::srv1::os", "CVE-4::fw1::firmware", "CVE-2::srv1::os"]  # par score


def test_angles_morts_du_perimetre(risks):
    s = by_id(risks)
    assert s["R01"]["n_blind"] == 1   # srv2
    assert s["R02"]["n_blind"] == 2   # plc2 (deux entrées)
    assert s["R03"]["n_blind"] == 0 and s["R04"]["n_blind"] == 0
    assert s["R05"]["n_blind"] == 1


def test_la_grille_place_les_scenarios(risks):
    assert [row["p"] for row in risks["grid"]] == [5, 4, 3, 2, 1]
    assert all([c["i"] for c in row["cells"]] == [1, 2, 3, 4, 5] for row in risks["grid"])
    cell = {(c["p"], c["i"]): c for row in risks["grid"] for c in row["cells"]}
    assert [s["id"] for s in cell[(4, 5)]["scenarios"]] == ["R01"]
    assert [s["id"] for s in cell[(5, 2)]["scenarios"]] == ["R02"]
    assert [s["id"] for s in cell[(3, 3)]["scenarios"]] == ["R03"]
    assert [s["id"] for s in cell[(2, 2)]["scenarios"]] == ["R07"]
    assert sum(len(c["scenarios"]) for c in cell.values()) == 7
    assert cell[(3, 5)]["level"] == "critique" and cell[(1, 4)]["level"] == "faible" and cell[(1, 5)]["level"] == "moyen"
    assert cell[(3, 3)]["score"] == 9


def test_sans_analyse_les_compteurs_de_detections_sont_absents(tmp_path):
    root = copy_fix(tmp_path / "r")
    (root / "data" / "findings.json").unlink()
    r = build_model(root)["risks"]
    s = by_id(r)["R01"]
    assert r["findings_available"] is False and s["findings_available"] is False
    assert s["n_open"] == 0 and s["n_assets"] == 3 and s["risk"] == 20
    row = risks_to_csv(r).lstrip("﻿").split("\r\n")[1].split(";")
    cols = dict(zip(RISK_COLUMNS, row))
    assert cols["open_findings"] == "" and cols["open_critique"] == "" and cols["assets_in_scope"] == "3"


# --------------------------------------------------------------------------- fichier absent, vide, atypique


def test_fichier_absent(tmp_path):
    root = copy_fix(tmp_path / "r")
    (root / "cti" / "risques.yml").unlink()
    r = build_model(root)["risks"]
    assert r["present"] is False and r["state"] == "absent" and r["scenarios"] == [] and r["grid"] == []
    assert r["thresholds"] == DEFAULT_THRESHOLDS


def test_fichier_vide_ou_sans_scenario(tmp_path):
    root = copy_fix(tmp_path / "r")
    (root / "cti" / "risques.yml").write_text("", encoding="utf-8")
    r = build_model(root)["risks"]
    assert r["present"] is True and r["state"] == "vide" and r["scenarios"] == []


def test_fichier_illisible_est_signale_sans_planter(tmp_path):
    root = copy_fix(tmp_path / "r")
    (root / "cti" / "risques.yml").write_text("scenarios: [\n  - {id: R01\n", encoding="utf-8")
    m = build_model(root)
    assert m["risks"]["present"] is True and m["risks"]["scenarios"] == []
    assert any("cti/risques.yml" in w for w in m["warnings"])


def test_scenarios_non_evaluables_sont_listes_a_part():
    doc = {"scenarios": [
        {"id": "X1", "name": "sans rien", "impact": 3},
        {"id": "X2", "name": "impact hors bornes", "probability": 2, "impact": 9},
        {"id": "X3", "name": "booléen", "probability": True, "impact": True},
        {"id": "X4", "name": "ok", "probability": 2, "impact": 2},
        {"name": "sans id"}, "pas un bloc",
    ]}
    r = build_risks(doc, {}, {}, False)
    assert [s["id"] for s in r["scenarios"]] == ["X4", "X1", "X2", "X3"]
    assert [s["id"] for s in r["unrated"]] == ["X1", "X2", "X3"]
    assert all(s["risk"] is None and s["level"] == "inconnu" for s in r["unrated"])
    assert "probabilité non calculable" in r["unrated"][0]["unrated_reason"]
    assert "impact" in r["unrated"][1]["unrated_reason"]
    assert sum(len(c["scenarios"]) for row in r["grid"] for c in row["cells"]) == 1


def test_echelles_et_seuils_personnalises_ou_incoherents():
    doc = {"scales": {"probability": {1: "Rare", 9: "ignoré"}, "impact": {"5": "Catastrophique"}},
           "thresholds": {"critique": 20, "eleve": 12}, "scenarios": [{"id": "A", "name": "a", "probability": 4, "impact": 5}]}
    r = build_risks(doc, {}, {}, True)
    assert r["thresholds"] == {"critique": 20, "eleve": 12, "moyen": 5}
    assert r["scales"]["probability"][1] == "Rare" and r["scales"]["probability"][2] == "Peu probable" and 9 not in r["scales"]["probability"]
    assert r["scales"]["impact"][5] == "Catastrophique"
    a = r["scenarios"][0]
    assert a["risk"] == 20 and a["level"] == "critique" and a["impact_label"] == "Catastrophique"
    bad = build_risks({"thresholds": {"critique": 5, "eleve": 10, "moyen": 5}, "scenarios": []}, {}, {}, True)
    assert bad["thresholds"] == DEFAULT_THRESHOLDS  # incohérents : retour aux défauts (validate les refuse)


# --------------------------------------------------------------------------- export CSV


def test_csv_une_ligne_par_scenario_avec_bom_et_point_virgule(risks):
    raw = risks_to_csv(risks)
    assert raw.startswith("﻿")
    lines = raw.lstrip("﻿").split("\r\n")
    assert lines[0] == ";".join(RISK_COLUMNS)
    assert len([x for x in lines if x]) == 1 + 7
    rows = [dict(zip(RISK_COLUMNS, line.split(";"))) for line in lines[1:] if line]
    assert [r["id"] for r in rows] == ["R01", "R06", "R02", "R03", "R04", "R05", "R07"]
    r01 = rows[0]
    assert (r01["probability"], r01["probability_origin"], r01["impact"], r01["risk"], r01["level"]) == ("4", "derivee", "5", "20", "critique")
    assert r01["actors"] == "a-high, a-low" and r01["actors_draft"] == "a-low"
    assert r01["scope_assets"] == "fw1" and r01["scope_asset_kinds"] == "server" and r01["assets_in_scope"] == "3"
    assert (r01["open_findings"], r01["open_critique"], r01["open_elevee"], r01["open_moyenne"], r01["open_faible"], r01["open_kev"]) == ("3", "1", "1", "1", "0", "2")
    assert r01["blind_spots"] == "1" and r01["techniques"] == "T0855"
    assert r01["existing_controls"] == "Sauvegardes hors ligne | Segmentation" and r01["owner"] == "RSSI" and r01["status"] == "validated"
    assert rows[2]["probability_origin"] == "imposee" and rows[2]["probability_derived"] == "2" and rows[2]["probability_imposed"] == "5"


def test_csv_neutralise_les_formules_et_les_retours_a_la_ligne():
    doc = {"scenarios": [{"id": "A", "name": "=cmd()", "description": "ligne 1\nligne 2", "treatment": "+x", "probability": 1, "impact": 1}]}
    out = risks_to_csv(build_risks(doc, {}, {}, True))
    assert "'=cmd()" in out and "'+x" in out and "ligne 1 ligne 2" in out


def test_csv_sans_matrice_en_tete_seule(tmp_path):
    out = risks_to_csv(build_risks(None, {}, {}, False))
    assert out == "﻿" + ";".join(RISK_COLUMNS) + "\r\n"


# --------------------------------------------------------------------------- page

def make_site_root(dest: Path, with_risks: bool = True, with_docs: bool = True) -> Path:
    for name in REAL_DIRS:
        if (REPO / name).is_dir() and (with_docs or name != "docs"):
            shutil.copytree(REPO / name, dest / name)
    shutil.copytree(SITE_FIX / "inventory", dest / "inventory", dirs_exist_ok=True)
    shutil.copytree(SITE_FIX / "data", dest / "data")
    (dest / "cti").mkdir(exist_ok=True)
    (dest / "cti" / "risques.yml").unlink(missing_ok=True)  # le vrai fichier du dépôt, s'il existe, ne doit pas fausser les tests
    if with_risks:
        shutil.copyfile(SITE_FIX / "cti" / "risques.yml", dest / "cti" / "risques.yml")
    return dest


class Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict]] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


@pytest.fixture(scope="module")
def site(tmp_path_factory) -> Path:
    return build(make_site_root(tmp_path_factory.mktemp("risks-site")))


def test_page_et_csv_generes(site):
    assert (site / "matrice-risques.html").is_file()
    raw = (site / "matrice-risques.csv").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    assert len([x for x in raw.decode("utf-8-sig").split("\r\n") if x]) == 4  # en-tête + 3 scénarios


def test_grille_5x5_avec_niveaux_en_texte(site):
    page = text_of(site / "matrice-risques.html")
    grid = page.split('<table class="rm-grid">')[1].split("</table>")[0]
    assert grid.count("<tr>") == 6  # en-tête + 5 lignes de probabilité
    assert grid.count('class="rm-cell') == 25
    # probabilité 5 en haut, 1 en bas
    assert grid.index("Probabilité 5") < grid.index("Probabilité 4") < grid.index("Probabilité 1")
    assert [int(n) for n in re.findall(r"Impact (\d)<br>", grid)] == [1, 2, 3, 4, 5]
    for level in ("Critique", "Élevé", "Moyen", "Faible"):
        assert f'<span class="rm-lvl">{level}</span>' in grid
    # chaque case porte son niveau écrit : 25 libellés
    assert len(re.findall(r'<span class="rm-lvl">', grid)) == 25
    # R01 : probabilité 4 (dérivée, max des deux acteurs réels : 4), impact 5, risque 20, dans la ligne 4
    row4 = grid.split("Probabilité 4")[1].split("</tr>")[0]
    assert 'href="#r-r01"' in row4 and 'class="rm-cell rm-critique"' in row4


def test_scenarios_tableau_et_details(site):
    page = text_of(site / "matrice-risques.html")
    txt = visible_text(page)
    for needle in (
        "Scénarios (3), du risque le plus élevé au plus faible", "R01 : Rançongiciel via l'AD tertiaire",
        "Chiffrement du contrôleur de domaine", "risque 20 (probabilité 4 x impact 5)", "Arrêt de la production.",
        "dérivée de la vraisemblance maximale des acteurs liés", "valeur imposée par le service risque",
        "Sauvegardes hors ligne", "Segmentation IT/OT", "Réduire : segmentation et durcissement de l'AD.",
        "RSSI", "2026-12-10", "T0855", "Échelles et seuils", "3 : Plausible", "critique à partir de 15",
        "absent de cti/actors.yml",
    ):
        assert needle in txt, needle
    order = [m.group(1) for m in re.finditer(r'<th scope="row"><a href="#(r-[^"]+)">', page)]
    assert order == ["r-r01", "r-r-2.b", "r-r03"]  # tri par risque : 20, 6, 1
    # liens vers les pages acteurs existantes et vers les équipements
    assert 'href="acteurs/ransomware-opportuniste.html"' in page and 'href="acteurs/sandworm.html"' in page
    assert 'href="equipements/demo-dc-p1.html"' in page
    assert 'href="sites/normandy-4.html#z-n4-process"' in page


def test_detections_du_perimetre_dans_le_detail(site):
    page = text_of(site / "matrice-risques.html")
    detail = page.split('id="r-r01"')[1].split('id="r-r-2.b"')[0]
    assert 'id="risk-findings-r-r01"' in detail and "Détections ouvertes du périmètre (" in detail
    assert 'href="detections/' in detail and 'href="detections.html"' in detail
    # un scénario à un seul équipement renvoie vers la page des détections préfiltrée
    assert 'href="detections.html?q=demo-dc-p1"' in page.split('id="r-r-2.b"')[1]


def test_texte_externe_echappe_et_aucun_lien_dangereux(site):
    page = text_of(site / "matrice-risques.html")
    assert "<b>test</b>" not in page and "&lt;b&gt;test&lt;/b&gt;" in page
    assert 'href="https://exemple.org/risque" rel="noopener noreferrer"' in page
    assert "reference interne" in page and 'href="reference interne"' not in page


def test_accessibilite_et_typographie_de_la_page(site):
    page = text_of(site / "matrice-risques.html")
    assert page.count("<h1") == 1 and '<html lang="fr">' in page
    assert page.count("<table") == page.count("<caption")
    assert 'aria-current="page">Matrice des risques</a>' in page
    assert "<script" not in page  # lisible sans JavaScript
    assert not re.search("[\u2014\u2013\u2019\u2018\u00a0\u202f\U0001F300-\U0001FAFF\u2600-\u27bf]", page)
    tags = Tags()
    tags.feed(page)
    ids = [a["id"] for _, a in tags.tags if a.get("id")]
    assert len(ids) == len(set(ids)), "identifiants HTML en double"


def test_navigation_accueil_et_aide(site):
    for name in ("index.html", "aide.html", "detections.html", "acteurs/sandworm.html"):
        page = text_of(site / name)
        prefix = "../" * name.count("/")
        assert f'href="{prefix}matrice-risques.html"' in page, name
    home = visible_text(text_of(site / "index.html"))
    assert "Matrice des risques" in home and "3 scénario(s)" in home and "de niveau critique" in home
    help_ = visible_text(text_of(site / "aide.html"))
    assert "cti/risques.yml" in help_
    if (REPO / "docs" / "editer-matrice-risques.md").is_file():
        assert (site / "docs" / "editer-matrice-risques.html").is_file()
        assert 'href="docs/editer-matrice-risques.html"' in text_of(site / "aide.html")
        assert 'href="../docs/editer-matrice-risques.html"' not in text_of(site / "matrice-risques.html")
        assert 'href="docs/editer-matrice-risques.html"' in text_of(site / "matrice-risques.html")


def test_sans_fichier_la_page_le_dit_et_tout_marche(tmp_path):
    out = build(make_site_root(tmp_path / "r", with_risks=False))
    txt = visible_text(text_of(out / "matrice-risques.html"))
    assert "Aucune matrice configurée" in txt and "cti/risques.yml" in txt
    assert "<table" not in text_of(out / "matrice-risques.html")
    assert "aucune matrice configurée" in visible_text(text_of(out / "index.html"))
    assert (out / "matrice-risques.csv").read_bytes().decode("utf-8-sig") == ";".join(RISK_COLUMNS) + "\r\n"


def test_sans_aucune_donnee(tmp_path):
    root = tmp_path / "vide"
    root.mkdir()
    out = build(root)
    assert "Aucune matrice configurée" in visible_text(text_of(out / "matrice-risques.html"))
    assert 'href="docs/' not in text_of(out / "matrice-risques.html")  # pas de lien vers une doc absente


def test_matrice_vide_et_sans_analyse(tmp_path):
    root = make_site_root(tmp_path / "r")
    (root / "cti" / "risques.yml").write_text("scenarios: []\n", encoding="utf-8")
    out = build(root)
    assert "Matrice vide" in visible_text(text_of(out / "matrice-risques.html"))
    root2 = make_site_root(tmp_path / "r2")
    shutil.rmtree(root2 / "data")
    out2 = build(root2)
    txt = visible_text(text_of(out2 / "matrice-risques.html"))
    assert "lancer secveille analyze" in txt and "non calculé" in txt


def test_build_n_ecrit_que_dans_site(tmp_path):
    root = make_site_root(tmp_path / "r")
    before = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    build(root)
    after = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file() and p.relative_to(root).parts[0] != "site"}
    assert after == before


def test_findings_json_n_est_pas_modifie(tmp_path):
    root = make_site_root(tmp_path / "r")
    path = root / "data" / "findings.json"
    before = path.read_bytes()
    build(root)
    assert path.read_bytes() == before
    assert "risks" not in json.loads(before)
