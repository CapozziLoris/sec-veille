"""Mesures MITRE et page Actions CTI : validateur, page Techniques, agrégation, CSV, fiche scénario.

Hors ligne, sur tests/fixtures/techniques/cti (catalogue avec mesures, trois acteurs, deux scénarios).
"""
from __future__ import annotations

import csv
import html as html_mod
import io
import re
import shutil
from pathlib import Path

import pytest

from secveille.site import build
from secveille.site import cti as cti_mod
from secveille.site.csvexport import actions_to_csv
from secveille.validate import validate_report

FIXTURES = Path(__file__).parent / "fixtures" / "techniques"


@pytest.fixture(autouse=True)
def strict_templates(monkeypatch):
    monkeypatch.setenv("SECVEILLE_SITE_STRICT", "1")


def make_root(dest: Path) -> Path:
    shutil.copytree(FIXTURES / "cti", dest / "cti")
    return dest


def text_of(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def visible_text(html: str) -> str:
    return re.sub(r"\s+", " ", html_mod.unescape(re.sub(r"<[^>]+>", " ", html)))


@pytest.fixture(scope="module")
def site(tmp_path_factory) -> Path:
    return build(make_root(tmp_path_factory.mktemp("actions")))


def section(html: str, anchor: str) -> str:
    """Contenu de la section d'une cible (de son titre h3 au h3 ou h2 suivant)."""
    return re.split(r"<h[23] ", html.split(f'<h3 id="{anchor}"')[1])[0]


# --------------------------------------------------------------------------- validateur


def validate_catalogue(tmp_path: Path, body: str) -> tuple[list[str], list[str]]:
    (tmp_path / "cti").mkdir()
    (tmp_path / "cti" / "techniques.yml").write_text(body, encoding="utf-8")
    errors, warnings = validate_report(tmp_path)
    # le dépôt de test est vide : on ne garde que ce qui concerne le catalogue
    return [e for e in errors if "techniques.yml" in e], warnings


def test_validator_accepts_new_fields(tmp_path):
    errors, _ = validate_catalogue(tmp_path, (FIXTURES / "cti" / "techniques.yml").read_text(encoding="utf-8"))
    assert errors == []


def test_validator_accepts_legacy_data_source_id(tmp_path):
    errors, _ = validate_catalogue(
        tmp_path, "techniques:\n  - {id: T0855, name: X, detections: [{id: DS0029, name: Network Traffic}]}\n"
    )
    assert errors == []


@pytest.mark.parametrize("bad", ["M93", "m0930", "M09300", "T0930", "0930"])
def test_validator_rejects_invalid_mitigation_id(tmp_path, bad):
    errors, _ = validate_catalogue(tmp_path, f"techniques:\n  - {{id: T0855, name: X, mitigations: [{{id: '{bad}', name: N}}]}}\n")
    assert errors and "technique T0855" in errors[0] and "mitigations[0].id" in errors[0]


def test_validator_rejects_invalid_detection_id(tmp_path):
    errors, _ = validate_catalogue(tmp_path, "techniques:\n  - {id: T0855, name: X, detections: [{id: D1, name: N}]}\n")
    assert errors and "detections[0].id" in errors[0]


def test_validator_rejects_duplicate_mitigation(tmp_path):
    body = "techniques:\n  - id: T0855\n    name: X\n    mitigations:\n      - {id: M0930, name: A}\n      - {id: M0807, name: B}\n      - {id: M0930, name: C}\n"
    errors, _ = validate_catalogue(tmp_path, body)
    assert len(errors) == 1
    assert "M0930" in errors[0] and "déjà listée" in errors[0] and "n°1" in errors[0] and "ligne 7" in errors[0]


def test_validator_same_mitigation_in_two_techniques_is_fine(tmp_path):
    body = "techniques:\n  - {id: T0855, name: X, mitigations: [{id: M0930, name: A}]}\n  - {id: T0801, name: Y, mitigations: [{id: M0930, name: A}]}\n"
    assert validate_catalogue(tmp_path, body)[0] == []


@pytest.mark.parametrize("field", ["imported", "reviewed"])
@pytest.mark.parametrize("bad", ["17/12/2026", "2026-13-45", "hier"])
def test_validator_rejects_invalid_dates(tmp_path, field, bad):
    if field == "imported":
        body = f"imported: '{bad}'\ntechniques:\n  - {{id: T0855, name: X}}\n"
    else:
        body = f"techniques:\n  - {{id: T0855, name: X, reviewed: '{bad}'}}\n"
    errors, _ = validate_catalogue(tmp_path, body)
    assert errors and field in errors[0]


def test_validator_rejects_invalid_replaced_by_and_unknown_key(tmp_path):
    errors, _ = validate_catalogue(tmp_path, "techniques:\n  - {id: T0855, name: X, replaced_by: abc, mitigation: []}\n")
    text = "\n".join(errors)
    assert "replaced_by" in text and "mitigation" in text


# --------------------------------------------------------------------------- page Techniques


def test_techniques_page_shows_import_date_and_version(site):
    txt = visible_text(text_of(site / "techniques.html"))
    assert "Données MITRE ATT&CK for ICS v20.1, importées le 17/12/2026" in txt


def test_techniques_page_has_mitigations_column_with_mitre_links(site):
    html = text_of(site / "techniques.html")
    assert '<th scope="col">Mesures MITRE</th>' in html
    row = re.search(r'<tr id="t-t0855".*?</tr>', html, re.S).group(0)
    assert 'href="https://attack.mitre.org/mitigations/M0930/"' in row
    assert "M0930 · Network Segmentation" in visible_text(row)
    assert 'class="ext"' in row and 'rel="noopener noreferrer"' in row and "target=" not in row
    no_mit = re.search(r'<tr id="t-t0801".*?</tr>', html, re.S).group(0)
    assert "aucune relevée" in no_mit
    # technique non cataloguée : pas de mesure non plus
    assert "aucune relevée" in re.search(r'<tr id="t-t9999".*?</tr>', html, re.S).group(0)


def test_techniques_page_shows_review_date_and_replacement(site):
    html = text_of(site / "techniques.html")
    t0855 = re.search(r'<tr id="t-t0855".*?</tr>', html, re.S).group(0)
    assert "Analyse du 15/12/2026" in visible_text(t0855)
    assert "Analyse du" not in re.search(r'<tr id="t-t1059.001".*?</tr>', html, re.S).group(0)
    t0801 = visible_text(re.search(r'<tr id="t-t0801".*?</tr>', html, re.S).group(0))
    assert "remplacée par T0855" in t0801
    assert 'href="#t-t0855"' in html


def test_detection_ids_are_kept_but_not_displayed(site):
    assert "DET0727" not in text_of(site / "techniques.html")


def test_techniques_page_without_import_date(tmp_path):
    root = make_root(tmp_path / "r")
    (root / "cti" / "techniques.yml").write_text("techniques:\n  - {id: T0855, name: X}\n", encoding="utf-8")
    html = text_of(build(root) / "techniques.html")
    assert "importées le" not in html and "Mesures MITRE" in html


# --------------------------------------------------------------------------- page Actions CTI


def test_actions_page_exists_in_navigation_after_techniques(site):
    for page in site.rglob("*.html"):
        depth = len(page.relative_to(site).parts) - 1
        assert f'href="{"../" * depth}actions-cti.html"' in text_of(page), page
    html = text_of(site / "techniques.html")
    nav = re.findall(r'<li><a href="([^"]+)"', html.split("<nav", 1)[1].split("</nav>")[0])
    assert nav.index("actions-cti.html") == nav.index("techniques.html") + 1
    assert re.search(r'<a href="actions-cti.html" aria-current="page">Actions CTI</a>', text_of(site / "actions-cti.html"))


def test_actions_page_intro_import_date_and_no_javascript(site):
    html = text_of(site / "actions-cti.html")
    txt = visible_text(html)
    assert "<script" not in html
    assert "Ce n'est pas un avis de notre part" in txt
    assert "importées le 17/12/2026" in txt and "v20.1" in txt
    assert 'href="actions-cti.csv"' in html
    assert "Par acteur (2)" in txt and "Par scénario de risque (1)" in txt


def test_actions_page_lists_only_targets_with_techniques(site):
    html = text_of(site / "actions-cti.html")
    for anchor in ("a-acteur-a", "a-acteur-b", "s-r-s1"):
        assert f'<h3 id="{anchor}"' in html, anchor
    assert "a-acteur-vide" not in html and "s-r-s2" not in html
    assert 'href="acteurs/acteur-a.html"' in html and 'href="matrice-risques.html#r-s1"' in html


def test_actions_page_aggregates_and_deduplicates_mitigations(site):
    html = text_of(site / "actions-cti.html")
    a = section(html, "a-acteur-a")
    rows = re.findall(r'<th scope="row">(.*?)</th>', a, re.S)
    assert [re.search(r"(M\d{4})", r).group(1) for r in rows] == ["M0930", "M0807", "M0937", "M0938"]  # M0930 une seule fois
    assert a.count("M0930 ·") == 1


def test_actions_page_counts_covered_techniques(site):
    a = visible_text(section(text_of(site / "actions-cti.html"), "a-acteur-a"))
    assert "2 sur 3 T0855, T1059.001" in a  # M0930
    assert "1 sur 3 T0855" in a and "1 sur 3 T1059.001" in a
    b = visible_text(section(text_of(site / "actions-cti.html"), "a-acteur-b"))
    assert "1 sur 2 T0855" in b and "2 sur 2" not in b


def test_actions_page_sort_order_covered_desc_then_id(site):
    html = text_of(site / "actions-cti.html")
    for anchor, expected in (("a-acteur-a", ["M0930", "M0807", "M0937", "M0938"]), ("a-acteur-b", ["M0807", "M0930", "M0937"]),
                             ("s-r-s1", ["M0807", "M0930", "M0937"])):
        rows = re.findall(r'<th scope="row">.*?(M\d{4}) ·', section(html, anchor), re.S)
        assert rows == expected, anchor


def test_actions_page_links_mitigations_to_mitre(site):
    a = section(text_of(site / "actions-cti.html"), "a-acteur-a")
    assert 'href="https://attack.mitre.org/mitigations/M0938/"' in a
    assert 'rel="noopener noreferrer"' in a and "target=" not in a and "(lien externe)" in a
    txt = visible_text(a)
    assert "Isoler les automates du réseau de l'entreprise." in txt  # note : première non vide, par ordre d'identifiant
    assert "Autre note" not in txt


def test_actions_page_mentions_techniques_without_measure(site):
    html = text_of(site / "actions-cti.html")
    assert "1 technique sans mesure préventive relevée : T9999" in visible_text(section(html, "a-acteur-a"))
    assert "1 technique sans mesure préventive relevée : T0801" in visible_text(section(html, "a-acteur-b"))
    assert "1 technique sans mesure préventive relevée : T9999" in visible_text(section(html, "s-r-s1"))


def test_actions_page_shows_analysis_dates(site):
    html = text_of(site / "actions-cti.html")
    assert "Analyse du 10/12/2026" in visible_text(section(html, "a-acteur-a"))
    assert "Analyse du 11/12/2026" in visible_text(section(html, "a-acteur-b"))
    assert "Analyse : jamais" in visible_text(section(html, "s-r-s1"))  # aucun last_review dans le scénario du jeu de test


def test_actions_page_is_empty_without_actor_or_scenario_technique(tmp_path):
    root = tmp_path / "r"
    (root / "cti").mkdir(parents=True)
    (root / "cti" / "actors.yml").write_text("actors:\n  - {id: a, name: A, type: etatique, status: draft, likelihood: 1}\n", encoding="utf-8")
    site = build(root)
    html = text_of(site / "actions-cti.html")
    txt = visible_text(html)
    assert "Aucune action à afficher" in txt and "<table" not in html and "Par acteur" not in txt
    assert "Date d'import MITRE non renseignée" in txt
    lines = [x for x in text_of(site / "actions-cti.csv").lstrip("﻿").split("\r\n") if x]
    assert len(lines) == 1


def test_actions_page_without_catalogue_lists_techniques_without_measure(tmp_path):
    root = make_root(tmp_path / "r")
    (root / "cti" / "techniques.yml").unlink()
    html = text_of(build(root) / "actions-cti.html")
    txt = visible_text(html)
    assert "le catalogue cti/techniques.yml n'existe pas" in txt
    assert "<table" not in html and "3 techniques sans mesure préventive relevée : T0855, T1059.001, T9999" in txt


def test_actions_page_replaced_catalogue_entries_do_not_crash(tmp_path):
    root = make_root(tmp_path / "r")
    (root / "cti" / "techniques.yml").write_text(
        "techniques:\n  - {id: T0855, name: X, mitigations: [{id: M0930, name: A}, {id: M0930, name: Doublon}, {id: bad, name: B}, 12]}\n",
        encoding="utf-8",
    )
    html = text_of(build(root) / "actions-cti.html")
    assert html.count("M0930 ·") >= 1 and "Doublon" not in html and "bad" not in html


# --------------------------------------------------------------------------- CSV


def _rows(site: Path) -> list[list[str]]:
    return list(csv.reader(io.StringIO((site / "actions-cti.csv").read_text(encoding="utf-8-sig"), newline=""), delimiter=";"))


def test_actions_csv_format(site):
    raw = (site / "actions-cti.csv").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf") and b"\r\n" in raw
    rows = _rows(site)
    assert ";".join(rows[0]) == "kind;id;name;analysis_date;mitigation_id;mitigation_name;techniques_covered;techniques_total;techniques"
    assert all(len(r) == 9 for r in rows)
    assert len(rows) == 1 + 3 + 4 + 3  # acteur-b, acteur-a (ordre de la page : vraisemblance décroissante), S1


def test_actions_csv_content(site):
    rows = _rows(site)[1:]
    assert [r[0] for r in rows] == ["actor"] * 7 + ["scenario"] * 3
    assert [r[1] for r in rows[:3]] == ["acteur-b"] * 3
    first = rows[3]
    assert first[1:] == ["acteur-a", "Acteur A", "2026-12-10", "M0930", "Network Segmentation", "2", "3", "T0855, T1059.001"]
    s1 = [r for r in rows if r[0] == "scenario"]
    assert {r[1] for r in s1} == {"S1"} and all(r[3] == "" and r[7] == "2" for r in s1)


def test_actions_csv_neutralises_formulas():
    actions = {"actors": [{"kind": "actor", "id": "x", "name": "=cmd", "analysis": "",
                           "mitigations": [{"id": "M0930", "name": "+x", "covered": 1, "total": 1, "techniques": ["T0855"]}]}]}
    out = actions_to_csv(actions)
    assert "'=cmd" in out and "'+x" in out


# --------------------------------------------------------------------------- fiche scénario


def test_scenario_detail_shows_first_five_mitigations_and_link(site):
    html = text_of(site / "matrice-risques.html")
    detail = html.split('id="r-s1"')[1].split('id="r-s2"')[0]
    assert "<dt>Mesures MITRE</dt>" in detail
    txt = visible_text(detail)
    assert "M0807 · Network Allowlists (1 sur 2 techniques)" in txt
    assert 'href="actions-cti.html#s-r-s1"' in detail
    assert "script" not in html


def test_scenario_detail_without_technique_says_so(site):
    html = text_of(site / "matrice-risques.html")
    detail = html.split('id="r-s2"')[1]
    assert "aucune technique renseignée" in visible_text(detail.split("Responsable")[0])


def test_scenario_detail_limits_to_five_mitigations(tmp_path):
    root = make_root(tmp_path / "r")
    mits = ", ".join(f"{{id: M{i:04d}, name: Mesure {i}}}" for i in range(1, 8))
    (root / "cti" / "techniques.yml").write_text(f"techniques:\n  - {{id: T0855, name: X, mitigations: [{mits}]}}\n", encoding="utf-8")
    html = text_of(build(root) / "matrice-risques.html")
    detail = html.split('id="r-s1"')[1].split('id="r-s2"')[0]
    shown = re.findall(r"M000\d · Mesure", detail)
    assert len(shown) == 5 and "M0006" not in detail
    assert "Voir les 7 mesures" in visible_text(detail)
    assert "<script" not in html


def test_scenario_review_date_is_shown_in_french_when_present(tmp_path):
    root = make_root(tmp_path / "r")
    path = root / "cti" / "risques.yml"
    path.write_text(path.read_text(encoding="utf-8").replace("    impact: 4\n", "    impact: 4\n    last_review: 2026-12-12\n"), encoding="utf-8")
    site = build(root)
    detail = text_of(site / "matrice-risques.html").split('id="r-s1"')[1].split('id="r-s2"')[0]
    assert "Analyse du 12/12/2026" in visible_text(detail)
    assert "Analyse du 12/12/2026" in visible_text(section(text_of(site / "actions-cti.html"), "s-r-s1"))


# --------------------------------------------------------------------------- aide


def test_help_page_links_actions_page_and_csv(site):
    html = text_of(site / "aide.html")
    assert 'href="actions-cti.html"' in html and 'href="actions-cti.csv"' in html


# --------------------------------------------------------------------------- fonctions


def test_fr_date():
    from datetime import date

    assert cti_mod.fr_date("2026-12-17") == "17/12/2026"
    assert cti_mod.fr_date(date(2026, 1, 2)) == "02/01/2026"
    assert cti_mod.fr_date("2026-12-17T10:00:00") == "17/12/2026"
    assert cti_mod.fr_date(None) == "" and cti_mod.fr_date("bientôt") == "bientôt"


def test_mitigation_and_detection_urls():
    assert cti_mod.mitigation_url("M0930") == "https://attack.mitre.org/mitigations/M0930/"
    assert cti_mod.mitigation_url("M0930/../x") is None
    assert cti_mod.detection_url("DET0727") == "https://attack.mitre.org/detectionstrategies/DET0727/"
    assert cti_mod.detection_url("DS0029") is None


def test_aggregate_mitigations_directly():
    def tech(tid, *mids):
        return {"id": tid, "mitigations": [{"id": m, "name": m, "note": "", "url": None} for m in mids]}

    agg = cti_mod.aggregate_mitigations([tech("T2", "M0002", "M0001"), tech("T1", "M0001"), tech("T3"), tech("T1", "M0001")])
    assert agg["total"] == 3 and agg["without"] == ["T3"]
    assert [(e["id"], e["covered"], e["techniques"]) for e in agg["mitigations"]] == [("M0001", 2, ["T1", "T2"]), ("M0002", 1, ["T2"])]


def test_m0816_is_not_an_action():
    """M0816 (« Mitigation Limited or Not Effective ») n'est pas une action : technique sans mesure préventive."""
    def tech(tid, *mids):
        return {"id": tid, "mitigations": [{"id": m, "name": m, "note": "", "url": None} for m in mids]}

    agg = cti_mod.aggregate_mitigations([tech("T1", "M0816"), tech("T2", "M0816", "M0001")])
    assert [e["id"] for e in agg["mitigations"]] == ["M0001"]
    assert agg["without"] == ["T1"]
