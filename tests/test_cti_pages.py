"""Techniques MITRE ATT&CK et sources des acteurs sur le site : pages acteur, acteurs, techniques, matrice, CSV.

Hors ligne, sur un dépôt minimal (tests/fixtures/techniques/cti : trois acteurs, deux scénarios, un catalogue).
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
from secveille.site.csvexport import actors_to_csv

FIXTURES = Path(__file__).parent / "fixtures" / "techniques"
METHODE_TEXT = (
    "La vraisemblance (1 à 4) est un jugement du service risque, appuyé sur des sources publiques datées "
    "citées ci-dessous. Les entrées marquées brouillon attendent une relecture."
)


@pytest.fixture(autouse=True)
def strict_templates(monkeypatch):
    monkeypatch.setenv("SECVEILLE_SITE_STRICT", "1")


def make_root(dest: Path, catalogue: bool = True, risks: bool = True) -> Path:
    shutil.copytree(FIXTURES / "cti", dest / "cti")
    if not catalogue:
        (dest / "cti" / "techniques.yml").unlink()
    if not risks:
        (dest / "cti" / "risques.yml").unlink()
    return dest


def text_of(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def visible_text(html: str) -> str:
    return re.sub(r"\s+", " ", html_mod.unescape(re.sub(r"<[^>]+>", " ", html)))


@pytest.fixture(scope="module")
def site(tmp_path_factory) -> Path:
    return build(make_root(tmp_path_factory.mktemp("cti")))


# --------------------------------------------------------------------------- page d'un acteur


def test_actor_page_shows_techniques_with_mitre_links(site):
    html = text_of(site / "acteurs" / "acteur-a.html")
    txt = visible_text(html)
    assert "T0855 · Unauthorized Command Message" in txt
    assert 'href="https://attack.mitre.org/techniques/T0855/"' in html
    # sous-technique : l'adresse MITRE a la forme T1059/001
    assert "T1059.001 · PowerShell" in txt
    assert 'href="https://attack.mitre.org/techniques/T1059/001/"' in html
    # technique absente du catalogue : identifiant seul, lien MITRE par défaut
    assert 'href="https://attack.mitre.org/techniques/T9999/"' in html
    assert "T9999 ·" not in txt
    assert 'href="techniques.html"' not in html and 'href="../techniques.html"' in html


def test_external_links_are_marked_and_open_in_the_same_tab(site):
    for name in ("acteurs/acteur-a.html", "acteurs.html", "techniques.html", "matrice-risques.html"):
        html = text_of(site / name)
        links = re.findall(r'<a class="ext"[^>]*>', html)
        assert links, name
        for tag in links:
            assert 'rel="noopener noreferrer"' in tag, (name, tag)
            assert "target=" not in tag, (name, tag)
        assert "(lien externe)" in html, name
    assert "target=" not in text_of(site / "acteurs" / "acteur-a.html")


def test_actor_page_sources_are_short_links_with_full_url(site):
    html = text_of(site / "acteurs" / "acteur-a.html")
    assert 'href="https://attack.mitre.org/groups/G0034/"' in html
    assert ">attack.mitre.org/groups/G0034<" in html.replace('<span class="visually-hidden"> (lien externe)</span>', "")
    long_href = "https://www.exemple.org/un/chemin/tres/long/pour/verifier/la/troncature/du/texte/affiche?x=1&amp;y=2"
    assert f'href="{long_href}"' in html  # lien complet en attribut, esperluette échappée
    label = re.search(r'title="https://www\.exemple\.org[^"]*">([^<]*)<', html).group(1)
    assert label.startswith("exemple.org/un/chemin") and label.endswith("...") and len(label) <= cti_mod.SOURCE_LABEL_MAX
    assert "www." not in label


def test_actor_page_non_url_and_dangerous_sources_are_plain_text(site):
    html = text_of(site / "acteurs" / "acteur-a.html")
    assert "reference interne CTI" in html and "javascript:alert(1)" in visible_text(html)
    assert not re.search(r'href="[^"]*(javascript|reference)', html)


def test_actor_page_keeps_review_status_and_note(site):
    txt = visible_text(text_of(site / "acteurs" / "acteur-a.html"))
    assert "brouillon (à valider)" in txt and "2026-12-10" in txt
    assert "Note avec <b>balise</b>." in txt  # affichée telle quelle, jamais interprétée
    assert "<b>balise</b>" not in text_of(site / "acteurs" / "acteur-a.html")
    valid = visible_text(text_of(site / "acteurs" / "acteur-b.html"))
    assert "validé" in valid and "2026-12-11" in valid


def test_actor_without_source_or_technique_says_so(site):
    txt = visible_text(text_of(site / "acteurs" / "acteur-vide.html"))
    assert "Aucune source citée" in txt
    assert "non renseignées" in txt
    assert "jamais" in txt  # dernière revue


# --------------------------------------------------------------------------- liste des acteurs


def test_actors_list_shows_techniques_sources_and_csv_link(site):
    html = text_of(site / "acteurs.html")
    txt = visible_text(html)
    assert "T0855 · Unauthorized Command Message" in txt and "T0801 · Monitor Process State" in txt
    assert 'href="https://attack.mitre.org/groups/G0034/"' in html
    assert 'href="https://exemple.org/techniques/t0801"' in html  # lien du catalogue prioritaire sur le lien par défaut
    assert 'href="acteurs.csv"' in html and 'href="techniques.html"' in html
    for col in ("Type", "Exemples", "Vraisemblance", "Techniques MITRE ATT&CK", "Sources", "Détections visées"):
        assert f'<th scope="col">{col.replace("&", "&amp;")}</th>' in html, col
    # colonnes retirées de la liste (elles restent sur la fiche)
    for col in ("Statut", "Vecteurs", "Dernière revue"):
        assert f'<th scope="col">{col}</th>' not in html, col
    assert "Typologie des sources de risque" not in txt


def test_actors_page_explains_how_actors_are_rated(site):
    html = text_of(site / "acteurs.html")
    assert METHODE_TEXT in visible_text(html)
    assert "Comment sont évalués les acteurs" in visible_text(html)
    # la page de méthode n'existe pas dans ce dépôt de test : pas de lien
    assert "cti-methode" not in html and "méthode d'évaluation" not in html


def test_actors_page_links_to_method_doc_when_it_exists(tmp_path):
    root = make_root(tmp_path / "r")
    (root / "docs").mkdir()
    (root / "docs" / "cti-methode.md").write_text("# Méthode CTI\n\nTexte.\n", encoding="utf-8")
    site = build(root)
    html = text_of(site / "acteurs.html")
    assert 'href="docs/cti-methode.html"' in html
    assert (site / "docs" / "cti-methode.html").is_file()
    # le lien n'est pas affiché ailleurs que dans le bloc de méthode
    assert "méthode d'évaluation des acteurs" in html


# --------------------------------------------------------------------------- page des techniques


def test_techniques_page_table(site):
    html = text_of(site / "techniques.html")
    txt = visible_text(html)
    for col in ("Technique", "Nom", "Tactique", "Acteurs qui l'utilisent", "Scénarios concernés"):
        assert f'<th scope="col">{col}</th>' in html, col
    assert "triées par identifiant" in txt
    ids = re.findall(r'<tr id="t-([^"]+)"', html)
    assert ids == ["t0801", "t0855", "t1059.001", "t9999"]
    assert ids == sorted(ids)
    assert html.count("<table") == html.count("<caption") == 1


def test_techniques_page_rows_link_actors_and_scenarios(site):
    html = text_of(site / "techniques.html")
    row = lambda tid: re.search(rf'<tr id="t-{tid}".*?</tr>', html, re.S).group(0)  # noqa: E731
    t0855 = row("t0855")
    assert 'href="https://attack.mitre.org/techniques/T0855/"' in t0855
    assert "Unauthorized Command Message" in t0855 and "Impair Process Control" in t0855
    assert "Commande envoyée à un équipement sans autorisation." in t0855
    assert 'href="acteurs/acteur-a.html"' in t0855 and 'href="acteurs/acteur-b.html"' in t0855
    assert 'href="matrice-risques.html#r-s1"' in t0855
    t9999 = row("t9999")
    assert "non catalogué" in t9999 and "non renseignée" in t9999
    assert 'href="matrice-risques.html#r-s1"' in t9999 and "acteur-a.html" in t9999
    t0801 = row("t0801")  # catalogué mais cité par personne côté scénarios
    assert "https://exemple.org/techniques/t0801" in t0801 and 'href="acteurs/acteur-b.html"' in t0801
    assert "aucun" in t0801 and "matrice-risques.html" not in t0801
    assert "(à valider)" in row("t1059.001")  # seul acteur : brouillon


def test_techniques_page_is_in_navigation_everywhere(site):
    for page in site.rglob("*.html"):
        depth = len(page.relative_to(site).parts) - 1
        assert f'href="{"../" * depth}techniques.html"' in text_of(page), page
    html = text_of(site / "techniques.html")
    assert re.search(r'<a href="techniques.html" aria-current="page">Techniques</a>', html)


def test_help_page_links_to_techniques_and_csv(site):
    html = text_of(site / "aide.html")
    assert 'href="techniques.html"' in html and 'href="acteurs.csv"' in html


def test_techniques_link_to_docs_when_they_exist(tmp_path):
    root = make_root(tmp_path / "r")
    (root / "docs").mkdir()
    (root / "docs" / "editer-acteurs.md").write_text("# Éditer les acteurs\n\nTexte.\n", encoding="utf-8")
    site = build(root)
    assert 'href="docs/editer-acteurs.html"' in text_of(site / "techniques.html")
    assert 'href="docs/editer-acteurs.html"' in text_of(site / "aide.html")


# --------------------------------------------------------------------------- matrice des risques


def test_risk_scenario_detail_shows_techniques(site):
    html = text_of(site / "matrice-risques.html")
    detail = html.split('id="r-s1"')[1].split('id="r-s2"')[0]
    assert "T0855 · Unauthorized Command Message" in visible_text(detail)
    assert 'href="https://attack.mitre.org/techniques/T0855/"' in detail
    assert 'href="https://attack.mitre.org/techniques/T9999/"' in detail
    after = html.split('id="r-s2"')[1]
    assert "non renseignées" in after.split("Mesures existantes")[0]


# --------------------------------------------------------------------------- CSV des acteurs


def _csv_rows(site: Path) -> list[list[str]]:
    return list(csv.reader(io.StringIO((site / "acteurs.csv").read_text(encoding="utf-8-sig"), newline=""), delimiter=";"))


def test_actors_csv_format(site):
    raw = (site / "acteurs.csv").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf") and b"\r\n" in raw
    rows = _csv_rows(site)
    assert ";".join(rows[0]) == (
        "id;name;aliases;type;type_label;status;motivation;sectors;products;asset_kinds;vectors;techniques;exploited_cves;"
        "likelihood;sources;last_review;note;examples"
    )
    assert len(rows) == 4 and all(len(r) == 18 for r in rows)
    # même ordre que la page : vraisemblance décroissante
    assert [r[0] for r in rows[1:]] == ["acteur-b", "acteur-a", "acteur-vide"]


def test_actors_csv_content_and_formula_neutralisation(site):
    rows = {r[0]: r for r in _csv_rows(site)}
    a = rows["acteur-a"]
    assert a[1] == "Acteur A" and a[2] == "Alpha" and a[3] == "etatique" and a[4] == "Étatique"
    assert a[5] == "draft" and a[6] == "Sabotage"
    assert a[7] == "energy" and a[9] == "plc" and a[10] == "it_to_ot"
    assert a[11] == "T0855, T1059.001, T9999" and a[13] == "3"
    # sources séparées par un espace (une référence en texte libre garde ses propres espaces)
    assert a[14].startswith("https://attack.mitre.org/groups/G0034/ https://www.exemple.org/")
    assert a[14].endswith(" reference interne CTI javascript:alert(1)")
    assert a[15] == "2026-12-10"
    assert rows["acteur-b"][16] == "'=SOMME(1;2)"  # formule neutralisée
    assert rows["acteur-vide"][14] == "" and rows["acteur-vide"][15] == ""
    # colonne examples : noms séparés par ", " ; vide sans exemple ; le CSV reste complet (acteur-vide y figure)
    assert a[17] == "Groupe Alpha, Groupe Beta"
    assert rows["acteur-b"][17] == "" and rows["acteur-vide"][17] == "Ancien prestataire"


def test_actors_csv_neutralises_formulas():
    actor = {
        "id": "x", "name": "=HYPERLINK(\"http://evil\")", "aliases": ["@a"], "type": "etatique", "status": "draft",
        "motivation": "+cmd", "t_sectors": [], "t_products": [], "t_kinds": [], "vectors": [], "techniques": [],
        "exploited_cves": [], "likelihood": 3, "sources": ["-1"], "last_review": None, "note": "ligne\nsuivante",
        "examples": ["=cmd", "ok"],
    }
    out = actors_to_csv([actor])
    assert "'=cmd, ok" in out
    assert "'=HYPERLINK" in out and "'@a" in out and "'+cmd" in out and "'-1" in out
    assert "ligne suivante" in out


def test_actors_csv_header_only_without_actor(tmp_path):
    root = tmp_path / "vide"
    root.mkdir()
    site = build(root)
    lines = [x for x in (site / "acteurs.csv").read_text(encoding="utf-8-sig").split("\r\n") if x]
    assert len(lines) == 1 and lines[0].startswith("id;name;aliases")
    assert (site / "acteurs.csv").read_bytes().startswith(b"\xef\xbb\xbf")


# --------------------------------------------------------------------------- catalogue absent


def test_without_catalogue_everything_works_with_identifiers_only(tmp_path):
    site = build(make_root(tmp_path / "r", catalogue=False))
    page = text_of(site / "techniques.html")
    txt = visible_text(page)
    assert "n'existe pas" in txt and "seuls les identifiants sont affichés" in txt
    assert page.count("non catalogué") == 4
    assert 'href="https://attack.mitre.org/techniques/T0855/"' in page
    assert 'href="https://attack.mitre.org/techniques/T1059/001/"' in page
    actor = visible_text(text_of(site / "acteurs" / "acteur-a.html"))
    assert "T0855" in actor and "Unauthorized" not in actor
    assert "Unauthorized" not in text_of(site / "matrice-risques.html")


def test_without_catalogue_nor_techniques_page_says_so(tmp_path):
    root = tmp_path / "r"
    (root / "cti").mkdir(parents=True)
    (root / "cti" / "actors.yml").write_text(
        "actors:\n  - {id: a, name: A, type: etatique, status: draft, likelihood: 1}\n", encoding="utf-8"
    )
    site = build(root)
    txt = visible_text(text_of(site / "techniques.html"))
    assert "Aucune technique renseignée" in txt and "cti/techniques.yml" in txt
    assert "<table" not in text_of(site / "techniques.html")
    assert "aucune source citée" in visible_text(text_of(site / "acteurs.html"))


def test_without_risk_matrix_techniques_page_still_works(tmp_path):
    site = build(make_root(tmp_path / "r", risks=False))
    html = text_of(site / "techniques.html")
    assert "matrice-risques.html#" not in html
    assert "acteur-a.html" in html


def test_catalogue_with_broken_entries_does_not_crash(tmp_path):
    root = make_root(tmp_path / "r")
    (root / "cti" / "techniques.yml").write_text(
        "techniques:\n  - {id: T0855, name: Un}\n  - {id: T0855, name: Doublon}\n  - 12\n  - {name: sans id}\n"
        "  - {id: T0801, name: Deux, url: 'javascript:alert(1)'}\n",
        encoding="utf-8",
    )
    html = text_of(build(root) / "techniques.html")
    assert "Doublon" not in html and "javascript:" not in html
    assert 'href="https://attack.mitre.org/techniques/T0801/"' in html


def test_unreadable_catalogue_is_reported_not_fatal(tmp_path):
    root = make_root(tmp_path / "r")
    (root / "cti" / "techniques.yml").write_text("techniques: [\n  - {id: a\n", encoding="utf-8")
    site = build(root)
    assert "cti/techniques.yml" in visible_text(text_of(site / "index.html"))
    assert "T0855" in text_of(site / "techniques.html")


# --------------------------------------------------------------------------- fonctions de aide


def test_mitre_url():
    assert cti_mod.mitre_url("T0855") == "https://attack.mitre.org/techniques/T0855/"
    assert cti_mod.mitre_url("T1059.001") == "https://attack.mitre.org/techniques/T1059/001/"
    assert cti_mod.mitre_url("0855") is None and cti_mod.mitre_url("T0855/../x") is None


def test_safe_http():
    assert cti_mod.safe_http("https://exemple.org/a") == "https://exemple.org/a"
    for bad in ("javascript:alert(1)", "data:text/html,x", "https://a b", 'https://a"b', "ftp://x", None, 12, ""):
        assert cti_mod.safe_http(bad) is None, bad


def test_source_items():
    items = cti_mod.source_items(["https://www.cisa.gov/a/b/", "texte libre", "https://www.cisa.gov/a/b/"])
    assert [i["label"] for i in items] == ["cisa.gov/a/b", "texte libre"]  # doublon retiré
    assert items[0]["link"] == "https://www.cisa.gov/a/b/" and items[1]["link"] is None
    assert cti_mod.source_items([]) == []


# --------------------------------------------------------------------------- typologie EBIOS RM des types d'acteur

TYPOLOGIE = {
    "etatique": ("Étatique", "Agences et services de renseignement. Professionnels, capables d'agir longtemps, d'acheter ou de trouver des failles inconnues et de passer par la chaîne d'approvisionnement."),
    "crime-organise": ("Crime organisé", "Mafias, gangs. Rançongiciel, fraude, botnets. Kits d'attaque faciles à obtenir, opérations de plus en plus structurées."),
    "terroriste": ("Terroriste (cybermilices)", "Cybermilices. Attaques souvent peu sophistiquées mais déterminées, pour déstabiliser ou détruire, y compris des systèmes industriels."),
    "activiste": ("Activiste idéologique", "Hacktivistes, groupes d'intérêt. Techniques proches, intentions moins destructrices : porter un message."),
    "officine": ("Officine spécialisée", "Cybermercenaires très compétents. Vendent des outils ou un service de piratage, pour l'argent."),
    "amateur": ("Amateur", "Cherche l'amusement ou la reconnaissance. Attaques simples avec des kits en ligne."),
    "vengeur": ("Vengeur", "Salarié licencié, prestataire mécontent. Déterminé, et connaît les systèmes de l'intérieur."),
    "malveillant-pathologique": ("Malveillant pathologique", "Concurrent déloyal, escroc, client malhonnête. Agit par opportunisme, seul ou en payant une officine."),
}


def test_actors_page_has_no_typology_box_but_definitions_in_rows(site):
    html = text_of(site / "acteurs.html")
    assert "Typologie des sources de risque" not in html and 'id="typologie"' not in html
    txt = visible_text(html)
    # définitions des types affichés (tableau) et des types non concernés (bloc replié)
    for code in ("etatique", "crime-organise", "vengeur"):
        assert TYPOLOGIE[code][1] in txt
    assert TYPOLOGIE["amateur"][1] not in txt  # aucun acteur de ce type : pas de ligne


def test_actors_list_and_actor_page_show_type_label_and_definition(site):
    listing = visible_text(text_of(site / "acteurs.html"))
    # la liste porte la définition du type (acteur-vide est non concerné : définition dans le bloc replié)
    for code in ("etatique", "crime-organise", "vengeur"):
        assert TYPOLOGIE[code][1] in listing
    for slug, code in (("acteur-a", "etatique"), ("acteur-b", "crime-organise"), ("acteur-vide", "vengeur")):
        label, definition = TYPOLOGIE[code]
        page = visible_text(text_of(site / "acteurs" / f"{slug}.html"))
        assert label in page and definition in page
        assert "etatique" not in page and "crime-organise" not in page


def test_actors_csv_has_type_label_for_each_type():
    base = {
        "id": "x", "name": "X", "aliases": [], "status": "draft", "motivation": None, "t_sectors": [], "t_products": [],
        "t_kinds": [], "vectors": [], "techniques": [], "exploited_cves": [], "likelihood": 1, "sources": [],
        "last_review": None, "note": None,
    }
    out = actors_to_csv([dict(base, type=code) for code in TYPOLOGIE])
    rows = list(csv.reader(io.StringIO(out.lstrip("\ufeff"), newline=""), delimiter=";"))
    assert rows[0][3:5] == ["type", "type_label"]
    assert [(r[3], r[4]) for r in rows[1:]] == [(code, label) for code, (label, _) in TYPOLOGIE.items()]
