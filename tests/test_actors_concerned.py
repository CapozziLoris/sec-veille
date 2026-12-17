"""Page Acteurs : une ligne par type, seulement les types concernés (scénario ou détection), le reste replié.

Hors ligne, sur des fixtures (jamais sur le vrai cti/).
"""
from __future__ import annotations

import html as html_mod
import re
import shutil
from pathlib import Path

import pytest

from secveille.site import build

FIXTURES = Path(__file__).parent / "fixtures"
SITE_FIX = FIXTURES / "site"
TECH_FIX = FIXTURES / "techniques"

# Dans tests/fixtures/site, ces acteurs ont au moins une détection ; les trois autres n'en ont pas.
AVEC_DETECTION = {"ransomware-opportuniste", "sandworm", "prestataire-maintenance", "volt-typhoon", "xenotime",
                  "hacktivistes-ics", "initie"}
SANS_DETECTION = {"dragonfly-berserk-bear", "hacktivistes-prorusses", "espionnage-rd"}


@pytest.fixture(autouse=True)
def strict_templates(monkeypatch):
    monkeypatch.setenv("SECVEILLE_SITE_STRICT", "1")


def text_of(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def visible_text(html: str) -> str:
    return re.sub(r"\s+", " ", html_mod.unescape(re.sub(r"<[^>]+>", " ", html)))


def split_page(html: str) -> tuple[str, str]:
    """(tableau, bloc replié) : le bloc replié commence à <details id="non-concernes">."""
    i = html.find('id="non-concernes"')
    return (html, "") if i < 0 else (html[:i], html[i:])


def site_root(dest: Path, risques: str | None = None) -> Path:
    """Inventaire, détections et acteurs de tests/fixtures/site ; matrice facultative écrite à la main."""
    shutil.copytree(SITE_FIX / "inventory", dest / "inventory")
    (dest / "data" / "feeds").mkdir(parents=True)
    shutil.copyfile(SITE_FIX / "data" / "findings.json", dest / "data" / "findings.json")
    shutil.copyfile(SITE_FIX / "data" / "feeds" / "status.json", dest / "data" / "feeds" / "status.json")
    (dest / "cti").mkdir()
    shutil.copyfile(SITE_FIX / "cti" / "actors.yml", dest / "cti" / "actors.yml")
    if risques is not None:
        (dest / "cti" / "risques.yml").write_text(risques, encoding="utf-8")
    return dest


def links_in(html: str) -> set[str]:
    return set(re.findall(r'href="(acteurs/[^"]+\.html)"', html))


# --------------------------------------------------------------------------- concernés par une détection


def test_detections_only_actors_in_table_others_in_collapsed_details(tmp_path):
    site = build(site_root(tmp_path / "r"))
    html = text_of(site / "acteurs.html")
    table, hidden = split_page(html)
    assert table.count("<tr>") - 1 == len(AVEC_DETECTION)
    for slug in AVEC_DETECTION:
        assert f'href="acteurs/{slug}.html"' in table
    for slug in SANS_DETECTION:
        assert f'href="acteurs/{slug}.html"' not in table
        assert f'href="acteurs/{slug}.html"' in hidden
    assert re.search(r'<details class="[^"]*" id="non-concernes">', html) and "<details open" not in html
    assert f"Types non concernés pour l'instant ({len(SANS_DETECTION)})" in visible_text(hidden)
    # le bloc replié ne contient ni tableau ni colonnes de la liste
    assert "<table" not in hidden and "Vraisemblance" not in hidden


def test_caption_gives_number_of_types_displayed(tmp_path):
    site = build(site_root(tmp_path / "r"))
    txt = visible_text(text_of(site / "acteurs.html"))
    assert f"Types d'acteurs concernés ({len(AVEC_DETECTION)} sur {len(AVEC_DETECTION) + len(SANS_DETECTION)})" in txt


def test_hidden_block_shows_definition_and_examples_only(tmp_path):
    root = site_root(tmp_path / "r")
    actors = root / "cti" / "actors.yml"
    text = actors.read_text(encoding="utf-8")
    assert "  - id: espionnage-rd\n" in text
    actors.write_text(text.replace("  - id: espionnage-rd\n", "  - id: espionnage-rd\n    examples: [Groupe Fictif, Autre Groupe]\n"),
                      encoding="utf-8")
    site = build(root)
    _, hidden = split_page(text_of(site / "acteurs.html"))
    txt = visible_text(hidden)
    assert "Groupe Fictif, Autre Groupe" in txt and "Agences et services de renseignement" in txt


# --------------------------------------------------------------------------- concernés par un scénario


SCENARIO_RD = """scenarios:
  - id: S1
    name: "Espionnage"
    actors: [espionnage-rd]
    impact: 3
"""


def test_actor_linked_to_a_scenario_is_in_the_table(tmp_path):
    site = build(site_root(tmp_path / "r", SCENARIO_RD))
    table, hidden = split_page(text_of(site / "acteurs.html"))
    assert 'href="acteurs/espionnage-rd.html"' in table
    assert 'href="acteurs/espionnage-rd.html"' not in hidden
    assert 'href="acteurs/dragonfly-berserk-bear.html"' in hidden
    assert f"({len(AVEC_DETECTION) + 1} sur" in visible_text(table)


def test_scenario_without_detection_state_filters_by_scenario(tmp_path):
    """Détections absentes mais une matrice existe : seuls les acteurs des scénarios sont dans le tableau."""
    root = tmp_path / "r"
    shutil.copytree(TECH_FIX / "cti", root / "cti")
    site = build(root)
    table, hidden = split_page(text_of(site / "acteurs.html"))
    assert links_in(table) == {"acteurs/acteur-a.html", "acteurs/acteur-b.html"}
    assert links_in(hidden) == {"acteurs/acteur-vide.html"}
    # la définition et les exemples de l'acteur masqué sont dans le bloc replié
    assert "Ancien prestataire" in visible_text(hidden) and "Salarié licencié" in visible_text(hidden)
    # la fiche d'un acteur masqué reste accessible
    assert (site / "acteurs" / "acteur-vide.html").is_file()


# --------------------------------------------------------------------------- rien à trier : tout afficher


def test_without_findings_nor_scenario_every_actor_is_shown_and_no_block(tmp_path):
    root = tmp_path / "r"
    shutil.copytree(TECH_FIX / "cti", root / "cti")
    (root / "cti" / "risques.yml").unlink()
    site = build(root)
    html = text_of(site / "acteurs.html")
    assert links_in(html) == {"acteurs/acteur-a.html", "acteurs/acteur-b.html", "acteurs/acteur-vide.html"}
    assert "non-concernes" not in html and "Types non concernés" not in html
    assert "Types d'acteurs concernés (3 sur 3)" in visible_text(html)


def test_no_hidden_block_when_every_actor_is_concerned(tmp_path):
    root = tmp_path / "r"
    shutil.copytree(TECH_FIX / "cti", root / "cti")
    (root / "cti" / "risques.yml").write_text(
        "scenarios:\n  - id: S1\n    name: Tous\n    actors: [acteur-a, acteur-b, acteur-vide]\n    impact: 2\n", encoding="utf-8"
    )
    html = text_of(build(root) / "acteurs.html")
    assert "Types non concernés" not in html and 'id="non-concernes"' not in html


# --------------------------------------------------------------------------- colonnes, statut, exemples


def test_table_columns_status_badge_and_examples(tmp_path):
    root = tmp_path / "r"
    shutil.copytree(TECH_FIX / "cti", root / "cti")
    html = text_of(build(root) / "acteurs.html")
    table, _ = split_page(html)
    # acteur-a (draft) : badge ; acteur-b (validated) : pas de badge de statut
    rows = {m.group(1): m.group(0) for m in re.finditer(r'<tr>\s*<th scope="row"><a href="acteurs/([^"]+)\.html">.*?</tr>', table, re.S)}
    assert set(rows) == {"acteur-a", "acteur-b"}
    assert "badge" in rows["acteur-a"] and "brouillon" in visible_text(rows["acteur-a"])
    assert "badge" not in rows["acteur-b"] and "brouillon" not in visible_text(rows["acteur-b"])
    assert "Groupe Alpha, Groupe Beta" in visible_text(rows["acteur-a"])
    assert "aucun" in visible_text(rows["acteur-b"])  # sans exemples
    # définition du type sous le nom, dans la même cellule
    assert "Agences et services de renseignement" in rows["acteur-a"].split("</th>")[0]


def test_actor_page_shows_examples_and_keeps_aliases(tmp_path):
    root = tmp_path / "r"
    shutil.copytree(TECH_FIX / "cti", root / "cti")
    site = build(root)
    a = visible_text(text_of(site / "acteurs" / "acteur-a.html"))
    assert "Exemples Groupe Alpha, Groupe Beta" in a and "Alias Alpha" in a
    b = visible_text(text_of(site / "acteurs" / "acteur-b.html"))
    assert "Exemples aucun" in b
