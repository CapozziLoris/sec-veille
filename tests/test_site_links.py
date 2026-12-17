"""Liens internes du site : aucun lien cassé, ancres existantes, site déplaçable (sous-dossier, file://)."""
from __future__ import annotations

import shutil
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urldefrag, urlsplit

import pytest

from secveille.site import build

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "fixtures" / "site"


def _make_root(dest: Path) -> Path:
    for name in ("config", "inventory", "cti", "remediation", "docs"):
        if (REPO / name).is_dir():
            shutil.copytree(REPO / name, dest / name)
    shutil.copytree(FIXTURES / "inventory", dest / "inventory", dirs_exist_ok=True)
    shutil.copytree(FIXTURES / "data", dest / "data")
    (dest / "cti").mkdir(exist_ok=True)
    shutil.copyfile(FIXTURES / "cti" / "actors.yml", dest / "cti" / "actors.yml")  # acteurs figés, indépendants de cti/ réel
    return dest


class Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.ids: set[str] = set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.add(a["id"])
        if tag in ("a", "link") and a.get("href"):
            self.links.append(a["href"])
        if tag in ("script", "img") and a.get("src"):
            self.links.append(a["src"])


def _parse(path: Path) -> Links:
    p = Links()
    p.feed(path.read_text(encoding="utf-8"))
    return p


def _check_site(site: Path) -> int:
    parsed = {p: _parse(p) for p in site.rglob("*.html")}
    broken: list[str] = []
    checked = 0
    for page, info in parsed.items():
        for href in info.links:
            if urlsplit(href).scheme in ("http", "https", "mailto"):
                continue
            target, frag = urldefrag(href)
            target = target.split("?", 1)[0]
            dest = page if not target else (page.parent / unquote(target)).resolve()
            checked += 1
            if not dest.is_file():
                broken.append(f"{page.relative_to(site)} -> {href} (fichier absent)")
                continue
            if frag and dest.suffix == ".html":
                ids = parsed[dest].ids if dest in parsed else _parse(dest).ids
                if frag not in ids:
                    broken.append(f"{page.relative_to(site)} -> {href} (ancre absente)")
            # un lien ne doit pas sortir du site
            try:
                dest.relative_to(site.resolve())
            except ValueError:
                broken.append(f"{page.relative_to(site)} -> {href} (hors du site)")
    assert not broken, "\n".join(broken[:20])
    return checked


@pytest.fixture(scope="module")
def site(tmp_path_factory) -> Path:
    return build(_make_root(tmp_path_factory.mktemp("links")))


def test_no_broken_internal_links(site):
    assert _check_site(site) > 500


def test_every_detection_and_asset_is_reachable_from_a_list(site):
    listing = (site / "detections.html").read_text(encoding="utf-8")
    for p in (site / "detections").glob("*.html"):
        assert f"detections/{p.name}" in listing, p.name
    assets = (site / "equipements.html").read_text(encoding="utf-8")
    for p in (site / "equipements").glob("*.html"):
        assert f"equipements/{p.name}" in assets, p.name


def test_site_works_when_moved_to_a_subfolder(site, tmp_path):
    moved = tmp_path / "a" / "b" / "veille"
    shutil.copytree(site, moved)
    assert _check_site(moved) > 500


def test_zone_links_point_to_existing_anchors(site):
    html = (site / "equipements" / "plc-n4-emu01.html").read_text(encoding="utf-8")
    assert "../sites/normandy-4.html#z-n4-process" in html


@pytest.fixture(scope="module")
def site_with_risks(tmp_path_factory) -> Path:
    """Même site, avec une matrice des risques d'essai (cti/risques.yml est facultatif et absent du dépôt)."""
    root = _make_root(tmp_path_factory.mktemp("links-risks"))
    shutil.copyfile(FIXTURES / "cti" / "risques.yml", root / "cti" / "risques.yml")
    return build(root)


def test_risk_page_links_and_anchors_are_valid(site_with_risks):
    page = site_with_risks / "matrice-risques.html"
    info = _parse(page)
    assert {"r-r01", "r-r-2.b", "r-r03", "h-grille"} <= info.ids
    assert "#r-r01" in info.links and "matrice-risques.csv" in info.links
    assert _check_site(site_with_risks) > 500


def test_risk_page_works_when_moved_to_a_subfolder(site_with_risks, tmp_path):
    moved = tmp_path / "a" / "b" / "veille"
    shutil.copytree(site_with_risks, moved)
    assert _check_site(moved) > 500


def test_risk_page_is_linked_from_navigation_everywhere(site_with_risks):
    for page in site_with_risks.rglob("*.html"):
        depth = len(page.relative_to(site_with_risks).parts) - 1
        assert f'href="{"../" * depth}matrice-risques.html"' in page.read_text(encoding="utf-8"), page


def test_risk_page_of_the_real_repo_has_no_broken_links(site):
    # avec ou sans cti/risques.yml dans le dépôt réel, la page existe et ses liens sont valides
    assert (site / "matrice-risques.html").is_file()
    assert _check_site(site) > 500


@pytest.fixture(scope="module")
def site_with_techniques(tmp_path_factory) -> Path:
    """Vraies données du dépôt, plus un catalogue de techniques et une matrice d'essai (les deux sont facultatifs)."""
    root = _make_root(tmp_path_factory.mktemp("links-tech"))
    shutil.copyfile(FIXTURES / "cti" / "risques.yml", root / "cti" / "risques.yml")
    shutil.copyfile(FIXTURES / "cti" / "techniques.yml", root / "cti" / "techniques.yml")
    return build(root)


def test_techniques_page_links_and_anchors_are_valid(site_with_techniques):
    page = site_with_techniques / "techniques.html"
    info = _parse(page)
    assert {"t-t0855", "t-t0801"} <= info.ids
    assert "https://attack.mitre.org/techniques/T0855/" in info.links
    assert "matrice-risques.html#r-r01" in info.links  # scénario R01 de la matrice d'essai cite T0855
    assert any(link.startswith("acteurs/") for link in info.links)
    assert _check_site(site_with_techniques) > 500


def test_techniques_and_actors_csv_are_linked(site_with_techniques):
    assert "acteurs.csv" in _parse(site_with_techniques / "acteurs.html").links
    assert "techniques.html" in _parse(site_with_techniques / "aide.html").links
    assert (site_with_techniques / "acteurs.csv").is_file()


def test_techniques_page_is_in_navigation_everywhere(site_with_techniques):
    for page in site_with_techniques.rglob("*.html"):
        depth = len(page.relative_to(site_with_techniques).parts) - 1
        assert f'href="{"../" * depth}techniques.html"' in page.read_text(encoding="utf-8"), page


def test_actor_pages_link_back_to_the_techniques_page(site_with_techniques):
    sandworm = _parse(site_with_techniques / "acteurs" / "sandworm.html")
    assert "../techniques.html" in sandworm.links
    assert any(link.startswith("https://attack.mitre.org/techniques/T0") for link in sandworm.links)


def test_techniques_page_works_when_moved_to_a_subfolder(site_with_techniques, tmp_path):
    moved = tmp_path / "a" / "b" / "veille"
    shutil.copytree(site_with_techniques, moved)
    assert _check_site(moved) > 500


def test_techniques_page_of_the_real_repo_has_no_broken_links(site):
    # avec ou sans cti/techniques.yml dans le dépôt réel, la page existe et ses liens sont valides
    assert (site / "techniques.html").is_file()
    assert _check_site(site) > 500
