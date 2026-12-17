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
