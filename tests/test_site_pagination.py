"""Pagination et filtres des tableaux : contrat HTML (hors ligne) et vérification du JS (si Node est installé)."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from secveille.site import build

from test_site_build import make_root

REPO = Path(__file__).resolve().parents[1]
APP_JS = REPO / "src" / "secveille" / "static" / "app.js"


@pytest.fixture(autouse=True)
def strict_templates(monkeypatch):
    monkeypatch.setenv("SECVEILLE_SITE_STRICT", "1")


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    return build(make_root(tmp_path_factory.mktemp("pagination")))


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_detections_table_is_paginated_but_complete(site):
    html = read(site / "detections.html")
    assert re.search(r'<table id="det-table" class="data" data-paginate="50">', html)
    rows = html.count('<tr data-priority=')
    assert rows == len(list((site / "detections").glob("*.html")))  # toutes les lignes sont dans le HTML
    # les fiches équipement, site et acteur utilisent la même macro
    pages = [read(p) for p in (site / "equipements").glob("*.html")]
    assert any('id="asset-findings" class="data" data-paginate="50"' in h for h in pages)


def test_assets_table_is_paginated_and_filterable(site):
    html = read(site / "equipements.html")
    assert re.search(r'<table id="assets-table" class="data" data-paginate="50">', html)
    assert html.count("<tr data-site=") == len(list((site / "equipements").glob("*.html")))
    form = re.search(r'<form id="assets-filters"[^>]*>', html)
    assert form and " hidden" in form.group(0)
    for ident in ("a-q", "a-site", "a-context", "a-reset", "a-count"):
        assert f'id="{ident}"' in html
    row = re.search(r'<tr data-site="[^"]*" data-context="(it|ot)" data-search="([^"]*)">', html)
    assert row and row.group(2) == row.group(2).lower()
    det = read(site / "detections.html")
    assert re.search(r'<form id="det-filters"[^>]*\bhidden\b', det)


def test_app_js_is_loaded_once_per_page(site):
    for p in sorted(site.rglob("*.html")):
        if p.name in ("matrice-risques.html", "actions-cti.html"):
            assert "<script" not in read(p)  # page volontairement lisible sans JavaScript
            continue
        n = len(re.findall(r'<script src="[^"]*static/app\.js" defer></script>', read(p)))
        assert n == 1, (p, n)


def test_csv_stays_complete(site):
    lines = read(site / "findings.csv").lstrip("﻿").strip().splitlines()
    assert len(lines) - 1 == len(list((site / "detections").glob("*.html")))


def test_pagination_css_present(site):
    css = read(site / "static" / "style.css")
    assert ".pager" in css and ".pager button:focus-visible" in css and "max-width" in css


@pytest.mark.skipif(shutil.which("node") is None, reason="Node absent : le JS n'est vérifié que par relecture")
def test_app_js_syntax_and_behaviour():
    node = shutil.which("node")
    check = subprocess.run([node, "--check", str(APP_JS)], capture_output=True, text=True)
    assert check.returncode == 0, check.stderr
    run = subprocess.run([node, str(REPO / "tests" / "js" / "pagination_check.js"), str(APP_JS)],
                         capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "OK" in run.stdout
