"""Tests du générateur de site (hors ligne, aucun réseau)."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
from html.parser import HTMLParser
from pathlib import Path

import pytest

from secveille.site import build, mdlite
from secveille.site.csvexport import to_csv

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "fixtures" / "site"
REAL_DIRS = ("config", "inventory", "cti", "remediation", "docs", "schemas")


def make_root(dest: Path, with_findings: bool = True, with_status: bool = True) -> Path:
    """Copie les vraies données du dépôt, plus les jeux de test du site, dans un dossier temporaire."""
    for name in REAL_DIRS:
        if (REPO / name).is_dir():
            shutil.copytree(REPO / name, dest / name)
    shutil.copytree(FIXTURES / "inventory", dest / "inventory", dirs_exist_ok=True)
    # acteurs figés (typologie EBIOS RM) : les tests ne dépendent pas du contenu courant de cti/actors.yml
    (dest / "cti").mkdir(exist_ok=True)
    shutil.copyfile(FIXTURES / "cti" / "actors.yml", dest / "cti" / "actors.yml")
    (dest / "data" / "feeds").mkdir(parents=True)
    if with_findings:
        shutil.copyfile(FIXTURES / "data" / "findings.json", dest / "data" / "findings.json")
    if with_status:
        shutil.copyfile(FIXTURES / "data" / "feeds" / "status.json", dest / "data" / "feeds" / "status.json")
    return dest


@pytest.fixture(autouse=True)
def strict_templates(monkeypatch):
    # Une variable inconnue dans un gabarit fait échouer le test au lieu de s'afficher vide.
    monkeypatch.setenv("SECVEILLE_SITE_STRICT", "1")


@pytest.fixture(scope="module")
def demo_root(tmp_path_factory):
    root = make_root(tmp_path_factory.mktemp("demo"))
    build(root)
    return root


def pages(site: Path) -> list[Path]:
    return sorted(site.rglob("*.html"))


def text_of(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def visible_text(html: str) -> str:
    import html as h

    return re.sub(r"\s+", " ", h.unescape(re.sub(r"<[^>]+>", " ", html)))


class Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def parse(path: Path) -> Collector:
    c = Collector()
    c.feed(text_of(path))
    return c


# --------------------------------------------------------------------------- structure

def test_build_returns_site_dir_and_pages(demo_root):
    site = demo_root / "site"
    assert build(demo_root) == site
    expected = [
        "index.html", "detections.html", "equipements.html", "sites.html", "acteurs.html",
        "angles-morts.html", "sources.html", "parametres.html", "aide.html", "findings.csv",
        "matrice-risques.html", "matrice-risques.csv", "techniques.html", "acteurs.csv",
        "static/style.css", "static/app.js",
    ]
    for name in expected:
        assert (site / name).is_file(), name
    assert len(list((site / "detections").glob("*.html"))) == 20
    assert (site / "equipements" / "ind-sca01.html").is_file()
    assert (site / "sites" / "paris-1.html").is_file()
    assert (site / "sites" / "normandy-4.html").is_file()
    assert (site / "acteurs" / "sandworm.html").is_file()


def test_build_clears_site_and_writes_only_there(tmp_path):
    root = make_root(tmp_path / "r")
    (root / "site").mkdir()
    (root / "site" / "ancien.txt").write_text("vieux", encoding="utf-8")

    def snapshot() -> dict[str, str]:
        return {
            p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file() and "site" not in p.relative_to(root).parts[:1]
        }

    before = snapshot()
    build(root)
    assert not (root / "site" / "ancien.txt").exists()
    assert snapshot() == before


def test_home_content(demo_root):
    html = text_of(demo_root / "site" / "index.html")
    txt = visible_text(html)
    assert "À regarder maintenant" in txt
    assert "Compteurs par priorité" in txt
    # Critiques et KEV non résolus présents
    assert "CVE-2020-1472" in txt and "CVE-2024-21762" in txt and "CVE-2023-6448" in txt
    # Une détection KEV mais acceptée (résolue) n'est pas dans la liste de surveillance
    assert "cve-2019-15107-net01-p1-webmin.html" not in html
    # Une détection non critique et non KEV n'y est pas non plus
    assert "cve-2023-31419-sec-se01-siem.html" not in html
    assert 'href="detections.html?priority=critique"' in html


def test_priority_counters_match_fixture(demo_root):
    findings = json.loads((FIXTURES / "data" / "findings.json").read_text(encoding="utf-8"))["findings"]
    n_crit = sum(1 for f in findings if f["priority"] == "critique" and f["status"] not in ("patched", "accepted", "not_applicable"))
    html = text_of(demo_root / "site" / "index.html")
    m = re.search(r'prio-critique">\s*<a[^>]*>\s*<span class="counter-n">(\d+)</span>', html)
    assert m and int(m.group(1)) == n_crit


def test_detections_page_is_complete_without_js(demo_root):
    html = text_of(demo_root / "site" / "detections.html")
    assert html.count("<tr data-priority=") == 20
    # filtres et tri
    for ident in ("f-q", "f-priority", "f-site", "f-zone", "f-context", "f-status", "f-actor"):
        assert f'id="{ident}"' in html
    assert 'id="det-filters"' in html and "hidden" in html.split('id="det-filters"')[1].split(">")[0]
    assert 'data-sort-key="num"' in html
    assert 'scope="col"' in html and 'scope="row"' in html
    # les statuts résolus restent visibles
    assert "Risque accepté" in visible_text(html) and "Non applicable" in visible_text(html)


def test_finding_page_sections(demo_root):
    page = demo_root / "site" / "detections" / "cve-2022-38465-demo-s7-n4-firmware.html"
    txt = visible_text(text_of(page))
    for needle in (
        "Score détaillé", "Exploitation", "Sévérité", "Criticité de l'équipement", "Exposition",
        "Acteurs de menace", "Multiplicateur de pertinence", "Pertinence A", "Touché",
        "Version V2.8 dans la plage", "Action et délai", "Mesure compensatoire", "Mitigations",
        "Versions corrigées", "V2.9.2", "Références", "Suivi de remédiation", "Sandworm", "à valider",
        "Score final", "CVSS 9,3", "joignable depuis",
    ):
        assert needle in txt, needle
    assert 'rel="noopener noreferrer"' in text_of(page)
    # le délai absent en OT est dit en clair
    assert "pas de délai chiffré" in txt


def test_finding_page_it_with_deadline(demo_root):
    txt = visible_text(text_of(demo_root / "site" / "detections" / "cve-2024-21762-demo-vpn01-firmware.html"))
    assert "7 jours" in txt and "soit avant le 2026-12-09" in txt and "(dépassé)" in txt
    assert "Priorité critique" in txt
    assert "KEV CISA" in txt and "KEV ENISA" in txt


def test_asset_page(demo_root):
    txt = visible_text(text_of(demo_root / "site" / "equipements" / "demo-s7-n4.html"))
    for needle in ("simatic_s7-1500", "V2.8", "Écoute passive", "Déclaré", "2026-07-01", "relevé ancien",
                   "Détections (2)", "Angles morts", "Niveau Purdue", "Site OT"):
        assert needle in txt, needle
    unknown = visible_text(text_of(demo_root / "site" / "equipements" / "demo-plc-inconnu.html"))
    assert "à identifier" in unknown and "jamais relevé" in unknown.lower()


def test_site_and_zone_view(demo_root):
    html = text_of(demo_root / "site" / "sites" / "normandy-4.html")
    assert 'id="z-n4-process"' in html and 'id="z-n4-safety"' in html and 'id="z-n4-maint"' in html
    assert "Normandy-4 safety LAN" in html
    assert "pss-n4-su01" in html


def test_actor_pages(demo_root):
    txt = visible_text(text_of(demo_root / "site" / "acteurs" / "sandworm.html"))
    assert "à valider" in txt and "Détections visées (3)" in txt
    assert "CVE-2022-38465" in txt
    assert "Acteurs de menace" in visible_text(text_of(demo_root / "site" / "acteurs.html"))


def test_blind_spots_and_quality(demo_root):
    txt = visible_text(text_of(demo_root / "site" / "angles-morts.html"))
    assert "Qualité de l'inventaire" in txt and "Liste des angles morts (30)" in txt
    assert "relevé ancien (170 jours)" in txt
    assert "Composants identifiés" in txt


def test_sources_and_params_and_help(demo_root):
    src = visible_text(text_of(demo_root / "site" / "sources.html"))
    assert "En retard" in src and "En échec" in src and "À jour" in src and "HTTP 503" in src
    params = visible_text(text_of(demo_root / "site" / "parametres.html"))
    assert "Seuils de priorité" in params and "Barème du score" in params and "Politique de remédiation" in params
    assert "Présent dans le KEV de la CISA" in params
    help_ = visible_text(text_of(demo_root / "site" / "aide.html"))
    assert "inventory/assets/*.yml" in help_ and "cti/actors.yml" in help_ and "config/risk.yml" in help_


def test_docs_are_rendered_when_present(demo_root):
    if not (REPO / "docs" / "CONTRAT.md").is_file():
        pytest.skip("pas de docs/")
    html = text_of(demo_root / "site" / "docs" / "contrat.html")
    assert "<h1>" in html and "Contrat technique" in html


# --------------------------------------------------------------------------- bandeau

def test_freshness_banner_on_every_page(demo_root):
    for p in pages(demo_root / "site"):
        html = text_of(p)
        assert 'aria-label="Fraîcheur des sources de veille"' in html, p
        assert "nvd" in html and "en retard" in html, p
        assert "cisa-ics" in html and "en échec" in html, p
        assert "Attention, sources à problème : 1 en échec, 1 en retard." in html, p


def test_banner_ok_when_sources_fresh(tmp_path):
    root = make_root(tmp_path / "r")
    status = json.loads((root / "data" / "feeds" / "status.json").read_text(encoding="utf-8"))
    for s in status["sources"].values():
        s.update(ok=True, stale=False, error=None, age_hours=2.0)
    (root / "data" / "feeds" / "status.json").write_text(json.dumps(status), encoding="utf-8")
    build(root)
    txt = visible_text(text_of(root / "site" / "index.html"))
    assert "Sources à jour : 6 sur 6" in txt
    assert "Attention" not in txt


# --------------------------------------------------------------------------- sécurité du rendu

def test_escaping_of_external_data(demo_root):
    site = demo_root / "site"
    page = text_of(site / "detections" / "cve-2024-99999-demo-hmi-n4-hmi.html")
    assert "<script>alert" not in page
    assert "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;" in page
    for p in pages(site):
        html = text_of(p)
        assert "<script>alert" not in html, p
        assert "<b>Test</b>" not in html, p
    asset = text_of(site / "equipements" / "demo-hmi-n4.html")
    assert "HMI &lt;b&gt;Test&lt;/b&gt; &amp; Cie" in asset
    assert "&lt;b&gt;test&lt;/b&gt;" in text_of(site / "sources.html")
    # une seule balise script par page : le fichier local (détections)
    for p in pages(site):
        scripts = [t for t, _ in parse(p).tags if t == "script"]
        assert len(scripts) <= 1, p


def test_dangerous_urls_are_not_linked(tmp_path):
    root = make_root(tmp_path / "r")
    data = json.loads((root / "data" / "findings.json").read_text(encoding="utf-8"))
    data["findings"][0]["references"].append({"source": "x", "id": "piege", "url": "javascript:alert(1)"})
    data["findings"][0]["references"].append({"source": "x", "id": "piege2", "url": "https://ok.example/a b"})
    (root / "data" / "findings.json").write_text(json.dumps(data), encoding="utf-8")
    build(root)
    for p in pages(root / "site"):
        assert "javascript:" not in text_of(p).lower().replace("javascript :", ""), p
    page = text_of(root / "site" / "detections" / "cve-2024-21762-demo-vpn01-firmware.html")
    assert "piege" in page and 'href="https://ok.example' not in page  # affichés en texte, jamais en lien


def test_no_external_resources(demo_root):
    site = demo_root / "site"
    for p in pages(site):
        for tag, attrs in parse(p).tags:
            for name in ("src", "href", "action", "data", "poster", "srcset", "formaction"):
                val = attrs.get(name)
                if not val:
                    continue
                if re.match(r"^(https?:)?//", val.strip(), re.I):
                    # seuls les liens <a> de références externes sont admis, avec rel sûr
                    assert tag == "a" and name == "href", (p, tag, name, val)
                    rel = (attrs.get("rel") or "").split()
                    assert "noopener" in rel and "noreferrer" in rel, (p, val)
        html = text_of(p)
        assert "@import" not in html
    css = text_of(site / "static" / "style.css")
    assert "http://" not in css and "https://" not in css and "@import" not in css and "url(" not in css
    js = text_of(site / "static" / "app.js")
    assert "http://" not in js and "https://" not in js and "fetch(" not in js and "XMLHttpRequest" not in js


def test_relative_prefixes(demo_root):
    site = demo_root / "site"
    assert 'href="static/style.css"' in text_of(site / "index.html")
    assert 'href="../static/style.css"' in text_of(site / "detections" / "cve-2020-1472-demo-dc-p1-os.html")
    for p in pages(site):
        for tag, attrs in parse(p).tags:
            for name in ("href", "src"):
                v = attrs.get(name) or ""
                assert not v.startswith("/"), (p, v)
                assert "file:" not in v and ":\\" not in v, (p, v)


def test_typography_rules(demo_root):
    bad = re.compile("[—–’‘  \U0001F300-\U0001FAFF☀-➿]")
    for p in pages(demo_root / "site"):
        if "docs" in p.relative_to(demo_root / "site").parts[:1]:
            continue  # contenu de docs/ : hors périmètre du site
        found = bad.search(text_of(p))
        assert not found, (p, repr(found.group(0)))


def test_accessibility_basics(demo_root):
    for p in pages(demo_root / "site"):
        html = text_of(p)
        assert '<html lang="fr">' in html
        assert html.count("<h1") == 1, p
        assert 'class="skip"' in html and 'id="contenu"' in html
        assert '<nav aria-label="Navigation principale">' in html
        assert 'aria-current="page"' in html or "docs" in p.parts
        assert "<main" in html and "<title>" in html
        # tout tableau a un titre
        assert html.count("<table") == html.count("<caption"), p
    css = text_of(demo_root / "site" / "static" / "style.css")
    assert "prefers-color-scheme: dark" in css and ":focus-visible" in css


# --------------------------------------------------------------------------- CSV

def test_csv_export(demo_root):
    raw = (demo_root / "site" / "findings.csv").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    lines = raw.decode("utf-8-sig").split("\r\n")
    assert lines[0].startswith("id;vuln_id;title;priority;score")
    assert len([x for x in lines if x]) == 21
    assert "CVE-2020-1472::demo-dc-p1::os" in raw.decode("utf-8")


def test_csv_formula_injection_neutralised():
    f = {
        "id": "x", "vuln_id": "v", "title": "=HYPERLINK(\"http://evil\")", "prio": "faible", "score": 1, "relevance": "A",
        "ctx": "it", "status": "open", "site_id": None, "zones": [], "asset_name": "@a", "cvss_v": None, "epss_v": None,
        "kev": {"cisa": False, "enisa": False, "ransomware": False}, "actor_ids": [], "fixed_in": [], "references": [],
        "status_detail": {},
    }
    out = to_csv([f])
    assert "'=HYPERLINK" in out and "'@a" in out


# --------------------------------------------------------------------------- données absentes ou vides

def _all_pages_have(site: Path, needle: str, only: tuple[str, ...]) -> None:
    for name in only:
        assert needle in visible_text(text_of(site / name)), name


def test_build_with_no_data_at_all(tmp_path):
    root = tmp_path / "vide"
    root.mkdir()
    site = build(root)
    assert (site / "index.html").is_file()
    for name in ("index.html", "detections.html"):
        assert "secveille analyze" in visible_text(text_of(site / name)), name
    assert "secveille fetch" in visible_text(text_of(site / "sources.html"))
    assert "Fraîcheur des sources inconnue" in text_of(site / "index.html")
    assert "Aucun équipement" in visible_text(text_of(site / "equipements.html"))
    assert "Aucun site" in visible_text(text_of(site / "sites.html"))
    assert "Aucun acteur" in visible_text(text_of(site / "acteurs.html"))
    assert (site / "findings.csv").read_bytes().decode("utf-8-sig").startswith("id;")


def test_build_without_analysis_keeps_inventory_pages(tmp_path):
    root = make_root(tmp_path / "r", with_findings=False, with_status=False)
    site = build(root)
    _all_pages_have(site, "secveille analyze", ("index.html", "detections.html"))
    assert not (site / "detections").exists()
    assert (site / "equipements" / "ind-sca01.html").is_file()
    txt = visible_text(text_of(site / "equipements" / "ind-sca01.html"))
    assert "secveille analyze" in txt
    # angles morts calculés depuis l'inventaire, faute d'analyse
    blind = visible_text(text_of(site / "angles-morts.html"))
    assert "lecture directe de l'inventaire" in blind


@pytest.mark.parametrize("findings,status", [
    ("", ""),
    ("{}", "{}"),
    ('{"findings": [], "blind_spots": []}', '{"sources": {}}'),
    ("pas du json", "[1, 2"),
    ("[]", "[]"),
])
def test_build_with_empty_or_broken_json(tmp_path, findings, status):
    root = make_root(tmp_path / "r", with_findings=False, with_status=False)
    (root / "data" / "findings.json").write_text(findings, encoding="utf-8")
    (root / "data" / "feeds" / "status.json").write_text(status, encoding="utf-8")
    site = build(root)
    for p in pages(site):
        assert "Fraîcheur des sources" in text_of(p)
    assert "<h1>À regarder maintenant</h1>" in text_of(site / "index.html")


def test_empty_findings_list_says_so(tmp_path):
    root = make_root(tmp_path / "r", with_findings=False)
    (root / "data" / "findings.json").write_text('{"findings": []}', encoding="utf-8")
    site = build(root)
    assert "aucune détection" in visible_text(text_of(site / "detections.html")).lower()
    assert "Rien à regarder maintenant" in visible_text(text_of(site / "index.html"))


def test_sparse_finding_does_not_crash(tmp_path):
    root = make_root(tmp_path / "r", with_findings=False)
    doc = {"findings": [{"id": "CVE-0::inconnu::os"}, {"vuln_id": "CVE-1", "priority": "bizarre", "score": "abc"}]}
    (root / "data" / "findings.json").write_text(json.dumps(doc), encoding="utf-8")
    site = build(root)
    assert len(list((site / "detections").glob("*.html"))) == 2


def test_unreadable_yaml_is_reported_not_fatal(tmp_path):
    root = make_root(tmp_path / "r")
    (root / "cti" / "actors.yml").write_text("actors: [\n  - {id: a\n", encoding="utf-8")
    site = build(root)
    assert "cti/actors.yml" in visible_text(text_of(site / "index.html"))


# --------------------------------------------------------------------------- Markdown léger

def test_mdlite_escapes_and_links():
    out = mdlite.render("# Titre\n\nTexte <script>x</script> et **gras** `<b>`\n\n- a\n- b\n\n"
                        "[ok](https://exemple.org/p) [js](javascript:alert(1)) [doc](../docs/AUTRE.md#frag) [x](inconnu.md)\n",
                        {"AUTRE.md": "autre.html"})
    assert "<script>" not in out and "&lt;script&gt;" in out
    assert "<strong>gras</strong>" in out and "<code>&lt;b&gt;</code>" in out
    assert 'href="https://exemple.org/p" rel="noopener noreferrer"' in out
    assert "javascript:" not in out
    assert 'href="autre.html#frag"' in out
    assert "inconnu.md" not in out.replace("[x]", "")  # lien vers un fichier inconnu : texte seul
    assert "<h1" not in out  # le titre de niveau 1 devient le h1 de la page
    assert "<ul><li>a</li><li>b</li></ul>" in out


def test_mdlite_tables_and_code():
    out = mdlite.render("| a | b |\n|---|---|\n| 1 | <i>2</i> |\n\n```\n<x> & y\n```\n", {})
    assert '<th scope="col">a</th>' in out and "&lt;i&gt;2&lt;/i&gt;" in out
    assert "<pre><code>&lt;x&gt; &amp; y</code></pre>" in out
