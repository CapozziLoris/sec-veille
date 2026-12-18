"""Génération du site statique (voir docs/CONTRAT.md, sections 3 et 10).

Point d'entrée : ``build(root) -> Path``. Le site est écrit dans ``<root>/site`` uniquement,
vidé à chaque génération. Aucune ressource externe, liens relatifs (marche en sous-dossier et en file://).
"""
from __future__ import annotations

import shutil
from datetime import date
from pathlib import Path
from typing import Any

from . import mdlite
from .csvexport import actions_to_csv, actors_to_csv, risks_to_csv, to_csv
from .model import build_model
from .render import STATIC_DIR, make_env

__all__ = ["build"]


def _write(out: Path, rel_path: str, content: str) -> None:
    target = out / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "w", encoding="utf-8", newline="") as fh:
        fh.write(content)


def _clean(out: Path) -> None:
    """Vide ``site/`` sans supprimer le dossier lui-même.

    En production ``site/`` est un point de montage Docker (builder en écriture, web en lecture) :
    le supprimer échouerait (EBUSY) et le serveur web garderait l'ancien contenu.
    """
    if out.is_symlink() or out.is_file():
        out.unlink()
    out.mkdir(parents=True, exist_ok=True)
    for child in out.iterdir():
        if child.is_symlink() or child.is_file():
            child.unlink()
        else:
            shutil.rmtree(child)


def build(root: Path, today: date | None = None) -> Path:
    """Génère ``<root>/site`` et retourne son chemin. ``today`` sert aux tests (date de référence)."""
    root = Path(root).resolve()
    out = root / "site"
    m = build_model(root, today)
    env = make_env()

    def page(rel_path: str, template: str, nav: str, title: str, **ctx: Any) -> None:
        depth = rel_path.count("/")
        html = env.get_template(template).render(
            m=m, rel="../" * depth, nav=nav, page_title=title, **ctx
        )
        _write(out, rel_path, html)

    _clean(out)

    # ---- fichiers statiques locaux
    if STATIC_DIR.is_dir():
        (out / "static").mkdir(parents=True, exist_ok=True)
        for src in sorted(STATIC_DIR.iterdir()):
            if src.is_file():
                shutil.copyfile(src, out / "static" / src.name)

    # ---- pages principales
    page("index.html", "index.html", "home", "À regarder maintenant")
    page("detections.html", "detections.html", "findings", "Détections")
    page("equipements.html", "assets.html", "assets", "Équipements")
    page("sites.html", "sites.html", "sites", "Sites et zones")
    page("acteurs.html", "actors.html", "actors", "Acteurs de menace")
    page("angles-morts.html", "blindspots.html", "blind", "Angles morts et qualité de l'inventaire")
    page("sources.html", "sources.html", "sources", "État des sources")
    page("parametres.html", "params.html", "params", "Paramètres de risque")
    page("techniques.html", "techniques.html", "techniques", "Techniques MITRE ATT&CK")
    page("actions-cti.html", "actions_cti.html", "actions", "Actions CTI")
    page("matrice-risques.html", "risks.html", "risks", "Matrice des risques")
    page("aide.html", "help.html", "help", "Aide")

    # ---- fiches
    for f in m["findings"]:
        page(f["href"], "finding.html", "findings", f["title"], f=f)
    for a in m["assets"]:
        page(a["href"], "asset.html", "assets", a["name"], a=a)
    for s in m["sites"]:
        page(s["href"], "site.html", "sites", s["name"], s=s)
    for ac in m["actors"]:
        page(ac["href"], "actor.html", "actors", ac["name"], ac=ac)

    # ---- documentation du dépôt (docs/*.md) rendue en HTML
    known = {d["name"]: d["slug"] + ".html" for d in m["docs"]}
    for d in m["docs"]:
        page(d["href"], "doc.html", "help", d["title"], d=d, body=mdlite.render(d["text"], known))

    # ---- export CSV
    _write(out, "findings.csv", to_csv(m["findings"]))
    _write(out, "matrice-risques.csv", risks_to_csv(m["risks"]))
    _write(out, "acteurs.csv", actors_to_csv(m["actors"]))
    _write(out, "actions-cti.csv", actions_to_csv(m["actions"]))
    return out
