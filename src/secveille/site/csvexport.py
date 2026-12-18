"""Exports CSV : détections (site/findings.csv), matrice des risques (site/matrice-risques.csv), acteurs (site/acteurs.csv),
actions CTI (site/actions-cti.csv).

Séparateur point-virgule et UTF-8 avec BOM : s'ouvre directement dans Excel en français.
Les cellules qui commencent par = + - @ sont neutralisées (injection de formules à l'ouverture).
"""
from __future__ import annotations

import csv
import io
from typing import Any

from .render import ACTOR_TYPE_LABELS

COLUMNS = [
    "id", "vuln_id", "title", "priority", "score", "relevance", "context", "status", "action", "target_days",
    "site", "zones", "asset_id", "asset_name", "component_id", "cvss", "epss", "kev_cisa", "kev_enisa",
    "ransomware", "actors", "fixed_in", "owner", "due", "first_seen", "references",
]


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "oui" if value else "non"
    text = str(value).replace("\r", " ").replace("\n", " ")
    if text[:1] in ("=", "+", "-", "@", "\t"):
        text = "'" + text
    return text


def to_csv(findings: list[dict]) -> str:
    buf = io.StringIO(newline="")
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow(COLUMNS)
    for f in findings:
        det = f.get("status_detail") or {}
        row = {
            "id": f["id"], "vuln_id": f["vuln_id"], "title": f["title"], "priority": f["prio"], "score": f["score"],
            "relevance": f["relevance"], "context": f["ctx"], "status": f["status"], "action": f.get("action"),
            "target_days": f.get("target_days"), "site": f["site_id"] or "",
            "zones": ", ".join(z["id"] for z in f["zones"]), "asset_id": f.get("asset_id"),
            "asset_name": f["asset_name"], "component_id": f.get("component_id"), "cvss": f["cvss_v"],
            "epss": f["epss_v"], "kev_cisa": f["kev"]["cisa"], "kev_enisa": f["kev"]["enisa"],
            "ransomware": f["kev"]["ransomware"], "actors": ", ".join(f["actor_ids"]),
            "fixed_in": ", ".join(f["fixed_in"]), "owner": det.get("owner"), "due": det.get("due") or f.get("due"),
            "first_seen": f.get("first_seen"),
            "references": " ".join(str(r.get("url") or r.get("id") or "") for r in f["references"]).strip(),
        }
        w.writerow([_cell(row[c]) for c in COLUMNS])
    return "﻿" + buf.getvalue()


RISK_COLUMNS = [
    "id", "name", "description", "status", "owner", "last_review", "probability", "probability_label", "probability_origin",
    "probability_imposed", "probability_derived", "probability_note", "impact", "impact_label", "impact_note", "risk",
    "level", "actors", "actors_draft", "scope_assets", "scope_asset_kinds", "scope_zones", "assets_in_scope",
    "open_findings", "open_critique", "open_elevee", "open_moyenne", "open_faible", "open_kev", "blind_spots",
    "techniques", "existing_controls", "treatment", "sources",
]
_ORIGINS = {"imposee": "imposee", "derivee": "derivee"}

ACTOR_COLUMNS = [
    "id", "name", "aliases", "type", "type_label", "status", "motivation", "sectors", "products", "asset_kinds", "vectors",
    "techniques", "exploited_cves", "likelihood", "sources", "last_review", "note", "examples",
]


def actors_to_csv(actors: list[dict]) -> str:
    """Une ligne par acteur, dans l'ordre de la page (vraisemblance décroissante). En-tête seul sans acteur.

    Listes séparées par une virgule, sauf les sources (un espace : les adresses ne contiennent jamais d'espace).
    """
    buf = io.StringIO(newline="")
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow(ACTOR_COLUMNS)
    for a in actors:
        row = {
            "id": a["id"], "name": a["name"], "aliases": ", ".join(a["aliases"]), "type": a.get("type"),
            "type_label": ACTOR_TYPE_LABELS.get(str(a.get("type") or ""), ""),
            "status": a["status"], "motivation": a.get("motivation"), "sectors": ", ".join(a["t_sectors"]),
            "products": ", ".join(a["t_products"]), "asset_kinds": ", ".join(a["t_kinds"]),
            "vectors": ", ".join(a["vectors"]), "techniques": ", ".join(a["techniques"]),
            "exploited_cves": ", ".join(a["exploited_cves"]), "likelihood": a.get("likelihood"),
            "sources": " ".join(a["sources"]), "last_review": a.get("last_review"), "note": a.get("note"),
            "examples": ", ".join(a.get("examples") or []),
        }
        w.writerow([_cell(row[c]) for c in ACTOR_COLUMNS])
    return "﻿" + buf.getvalue()


ACTION_COLUMNS = [
    "kind", "id", "name", "analysis_date", "mitigation_id", "mitigation_name", "techniques_covered", "techniques_total", "techniques",
]


def actions_to_csv(actions: dict) -> str:
    """Une ligne par (acteur ou scénario, mesure MITRE) : acteurs d'abord, puis scénarios. En-tête seul sans technique."""
    buf = io.StringIO(newline="")
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow(ACTION_COLUMNS)
    for target in [*actions.get("actors", []), *actions.get("scenarios", [])]:
        for mit in target["mitigations"]:
            row = {
                "kind": target["kind"], "id": target["id"], "name": target["name"], "analysis_date": target["analysis"],
                "mitigation_id": mit["id"], "mitigation_name": mit["name"], "techniques_covered": mit["covered"],
                "techniques_total": mit["total"], "techniques": ", ".join(mit["techniques"]),
            }
            w.writerow([_cell(row[c]) for c in ACTION_COLUMNS])
    return "\ufeff" + buf.getvalue()


def risks_to_csv(risks: dict) -> str:
    """Une ligne par scénario, du risque le plus élevé au plus faible. En-tête seul si aucune matrice."""
    buf = io.StringIO(newline="")
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow(RISK_COLUMNS)
    for s in risks.get("scenarios", []):
        counted = s["findings_available"]  # sans analyse, les compteurs de détections restent vides (et non 0)
        row = {
            "id": s["id"], "name": s["name"], "description": s["description"], "status": s["status"], "owner": s["owner"],
            "last_review": s["last_review"], "probability": s["probability"], "probability_label": s["probability_label"],
            "probability_origin": _ORIGINS.get(s["probability_origin"], ""),
            "probability_imposed": s["probability_imposed"], "probability_derived": s["probability_derived"],
            "probability_note": s["probability_note"], "impact": s["impact"], "impact_label": s["impact_label"],
            "impact_note": s["impact_note"], "risk": s["risk"], "level": s["level"] if s["risk"] is not None else "",
            "actors": ", ".join(s["actor_ids"]),
            "actors_draft": ", ".join(a["id"] for a in s["actors"] if a["status"] != "validated"),
            "scope_assets": ", ".join(s["scope_assets"]), "scope_asset_kinds": ", ".join(s["scope_kinds"]),
            "scope_zones": ", ".join(s["scope_zones"]), "assets_in_scope": s["n_assets"],
            "open_findings": s["n_open"] if counted else None,
            "open_critique": s["open_by_prio"]["critique"] if counted else None,
            "open_elevee": s["open_by_prio"]["elevee"] if counted else None,
            "open_moyenne": s["open_by_prio"]["moyenne"] if counted else None,
            "open_faible": s["open_by_prio"]["faible"] if counted else None,
            "open_kev": s["n_kev"] if counted else None, "blind_spots": s["n_blind"],
            "techniques": ", ".join(s["techniques"]), "existing_controls": " | ".join(s["existing_controls"]),
            "treatment": s["treatment"], "sources": " ".join(s["sources"]),
        }
        w.writerow([_cell(row[c]) for c in RISK_COLUMNS])
    return "\ufeff" + buf.getvalue()
