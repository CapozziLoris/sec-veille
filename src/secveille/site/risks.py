"""Matrice des risques légère (probabilité x impact), calculée pour le site. Voir docs/CONTRAT.md, section 14.

Ce n'est pas le score des détections : le moteur et `config/risk.yml` ne sont pas touchés, et `data/findings.json`
est seulement lu. Le fichier `cti/risques.yml` est facultatif ; tout ce qui est lu est traité comme non fiable
(valeurs invalides tolérées, la validation stricte est faite par `secveille validate`).
"""
from __future__ import annotations

from typing import Any

LEVELS = ("critique", "eleve", "moyen", "faible")
LEVEL_LABELS = {"critique": "Critique", "eleve": "Élevé", "moyen": "Moyen", "faible": "Faible"}
MAX_LEVEL = 4  # échelles de 1 à 4 (alignées sur la GRC, EBIOS RM) ; risque maximal 16
MAX_RISK = MAX_LEVEL * MAX_LEVEL
DEFAULT_THRESHOLDS = {"critique": 12, "eleve": 8, "moyen": 4}
DEFAULT_PROBABILITY = {1: "Minime", 2: "Significative", 3: "Forte", 4: "Quasi certaine"}
DEFAULT_IMPACT = {1: "Mineur", 2: "Significatif", 3: "Grave", 4: "Critique"}
PRIORITIES = ("critique", "elevee", "moyenne", "faible")
SHOWN_FINDINGS = 10  # détections détaillées par scénario (les autres sont comptées)
SHOWN_ASSETS = 40  # équipements nommés par scénario (les autres sont comptés)


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _level_value(value: Any) -> int | None:
    """Entier de 1 à MAX_LEVEL (4), sinon None (les booléens ne sont pas des niveaux)."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 1 <= value <= MAX_LEVEL else None


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _slug(text: str) -> str:
    out = "".join(c if c.isalnum() or c in "._-" else "-" for c in text.lower()).strip("-._")
    return out or "x"


def level_of(score: int, thresholds: dict[str, int]) -> str:
    """Niveau d'un risque (probabilité x impact) : seuil atteint (>=) le plus haut, sinon faible."""
    for name in ("critique", "eleve", "moyen"):
        if score >= thresholds[name]:
            return name
    return "faible"


def _scale(raw: Any, defaults: dict[int, str]) -> dict[int, str]:
    labels = dict(defaults)
    for key, value in _as_dict(raw).items():
        try:
            level = int(key)
        except (TypeError, ValueError):
            continue
        if 1 <= level <= MAX_LEVEL and isinstance(value, str) and value.strip():
            labels[level] = value.strip()
    return labels


def _thresholds(raw: Any) -> dict[str, int]:
    values = dict(DEFAULT_THRESHOLDS)
    for name in DEFAULT_THRESHOLDS:
        v = _as_dict(raw).get(name)
        if isinstance(v, int) and not isinstance(v, bool) and v >= 1:
            values[name] = v
    if not values["critique"] > values["eleve"] > values["moyen"]:
        return dict(DEFAULT_THRESHOLDS)  # seuils incohérents (refusés par validate) : on revient aux défauts
    return values


def empty_risks() -> dict[str, Any]:
    return {
        "present": False, "state": "absent", "scenarios": [], "unrated": [], "grid": [], "counts": {lv: 0 for lv in LEVELS},
        "thresholds": dict(DEFAULT_THRESHOLDS), "scales": {"probability": dict(DEFAULT_PROBABILITY), "impact": dict(DEFAULT_IMPACT)},
        "levels": [{"id": lv, "label": LEVEL_LABELS[lv]} for lv in LEVELS], "findings_available": False,
        "doc_href": None, "shown_findings": SHOWN_FINDINGS, "shown_assets": SHOWN_ASSETS, "csv_href": "matrice-risques.csv",
    }


def build_risks(
    doc: Any,
    actors: dict[str, dict],
    assets: dict[str, dict],
    findings_available: bool,
) -> dict[str, Any]:
    """Calcule la matrice. `doc` : contenu de cti/risques.yml (None si absent).

    `actors` et `assets` viennent du modèle du site : chaque équipement porte déjà ses détections (`findings`),
    ses angles morts (`blind_spots`), ses zones (`zone_ids`) et son lien (`href`).
    """
    out = empty_risks()
    if doc is None:
        return out
    doc = _as_dict(doc)
    out["present"] = True
    thresholds = _thresholds(doc.get("thresholds"))
    scales = _as_dict(doc.get("scales"))
    prob_scale = _scale(scales.get("probability"), DEFAULT_PROBABILITY)
    imp_scale = _scale(scales.get("impact"), DEFAULT_IMPACT)
    out.update(thresholds=thresholds, scales={"probability": prob_scale, "impact": imp_scale},
               findings_available=findings_available)

    scenarios: list[dict] = []
    used_anchors: set[str] = set()
    for raw in _as_list(doc.get("scenarios")):
        if not isinstance(raw, dict) or not _text(raw.get("id")):
            continue
        scenarios.append(_scenario(raw, actors, assets, thresholds, prob_scale, imp_scale, findings_available, used_anchors))

    rated = [s for s in scenarios if s["risk"] is not None]
    rated.sort(key=lambda s: (-s["risk"], -s["impact"], s["id"].lower()))
    out["scenarios"] = rated + sorted((s for s in scenarios if s["risk"] is None), key=lambda s: s["id"].lower())
    out["unrated"] = [s for s in out["scenarios"] if s["risk"] is None]
    out["state"] = "ok" if scenarios else "vide"
    for s in rated:
        out["counts"][s["level"]] += 1

    grid = []
    for p in range(MAX_LEVEL, 0, -1):
        cells = []
        for i in range(1, MAX_LEVEL + 1):
            cells.append({
                "p": p, "i": i, "score": p * i, "level": level_of(p * i, thresholds),
                "level_label": LEVEL_LABELS[level_of(p * i, thresholds)],
                "scenarios": [s for s in rated if s["probability"] == p and s["impact"] == i],
            })
        grid.append({"p": p, "label": prob_scale[p], "cells": cells})
    out["grid"] = grid
    out["impact_columns"] = [{"i": i, "label": imp_scale[i]} for i in range(1, MAX_LEVEL + 1)]
    return out


def _scenario(
    raw: dict, actors: dict[str, dict], assets: dict[str, dict], thresholds: dict[str, int],
    prob_scale: dict[int, str], imp_scale: dict[int, str], findings_available: bool, used_anchors: set[str],
) -> dict[str, Any]:
    sid = _text(raw.get("id"))
    anchor, n = "r-" + _slug(sid), 2
    base = anchor
    while anchor in used_anchors:
        anchor, n = f"{base}-{n}", n + 1
    used_anchors.add(anchor)

    # ---- acteurs liés et probabilité
    linked = []
    for aid in dict.fromkeys(str(a) for a in _as_list(raw.get("actors")) if a is not None):
        actor = actors.get(aid)
        lik = _level_value(actor.get("likelihood")) if actor else None
        linked.append({
            "id": aid, "name": actor["name"] if actor else aid, "href": actor["href"] if actor else None,
            "status": (actor.get("status") if actor else None) or "draft", "likelihood": lik, "known": actor is not None,
        })
    likelihoods = [a["likelihood"] for a in linked if a["likelihood"] is not None]
    derived = max(likelihoods) if likelihoods else None
    drivers = [a for a in linked if derived is not None and a["likelihood"] == derived]
    imposed = _level_value(raw.get("probability"))
    probability = imposed if imposed is not None else derived  # une valeur imposée prime sur la dérivée
    origin = "imposee" if imposed is not None else ("derivee" if derived is not None else None)
    impact = _level_value(raw.get("impact"))
    risk = probability * impact if probability is not None and impact is not None else None

    # ---- périmètre : union des équipements, des types et des zones
    scope = _as_dict(raw.get("scope"))
    ids = {str(x) for x in _as_list(scope.get("assets"))}
    kinds = {str(x) for x in _as_list(scope.get("asset_kinds"))}
    zones = {str(x) for x in _as_list(scope.get("zones"))}
    in_scope = [
        a for a in assets.values()
        if a["id"] in ids or str(a.get("kind")) in kinds or any(z in zones for z in a["zone_ids"])
    ]
    in_scope.sort(key=lambda a: (a["site_name"], a["id"]))
    open_findings = sorted(
        (f for a in in_scope for f in a["findings"] if not f["resolved"]), key=lambda f: (-f["score"], f["id"])
    )
    by_prio = {p: sum(1 for f in open_findings if f["prio"] == p) for p in PRIORITIES}
    n_blind = sum(len(a["blind_spots"]) for a in in_scope)

    return {
        "id": sid, "anchor": anchor, "name": _text(raw.get("name")) or sid, "description": _text(raw.get("description")),
        "status": _text(raw.get("status")) or "draft", "owner": _text(raw.get("owner")),
        "last_review": _text(raw.get("last_review")),
        "actors": linked, "actor_ids": [a["id"] for a in linked],
        "probability": probability, "probability_origin": origin, "probability_imposed": imposed,
        "probability_derived": derived, "probability_drivers": drivers,
        "probability_label": prob_scale.get(probability, "") if probability else "",
        "probability_note": _text(raw.get("probability_note")),
        "impact": impact, "impact_label": imp_scale.get(impact, "") if impact else "", "impact_note": _text(raw.get("impact_note")),
        "risk": risk, "level": level_of(risk, thresholds) if risk is not None else "inconnu",
        "level_label": LEVEL_LABELS[level_of(risk, thresholds)] if risk is not None else "Non évalué",
        "unrated_reason": _unrated_reason(probability, impact),
        "scope_assets": sorted(ids), "scope_kinds": sorted(kinds), "scope_zones": sorted(zones),
        "assets": in_scope, "n_assets": len(in_scope),
        "findings_available": findings_available, "open_findings": open_findings, "n_open": len(open_findings),
        "open_by_prio": by_prio, "n_kev": sum(1 for f in open_findings if f["kev_any"]), "n_blind": n_blind,
        "techniques": [str(t) for t in _as_list(raw.get("techniques"))],
        "existing_controls": [str(c) for c in _as_list(raw.get("existing_controls"))],
        "treatment": _text(raw.get("treatment")), "sources": [str(s) for s in _as_list(raw.get("sources"))],
    }


def _unrated_reason(probability: int | None, impact: int | None) -> str:
    if probability is None and impact is None:
        return "ni probabilité ni impact exploitables"
    if probability is None:
        return "probabilité non calculable (aucun acteur connu et aucune valeur imposée)"
    if impact is None:
        return "impact absent ou hors de 1 à 4"
    return ""
