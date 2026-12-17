"""Score d'une détection (docs/CONTRAT.md, section 7). Toutes les valeurs viennent de config/risk.yml."""
from __future__ import annotations

import math
from typing import Any


def _num(value: Any) -> float:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0


def _fmt(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else f"{value:.1f}"


def exploitation(cfg: dict, kev_cisa: bool, kev_enisa: bool, ransomware: bool, epss: float | None) -> tuple[float, list[str]]:
    conf = cfg["scoring"]["exploitation"]
    candidates: list[tuple[float, str]] = [(0.0, "aucune exploitation connue")]
    if kev_cisa:
        candidates.append((_num(conf["kev_cisa"]), "KEV CISA"))
    if kev_enisa:
        candidates.append((_num(conf["kev_enisa"]), "KEV ENISA"))
    if epss is not None:
        for tier in sorted(conf["epss"], key=lambda t: -_num(t["min"])):
            if epss >= _num(tier["min"]):
                candidates.append((_num(tier["points"]), f"EPSS {epss:g} (palier à partir de{_num(tier['min']):g})"))
                break
    points, why = max(candidates, key=lambda c: c[0])
    notes = [f"exploitation : {why} = {_fmt(points)}"]
    if ransomware:
        extra = _num(conf["ransomware_known"])
        points += extra
        notes.append(f"exploitation : utilisée par des ransomwares +{_fmt(extra)}")
    return points, notes


def severity(cfg: dict, cvss: float | None) -> tuple[float, list[str]]:
    conf = cfg["scoring"]["severity"]
    if cvss is None:
        return 0.0, ["sévérité : CVSS absent = 0"]
    points = min(cvss * _num(conf["cvss_points_per_unit"]), _num(conf["cvss_max_points"]))
    return points, [f"sévérité : CVSS {cvss:g} = {_fmt(points)}"]


def asset_points(cfg: dict, criticality: float, safety_related: bool) -> tuple[float, list[str]]:
    conf = cfg["scoring"]["asset"]
    points = _num(criticality) * _num(conf["criticality_points_per_level"])
    notes = [f"équipement : criticité {_fmt(_num(criticality))} = {_fmt(points)}"]
    if safety_related:
        bonus = _num(conf["safety_related_bonus"])
        points += bonus
        notes.append(f"équipement : lié à la sécurité des personnes +{_fmt(bonus)}")
    return points, notes


def exposure(cfg: dict, internet_exposed: bool, reachable_domains: list[str]) -> tuple[float, list[str]]:
    conf = cfg["scoring"]["exposure"]
    parts: list[tuple[float, str]] = [(0.0, "aucune exposition")]
    if internet_exposed:
        parts.append((_num(conf["internet_exposed"]), "exposé sur Internet"))
    table = conf["reachable_from_domain"]
    for domain in reachable_domains:
        parts.append((_num(table.get(domain)), f"joignable depuis une zone {domain}"))
    points, why = max(parts, key=lambda p: p[0])
    cap = _num(conf["cap"])
    capped = min(cap, points)
    note = f"exposition : {why} = {_fmt(points)}"
    if capped < points:
        note += f", plafonné à {_fmt(cap)}"
    return capped, [note]


def actors_points(cfg: dict, max_likelihood: float) -> tuple[float, list[str]]:
    conf = cfg["scoring"]["actors"]
    raw = _num(conf["points_per_likelihood_level"]) * max_likelihood
    cap = _num(conf["cap"])
    points = min(cap, raw)
    if max_likelihood <= 0:
        return 0.0, ["acteurs : aucun acteur rattaché = 0"]
    note = f"acteurs : vraisemblance maximale {_fmt(max_likelihood)} = {_fmt(raw)}"
    if points < raw:
        note += f", plafonné à {_fmt(cap)}"
    return points, [note]


def priority(cfg: dict, score: int) -> str:
    thresholds = cfg["thresholds"]
    for name in ("critique", "elevee", "moyenne"):
        if name in thresholds and score >= _num(thresholds[name]):
            return name
    return "faible"


def _round_half_up(value: float) -> int:
    return int(math.floor(value + 0.5))


def compute(
    cfg: dict,
    *,
    relevance: str,
    kev_cisa: bool,
    kev_enisa: bool,
    ransomware: bool,
    epss: float | None,
    cvss: float | None,
    criticality: float,
    safety_related: bool,
    internet_exposed: bool,
    reachable_domains: list[str],
    max_likelihood: float,
) -> tuple[int, str, dict]:
    """Renvoie (score entier 0-100, priorité, score_detail)."""
    p_exploit, n1 = exploitation(cfg, kev_cisa, kev_enisa, ransomware, epss)
    p_sev, n2 = severity(cfg, cvss)
    p_asset, n3 = asset_points(cfg, criticality, safety_related)
    p_expo, n4 = exposure(cfg, internet_exposed, reachable_domains)
    p_act, n5 = actors_points(cfg, max_likelihood)
    subtotal = p_exploit + p_sev + p_asset + p_expo + p_act
    multiplier = _num(cfg["scoring"]["relevance_multiplier"].get(relevance, 1.0))
    uncapped = subtotal * multiplier
    score = max(0, min(100, _round_half_up(uncapped)))
    detail = {
        "exploitation": _clean(p_exploit),
        "severity": _clean(p_sev),
        "asset": _clean(p_asset),
        "exposure": _clean(p_expo),
        "actors": _clean(p_act),
        "relevance_multiplier": multiplier,
        "subtotal": _clean(subtotal),
        "score_uncapped": round(uncapped, 2),
        "notes": n1 + n2 + n3 + n4 + n5 + [f"pertinence {relevance} : multiplicateur {multiplier:g}"],
    }
    return score, priority(cfg, score), detail


def _clean(value: float) -> int | float:
    value = round(value, 2)
    return int(value) if float(value).is_integer() else value
