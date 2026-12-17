"""Explication lisible du score et de la pertinence d'une détection.

On relit les paramètres de risque en vigueur (config/risk.yml) pour dire d'où vient chaque terme.
Le calcul lui-même est fait par le moteur : ici on documente, on ne recalcule pas le score.
"""
from __future__ import annotations

from typing import Any

DOMAIN_LABELS = {
    "internet": "Internet", "exchange": "Exchange", "security": "Sécurité", "it": "IT",
    "industrial": "Industriel", "ot-site": "Site OT",
}


def fmt(value: Any) -> str:
    """Nombre à la française : 19,6 ; entier sans décimale ; n/a si absent."""
    if value is None or isinstance(value, bool) or value == "":
        return "non renseigné"
    try:
        x = float(value)
    except (TypeError, ValueError):
        return str(value)
    if x == int(x):
        return str(int(x))
    return f"{x:.2f}".rstrip("0").rstrip(".").replace(".", ",")


def _n(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def relevance_text(rel: str) -> str:
    return {
        "A": "Touché : la version du composant est connue et se trouve dans une plage affectée. "
             "La détection compte pleinement (multiplicateur de pertinence maximal).",
        "B": "À vérifier : le produit correspond mais la version est inconnue, la plage n'est pas comparable "
             "ou la version n'est pas analysable. Le score est réduit tant que la version n'est pas confirmée "
             "sur l'équipement.",
        "C": "Mention : le produit est seulement cité (avis sans CVE, pas de donnée de version). "
             "C'est un signal à investiguer, pas une preuve de vulnérabilité.",
    }.get(rel, "")


def explain_score(f: dict, asset: dict | None, risk: dict, zones: dict, actors: dict) -> list[dict]:
    """Une ligne par terme du score : clé, libellé, points, explication."""
    detail = f.get("score_detail") if isinstance(f.get("score_detail"), dict) else {}
    sc = risk.get("scoring") if isinstance(risk.get("scoring"), dict) else {}
    kev = f.get("kev") or {}
    rows: list[dict] = []

    # exploitation
    ex = sc.get("exploitation") if isinstance(sc.get("exploitation"), dict) else {}
    parts = []
    p_cisa, p_enisa = ex.get("kev_cisa"), ex.get("kev_enisa")
    parts.append("KEV CISA : " + ("oui" + (f" ({fmt(p_cisa)} pts)" if p_cisa is not None else "") if kev.get("cisa") else "non"))
    parts.append("KEV ENISA : " + ("oui" + (f" ({fmt(p_enisa)} pts)" if p_enisa is not None else "") if kev.get("enisa") else "non"))
    epss = f.get("epss_v")
    if epss is None:
        parts.append("EPSS : inconnu")
    else:
        tier = None
        tiers = [t for t in (ex.get("epss") or []) if isinstance(t, dict) and _n(t.get("min")) is not None]
        for t in sorted(tiers, key=lambda t: -_n(t["min"])):
            if epss >= _n(t["min"]):
                tier = t
                break
        parts.append(f"EPSS : {fmt(round(epss * 100, 1))} %" + (f" (palier à {fmt(tier.get('points'))} pts)" if tier else " (sous le premier palier)"))
    parts.append("ransomware connu : " + ("oui" + (f" (+{fmt(ex.get('ransomware_known'))} pts)" if ex.get("ransomware_known") is not None else "") if kev.get("ransomware") else "non"))
    rows.append({
        "key": "exploitation", "label": "Exploitation", "points": detail.get("exploitation"),
        "text": "On retient la valeur la plus haute entre KEV CISA, KEV ENISA et palier EPSS, plus le bonus ransomware. "
                + " ; ".join(parts) + ".",
    })

    # sévérité
    sev = sc.get("severity") if isinstance(sc.get("severity"), dict) else {}
    cvss = f.get("cvss_v")
    if cvss is None:
        t = "CVSS absent : 0 point."
    else:
        per, mx = sev.get("cvss_points_per_unit"), sev.get("cvss_max_points")
        t = f"CVSS {fmt(cvss)}" + (f" x {fmt(per)} pts" if per is not None else "") + (f", plafonné à {fmt(mx)} pts" if mx is not None else "") + "."
    rows.append({"key": "severity", "label": "Sévérité", "points": detail.get("severity"), "text": t})

    # criticité de l'équipement
    sa = sc.get("asset") if isinstance(sc.get("asset"), dict) else {}
    if asset:
        crit = asset.get("criticality")
        per = sa.get("criticality_points_per_level")
        t = f"Criticité de l'équipement : {fmt(crit)} sur 5" + (f" x {fmt(per)} pts par niveau" if per is not None else "")
        if asset.get("safety_related"):
            t += " ; équipement lié à la sécurité des personnes" + (f" (+{fmt(sa.get('safety_related_bonus'))} pts)" if sa.get("safety_related_bonus") is not None else "")
        t += "."
    else:
        t = "Équipement absent de l'inventaire actuel : détail non reconstructible."
    rows.append({"key": "asset", "label": "Criticité de l'équipement", "points": detail.get("asset"), "text": t})

    # exposition
    exp = sc.get("exposure") if isinstance(sc.get("exposure"), dict) else {}
    bits = []
    if asset:
        if asset.get("internet_exposed"):
            bits.append("exposé sur Internet" + (f" ({fmt(exp.get('internet_exposed'))} pts)" if exp.get("internet_exposed") is not None else ""))
        rf = exp.get("reachable_from_domain") if isinstance(exp.get("reachable_from_domain"), dict) else {}
        for zid in asset.get("reachable_from", []):
            z = zones.get(zid)
            dom = z["domain"] if z else ""
            pts = rf.get(dom)
            txt = f"joignable depuis {z['name'] if z else zid}"
            if dom:
                txt += f" (domaine {DOMAIN_LABELS.get(dom, dom)}"
                txt += f", {fmt(pts)} pts)" if pts is not None else ")"
            bits.append(txt)
    t = ("Atteignabilité : " + " ; ".join(bits) + ". On garde la valeur la plus haute" if bits
         else "Aucune exposition déclarée dans l'inventaire")
    if exp.get("cap") is not None:
        t += f", plafonnée à {fmt(exp.get('cap'))} pts"
    t += "."
    rows.append({"key": "exposure", "label": "Exposition", "points": detail.get("exposure"), "text": t})

    # acteurs
    sa2 = sc.get("actors") if isinstance(sc.get("actors"), dict) else {}
    liked = []
    for a in f.get("actors") or []:
        known = actors.get(str(a.get("id")))
        lk = _n(known.get("likelihood")) if known else None
        if lk is not None:
            liked.append((lk, known["name"]))
    if liked:
        lk, name = max(liked)
        per = sa2.get("points_per_likelihood_level")
        t = f"Acteur le plus probable : {name} (vraisemblance {fmt(lk)} sur 4)" + (f" x {fmt(per)} pts par niveau" if per is not None else "")
        t += (f", plafonné à {fmt(sa2.get('cap'))} pts." if sa2.get("cap") is not None else ".")
    else:
        t = "Aucun acteur de menace rattaché : 0 point."
    rows.append({"key": "actors", "label": "Acteurs de menace", "points": detail.get("actors"), "text": t})

    # pertinence
    mult = detail.get("relevance_multiplier")
    rel = f.get("relevance")
    rows.append({
        "key": "relevance_multiplier", "label": "Multiplicateur de pertinence", "points": None, "multiplier": mult,
        "text": f"Pertinence {rel} : la somme des termes ci-dessus est multipliée par {fmt(mult)}.",
    })
    return rows
