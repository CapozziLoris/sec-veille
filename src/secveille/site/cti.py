"""Techniques MITRE ATT&CK et sources des acteurs, préparées pour le site. Voir docs/CONTRAT.md, section 15.

Tout ce qui est lu est traité comme non fiable : l'échappement HTML est fait par Jinja2, les adresses ne sont
jamais reprises telles quelles dans un lien sans passer par ``safe_http`` (http et https seulement).
"""
from __future__ import annotations

import re
from datetime import date, datetime
from typing import Any
from urllib.parse import urlsplit

TECHNIQUE_RE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
MITRE_BASE = "https://attack.mitre.org/techniques/"
MITIGATION_BASE = "https://attack.mitre.org/mitigations/"
DETECTION_BASE = "https://attack.mitre.org/detectionstrategies/"
MITIGATION_RE = re.compile(r"^M[0-9]{4}$")
DETECTION_RE = re.compile(r"^(DET|DS)[0-9]{4}$")
ACTIONS_PAGE = "actions-cti.html"
SOURCE_LABEL_MAX = 60


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def safe_http(value: Any) -> str | None:
    """Adresse http(s) sans caractère dangereux, sinon None (jamais de javascript: ni data:)."""
    v = _text(value)
    if v.lower().startswith(("http://", "https://")) and not any(c in v for c in ' <>"\'\n\r\t'):
        return v
    return None


def mitre_url(tid: str) -> str | None:
    """Page MITRE d'une technique : T0855 donne .../techniques/T0855/, T1190.001 donne .../techniques/T1190/001/."""
    if not TECHNIQUE_RE.match(tid):
        return None
    return MITRE_BASE + tid.replace(".", "/") + "/"


def mitigation_url(mid: str) -> str | None:
    """Page MITRE d'une mesure : M0930 donne .../mitigations/M0930/."""
    return MITIGATION_BASE + mid + "/" if MITIGATION_RE.match(mid) else None


def detection_url(did: str) -> str | None:
    """Page MITRE d'une stratégie de détection (DET0727). Les anciennes sources de données (DS0029) n'ont pas de lien."""
    return DETECTION_BASE + did + "/" if re.match(r"^DET[0-9]{4}$", did) else None


def fr_date(value: Any) -> str:
    """Date AAAA-MM-JJ (texte, date ou datetime) affichée en JJ/MM/AAAA ; texte inchangé s'il n'a pas ce format, vide si absent."""
    if isinstance(value, (date, datetime)):
        return value.strftime("%d/%m/%Y")
    v = _text(value)
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})(?![0-9])", v)
    return f"{m.group(3)}/{m.group(2)}/{m.group(1)}" if m else v


def technique_label(tid: str, name: str | None) -> str:
    return f"{tid} · {name}" if name else tid


def build_techniques(catalogue_doc: Any, actors: dict[str, dict], scenarios: list[dict], risks_href: str) -> dict[str, Any]:
    """Construit le catalogue affichable et rattache ``technique_items`` à chaque acteur et à chaque scénario.

    ``catalogue_doc`` : contenu de cti/techniques.yml (None si absent). Une technique citée mais absente du
    catalogue est affichée avec son seul identifiant et le lien MITRE par défaut. Retourne
    ``{"present", "all", "idx"}`` ; ``all`` est trié par identifiant.
    """
    idx: dict[str, dict] = {}
    present = catalogue_doc is not None
    doc = catalogue_doc if isinstance(catalogue_doc, dict) else {}
    for raw in _as_list(doc.get("techniques")):
        if not isinstance(raw, dict) or not _text(raw.get("id")):
            continue
        tid = _text(raw.get("id"))
        if tid in idx:
            continue  # doublon : le premier gagne (refusé par validate)
        idx[tid] = _entry(tid, _text(raw.get("name")), _text(raw.get("tactic")), _text(raw.get("note")),
                          safe_http(raw.get("url")), cataloged=True)
        idx[tid].update(
            mitigations=_mitigations(raw.get("mitigations")), detections=_detections(raw.get("detections")),
            reviewed=_text(raw.get("reviewed")), reviewed_fr=fr_date(raw.get("reviewed")),
            replaced_by=_text(raw.get("replaced_by")) if TECHNIQUE_RE.match(_text(raw.get("replaced_by"))) else "",
        )

    def resolve(tids: list[str]) -> list[dict]:
        out = []
        for tid in dict.fromkeys(tids):
            if tid not in idx:
                idx[tid] = _entry(tid, "", "", "", None, cataloged=False)
            out.append(idx[tid])
        return out

    for actor in sorted(actors.values(), key=lambda a: (str(a["name"]).lower(), a["id"])):
        actor["technique_items"] = resolve(actor["techniques"])
        for t in actor["technique_items"]:
            t["actors"].append({"id": actor["id"], "name": actor["name"], "href": actor["href"], "status": actor["status"]})
    for sc in scenarios:
        sc["technique_items"] = resolve(sc["techniques"])
        for t in sc["technique_items"]:
            t["scenarios"].append({"id": sc["id"], "name": sc["name"], "href": f"{risks_href}#{sc['anchor']}"})

    items = sorted(idx.values(), key=lambda t: t["id"])
    return {
        "present": present, "all": items, "idx": idx,
        "imported": _text(doc.get("imported")), "imported_fr": fr_date(doc.get("imported")),
        "attack_version": _text(doc.get("attack_version")),
        "has_mitigations": any(t["mitigations"] for t in items),
        "has_reviews": any(t["reviewed"] for t in items),
    }


def _entry(tid: str, name: str, tactic: str, note: str, url: str | None, cataloged: bool) -> dict[str, Any]:
    return {
        "id": tid, "name": name, "tactic": tactic, "note": note,
        "url": url or mitre_url(tid), "cataloged": cataloged, "label": technique_label(tid, name),
        "actors": [], "scenarios": [],
        "mitigations": [], "detections": [], "reviewed": "", "reviewed_fr": "", "replaced_by": "",
    }


def _mitigations(raw: Any) -> list[dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for x in _as_list(raw):
        if not isinstance(x, dict):
            continue
        mid = _text(x.get("id"))
        if not MITIGATION_RE.match(mid) or mid in out:
            continue
        out[mid] = {"id": mid, "name": _text(x.get("name")) or mid, "note": _text(x.get("note")), "url": mitigation_url(mid)}
    return list(out.values())


def _detections(raw: Any) -> list[dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for x in _as_list(raw):
        if not isinstance(x, dict):
            continue
        did = _text(x.get("id"))
        if not DETECTION_RE.match(did) or did in out:
            continue
        out[did] = {"id": did, "name": _text(x.get("name")) or did, "url": detection_url(did)}
    return list(out.values())


# M0816 « Mitigation Limited or Not Effective » : MITRE dit que la technique est difficile à contrer par des
# contrôles préventifs. Ce n'est pas une action : elle compte comme technique sans mesure préventive.
NOT_AN_ACTION = "M0816"


def aggregate_mitigations(technique_items: list[dict]) -> dict[str, Any]:
    """Mesures MITRE d'un acteur ou d'un scénario : dédoublonnées, avec les techniques que chacune couvre.

    Tri : nombre de techniques couvertes décroissant, puis identifiant de la mesure. ``without`` liste les techniques
    sans aucune mesure relevée (non cataloguées comprises). Ne produit que des données issues du catalogue.
    """
    items = sorted({t["id"]: t for t in technique_items}.values(), key=lambda t: t["id"])
    by_m: dict[str, dict[str, Any]] = {}
    for t in items:
        for mit in t["mitigations"]:
            if mit["id"] == NOT_AN_ACTION:
                continue
            e = by_m.setdefault(mit["id"], {"id": mit["id"], "name": mit["name"], "url": mit["url"], "note": "", "techniques": []})
            e["techniques"].append(t["id"])
            if not e["note"] and mit["note"]:
                e["note"] = mit["note"]
    total = len(items)
    rows = sorted(by_m.values(), key=lambda e: (-len(e["techniques"]), e["id"]))
    for e in rows:
        e["covered"] = len(e["techniques"])
        e["total"] = total
    return {"mitigations": rows, "total": total, "without": [t["id"] for t in items if not any(m["id"] != NOT_AN_ACTION for m in t["mitigations"])]}


def build_actions(techniques: dict[str, Any], actors: list[dict], scenarios: list[dict], risks_href: str) -> dict[str, Any]:
    """Page Actions CTI : agrégat des mesures MITRE par acteur et par scénario (ayant au moins une technique).

    Attache aussi ``mitigation_agg`` à chaque acteur et scénario (vide sans technique). À appeler après ``build_techniques``.
    """
    def entry(kind: str, obj: dict, href: str, anchor: str) -> dict[str, Any]:
        agg = aggregate_mitigations(obj["technique_items"])
        obj["mitigation_agg"] = agg
        return {
            "kind": kind, "id": obj["id"], "name": obj["name"], "href": href, "anchor": anchor,
            "analysis": _text(obj.get("last_review")), "analysis_fr": fr_date(obj.get("last_review")), **agg,
        }

    actor_rows, scenario_rows = [], []
    for a in actors:
        e = entry("actor", a, a["href"], "a-" + a["slug"])
        if e["total"]:
            actor_rows.append(e)
    for sc in scenarios:
        e = entry("scenario", sc, f"{risks_href}#{sc['anchor']}", "s-" + sc["anchor"])
        if e["total"]:
            scenario_rows.append(e)
    return {
        "actors": actor_rows, "scenarios": scenario_rows, "href": ACTIONS_PAGE,
        "imported": techniques["imported"], "imported_fr": techniques["imported_fr"],
        "attack_version": techniques["attack_version"], "catalogue": techniques["present"],
    }


def source_items(sources: list[str]) -> list[dict[str, Any]]:
    """Sources d'un acteur : texte court (domaine et chemin raccourci), lien complet si l'adresse est sûre."""
    out = []
    for raw in dict.fromkeys(sources):
        link = safe_http(raw)
        out.append({"text": raw, "label": _short(link) if link else raw, "link": link})
    return out


def _short(url: str) -> str:
    parts = urlsplit(url)
    host = (parts.hostname or parts.netloc).lower()
    if host.startswith("www."):
        host = host[4:]
    path = parts.path.rstrip("/")
    label = host + path
    if len(label) > SOURCE_LABEL_MAX:
        label = label[: SOURCE_LABEL_MAX - 3].rstrip("/.-_") + "..."
    return label
