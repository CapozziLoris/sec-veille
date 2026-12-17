"""Techniques MITRE ATT&CK et sources des acteurs, préparées pour le site. Voir docs/CONTRAT.md, section 15.

Tout ce qui est lu est traité comme non fiable : l'échappement HTML est fait par Jinja2, les adresses ne sont
jamais reprises telles quelles dans un lien sans passer par ``safe_http`` (http et https seulement).
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

TECHNIQUE_RE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
MITRE_BASE = "https://attack.mitre.org/techniques/"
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
    return {"present": present, "all": items, "idx": idx}


def _entry(tid: str, name: str, tactic: str, note: str, url: str | None, cataloged: bool) -> dict[str, Any]:
    return {
        "id": tid, "name": name, "tactic": tactic, "note": note,
        "url": url or mitre_url(tid), "cataloged": cataloged, "label": technique_label(tid, name),
        "actors": [], "scenarios": [],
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
