"""Chargement des données et construction du modèle de présentation du site.

Tout ce qui est lu (YAML du dépôt, JSON générés) est traité comme non fiable :
valeurs manquantes tolérées, types inattendus ignorés. L'échappement HTML est fait
par Jinja2 (autoescape), jamais ici.
"""
from __future__ import annotations

import json
import re
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from .cti import build_actions, build_techniques, source_items
from .explain import explain_score, relevance_text
from .risks import build_risks

PRIORITIES = ("critique", "elevee", "moyenne", "faible")
RESOLVED_STATUSES = {"patched", "accepted", "not_applicable"}
STALE_INVENTORY_DAYS = 90  # constante du code (contrat, section 5)


# --------------------------------------------------------------------------- utilitaires

def slugify(text: Any) -> str:
    s = re.sub(r"[^a-z0-9._-]+", "-", str(text).lower()).strip("-._")
    return s or "x"


class Slugger:
    """Noms de fichiers uniques et sûrs (les identifiants de détection contiennent « :: »)."""

    def __init__(self) -> None:
        self._seen: dict[str, set[str]] = {}

    def make(self, namespace: str, text: Any) -> str:
        seen = self._seen.setdefault(namespace, set())
        base = slugify(text)
        slug, i = base, 2
        while slug in seen:
            slug = f"{base}-{i}"
            i += 1
        seen.add(slug)
        return slug


def parse_date(value: Any) -> date | None:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text).date()
    except ValueError:
        pass
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _read_yaml(path: Path, root: Path, warnings: list[str]) -> Any:
    if not path.is_file():
        return None
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except (OSError, yaml.YAMLError, UnicodeDecodeError) as exc:
        warnings.append(f"{path.relative_to(root).as_posix()} : fichier illisible ({exc.__class__.__name__})")
        return None


def _read_json(path: Path, root: Path, warnings: list[str]) -> Any:
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8-sig")
        if not text.strip():
            return None
        return json.loads(text)
    except (OSError, ValueError) as exc:
        warnings.append(f"{path.relative_to(root).as_posix()} : fichier illisible ({exc.__class__.__name__})")
        return None


def _num(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value).replace(",", "."))
    except ValueError:
        return None


# --------------------------------------------------------------------------- chargement

def load_all(root: Path) -> dict[str, Any]:
    warnings: list[str] = []
    sites_doc = _as_dict(_read_yaml(root / "inventory" / "sites.yml", root, warnings))
    sites = [s for s in _as_list(sites_doc.get("sites")) if isinstance(s, dict) and s.get("id")]
    zones = [z for z in _as_list(sites_doc.get("zones")) if isinstance(z, dict) and z.get("id")]

    assets: list[dict] = []
    assets_dir = root / "inventory" / "assets"
    if assets_dir.is_dir():
        for path in sorted(list(assets_dir.glob("*.yml")) + list(assets_dir.glob("*.yaml"))):
            doc = _as_dict(_read_yaml(path, root, warnings))
            assets.extend(a for a in _as_list(doc.get("assets")) if isinstance(a, dict) and a.get("id"))

    actors_doc = _as_dict(_read_yaml(root / "cti" / "actors.yml", root, warnings))
    actors = [a for a in _as_list(actors_doc.get("actors")) if isinstance(a, dict) and a.get("id")]

    risk = _as_dict(_read_yaml(root / "config" / "risk.yml", root, warnings))
    # Matrice des risques : fichier facultatif (None = absent ; {} = présent mais vide ou illisible).
    risks_path = root / "cti" / "risques.yml"
    risks_doc = (_read_yaml(risks_path, root, warnings) or {}) if risks_path.is_file() else None
    # Catalogue des techniques MITRE : fichier facultatif (None = absent ; {} = présent mais vide ou illisible).
    techniques_path = root / "cti" / "techniques.yml"
    techniques_doc = (_read_yaml(techniques_path, root, warnings) or {}) if techniques_path.is_file() else None
    sources_doc = _as_dict(_read_yaml(root / "config" / "sources.yml", root, warnings))
    sources_cfg = [s for s in _as_list(sources_doc.get("sources")) if isinstance(s, dict) and s.get("id")]

    findings_doc = _read_json(root / "data" / "findings.json", root, warnings)
    status_doc = _read_json(root / "data" / "feeds" / "status.json", root, warnings)
    if findings_doc is not None and not isinstance(findings_doc, dict):
        warnings.append("data/findings.json : structure inattendue")
        findings_doc = None
    if status_doc is not None and not isinstance(status_doc, dict):
        warnings.append("data/feeds/status.json : structure inattendue")
        status_doc = None

    docs: list[dict] = []
    docs_dir = root / "docs"
    if docs_dir.is_dir():
        for path in sorted(docs_dir.glob("*.md")):
            try:
                docs.append({"name": path.name, "stem": path.stem, "text": path.read_text(encoding="utf-8-sig")})
            except (OSError, UnicodeDecodeError):
                warnings.append(f"docs/{path.name} : fichier illisible")

    return {
        "sites": sites, "zones": zones, "assets": assets, "actors": actors, "risk": risk, "risks_doc": risks_doc,
        "techniques_doc": techniques_doc, "sources_cfg": sources_cfg, "findings_doc": findings_doc, "status_doc": status_doc,
        "docs": docs, "warnings": warnings,
    }


# --------------------------------------------------------------------------- bandeau de fraîcheur

def build_sources_state(raw: dict[str, Any]) -> dict[str, Any]:
    """État des sources : liste triée et résumé pour le bandeau de chaque page."""
    status_doc = raw["status_doc"]
    findings_doc = raw["findings_doc"]
    cfg = {str(s["id"]): s for s in raw["sources_cfg"]}
    known: dict[str, dict] = {}
    origin = None
    if status_doc and isinstance(status_doc.get("sources"), dict):
        known = {str(k): v for k, v in status_doc["sources"].items() if isinstance(v, dict)}
        origin = "status"
    elif findings_doc and isinstance(_as_dict(findings_doc.get("inputs")).get("feeds"), dict):
        known = {str(k): v for k, v in findings_doc["inputs"]["feeds"].items() if isinstance(v, dict)}
        origin = "findings"

    rows: list[dict] = []
    for sid, st in known.items():
        c = cfg.get(sid, {})
        ok = st.get("ok", True) is not False
        stale = bool(st.get("stale"))
        state = "echec" if not ok else ("retard" if stale else "ok")
        rows.append({
            "id": sid, "name": c.get("name") or sid, "state": state, "ok": ok, "stale": stale,
            "fetched_at": st.get("fetched_at"), "age_hours": _num(st.get("age_hours")),
            "count": st.get("count"), "error": st.get("error"),
            "stale_after_hours": c.get("stale_after_hours"), "missing": False,
        })
    # Sources activées mais absentes de l'état : jamais collectées.
    if origin is not None:
        for sid, c in cfg.items():
            if sid not in known and c.get("enabled", True) is not False:
                rows.append({
                    "id": sid, "name": c.get("name") or sid, "state": "absente", "ok": False, "stale": False,
                    "fetched_at": None, "age_hours": None, "count": None, "error": None,
                    "stale_after_hours": c.get("stale_after_hours"), "missing": True,
                })
    order = {"echec": 0, "retard": 1, "absente": 2, "ok": 3}
    rows.sort(key=lambda r: (order[r["state"]], r["id"]))
    problems = [r for r in rows if r["state"] != "ok"]
    dates = [r["fetched_at"] for r in rows if isinstance(r.get("fetched_at"), str)]

    if origin is None:
        level, headline = "inconnu", ("Fraîcheur des sources inconnue : aucun état de collecte disponible. "
                                      "Lancer secveille fetch.")
    elif problems:
        n_fail = sum(1 for r in problems if r["state"] == "echec")
        n_late = sum(1 for r in problems if r["state"] == "retard")
        n_abs = sum(1 for r in problems if r["state"] == "absente")
        bits = []
        if n_fail:
            bits.append(f"{n_fail} en échec")
        if n_late:
            bits.append(f"{n_late} en retard")
        if n_abs:
            bits.append(f"{n_abs} jamais collectée(s)")
        level, headline = "alerte", "Attention, sources à problème : " + ", ".join(bits) + "."
    elif not rows:
        level, headline = "inconnu", "Aucune source collectée pour le moment. Lancer secveille fetch."
    else:
        level, headline = "ok", f"Sources à jour : {len(rows)} sur {len(rows)}."
    return {
        "rows": rows, "problems": problems, "level": level, "headline": headline,
        "last_fetch": max(dates) if dates else None,
        "generated_at": (status_doc or {}).get("generated_at"), "origin": origin,
    }


# --------------------------------------------------------------------------- modèle principal

def _summ(findings: list[dict]) -> dict[str, Any]:
    by = {p: {"total": 0, "open": 0} for p in PRIORITIES}
    for f in findings:
        by[f["prio"]]["total"] += 1
        if not f["resolved"]:
            by[f["prio"]]["open"] += 1
    return {
        "total": len(findings), "open": sum(1 for f in findings if not f["resolved"]),
        "by": by,
    }


def _top_priority(findings: list[dict]) -> str | None:
    opens = [f["prio"] for f in findings if not f["resolved"]]
    for p in PRIORITIES:
        if p in opens:
            return p
    return None


def build_model(root: Path, today: date | None = None) -> dict[str, Any]:
    raw = load_all(root)
    risk = raw["risk"]
    ot_domains = set(map(str, _as_list(risk.get("ot_domains")))) or {"industrial", "ot-site"}
    slugger = Slugger()
    fdoc = raw["findings_doc"]
    ref_day = parse_date((fdoc or {}).get("generated_at")) or today or date.today()

    # ---- sites et zones
    sites: dict[str, dict] = {}
    for s in raw["sites"]:
        sid = str(s["id"])
        sites[sid] = {**s, "id": sid, "name": s.get("name") or sid, "slug": slugify(sid),
                      "href": f"sites/{slugify(sid)}.html", "zones": [], "assets": []}
    zones: dict[str, dict] = {}
    for z in raw["zones"]:
        zid = str(z["id"])
        site = str(z.get("site")) if z.get("site") is not None else None
        zone = {**z, "id": zid, "name": z.get("name") or zid, "site": site, "anchor": "z-" + slugify(zid),
                "domain": str(z.get("domain") or ""), "assets": [], "findings": []}
        zone["href"] = (f"sites/{slugify(site)}.html#{zone['anchor']}" if site in sites else None)
        zones[zid] = zone
        if site in sites:
            sites[site]["zones"].append(zone)

    # ---- actors
    actors: dict[str, dict] = {}
    for a in raw["actors"]:
        aid = str(a["id"])
        targets = _as_dict(a.get("targets"))
        actors[aid] = {
            **a, "id": aid, "name": a.get("name") or aid, "slug": slugify(aid),
            "href": f"acteurs/{slugify(aid)}.html", "status": a.get("status") or "draft",
            "aliases": [str(x) for x in _as_list(a.get("aliases"))],
            "examples": [str(x) for x in _as_list(a.get("examples")) if str(x).strip()],
            "vectors": [str(x) for x in _as_list(a.get("vectors"))],
            "techniques": [str(x) for x in _as_list(a.get("techniques"))],
            "exploited_cves": [str(x) for x in _as_list(a.get("exploited_cves"))],
            "sources": [str(x) for x in _as_list(a.get("sources"))],
            "source_items": source_items([str(x) for x in _as_list(a.get("sources")) if str(x).strip()]),
            "t_sectors": [str(x) for x in _as_list(targets.get("sectors"))],
            "t_products": [str(x) for x in _as_list(targets.get("products"))],
            "t_kinds": [str(x) for x in _as_list(targets.get("asset_kinds"))],
            "findings": [],
        }

    # ---- équipements
    assets: dict[str, dict] = {}
    for raw_a in raw["assets"]:
        aid = str(raw_a["id"])
        if aid in assets:
            continue
        ifaces = [i for i in _as_list(raw_a.get("interfaces")) if isinstance(i, dict)]
        zone_ids: list[str] = []
        for i in ifaces:
            zid = i.get("zone")
            if zid is not None and str(zid) not in zone_ids:
                zone_ids.append(str(zid))
        site_id = str(raw_a.get("site")) if raw_a.get("site") is not None else None
        comps = []
        for c in _as_list(raw_a.get("components")):
            if not isinstance(c, dict):
                continue
            cc = {**c, "id": str(c.get("id") or "composant")}
            vendor, product = c.get("vendor"), c.get("product")
            cc["identified"] = bool(c.get("cpe")) or bool(vendor and product)
            cc["has_version"] = c.get("version") not in (None, "")
            obs = parse_date(c.get("observed"))
            cc["age_days"] = (ref_day - obs).days if obs else None
            cc["never_observed"] = obs is None
            cc["stale"] = cc["age_days"] is not None and cc["age_days"] > STALE_INVENTORY_DAYS
            assets_flags = []
            if not cc["identified"]:
                assets_flags.append("à identifier")
            if cc["never_observed"]:
                assets_flags.append("jamais relevé")
            if cc["stale"]:
                assets_flags.append("relevé ancien")
            cc["flags"] = assets_flags
            comps.append(cc)
        asset = {
            **raw_a, "id": aid, "name": raw_a.get("name") or aid, "slug": slugger.make("asset", aid),
            "site": site_id, "interfaces": ifaces, "components": comps, "zone_ids": zone_ids,
            "tags": [str(t) for t in _as_list(raw_a.get("tags"))],
            "reachable_from": [str(r) for r in _as_list(raw_a.get("reachable_from"))],
            "findings": [], "blind_spots": [],
        }
        asset["href"] = f"equipements/{asset['slug']}.html"
        asset["site_name"] = sites[site_id]["name"] if site_id in sites else (site_id or "Inconnu")
        asset["site_href"] = sites[site_id]["href"] if site_id in sites else None
        asset["zones"] = [
            {"id": z, "name": zones[z]["name"] if z in zones else z,
             "href": zones[z]["href"] if z in zones else None,
             "domain": zones[z]["domain"] if z in zones else ""}
            for z in zone_ids
        ]
        asset["context"] = "ot" if any(z["domain"] in ot_domains for z in asset["zones"]) else "it"
        asset["reach"] = [
            {"id": z, "name": zones[z]["name"] if z in zones else z,
             "domain": zones[z]["domain"] if z in zones else "",
             "href": zones[z]["href"] if z in zones else None}
            for z in asset["reachable_from"]
        ]
        asset["n_components"] = len(comps)
        asset["n_unidentified"] = sum(1 for c in comps if not c["identified"])
        assets[aid] = asset
        if site_id in sites:
            sites[site_id]["assets"].append(asset)
        for zid in zone_ids:
            if zid in zones:
                zones[zid]["assets"].append(asset)

    # ---- détections
    findings: list[dict] = []
    f_state = "absent"
    if fdoc is not None:
        f_state = "ok" if isinstance(fdoc.get("findings"), list) else "invalide"
    raw_findings = [f for f in _as_list((fdoc or {}).get("findings")) if isinstance(f, dict)]
    for rf in raw_findings:
        f = dict(rf)
        fid = str(f.get("id") or f"{f.get('vuln_id', 'detection')}::{f.get('asset_id', '')}::{f.get('component_id', '')}")
        f["id"] = fid
        for key in ("asset_id", "component_id", "action", "action_text", "target_days", "first_seen", "relevance_reason"):
            f.setdefault(key, None)
        f["slug"] = slugger.make("finding", fid)
        f["href"] = f"detections/{f['slug']}.html"
        f["vuln_id"] = str(f.get("vuln_id") or fid.split("::")[0])
        f["title"] = str(f.get("title") or f["vuln_id"])
        f["prio"] = f.get("priority") if f.get("priority") in PRIORITIES else "faible"
        f["score"] = int(_num(f.get("score")) or 0)
        f["relevance"] = f.get("relevance") if f.get("relevance") in ("A", "B", "C") else "C"
        f["status"] = str(f.get("status") or "open")
        f["status_detail"] = _as_dict(f.get("status_detail"))
        f["resolved"] = f["status"] in RESOLVED_STATUSES
        kev = _as_dict(f.get("kev"))
        f["kev"] = {"cisa": bool(kev.get("cisa")), "enisa": bool(kev.get("enisa")), "ransomware": bool(kev.get("ransomware"))}
        f["kev_any"] = f["kev"]["cisa"] or f["kev"]["enisa"]
        f["cvss_v"] = _num(f.get("cvss"))
        f["epss_v"] = _num(f.get("epss"))
        f["references"] = [r for r in _as_list(f.get("references")) if isinstance(r, dict)]
        f["fixed_in"] = [str(x) for x in _as_list(f.get("fixed_in"))]
        f["mitigations"] = [str(x) for x in _as_list(f.get("mitigations"))]
        f["aliases"] = [str(x) for x in _as_list(f.get("aliases"))]
        aid = str(f.get("asset_id")) if f.get("asset_id") is not None else None
        asset = assets.get(aid) if aid else None
        f["asset"] = asset
        f["asset_name"] = asset["name"] if asset else (aid or "Inconnu")
        f["asset_href"] = asset["href"] if asset else None
        f["site_id"] = asset["site"] if asset else None
        f["site_name"] = asset["site_name"] if asset else "Inconnu"
        f["site_href"] = asset["site_href"] if asset else None
        f["zones"] = asset["zones"] if asset else []
        ctx = str(f.get("context") or "").lower()
        f["ctx"] = ctx if ctx in ("it", "ot") else (asset["context"] if asset else "it")
        comp = None
        if asset:
            comp = next((c for c in asset["components"] if c["id"] == str(f.get("component_id"))), None)
        f["component"] = comp
        facts = []
        for a in _as_list(f.get("actors")):
            if not isinstance(a, dict) or not a.get("id"):
                continue
            actor = actors.get(str(a["id"]))
            facts.append({
                "id": str(a["id"]), "name": actor["name"] if actor else str(a["id"]),
                "href": actor["href"] if actor else None,
                "status": a.get("status") or (actor["status"] if actor else "draft"),
                "reason": a.get("reason") or "", "likelihood": actor.get("likelihood") if actor else None,
            })
            if actor:
                actor["findings"].append(f)
        f["actors"] = facts
        f["actor_ids"] = [a["id"] for a in facts]
        fs = parse_date(f.get("first_seen"))
        td = _num(f.get("target_days"))
        f["due"] = (fs + timedelta(days=int(td))).isoformat() if fs and td else None
        f["overdue"] = bool(fs and td and not f["resolved"] and fs + timedelta(days=int(td)) < ref_day)
        policy = _as_dict(_as_dict(risk.get("remediation_policy")).get(f["ctx"])).get(f["prio"])
        f["policy_note"] = _as_dict(policy).get("note")
        f["policy_days"] = _as_dict(policy).get("target_days")
        f["score_rows"] = explain_score(f, asset, risk, zones, actors)
        f["relevance_explained"] = relevance_text(f["relevance"])
        f["search"] = " ".join(str(x) for x in [
            f["vuln_id"], f["title"], f["asset_name"], aid or "", f["site_name"],
            " ".join(z["name"] for z in f["zones"]), " ".join(a["name"] for a in facts),
            " ".join(f["aliases"]),
        ]).lower()
        findings.append(f)
        if asset:
            asset["findings"].append(f)
            for z in asset["zone_ids"]:
                if z in zones:
                    zones[z]["findings"].append(f)
    findings.sort(key=lambda x: (-x["score"], x["id"]))
    for coll in (a["findings"] for a in actors.values()):
        coll.sort(key=lambda x: (-x["score"], x["id"]))

    for a in assets.values():
        a["summary"] = _summ(a["findings"])
        a["top_priority"] = _top_priority(a["findings"])
    for z in zones.values():
        z["summary"] = _summ(z["findings"])
    for s in sites.values():
        sf = [f for f in findings if f["site_id"] == s["id"]]
        s["findings"] = sf
        s["summary"] = _summ(sf)
        s["no_zone_assets"] = [a for a in s["assets"] if not a["zone_ids"]]
        s["n_blind"] = 0
    for ac in actors.values():
        ac["summary"] = _summ(ac["findings"])

    # ---- angles morts
    blind: list[dict] = []
    if isinstance(_as_dict(fdoc).get("blind_spots"), list):
        blind_origin = "moteur"
        for b in fdoc["blind_spots"]:
            if not isinstance(b, dict):
                continue
            aid = str(b.get("asset_id")) if b.get("asset_id") is not None else None
            blind.append({"asset_id": aid, "component_id": b.get("component_id"), "reason": str(b.get("reason") or "")})
    else:
        blind_origin = "inventaire"
        for a in assets.values():
            if not a["components"]:
                blind.append({"asset_id": a["id"], "component_id": None, "reason": "aucun composant décrit"})
            for c in a["components"]:
                reasons = []
                if not c["identified"]:
                    reasons.append("marque et produit inconnus")
                    if not c["has_version"]:
                        reasons.append("version inconnue")
                elif c["stale"]:
                    reasons.append(f"relevé ancien ({c['age_days']} jours)")
                if reasons:
                    blind.append({"asset_id": a["id"], "component_id": c["id"], "reason": ", ".join(reasons)})
    for b in blind:
        a = assets.get(b["asset_id"]) if b["asset_id"] else None
        b["asset"] = a
        b["asset_name"] = a["name"] if a else (b["asset_id"] or "Inconnu")
        b["asset_href"] = a["href"] if a else None
        b["site_name"] = a["site_name"] if a else "Inconnu"
        b["site_id"] = a["site"] if a else None
        if a:
            a["blind_spots"].append(b)
    for s in sites.values():
        s["n_blind"] = sum(1 for b in blind if b["site_id"] == s["id"])
    for z in zones.values():
        z["n_blind"] = sum(1 for a in z["assets"] for _ in a["blind_spots"])
    blind.sort(key=lambda b: (b["site_name"], b["asset_name"], str(b["component_id"])))

    quality = _quality(assets, sites)

    # ---- page d'accueil
    watch = [f for f in findings if not f["resolved"] and (f["prio"] == "critique" or f["kev_any"])]
    summary = _summ(findings)
    sources = build_sources_state(raw)

    docs = []
    for d in raw["docs"]:
        m = re.search(r"^#\s+(.+)$", d["text"], re.M)
        docs.append({**d, "slug": slugify(d["stem"]), "title": m.group(1).strip() if m else d["stem"]})
    for d in docs:
        d["href"] = f"docs/{d['slug']}.html"

    risks = build_risks(raw["risks_doc"], actors, assets, f_state == "ok")
    risks["doc_href"] = next((d["href"] for d in docs if d["stem"] == "editer-matrice-risques"), None)
    # Techniques MITRE ATT&CK : catalogue facultatif, plus celles citées par les acteurs et les scénarios.
    techniques = build_techniques(raw["techniques_doc"], actors, risks["scenarios"], "matrice-risques.html")
    doc_idx = {d["stem"]: d["href"] for d in docs}

    # ---- types d'acteur concernés : rattachés à un scénario de la matrice ou à au moins une détection.
    # Sans détections (analyse pas lancée) et sans scénario, rien ne permet de trier : on les affiche tous.
    in_scenarios = {aid for s in risks["scenarios"] for aid in s["actor_ids"]}
    ordered = sorted(actors.values(), key=lambda a: (-(_num(a.get("likelihood")) or 0), a["id"]))
    for ac in ordered:
        ac["in_scenarios"] = ac["id"] in in_scenarios
        ac["concerned"] = ac["in_scenarios"] or bool(ac["findings"])
    if f_state != "ok" and not in_scenarios:
        for ac in ordered:
            ac["concerned"] = True
    actors_shown = [a for a in ordered if a["concerned"]]
    actors_hidden = [a for a in ordered if not a["concerned"]]
    # Actions CTI : mesures MITRE des techniques de chaque acteur et scénario (acteurs dans l'ordre de la liste).
    actions = build_actions(techniques, ordered, risks["scenarios"], "matrice-risques.html")

    return {
        "raw": raw, "risk": risk, "sites": list(sites.values()), "site_idx": sites,
        "zones": list(zones.values()), "zone_idx": zones, "assets": sorted(assets.values(), key=lambda a: (a["site_name"], a["id"])),
        "asset_idx": assets, "actors": ordered,
        "actors_shown": actors_shown, "actors_hidden": actors_hidden, "actor_idx": actors, "findings": findings, "findings_state": f_state, "findings_doc": fdoc or {},
        "generated_at": (fdoc or {}).get("generated_at"), "summary": summary, "watch": watch,
        "blind_spots": blind, "blind_origin": blind_origin, "quality": quality, "sources": sources,
        "risks": risks, "techniques": techniques, "actions": actions, "docs": docs, "doc_idx": doc_idx, "warnings": raw["warnings"], "ref_day": ref_day.isoformat(),
        "stale_inventory_days": STALE_INVENTORY_DAYS,
    }


def _quality(assets: dict[str, dict], sites: dict[str, dict]) -> dict[str, Any]:
    comps = [(a, c) for a in assets.values() for c in a["components"]]
    n = len(comps)

    def pct(k: int, total: int) -> int:
        return round(100 * k / total) if total else 0

    identified = sum(1 for _, c in comps if c["identified"])
    versioned = sum(1 for _, c in comps if c["identified"] and c["has_version"])
    conf: dict[str, int] = {}
    src: dict[str, int] = {}
    for _, c in comps:
        conf[str(c.get("confidence") or "inconnue")] = conf.get(str(c.get("confidence") or "inconnue"), 0) + 1
        src[str(c.get("source") or "inconnue")] = src.get(str(c.get("source") or "inconnue"), 0) + 1
    per_site = []
    for s in sites.values():
        sc = [c for a in s["assets"] for c in a["components"]]
        per_site.append({
            "site": s, "assets": len(s["assets"]), "components": len(sc),
            "identified": sum(1 for c in sc if c["identified"]),
            "identified_pct": pct(sum(1 for c in sc if c["identified"]), len(sc)),
            "versioned": sum(1 for c in sc if c["identified"] and c["has_version"]),
            "versioned_pct": pct(sum(1 for c in sc if c["identified"] and c["has_version"]), len(sc)),
            "never": sum(1 for c in sc if c["never_observed"]), "stale": sum(1 for c in sc if c["stale"]),
        })
    return {
        "assets": len(assets), "components": n, "identified": identified, "identified_pct": pct(identified, n),
        "versioned": versioned, "versioned_pct": pct(versioned, n),
        "never": sum(1 for _, c in comps if c["never_observed"]), "stale": sum(1 for _, c in comps if c["stale"]),
        "no_component": sum(1 for a in assets.values() if not a["components"]),
        "confidence": conf, "sources": src, "per_site": per_site,
    }
