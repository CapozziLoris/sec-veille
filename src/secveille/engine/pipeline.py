"""Orchestration du moteur : charge, rapproche, note, écrit data/findings.json."""
from __future__ import annotations

from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path

from . import actions, scoring
from .actors import attach_actors, cve_set
from .feeds import VulnGroup, load_feeds, merge_records
from .history import load_history, save_history
from .loader import RemediationEntry, load_actors, load_inventory, load_remediation, Inventory
from .matching import Identity, component_identity, match_component
from .risk import PRIORITIES, load_risk
from .util import Warnings, atomic_write_json, iso_z, norm_cve, parse_date, utc_now

INACTIVE_STATUSES = ("patched", "accepted", "not_applicable")
_RELEVANCE_ORDER = {"A": 0, "B": 1, "C": 2}


def analyze(root: Path, now: datetime | None = None) -> Path:
    """Écrit `data/findings.json` (et `data/history.json`) et renvoie le chemin de findings.json.

    `now` (facultatif) fixe l'horloge, pour les tests.
    """
    root = Path(root)
    moment = (now or utc_now()).astimezone(timezone.utc)
    today = moment.date().isoformat()
    warn = Warnings()

    risk = load_risk(root, warn)
    inventory = load_inventory(root, warn)
    actors = load_actors(root, warn)
    remediation = load_remediation(root, warn)
    feeds = load_feeds(root, moment, warn)
    history = load_history(root, warn)

    groups = merge_records(feeds.records)
    components = _ComponentIndex(inventory)
    ot_domains = [str(d) for d in risk["ot_domains"]]

    findings: list[dict] = []
    seen: set[str] = set()
    # Version inconnue : on ne peut rien affirmer. Lister des centaines de vulnérabilités potentielles noierait
    # les vraies priorités ; on ne garde que celles activement exploitées (KEV) et on compte le reste dans les
    # angles morts, avec la consigne de relever la version.
    unknown_versions: dict[tuple[str, str], set[str]] = {}
    for group in groups:
        for key, entries in group.index().items():
            for asset, comp, ident in components.lookup(key):
                matched = match_component(ident, group, entries)
                if matched is None:
                    continue
                relevance, reason = matched
                if relevance == "B" and ident.version is None and not (group.kev_cisa or group.kev_enisa):
                    unknown_versions.setdefault((asset["id"], comp["id"]), set()).add(group.vuln_id)
                    continue
                if "*" in (ident.product or "") or "*" in (ident.vendor or ""):
                    reason = f"{reason} [produit de l'avis : {key[0]}:{key[1]}]"
                finding = _build_finding(
                    group, asset, comp, ident, relevance, reason,
                    risk=risk, inventory=inventory, actors=actors, remediation=remediation,
                    ot_domains=ot_domains, history=history, today=today, warn=warn,
                    product_key=f"{key[0]}:{key[1]}",
                )
                # Un joker peut rapprocher la même vulnérabilité par plusieurs produits d'un même avis :
                # on garde une seule détection par couple (vulnérabilité, équipement, composant), la plus pertinente.
                if finding["id"] in seen:
                    prev = next(f for f in findings if f["id"] == finding["id"])
                    if _RELEVANCE_ORDER[finding["relevance"]] < _RELEVANCE_ORDER[prev["relevance"]]:
                        findings[findings.index(prev)] = finding
                    continue
                seen.add(finding["id"])
                findings.append(finding)

    findings.sort(key=lambda f: (-f["score"], f["id"]))
    spots = blind_spots(inventory, moment.date(), risk["stale_inventory_days"], warn)
    for (asset_id, comp_id), vuln_ids in sorted(unknown_versions.items()):
        spots.append({
            "asset_id": asset_id, "component_id": comp_id, "kind": "unknown_version",
            "reason": (f"version inconnue : {len(vuln_ids)} vulnérabilité(s) potentielle(s) du produit non listées "
                       "(hors exploitées). Relever la version pour les qualifier"),
            "count": len(vuln_ids), "vuln_ids": sorted(vuln_ids)[:20],
        })
    spots.sort(key=lambda s: (s["asset_id"], s["component_id"] or "", s["kind"]))

    payload = {
        "generated_at": iso_z(moment),
        "inputs": {
            "inventory_assets": len(inventory.assets),
            "actors": len(actors),
            "feeds": feeds.inputs,
            "warnings": warn.as_list(),
        },
        "summary": _summary(findings, len(spots)),
        "findings": findings,
        "blind_spots": spots,
    }
    # `warn` peut s'être enrichi pendant la construction des détections.
    payload["inputs"]["warnings"] = warn.as_list()

    save_history(root, history)
    out = root / "data" / "findings.json"
    atomic_write_json(out, payload)
    return out


class _ComponentIndex:
    """Composants de l'inventaire, retrouvés par (vendor, product) de la vulnérabilité.

    Correspondance exacte, ou par joker `*` dans `vendor` ou `product` de l'inventaire : les avis
    industriels nomment les produits au niveau du modèle exact (par exemple
    `simatic_s7-1500_cpu_1518-4_pn_dp_mfp_6es7518-4ax00-1ab0`), donc `simatic_s7-1500*` couvre la famille.
    """

    def __init__(self, inventory: Inventory) -> None:
        self.exact: dict[tuple[str, str], list[tuple[dict, dict, Identity]]] = {}
        self.wild: list[tuple[dict, dict, Identity]] = []
        for asset in sorted(inventory.assets, key=lambda a: a["id"]):
            for comp in asset["components"]:
                ident = component_identity(comp)
                if not ident.known:
                    continue
                if "*" in (ident.vendor or "") or "*" in (ident.product or ""):
                    self.wild.append((asset, comp, ident))
                else:
                    self.exact.setdefault(ident.key, []).append((asset, comp, ident))

    def lookup(self, key: tuple[str, str]) -> list[tuple[dict, dict, Identity]]:
        found = list(self.exact.get(key, []))
        for asset, comp, ident in self.wild:
            if fnmatchcase(key[0], ident.vendor or "") and fnmatchcase(key[1], ident.product or ""):
                found.append((asset, comp, ident))
        return found


def _build_finding(
    group: VulnGroup, asset: dict, comp: dict, ident: Identity, relevance: str, reason: str, *,
    risk: dict, inventory: Inventory, actors: list[dict], remediation: dict[tuple[str, str], RemediationEntry],
    ot_domains: list[str], history: dict[str, str], today: str, warn: Warnings, product_key: str | None = None,
) -> dict:
    finding_id = f"{group.vuln_id}::{asset['id']}::{comp['id']}"
    context = actions.asset_context(asset, inventory.zones, inventory.sites, ot_domains)
    patchable = actions.normalize_patchable(asset.get("patchable"))

    reachable_domains: list[str] = []
    for zone_id in asset["reachable_from"]:
        zone = inventory.zones.get(zone_id)
        if zone is None:
            warn.add(f"Équipement {asset['id']} : zone reachable_from inconnue ({zone_id}), ignorée dans l'exposition.")
        elif zone.get("domain"):
            reachable_domains.append(str(zone["domain"]))

    attached = attach_actors(
        actors,
        cve_ids=cve_set(group.vuln_id, group.aliases),
        kev=group.kev,
        relevance=relevance,
        product_key=product_key or f"{ident.vendor}:{ident.product}",
        asset=asset,
        component_type=str(comp.get("type") or "").strip().lower() or None,
    )
    score, priority, detail = scoring.compute(
        risk,
        relevance=relevance,
        kev_cisa=group.kev_cisa,
        kev_enisa=group.kev_enisa,
        ransomware=group.ransomware,
        epss=group.epss,
        cvss=group.cvss,
        criticality=asset.get("criticality") or 0,
        safety_related=bool(asset.get("safety_related")),
        internet_exposed=bool(asset.get("internet_exposed")),
        reachable_domains=reachable_domains,
        max_likelihood=max((a["likelihood"] for a in attached), default=0),
    )

    policy = (risk["remediation_policy"].get(context) or {}).get(priority) or {}
    target_days = policy.get("target_days")
    # Vulnérabilité exploitée (KEV CISA ou ENISA, ou usage par des rançongiciels) : délai plus court s'il est défini.
    if (group.kev_cisa or group.kev_enisa or group.ransomware) and policy.get("exploited_target_days") is not None:
        target_days = policy["exploited_target_days"]
    action = actions.choose_action(relevance, patchable, context)
    text = actions.action_text(
        action, patchable=patchable, context=context, target_days=target_days,
        policy_note=str(policy.get("note") or ""), fixed_in=group.fixed_in,
    )

    entry = _remediation_for(remediation, group, asset["id"])
    first_seen = history.setdefault(finding_id, today)

    return {
        "id": finding_id,
        "vuln_id": group.vuln_id,
        "aliases": list(group.aliases),
        "title": group.title,
        "asset_id": asset["id"],
        "component_id": comp["id"],
        "relevance": relevance,
        "relevance_reason": reason,
        "cvss": group.cvss,
        "epss": group.epss,
        "kev": {"cisa": group.kev_cisa, "enisa": group.kev_enisa, "ransomware": group.ransomware},
        "references": list(group.references),
        "fixed_in": list(group.fixed_in),
        "mitigations": list(group.mitigations),
        "score": score,
        "priority": priority,
        "score_detail": detail,
        "actors": [{"id": a["id"], "status": a["status"], "reason": a["reason"]} for a in attached],
        "context": context,
        "action": action,
        "action_text": text,
        "target_days": target_days,
        "status": entry.status if entry else "open",
        "status_detail": {
            "owner": entry.owner if entry else None,
            "due": entry.due if entry else None,
            "note": entry.note if entry else None,
            "updated": entry.updated if entry else None,
        },
        "first_seen": first_seen,
    }


def _remediation_for(remediation: dict, group: VulnGroup, asset_id: str) -> RemediationEntry | None:
    for vid in [group.vuln_id, *group.aliases]:
        entry = remediation.get((norm_cve(vid), asset_id))
        if entry is not None:
            return entry
    return None


def _summary(findings: list[dict], blind: int) -> dict:
    by_priority = {name: 0 for name in PRIORITIES}
    by_priority_open = {name: 0 for name in PRIORITIES}
    by_relevance = {"A": 0, "B": 0, "C": 0}
    by_status: dict[str, int] = {}
    for f in findings:
        by_priority[f["priority"]] += 1
        by_relevance[f["relevance"]] += 1
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1
        if f["status"] not in INACTIVE_STATUSES:
            by_priority_open[f["priority"]] += 1
    return {
        "total": len(findings),
        "by_priority": by_priority,
        "blind_spots": blind,
        # compléments au contrat : détections encore « à regarder » (ni patched, ni accepted, ni not_applicable)
        "to_review": sum(by_priority_open.values()),
        "by_priority_to_review": by_priority_open,
        "by_relevance": by_relevance,
        "by_status": dict(sorted(by_status.items())),
        "kev": sum(1 for f in findings if f["kev"]["cisa"] or f["kev"]["enisa"]),
    }


def _list_words(parts: list[str]) -> str:
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " et " + parts[-1]


def _unknown_reason(vendor: str | None, product: str | None, version: str | None) -> str:
    parts: list[str] = []
    if not vendor and not product:
        parts.append("marque")
    elif not vendor:
        parts.append("éditeur")
    elif not product:
        parts.append("produit")
    if not version:
        parts.append("version")
    feminine = all(p in ("marque", "version") for p in parts)
    word = "inconnue" if feminine else "inconnu"
    if len(parts) > 1:
        word += "s"
    if len(parts) == 1 and parts[0] == "marque" and version:
        return "marque inconnue (version " + version + ")"
    if len(parts) == 1 and parts[0] in ("éditeur", "produit") and version:
        return f"{parts[0]} inconnu (version {version})"
    return f"{_list_words(parts)} {word}"


def blind_spots(inventory: Inventory, today, stale_days: float, warn: Warnings) -> list[dict]:
    """Angles morts : équipements sans composant, composants à identifier, relevés anciens."""
    spots: list[dict] = []
    for asset in inventory.assets:
        if not asset["components"]:
            spots.append({
                "asset_id": asset["id"], "component_id": None, "kind": "no_components",
                "reason": "aucun composant décrit : équipement à inventorier",
            })
        for comp in asset["components"]:
            ident = component_identity(comp)
            if not ident.known:
                spots.append({
                    "asset_id": asset["id"], "component_id": comp["id"], "kind": "unidentified",
                    "reason": _unknown_reason(ident.vendor, ident.product, ident.version),
                })
            observed_raw = comp.get("observed")
            if observed_raw in (None, ""):
                continue
            observed = parse_date(observed_raw)
            if observed is None:
                warn.add(f"Équipement {asset['id']}, composant {comp['id']} : date observed illisible ({observed_raw}).")
                continue
            age = (today - observed).days
            if age > stale_days:
                spots.append({
                    "asset_id": asset["id"], "component_id": comp["id"], "kind": "stale",
                    "reason": f"relevé ancien : observé le {observed.isoformat()}, il y a {age} jours (seuil {int(stale_days)} jours)",
                })
    spots.sort(key=lambda s: (s["asset_id"], s["component_id"] or "", s["kind"]))
    return spots
