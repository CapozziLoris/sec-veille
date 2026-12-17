"""Chargement de l'inventaire, des acteurs et de la remédiation (fichiers YAML)."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .util import EngineError, Warnings, iso_text, norm_cve, norm_id

REMEDIATION_STATUSES = ("open", "planned", "mitigated", "patched", "accepted", "not_applicable")


def read_yaml(path: Path) -> Any:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise EngineError(f"{path.name} illisible : {exc}") from exc


@dataclass
class Inventory:
    sites: dict[str, dict] = field(default_factory=dict)
    zones: dict[str, dict] = field(default_factory=dict)
    assets: list[dict] = field(default_factory=list)


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def load_inventory(root: Path, warn: Warnings) -> Inventory:
    inv = Inventory()
    sites_path = root / "inventory" / "sites.yml"
    if sites_path.is_file():
        data = read_yaml(sites_path) or {}
        for site in _as_list(data.get("sites")):
            if isinstance(site, dict) and site.get("id"):
                inv.sites[str(site["id"])] = site
        for zone in _as_list(data.get("zones")):
            if isinstance(zone, dict) and zone.get("id"):
                inv.zones[str(zone["id"])] = zone
    else:
        warn.add("inventory/sites.yml absent : zones et domaines inconnus.")

    asset_files = sorted(
        p for p in (root / "inventory" / "assets").glob("*") if p.suffix in (".yml", ".yaml")
    ) if (root / "inventory" / "assets").is_dir() else []
    if not asset_files:
        warn.add("Aucun fichier dans inventory/assets : inventaire vide.")
    seen: set[str] = set()
    for path in asset_files:
        data = read_yaml(path) or {}
        for raw in _as_list(data.get("assets")):
            if not isinstance(raw, dict) or not raw.get("id"):
                warn.add(f"{path.name} : équipement sans id ignoré.")
                continue
            asset_id = str(raw["id"])
            if asset_id in seen:
                warn.add(f"Équipement en double ({asset_id}) : la première entrée est conservée.")
                continue
            seen.add(asset_id)
            asset = dict(raw)
            asset["id"] = asset_id
            asset["interfaces"] = [i for i in _as_list(raw.get("interfaces")) if isinstance(i, dict)]
            components = []
            for comp in _as_list(raw.get("components")):
                if isinstance(comp, dict) and comp.get("id"):
                    components.append(dict(comp, id=str(comp["id"])))
                else:
                    warn.add(f"Équipement {asset_id} : composant sans id ignoré.")
            asset["components"] = components
            asset["reachable_from"] = [str(z) for z in _as_list(raw.get("reachable_from"))]
            if not isinstance(raw.get("criticality"), (int, float)) or isinstance(raw.get("criticality"), bool):
                warn.add(f"Équipement {asset_id} : criticité absente ou invalide, comptée 0.")
                asset["criticality"] = 0
            inv.assets.append(asset)
    return inv


def load_actors(root: Path, warn: Warnings) -> list[dict]:
    path = root / "cti" / "actors.yml"
    if not path.is_file():
        warn.add("cti/actors.yml absent : aucun acteur de menace.")
        return []
    data = read_yaml(path) or {}
    actors: list[dict] = []
    for raw in _as_list(data.get("actors")):
        if not isinstance(raw, dict) or not raw.get("id"):
            warn.add("cti/actors.yml : acteur sans id ignoré.")
            continue
        targets = raw.get("targets") if isinstance(raw.get("targets"), dict) else {}
        likelihood = raw.get("likelihood")
        actors.append({
            "id": str(raw["id"]),
            "name": raw.get("name") or str(raw["id"]),
            "status": raw.get("status") or "draft",
            "likelihood": likelihood if isinstance(likelihood, (int, float)) and not isinstance(likelihood, bool) else 0,
            "products": {p for p in (_prod(x) for x in _as_list(targets.get("products"))) if p},
            "asset_kinds": {norm_id(k) for k in _as_list(targets.get("asset_kinds")) if norm_id(k)},
            "vectors": {norm_id(v) for v in _as_list(raw.get("vectors")) if norm_id(v)},
            "exploited_cves": {norm_cve(c) for c in _as_list(raw.get("exploited_cves")) if c},
        })
    return actors


def _prod(value: Any) -> str | None:
    """`vendor:product` en minuscules."""
    if value is None:
        return None
    text = str(value).strip().lower()
    return text or None


@dataclass
class RemediationEntry:
    status: str
    owner: str | None
    due: str | None
    note: str | None
    updated: str | None


def load_remediation(root: Path, warn: Warnings) -> dict[tuple[str, str], RemediationEntry]:
    """Suivi manuel, indexé par (vuln_id en majuscules, asset_id). La dernière entrée l'emporte."""
    path = root / "remediation" / "status.yml"
    if not path.is_file():
        return {}
    data = read_yaml(path) or {}
    out: dict[tuple[str, str], RemediationEntry] = {}
    for item in _as_list(data.get("items")):
        if not isinstance(item, dict) or not item.get("vuln_id") or not item.get("asset_id"):
            warn.add("remediation/status.yml : entrée sans vuln_id ou asset_id ignorée.")
            continue
        status = str(item.get("status") or "open").strip().lower()
        if status not in REMEDIATION_STATUSES:
            warn.add(f"remediation/status.yml : statut inconnu ({status}) pour {item['vuln_id']} / {item['asset_id']}, traité comme open.")
            status = "open"
        out[(norm_cve(item["vuln_id"]), str(item["asset_id"]))] = RemediationEntry(
            status=status,
            owner=_text(item.get("owner")),
            due=iso_text(item.get("due")),
            note=_text(item.get("note")),
            updated=iso_text(item.get("updated")),
        )
    return out


def _text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None
