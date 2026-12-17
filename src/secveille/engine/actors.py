"""Rattachement des acteurs de menace à une détection (docs/CONTRAT.md, section 6, quatre règles)."""
from __future__ import annotations

from .util import is_cve, norm_cve


def attach_actors(
    actors: list[dict],
    *,
    cve_ids: set[str],
    kev: bool,
    relevance: str,
    product_key: str | None,
    asset: dict,
    component_type: str | None,
) -> list[dict]:
    """Liste des acteurs rattachés : [{id, status, reason, likelihood}], triée par vraisemblance décroissante.

    `cve_ids` : la CVE de la détection et celles de ses alias (en majuscules).
    `product_key` : `vendor:product` du composant en minuscules, ou None.
    """
    kind = str(asset.get("kind") or "").strip().lower()
    reachable = bool(asset.get("internet_exposed")) or bool(asset.get("reachable_from"))
    attached: list[dict] = []
    for actor in actors:
        reasons: list[str] = []
        if cve_ids & actor["exploited_cves"]:
            reasons.append("CVE exploitée par l'acteur")
        if product_key and product_key in actor["products"]:
            reasons.append(f"produit ciblé ({product_key})")
        if kind and kind in actor["asset_kinds"] and (kev or component_type == "firmware"):
            why = "CVE exploitée (KEV)" if kev else "composant firmware"
            reasons.append(f"type d'équipement ciblé ({kind}) et {why}")
        if reachable and actor["vectors"] & {"remote_access", "it_to_ot"} and (relevance == "A" or kev):
            reasons.append("équipement exposé ou joignable, vecteur d'accès distant ou IT vers OT")
        if reasons:
            attached.append({
                "id": actor["id"],
                "status": actor["status"],
                "reason": "; ".join(reasons),
                "likelihood": actor["likelihood"],
            })
    attached.sort(key=lambda a: (-a["likelihood"], a["id"]))
    return attached


def cve_set(vuln_id: str, aliases: list[str]) -> set[str]:
    return {norm_cve(x) for x in [vuln_id, *aliases] if is_cve(x)}
