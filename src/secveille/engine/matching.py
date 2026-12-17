"""Rapprochement d'un composant d'inventaire avec une vulnérabilité (docs/CONTRAT.md, section 9)."""
from __future__ import annotations

from dataclasses import dataclass

from . import versions as ver
from .cpe import parse_cpe
from .feeds import Entry, VulnGroup
from .util import norm_id


@dataclass(frozen=True)
class Identity:
    vendor: str | None
    product: str | None
    version: str | None
    cpe: dict | None

    @property
    def known(self) -> bool:
        return bool(self.vendor and self.product)

    @property
    def key(self) -> tuple[str, str]:
        return (self.vendor or "", self.product or "")


def component_identity(comp: dict) -> Identity:
    """Identité d'un composant. Un CPE complet est prioritaire sur vendor/product/version."""
    cpe = parse_cpe(comp.get("cpe"))
    vendor = norm_id(comp.get("vendor"))
    product = norm_id(comp.get("product"))
    version = comp.get("version")
    version = None if version is None or str(version).strip() == "" else str(version).strip()
    if cpe:
        vendor = cpe["vendor"] or vendor
        product = cpe["product"] or product
        version = cpe["version"] or version
    return Identity(vendor=vendor, product=product, version=version, cpe=cpe)


_RANK = {ver.AFFECTED: 4, ver.DOUBT: 3, ver.NODATA: 1, ver.OUTSIDE: 2}
_RELEVANCE = {ver.AFFECTED: "A", ver.DOUBT: "B", ver.NODATA: "C"}


def match_component(ident: Identity, group: VulnGroup, entries: list[Entry]) -> tuple[str, str] | None:
    """Pertinence (A, B ou C) et raison, ou None s'il n'y a pas de détection.

    Ordre : A > B > hors plage (aucune détection) > C. Une donnée de version qui écarte le composant
    l'emporte sur une simple mention du produit (par exemple une entrée KEV sans version).
    """
    if not entries:
        return None
    label = f"{ident.vendor}:{ident.product}"
    if not group.is_cve:
        return "C", f"Avis sans CVE : produit {label} cité, rapprochement par produit seulement"

    best: tuple[int, str, str] | None = None
    for entry in entries:
        state, reason = ver.evaluate(ident.version, entry.versions, entry.ranges)
        rank = _RANK[state]
        if best is None or rank > best[0]:
            best = (rank, state, reason)
    assert best is not None
    _, state, reason = best
    if state == ver.OUTSIDE:
        return None
    if state == ver.NODATA:
        texts = [e.text for e in entries if e.text]
        suffix = f" ({texts[0]})" if texts else ""
        return "C", f"Produit {label} cité sans donnée de version{suffix}"
    if state == ver.DOUBT:
        return "B", f"À vérifier : {reason}"
    return "A", reason
