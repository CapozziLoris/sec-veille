"""Contexte it/ot, action proposée et texte d'action (docs/CONTRAT.md, section 10).

L'outil ne corrige rien : il propose, l'humain décide et applique.
"""
from __future__ import annotations

from typing import Any


def normalize_patchable(value: Any) -> str:
    """`true`, `false` ou `unknown`."""
    if value is True:
        return "true"
    if value is False:
        return "false"
    text = str(value).strip().lower() if value is not None else ""
    return text if text in ("true", "false") else "unknown"


def asset_context(asset: dict, zones: dict[str, dict], sites: dict[str, dict], ot_domains: list[str]) -> str:
    """`ot` si une interface est dans une zone de domaine OT, sinon `it`.

    Repli (écart documenté avec le contrat) : sans interface dont la zone est connue, l'équipement
    prend le contexte de son site si toutes les zones de ce site sont de domaine OT.
    """
    known_domains = []
    for iface in asset.get("interfaces", []):
        zone = zones.get(str(iface.get("zone")))
        if zone is not None:
            known_domains.append(zone.get("domain"))
    if known_domains:
        return "ot" if any(d in ot_domains for d in known_domains) else "it"
    site = asset.get("site")
    site_domains = [z.get("domain") for z in zones.values() if z.get("site") == site]
    if site in sites and site_domains and all(d in ot_domains for d in site_domains):
        return "ot"
    return "it"


def choose_action(relevance: str, patchable: str, context: str) -> str:
    if relevance in ("B", "C"):
        return "investigate"
    if patchable == "false":
        return "compensate"
    if context == "ot":
        return "maintenance_window"
    return "patch"


def action_text(action: str, *, patchable: str, context: str, target_days: Any, policy_note: str, fixed_in: list[str]) -> str:
    fixed = f" Version corrigée annoncée : {', '.join(fixed_in)}." if fixed_in else ""
    if action == "compensate":
        text = (
            "Mesures compensatoires immédiates : segmentation du réseau autour de l'équipement, filtrage strict des flux "
            "entrants (liste blanche), correctif virtuel (IPS ou pare-feu applicatif) si possible, supervision renforcée "
            "dans le SIEM. Patch à planifier à l'arrêt ou en fenêtre de maintenance, après validation de l'éditeur."
        )
    elif action == "maintenance_window":
        text = (
            "Valider le correctif avec l'éditeur, le tester sur banc, le déployer en fenêtre de maintenance planifiée, "
            "avec un plan de retour arrière. En attendant : durcir le filtrage et renforcer la supervision."
        )
    elif action == "patch":
        if isinstance(target_days, (int, float)) and not isinstance(target_days, bool):
            days = int(target_days)
            text = f"Appliquer le correctif selon le SLA : sous {days} jour{'s' if days > 1 else ''}."
        else:
            text = "Appliquer le correctif selon le SLA IT."
    else:
        text = (
            "Confirmer la version et le produit réellement installés (relevé sur l'équipement, documentation de "
            "l'éditeur), puis réévaluer cette détection."
        )
        if patchable == "false":
            text += " Équipement non patchable : prévoir dès maintenant filtrage strict et supervision."
        elif context == "ot":
            text += " Contexte OT : aucun scan actif, relevé en fenêtre de maintenance ou par le poste d'ingénierie."
    note = policy_note.strip().rstrip(".") if policy_note else ""
    if note:
        text += f" Politique : {note}."
    return text + fixed
