"""Environnement Jinja2 (autoescape activé), filtres et libellés français."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined, Undefined

from .explain import DOMAIN_LABELS, fmt

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

PRIORITY_LABELS = {"critique": "Critique", "elevee": "Élevée", "moyenne": "Moyenne", "faible": "Faible"}
STATUS_LABELS = {
    "open": "Ouvert", "planned": "Planifié", "mitigated": "Atténué", "patched": "Corrigé",
    "accepted": "Risque accepté", "not_applicable": "Non applicable",
}
KIND_LABELS = {
    "server": "Serveur", "workstation": "Poste de travail", "plc": "Automate (PLC)", "hmi": "HMI",
    "safety-plc": "Automate de sécurité", "firewall": "Pare-feu", "switch": "Switch", "proxy": "Proxy",
    "siem": "SIEM", "field-device": "Équipement terrain", "other": "Autre",
}
COMPONENT_TYPE_LABELS = {"os": "Système", "firmware": "Firmware", "application": "Application", "hardware": "Matériel"}
SOURCE_LABELS = {
    "script": "Script de relevé", "manual": "Saisie manuelle", "docs": "Documentation", "passive": "Écoute passive",
    "active-window": "Interrogation en fenêtre planifiée",
}
CONFIDENCE_LABELS = {"confirmed": "Confirmé", "declared": "Déclaré", "assumed": "Supposé"}
ACTION_LABELS = {
    "patch": "Appliquer le correctif", "compensate": "Mesure compensatoire",
    "maintenance_window": "Planifier en fenêtre de maintenance", "investigate": "Investiguer",
}
ACTOR_TYPE_LABELS = {
    "ransomware": "Ransomware", "state": "État", "hacktivist": "Hacktiviste", "insider": "Initié",
    "supply-chain": "Chaîne d'approvisionnement",
}
VECTOR_LABELS = {
    "remote_access": "Accès distant", "supply_chain": "Chaîne d'approvisionnement", "it_to_ot": "Rebond IT vers OT",
    "usb": "Support USB", "insider": "Initié",
}
ACTOR_STATUS_LABELS = {"draft": "brouillon (à valider)", "validated": "validé"}
SOURCE_STATE_LABELS = {"ok": "À jour", "retard": "En retard", "echec": "En échec", "absente": "Jamais collectée"}


def _lookup(table: dict[str, str]):
    def f(value: Any) -> str:
        if value is None or value == "":
            return "non renseigné"
        return table.get(str(value), str(value))
    return f


def safe_url(value: Any) -> str | None:
    """Ne laisse passer que des URL http(s) : jamais de javascript: ni data: dans un href."""
    if not isinstance(value, str):
        return None
    v = value.strip()
    if v.lower().startswith(("http://", "https://")) and not any(c in v for c in ' <>"\'\n\r\t'):
        return v
    return None


def dash(value: Any, empty: str = "non renseigné") -> str:
    if value is None or value == "" or value == []:
        return empty
    if value is True:
        return "oui"
    if value is False:
        return "non"
    return str(value)


def tri(value: Any) -> str:
    if value is True:
        return "Oui"
    if value is False:
        return "Non"
    return "Inconnu"


def make_env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=True,  # toutes les données viennent de sources externes
        # Mode strict réservé aux tests (SECVEILLE_SITE_STRICT=1) : une faute de frappe dans un gabarit fait échouer.
        undefined=StrictUndefined if os.environ.get("SECVEILLE_SITE_STRICT") else Undefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters.update({
        "prio": _lookup(PRIORITY_LABELS), "status": _lookup(STATUS_LABELS), "kind": _lookup(KIND_LABELS),
        "ctype": _lookup(COMPONENT_TYPE_LABELS), "csource": _lookup(SOURCE_LABELS),
        "confidence": _lookup(CONFIDENCE_LABELS), "action": _lookup(ACTION_LABELS),
        "atype": _lookup(ACTOR_TYPE_LABELS), "vector": _lookup(VECTOR_LABELS),
        "astatus": _lookup(ACTOR_STATUS_LABELS), "domain": _lookup(DOMAIN_LABELS),
        "sstate": _lookup(SOURCE_STATE_LABELS), "num": fmt, "dash": dash, "tri": tri, "safe_url": safe_url,
    })
    return env
