"""Environnement Jinja2 (autoescape activé), filtres et libellés français."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined, Undefined

from .cti import fr_date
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
# Typologie des sources de risque d'EBIOS RM (texte de la GRC, à ne pas reformuler) : code, libellé, définition.
ACTOR_TYPES = [
    ("etatique", "Étatique",
     "Agences et services de renseignement. Professionnels, capables d'agir longtemps, d'acheter ou de trouver des failles inconnues et de passer par la chaîne d'approvisionnement."),
    ("crime-organise", "Crime organisé",
     "Mafias, gangs. Rançongiciel, fraude, botnets. Kits d'attaque faciles à obtenir, opérations de plus en plus structurées."),
    ("terroriste", "Terroriste",
     "Cybermilices. Attaques souvent peu sophistiquées mais déterminées, pour déstabiliser ou détruire, y compris des systèmes industriels."),
    ("activiste", "Activiste idéologique",
     "Hacktivistes, groupes d'intérêt. Techniques proches, intentions moins destructrices : porter un message."),
    ("officine", "Officine spécialisée",
     "Cybermercenaires très compétents. Vendent des outils ou un service de piratage, pour l'argent."),
    ("amateur", "Amateur",
     "Cherche l'amusement ou la reconnaissance. Attaques simples avec des kits en ligne."),
    ("vengeur", "Vengeur",
     "Salarié licencié, prestataire mécontent. Déterminé, et connaît les systèmes de l'intérieur."),
    ("malveillant-pathologique", "Malveillant pathologique",
     "Concurrent déloyal, escroc, client malhonnête. Agit par opportunisme, seul ou en payant une officine."),
]
ACTOR_TYPE_LABELS = {code: label for code, label, _ in ACTOR_TYPES}
ACTOR_TYPE_DEFINITIONS = {code: definition for code, _, definition in ACTOR_TYPES}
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
        "atype": _lookup(ACTOR_TYPE_LABELS), "atype_def": _lookup(ACTOR_TYPE_DEFINITIONS), "vector": _lookup(VECTOR_LABELS),
        "astatus": _lookup(ACTOR_STATUS_LABELS), "domain": _lookup(DOMAIN_LABELS),
        "sstate": _lookup(SOURCE_STATE_LABELS), "num": fmt, "dash": dash, "tri": tri, "safe_url": safe_url,
        "frdate": fr_date,
    })
    env.globals["actor_types"] = ACTOR_TYPES
    return env
