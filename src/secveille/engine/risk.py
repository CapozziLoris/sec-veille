"""Paramètres de risque : lecture de config/risk.yml et valeurs par défaut documentées.

Le moteur lit toutes ses valeurs dans config/risk.yml. DEFAULT_RISK ne sert que de repli quand une
clé manque ou est invalide ; chaque repli est signalé dans `inputs.warnings` de data/findings.json.
Les valeurs par défaut reprennent celles proposées dans config/risk.yml au démarrage du projet.
"""
from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import yaml

from .util import EngineError, Warnings

# Constante documentée (docs/CONTRAT.md, section 5) : relevé de plus de N jours = « relevé ancien ».
DEFAULT_STALE_INVENTORY_DAYS = 90

DEFAULT_RISK: dict[str, Any] = {
    "scoring": {
        "exploitation": {
            "kev_cisa": 40,
            "kev_enisa": 40,
            "ransomware_known": 10,
            "epss": [
                {"min": 0.50, "points": 25},
                {"min": 0.10, "points": 15},
                {"min": 0.01, "points": 5},
            ],
        },
        "severity": {"cvss_points_per_unit": 2, "cvss_max_points": 20},
        "asset": {"criticality_points_per_level": 4, "safety_related_bonus": 10},
        "exposure": {
            "internet_exposed": 15,
            "reachable_from_domain": {
                "internet": 15, "exchange": 5, "security": 3, "it": 8, "industrial": 8, "ot-site": 5,
            },
            "cap": 15,
        },
        "actors": {"points_per_likelihood_level": 2.5, "cap": 10},
        "relevance_multiplier": {"A": 1.0, "B": 0.7, "C": 0.4},
    },
    "thresholds": {"critique": 80, "elevee": 60, "moyenne": 40},
    "remediation_policy": {
        "it": {
            "critique": {"target_days": 3, "exploited_target_days": 1, "note": "Patch sous 72 h, sous 24 h si la vulnérabilité est exploitée"},
            "elevee": {"target_days": 7, "exploited_target_days": 3, "note": "Patch selon le SLA IT"},
            "moyenne": {"target_days": 30, "exploited_target_days": 7, "note": "Prochain cycle de patch"},
            "faible": {"target_days": 90, "exploited_target_days": 30, "note": "Suivi"},
        },
        "ot": {
            "critique": {"target_days": None, "exploited_target_days": None, "note": "Fenêtre de maintenance planifiée au plus tôt, mesures compensatoires immédiates"},
            "elevee": {"target_days": None, "exploited_target_days": None, "note": "Prochaine fenêtre de maintenance, mesures compensatoires"},
            "moyenne": {"target_days": None, "exploited_target_days": None, "note": "À planifier à l'arrêt annuel"},
            "faible": {"target_days": None, "exploited_target_days": None, "note": "Suivi"},
        },
    },
    "ot_domains": ["industrial", "ot-site"],
}

PRIORITIES = ("critique", "elevee", "moyenne", "faible")


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _valid_epss(value: Any) -> bool:
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(t, dict) and _is_number(t.get("min")) and _is_number(t.get("points")) for t in value)
    )


def _merge(defaults: dict, given: dict, path: str, warn: Warnings) -> dict:
    out: dict[str, Any] = {}
    for key, default in defaults.items():
        here = f"{path}.{key}" if path else key
        if key == "exploited_target_days" and key not in given:
            out[key] = None          # facultatif : sans valeur, le délai ordinaire s'applique aussi aux vulnérabilités exploitées
            continue
        if key not in given:
            warn.add(f"Paramètre de risque absent ({here}) : valeur par défaut utilisée ({_short(default)}).")
            out[key] = copy.deepcopy(default)
            continue
        value = given[key]
        if isinstance(default, dict):
            if isinstance(value, dict):
                out[key] = _merge(default, value, here, warn)
            else:
                warn.add(f"Paramètre de risque invalide ({here}) : valeur par défaut utilisée.")
                out[key] = copy.deepcopy(default)
        elif key == "epss":
            if _valid_epss(value):
                out[key] = value
            else:
                warn.add(f"Paramètre de risque invalide ({here}) : valeur par défaut utilisée.")
                out[key] = copy.deepcopy(default)
        elif key in ("target_days", "exploited_target_days"):
            if value is None or _is_number(value):
                out[key] = value
            else:
                warn.add(f"Paramètre de risque invalide ({here}) : valeur par défaut utilisée.")
                out[key] = default
        elif key == "note":
            out[key] = "" if value is None else str(value)
        elif isinstance(default, list):
            if isinstance(value, list):
                out[key] = value
            else:
                warn.add(f"Paramètre de risque invalide ({here}) : valeur par défaut utilisée.")
                out[key] = copy.deepcopy(default)
        elif _is_number(default):
            if _is_number(value):
                out[key] = value
            else:
                warn.add(f"Paramètre de risque invalide ({here}) : valeur par défaut utilisée ({default}).")
                out[key] = default
        else:
            out[key] = value
    for key, value in given.items():  # clés en plus (nouveaux domaines, nouvelles priorités) conservées
        if key not in defaults:
            out[key] = value
    return out


def _short(value: Any) -> str:
    text = str(value)
    return text if len(text) <= 60 else text[:57] + "..."


def load_risk(root: Path, warn: Warnings) -> dict[str, Any]:
    """Lit config/risk.yml et le complète avec les valeurs par défaut (avertissements)."""
    path = root / "config" / "risk.yml"
    given: dict[str, Any] = {}
    if not path.is_file():
        warn.add("config/risk.yml absent : toutes les valeurs par défaut du moteur sont utilisées.")
    else:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise EngineError(f"config/risk.yml illisible : {exc}") from exc
        if isinstance(data, dict):
            given = data
        elif data is not None:
            raise EngineError("config/risk.yml : un dictionnaire est attendu à la racine.")
    # Fichier absent : un seul avertissement global, pas un par clé.
    risk = _merge(DEFAULT_RISK, given, "", warn if path.is_file() else Warnings())
    stale = given.get("stale_inventory_days")
    risk["stale_inventory_days"] = stale if _is_number(stale) and stale > 0 else DEFAULT_STALE_INVENTORY_DAYS
    return risk
