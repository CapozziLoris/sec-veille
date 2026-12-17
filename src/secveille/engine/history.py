"""Mémoire des premières apparitions : data/history.json (créé et mis à jour par le moteur)."""
from __future__ import annotations

import json
from pathlib import Path

from .util import Warnings, atomic_write_json

HISTORY_VERSION = 1


def load_history(root: Path, warn: Warnings) -> dict[str, str]:
    """{identifiant de détection: date ISO de première apparition}. Fichier absent ou abîmé : vide."""
    path = root / "data" / "history.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        seen = data["first_seen"]
        if not isinstance(seen, dict):
            raise ValueError("first_seen doit être un objet")
        return {str(k): str(v) for k, v in seen.items()}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        warn.add(f"data/history.json illisible ({exc}) : les dates de première apparition repartent d'aujourd'hui.")
        return {}


def save_history(root: Path, first_seen: dict[str, str]) -> None:
    path = root / "data" / "history.json"
    atomic_write_json(path, {"schema_version": HISTORY_VERSION, "first_seen": dict(sorted(first_seen.items()))})
