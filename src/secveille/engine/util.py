"""Petits utilitaires du moteur : dates, identifiants, écriture atomique."""
from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


class EngineError(Exception):
    """Erreur bloquante du moteur (fichier YAML illisible, par exemple)."""


class Warnings:
    """Liste d'avertissements sans doublon, dans l'ordre d'apparition."""

    def __init__(self) -> None:
        self._items: list[str] = []
        self._seen: set[str] = set()

    def add(self, message: str) -> None:
        if message not in self._seen:
            self._seen.add(message)
            self._items.append(message)

    def as_list(self) -> list[str]:
        return list(self._items)


def norm_id(value: Any) -> str | None:
    """Identifiant normalisé (minuscules, espaces en soulignés) ; None si vide."""
    if value is None:
        return None
    text = str(value).strip().lower().replace(" ", "_")
    return text or None


def is_cve(value: Any) -> bool:
    return isinstance(value, str) and bool(CVE_RE.match(value.strip()))


def norm_cve(value: Any) -> str:
    return str(value).strip().upper()


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso_z(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_date(value: Any) -> date | None:
    """Date depuis un objet date/datetime ou un texte ISO 8601 ; None si illisible."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = str(value).strip()
    if not text:
        return None
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def parse_datetime(value: Any) -> datetime | None:
    """Date et heure UTC depuis un texte ISO 8601 (avec ou sans Z) ; None si illisible."""
    if isinstance(value, datetime):
        moment = value
    else:
        text = str(value).strip() if value is not None else ""
        if not text:
            return None
        if text.endswith("Z") or text.endswith("z"):
            text = text[:-1] + "+00:00"
        try:
            moment = datetime.fromisoformat(text)
        except ValueError:
            day = parse_date(text)
            if day is None:
                return None
            moment = datetime(day.year, day.month, day.day)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def iso_text(value: Any) -> str | None:
    """Texte ISO pour une valeur YAML qui peut être une date ; None si vide."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    text = str(value).strip()
    return text or None


def atomic_write_json(path: Path, payload: Any) -> None:
    """Écrit un JSON indenté UTF-8 de façon atomique (fichier temporaire puis remplacement)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
