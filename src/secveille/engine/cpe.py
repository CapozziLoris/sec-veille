"""Lecture minimale des CPE (2.3 et 2.2) : partie, éditeur, produit, version."""
from __future__ import annotations

import re
from typing import Any

_SPLIT_RE = re.compile(r"(?<!\\):")
_UNESCAPE_RE = re.compile(r"\\(.)")


def _clean(text: str) -> str | None:
    text = _UNESCAPE_RE.sub(r"\1", text).strip().lower()
    return None if text in ("", "*", "-") else text


def parse_cpe(cpe: Any) -> dict[str, str | None] | None:
    """Renvoie {part, vendor, product, version, update} ; None si ce n'est pas un CPE lisible.

    `*` et `-` (n'importe quelle valeur, sans objet) donnent None pour le champ.
    """
    if not isinstance(cpe, str):
        return None
    text = cpe.strip()
    low = text.lower()
    if low.startswith("cpe:2.3:"):
        fields = _SPLIT_RE.split(text)
        fields += ["*"] * (7 - len(fields))
        part, vendor, product, version, update = fields[2:7]
    elif low.startswith("cpe:/"):
        fields = _SPLIT_RE.split(text[5:])
        fields += [""] * (5 - len(fields))
        part, vendor, product, version, update = fields[:5]
    else:
        return None
    vendor_c, product_c = _clean(vendor), _clean(product)
    if vendor_c is None or product_c is None:
        return None
    return {
        "part": _clean(part),
        "vendor": vendor_c,
        "product": product_c,
        "version": _clean_version(version),
        "update": _clean(update),
    }


def _clean_version(text: str) -> str | None:
    # on garde la casse de la version telle quelle (hors échappements)
    text = _UNESCAPE_RE.sub(r"\1", text).strip()
    return None if text in ("", "*", "-") else text
