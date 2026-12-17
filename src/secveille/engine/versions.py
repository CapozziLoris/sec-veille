"""Comparaison de versions tolérante aux formats industriels et IT.

Principe : une version est découpée en segments numériques et alphabétiques
(`9.1R14` -> 9, 1, "r", 14 ; `21H2` -> 21, "h", 2 ; `V2.9` -> 2, 9). Un préfixe
sans valeur (`V`, `Windows`, `Server`, `Version`...) est ignoré. Les zéros finals
sont sans effet (`2.9` = `2.9.0`).

Règles de comparaison :
- numérique contre numérique : ordre des entiers ;
- marqueur de pré-version (`alpha`, `beta`, `rc`, `dev`, `pre`...) : plus petit que la version finale ;
- marqueur de correctif (`r`, `h`, `sp`, `u`, `k`...) : plus grand que la version nue (`9.1R14` > `9.1`) ;
- deux marqueurs de correctif différents : ordre alphabétique pour une seule lettre, sinon doute ;
- lettre contre nombre à la même position : doute ;
- `a` ou `b` isolés suivis d'un nombre (`1.0b2`) : ambiguïté (bêta ou correctif), doute.

« Doute » = la comparaison renvoie None. Le rapprochement en tire alors la pertinence B,
jamais A (docs/CONTRAT.md, section 9).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

# Mots qu'on ignore en tête de version (« V2.9 », « Windows Server 2016 », « build 19045 »).
_PREFIX_RE = re.compile(
    r"^(?:version|release|revision|firmware|windows|server|build|ver|rel|rev|win|fw|v)(?![a-z])[\s._:\-]*"
)
# Valeurs qui signifient « pas de version utilisable ».
_UNKNOWN = {"", "*", "-", "?", "n/a", "na", "none", "null", "unknown", "inconnue", "inconnu", "all", "latest"}
# Marqueurs de pré-version et leur rang (plus petit = plus ancien).
_PRE_RANK = {
    "dev": 0, "snapshot": 0, "nightly": 0,
    "alpha": 1,
    "beta": 2,
    "preview": 3, "pre": 3,
    "rc": 4, "cr": 4,
}
_TOKEN_RE = re.compile(r"\d+|[a-z]+")


@dataclass(frozen=True)
class Version:
    raw: str
    tokens: tuple[int | str, ...]
    doubt: bool = False

    def __str__(self) -> str:
        return self.raw


def _strip_prefix(text: str) -> str:
    while True:
        match = _PREFIX_RE.match(text)
        if not match or match.end() >= len(text):
            return text
        text = text[match.end():]


def parse(value: Any) -> Version | None:
    """Analyse une version. None si elle est absente ou inexploitable."""
    if value is None or isinstance(value, bool):
        return None
    raw = str(value).strip()
    if raw.lower() in _UNKNOWN:
        return None
    text = _strip_prefix(raw.lower())
    tokens: list[int | str] = []
    for piece in _TOKEN_RE.findall(text):
        tokens.append(int(piece) if piece.isdigit() else piece)
    if not tokens or not isinstance(tokens[0], int):
        return None
    doubt = False
    for index, token in enumerate(tokens):
        if token in ("a", "b") and index > 0 and index + 1 < len(tokens) and isinstance(tokens[index + 1], int):
            doubt = True  # 1.0b2 : bêta ou correctif ?
    while len(tokens) > 1 and tokens[-1] == 0:
        tokens.pop()
    return Version(raw=raw, tokens=tuple(tokens), doubt=doubt)


def _is_pre(token: int | str) -> bool:
    return isinstance(token, str) and token in _PRE_RANK


def _tail(rest: Iterable[int | str], sign: int) -> int:
    """Signe de la queue d'une version plus longue : +sign si elle la rend plus grande."""
    for token in rest:
        if isinstance(token, int):
            if token != 0:
                return sign
            continue
        return -sign if _is_pre(token) else sign
    return 0


def _letters(x: str, y: str) -> int | None:
    px, py = _is_pre(x), _is_pre(y)
    if px and py:
        rx, ry = _PRE_RANK[x], _PRE_RANK[y]
        return (rx > ry) - (rx < ry)
    if px:
        return -1
    if py:
        return 1
    if len(x) == 1 and len(y) == 1:
        return (x > y) - (x < y)
    return None


def compare(a: Version, b: Version) -> int | None:
    """-1, 0 ou 1 ; None si la comparaison n'est pas fiable."""
    if a.doubt or b.doubt:
        return None
    ta, tb = a.tokens, b.tokens
    for index in range(max(len(ta), len(tb))):
        if index >= len(ta):
            return _tail(tb[index:], -1)
        if index >= len(tb):
            return _tail(ta[index:], 1)
        x, y = ta[index], tb[index]
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            result = _letters(x, y)
            if result is None:
                return None
            if result == 0:
                continue
            return result
        # lettre contre nombre : une pré-version est plus petite, le reste est un doute
        if _is_pre(x):
            return -1
        if _is_pre(y):
            return 1
        return None
    return 0


def compare_text(a: Any, b: Any) -> int | None:
    pa, pb = parse(a), parse(b)
    if pa is None or pb is None:
        return None
    return compare(pa, pb)


def _bound(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return None if text in ("", "*", "-") else text


def format_range(rng: dict) -> str:
    """Notation d'intervalle lisible : `[2019, 2023[`, `]-infini, V2.9.4[`."""
    start_incl, start_excl = _bound(rng.get("start_incl")), _bound(rng.get("start_excl"))
    end_incl, end_excl = _bound(rng.get("end_incl")), _bound(rng.get("end_excl"))
    if start_incl is not None:
        left = f"[{start_incl}"
    elif start_excl is not None:
        left = f"]{start_excl}"
    else:
        left = "]-infini"
    if end_incl is not None:
        right = f"{end_incl}]"
    elif end_excl is not None:
        right = f"{end_excl}["
    else:
        right = "+infini["
    return f"{left}, {right}"


def check_range(version: Version, rng: dict) -> bool | None:
    """True : dans la plage. False : hors plage (au moins une borne le prouve). None : doute."""
    doubt = False
    checks = (
        ("start_incl", lambda c: c >= 0),
        ("start_excl", lambda c: c > 0),
        ("end_incl", lambda c: c <= 0),
        ("end_excl", lambda c: c < 0),
    )
    for key, ok in checks:
        text = _bound(rng.get(key))
        if text is None:
            continue
        bound = parse(text)
        order = compare(version, bound) if bound is not None else None
        if order is None:
            doubt = True
            continue
        if not ok(order):
            return False
    return None if doubt else True


def range_is_open(rng: dict) -> bool:
    """Plage sans borne haute : tout ce qui est au-dessus est affecté, la fin est inconnue."""
    return _bound(rng.get("end_incl")) is None and _bound(rng.get("end_excl")) is None


# Résultats d'évaluation
AFFECTED = "affected"   # pertinence A
DOUBT = "doubt"         # pertinence B
OUTSIDE = "outside"     # version connue hors de toutes les plages : pas de détection
NODATA = "nodata"       # aucune donnée de version : pertinence C


def evaluate(version: Any, versions: Iterable[Any] | None, ranges: Iterable[dict] | None) -> tuple[str, str]:
    """Évalue une version de composant contre les versions et plages d'un enregistrement.

    Renvoie (état, raison en français) ; état parmi AFFECTED, DOUBT, OUTSIDE, NODATA.
    """
    listed = [str(item).strip() for item in (versions or []) if _bound(item) is not None]
    plages = [rng for rng in (ranges or []) if isinstance(rng, dict)]
    if not listed and not plages:
        return NODATA, "aucune donnée de version dans l'enregistrement"

    current = parse(version)
    if current is None:
        if _bound(version) is None:
            return DOUBT, "version du composant inconnue : produit concerné, version à relever"
        return DOUBT, f"version du composant non analysable ({version}) : à vérifier"

    doubts: list[str] = []
    for text in listed:
        other = parse(text)
        if other is None:
            if text.casefold() == str(version).strip().casefold():
                return AFFECTED, f"Version {current.raw} dans la liste des versions affectées ({', '.join(listed)})"
            doubts.append(f"version affectée non analysable ({text})")
            continue
        order = compare(current, other)
        if order == 0:
            return AFFECTED, f"Version {current.raw} dans la liste des versions affectées ({', '.join(listed)})"
        if order is None:
            doubts.append(f"comparaison incertaine avec la version affectée {text}")

    for rng in plages:
        inside = check_range(current, rng)
        label = format_range(rng)
        if inside is None:
            doubts.append(f"comparaison incertaine avec la plage {label}")
        elif inside and range_is_open(rng):
            doubts.append(f"version {current.raw} dans la plage ouverte {label} (borne haute inconnue)")
        elif inside:
            return AFFECTED, f"Version {current.raw} dans la plage {label}"

    if doubts:
        return DOUBT, "; ".join(doubts)
    summary = ", ".join(listed + [format_range(r) for r in plages])
    return OUTSIDE, f"Version {current.raw} hors des versions affectées ({summary})"
