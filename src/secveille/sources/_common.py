"""Briques communes aux sources de veille : réseau, normalisation, versions, cache.

Réseau : bibliothèque standard uniquement (urllib). Le transport est remplaçable
(`_transport`) pour que les tests n'utilisent jamais le réseau.
Voir docs/CONTRAT.md, sections 3 et 8.
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import re
import socket
import ssl
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from secveille import __version__

USER_AGENT = f"sec-veille/{__version__}"
DEFAULT_TIMEOUT = 30.0
DEFAULT_RETRIES = 2
DEFAULT_RETRY_WAITS = (3.0, 10.0)
MAX_BYTES = 160 * 1024 * 1024
RETRY_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})

_ROOT_LOGGER = "secveille.sources"
_current_log: logging.Logger = logging.getLogger(_ROOT_LOGGER)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Erreurs
# ---------------------------------------------------------------------------
class FetchError(Exception):
    """Échec de récupération ou d'analyse d'une source."""


class HttpError(FetchError):
    def __init__(self, status: int, url: str, message: str = "", headers: dict | None = None):
        self.status = status
        self.url = url
        self.headers = headers or {}
        text = f"HTTP {status} sur {safe_url(url, 120)}"
        hint = _HTTP_HINTS.get(status)
        if hint:
            text += f" : {hint}"
        elif message:
            text += f" ({message})"
        super().__init__(text)


class NetworkError(FetchError):
    """Réseau injoignable, délai dépassé, TLS, proxy..."""


def _short_url(url: str) -> str:
    return safe_url(url, 120)


# ---------------------------------------------------------------------------
# Journalisation (le paramétrage du logging est fait par cli.py, jamais ici)
# ---------------------------------------------------------------------------
_SECRET_PARAMS = re.compile(r"^(api[-_]?key|key|token|access[-_]?token|auth|authorization|password|passwd|pwd|secret|"
                            r"client[-_]?secret|sig|signature)$", re.IGNORECASE)


def source_logger(source_id: str | None = None) -> logging.Logger:
    """Un logger par source : `secveille.sources.<id>` (sans point dans l'identifiant)."""
    return logging.getLogger(f"{_ROOT_LOGGER}.{source_id}" if source_id else _ROOT_LOGGER)


def set_current_log(source_id: str | None) -> logging.Logger:
    """Logger de la source en cours de traitement (utilisé par la couche HTTP et le limiteur de débit)."""
    global _current_log
    _current_log = source_logger(source_id)
    return _current_log


def log() -> logging.Logger:
    return _current_log


def safe_url(url: str, limit: int = 220) -> str:
    """URL affichable : sans identifiants (user:mdp@), sans paramètre sensible, longueur bornée."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
        if parts.port:
            host += f":{parts.port}"
        query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        kept = [(k, "***" if _SECRET_PARAMS.match(k) else v) for k, v in query]
        q = urllib.parse.urlencode(kept, quote_via=urllib.parse.quote)
        out = urllib.parse.urlunsplit((parts.scheme, host, parts.path, q, ""))
    except ValueError:
        out = "<url illisible>"
    return out if len(out) <= limit else out[: limit - 3] + "..."


def describe_proxy() -> str:
    """Proxy utilisé d'après l'environnement : nom d'hôte seulement, jamais d'identifiants."""
    try:
        proxies = urllib.request.getproxies()
    except Exception:  # noqa: BLE001
        return "inconnu"
    seen = []
    for scheme in ("https", "http"):
        value = proxies.get(scheme)
        if value:
            host = urllib.parse.urlsplit(value if "://" in value else "//" + value).hostname
            seen.append(f"{scheme}={host or '?'}")
    no_proxy = "oui" if proxies.get("no") else "non"
    return (", ".join(seen) if seen else "aucun (connexion directe)") + f" ; NO_PROXY défini : {no_proxy}"


def describe_exc(exc: BaseException) -> str:
    """Cause réseau lisible : DNS, délai dépassé, refus de connexion, certificat, 407, 403/429..."""
    reason = getattr(exc, "reason", exc)
    if isinstance(reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(reason):
        return f"certificat TLS non valide ou autorité inconnue (proxy qui déchiffre le HTTPS ?) : {reason}"
    if isinstance(reason, ssl.SSLError):
        return f"erreur TLS : {reason}"
    if isinstance(reason, socket.gaierror):
        return f"résolution DNS impossible (serveur DNS ou proxy à vérifier) : {reason}"
    if isinstance(reason, (socket.timeout, TimeoutError)) or "timed out" in str(reason).lower():
        return "délai dépassé (pare-feu, proxy ou serveur lent)"
    if isinstance(reason, ConnectionRefusedError):
        return "connexion refusée (service arrêté, proxy erroné ou flux bloqué)"
    if isinstance(reason, ConnectionResetError):
        return "connexion réinitialisée par le pair (pare-feu ou proxy)"
    return f"{type(reason).__name__} : {reason}"


_HTTP_HINTS = {
    401: "authentification requise",
    403: "accès refusé (quota atteint, clé API invalide, ou blocage par le pare-feu ou le proxy)",
    404: "ressource introuvable",
    407: "authentification du proxy requise : renseigner HTTPS_PROXY avec les identifiants du proxy",
    429: "trop de requêtes : limite de débit de la source atteinte",
    500: "erreur interne du serveur",
    502: "passerelle ou proxy en erreur",
    503: "service indisponible",
    504: "délai dépassé côté passerelle ou proxy",
}


# ---------------------------------------------------------------------------
# Horloge et attente (remplaçables par les tests)
# ---------------------------------------------------------------------------
def _now() -> datetime:
    return datetime.now(timezone.utc)


def _monotonic() -> float:
    return time.monotonic()


def _sleep(seconds: float) -> None:
    if seconds > 0:
        time.sleep(seconds)


def utcnow() -> datetime:
    return _now()


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: Any) -> datetime | None:
    """Lit une date ISO 8601 (avec ou sans fuseau, fraction de seconde) en UTC."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    text = re.sub(r"(\.\d{1,6})\d*", r"\1", text)  # tronque au-delà de la microseconde
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        try:
            dt = datetime.strptime(text[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_iso(value: Any) -> str | None:
    """Date quelconque (ISO, NVD sans fuseau, date seule) vers `2024-05-01T00:00:00Z`."""
    dt = parse_iso(value)
    return iso(dt) if dt else None


_MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], start=1)}
_EUVD_DATE_RE = re.compile(
    r"^([A-Za-z]{3})[a-z]*\.? (\d{1,2}), (\d{4}),? (\d{1,2}):(\d{2}):(\d{2})\s*([AP]M)$")


def parse_euvd_date(value: Any) -> str | None:
    """Dates de l'API EUVD : `Dec 17, 2026, 4:59:11 AM` (anglais, indépendant de la locale)."""
    if not value or not isinstance(value, str):
        return None
    m = _EUVD_DATE_RE.match(value.strip())
    if not m:
        return to_iso(value)
    mon, day, year, hour, minute, sec, ampm = m.groups()
    month = _MONTHS.get(mon.lower())
    if not month:
        return None
    h = int(hour) % 12 + (12 if ampm.upper() == "PM" else 0)
    return iso(datetime(int(year), month, int(day), h, int(minute), int(sec), tzinfo=timezone.utc))


# ---------------------------------------------------------------------------
# Transport HTTP
# ---------------------------------------------------------------------------
def _urllib_transport(url: str, headers: dict[str, str], timeout: float) -> bytes:
    """Transport réel : urllib (proxy lu dans HTTPS_PROXY / HTTP_PROXY / NO_PROXY)."""
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (HTTPS imposé plus haut)
            raw = resp.read(MAX_BYTES + 1)
            encoding = (resp.headers.get("Content-Encoding") or "").lower()
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        raise HttpError(exc.code, url, str(exc.reason), hdrs) from None
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
        raise NetworkError(f"réseau injoignable pour {_short_url(url)} : {describe_exc(exc)}") from None
    if len(raw) > MAX_BYTES:
        raise FetchError(f"réponse trop volumineuse pour {_short_url(url)}")
    if encoding == "gzip":
        raw = gzip.decompress(raw)
    return raw


# Point d'extension : les tests remplacent `_transport` (signature : url, headers, timeout -> bytes).
_transport: Callable[[str, dict[str, str], float], bytes] = _urllib_transport


def build_url(url: str, params: dict[str, Any] | None) -> str:
    if not params:
        return url
    query = urllib.parse.urlencode(
        [(k, str(v)) for k, v in params.items() if v is not None], quote_via=urllib.parse.quote
    )
    return url + ("&" if "?" in url else "?") + query


def http_get(
    url: str,
    *,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float | None = None,
    retries: int = DEFAULT_RETRIES,
    waits: tuple[float, ...] = DEFAULT_RETRY_WAITS,
    retry_status: frozenset[int] = RETRY_STATUS,
) -> bytes:
    """GET avec délai maximal, nouvelles tentatives et User-Agent `sec-veille/<version>`."""
    full = build_url(url, params)
    if not full.lower().startswith("https://"):
        raise FetchError(f"URL refusée (HTTPS obligatoire) : {_short_url(full)}")
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json, text/xml;q=0.9, */*;q=0.5",
            "Accept-Encoding": "gzip"}
    if headers:
        hdrs.update(headers)
    attempt = 0
    total = retries + 1
    shown = safe_url(full)
    while True:
        started = _monotonic()
        try:
            data = _transport(full, hdrs, timeout or DEFAULT_TIMEOUT)
            log().debug("GET %s -> 200, %d octets, %.2f s (tentative %d/%d)", shown, len(data),
                        _monotonic() - started, attempt + 1, total)
            return data
        except HttpError as exc:
            log().debug("GET %s -> HTTP %d en %.2f s (tentative %d/%d)", shown, exc.status,
                        _monotonic() - started, attempt + 1, total)
            if exc.status not in retry_status or attempt >= retries:
                raise
            wait = waits[min(attempt, len(waits) - 1)]
            retry_after = exc.headers.get("retry-after", "")
            if retry_after.isdigit():
                wait = max(wait, min(float(retry_after), 60.0))
            cause = str(exc)
        except NetworkError as exc:
            log().debug("GET %s -> échec réseau en %.2f s (tentative %d/%d) : %s", shown,
                        _monotonic() - started, attempt + 1, total, exc)
            if attempt >= retries:
                raise
            wait = waits[min(attempt, len(waits) - 1)]
            cause = str(exc)
        attempt += 1
        log().warning("Tentative %d/%d échouée, nouvelle tentative dans %.0f s : %s", attempt, total, wait, cause)
        _sleep(wait)


def get_json(url: str, **kwargs: Any) -> Any:
    raw = http_get(url, **kwargs)
    try:
        return json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise FetchError(f"réponse non JSON pour {_short_url(url)}") from None


class RateLimiter:
    """N appels maximum par fenêtre glissante de `period` secondes."""

    def __init__(self, max_calls: int, period: float):
        self.max_calls = max_calls
        self.period = period
        self._calls: list[float] = []

    def wait(self) -> None:
        now = _monotonic()
        self._calls = [t for t in self._calls if now - t < self.period]
        if len(self._calls) >= self.max_calls:
            delay = self.period - (now - self._calls[0]) + 0.05
            log().debug("Limite de débit : %d requêtes par %.0f s atteintes, attente de %.1f s",
                        self.max_calls, self.period, delay)
            _sleep(delay)
            now = _monotonic()
            self._calls = [t for t in self._calls if now - t < self.period]
        self._calls.append(_monotonic())


# ---------------------------------------------------------------------------
# Normalisation vendor / product (vocabulaire CPE)
# ---------------------------------------------------------------------------
_LEGAL_SUFFIXES = {"inc", "inc.", "corp", "corp.", "corporation", "ltd", "ltd.", "limited", "gmbh", "co",
                   "co.", "ag", "sa", "llc", "plc", "kg", "se", "bv", "nv", "oy", "ab", "spa", "s.a."}

# Noms d'éditeurs usuels dont le vocabulaire CPE n'est pas le simple passage en minuscules.
VENDOR_ALIASES = {
    "mitsubishi_electric": "mitsubishielectric",
    "schneider_electric": "schneider-electric",
    "rockwell_automation": "rockwellautomation",
    "palo_alto_networks": "paloaltonetworks",
    "hitachi_energy": "hitachienergy",
    "phoenix_contact": "phoenixcontact",
    "delta_electronics": "deltaww",
    "schweitzer_engineering_laboratories": "selinc",
    "western_telematic": "wti",
    "siemens_ag": "siemens",
    "elasticsearch": "elastic",
    "the_apache_software_foundation": "apache",
    "apache_software_foundation": "apache",
    "red_hat": "redhat",
    "trend_micro": "trendmicro",
    "check_point": "checkpoint",
    "cisco_systems": "cisco",
    "fortinet": "fortinet",
    "beckhoff_automation": "beckhoff",
    "yokogawa_electric": "yokogawa",
}


def norm_token(value: Any) -> str | None:
    """Minuscules, ASCII, séparateurs en underscore (vocabulaire CPE)."""
    if value is None:
        return None
    text = unicodedata.normalize("NFKD", str(value)).encode("ascii", "ignore").decode("ascii").lower().strip()
    text = re.sub(r"[^a-z0-9._+-]+", "_", text)
    text = re.sub(r"_+", "_", text).strip("_")
    return text or None


def normalize_vendor(value: Any) -> str | None:
    if value is None:
        return None
    words = str(value).replace(",", " ").split()
    while len(words) > 1 and words[-1].lower() in _LEGAL_SUFFIXES:
        words.pop()
    token = norm_token(" ".join(words))
    if not token:
        return None
    return VENDOR_ALIASES.get(token, token)


def normalize_product(value: Any) -> str | None:
    return norm_token(value)


def split_cpe(cpe: str) -> list[str] | None:
    """Découpe un CPE 2.3 (champs bruts, échappements conservés). None si le format est inconnu."""
    if not isinstance(cpe, str):
        return None
    text = cpe.strip()
    if text.lower().startswith("cpe:2.3:"):
        parts = re.split(r"(?<!\\):", text)
        return parts[2:] if len(parts) >= 7 else None
    if text.lower().startswith("cpe:/"):
        parts = re.split(r"(?<!\\):", text[5:])
        if not parts or not parts[0]:
            return None
        head = parts[0]
        rest = parts[1:] + ["*"] * 10
        return [head] + rest[:10]
    return None


def _cpe_unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def parse_cpe(cpe: str) -> dict[str, str | None] | None:
    """Retourne part, vendor, product, version, update (None pour `*`)."""
    fields = split_cpe(cpe)
    if not fields or len(fields) < 5:
        return None

    def clean(v: str) -> str | None:
        v = _cpe_unescape(v).lower()
        return None if v in ("", "*", "-") else v

    return {"part": fields[0].lower(), "vendor": clean(fields[1]), "product": clean(fields[2]),
            "version": clean(fields[3]), "update": clean(fields[4])}


# ---------------------------------------------------------------------------
# Versions et plages
# ---------------------------------------------------------------------------
def make_range(start_incl: str | None = None, start_excl: str | None = None,
               end_incl: str | None = None, end_excl: str | None = None) -> dict[str, str | None]:
    return {"start_incl": start_incl, "start_excl": start_excl, "end_incl": end_incl, "end_excl": end_excl}


_PREFIX_RE = re.compile(r"^(?:firmware|version|versions|ver\.?|build|release|rev)\s*[_:\s]\s*", re.IGNORECASE)
_OP_RE = re.compile(r"(<=|>=|!=|<|>|=)\s*([^\s,;|&<>=!]+)")
_ALL_WORDS = {"*", "all", "all versions", "all version", "any", "any version", "all releases", "all firmware versions"}


def clean_version(token: str | None) -> str | None:
    if token is None:
        return None
    tok = token.strip().strip(",;()[]")
    tok = _PREFIX_RE.sub("", tok).strip()
    return tok or None


def _combine(tokens: list[tuple[str, str]]) -> tuple[list[str], list[dict]]:
    versions: list[str] = []
    ranges: list[dict] = []
    i = 0
    while i < len(tokens):
        op, ver = tokens[i]
        nxt = tokens[i + 1] if i + 1 < len(tokens) else None
        if op in (">=", ">") and nxt and nxt[0] in ("<", "<="):
            ranges.append(make_range(
                start_incl=ver if op == ">=" else None, start_excl=ver if op == ">" else None,
                end_incl=nxt[1] if nxt[0] == "<=" else None, end_excl=nxt[1] if nxt[0] == "<" else None))
            i += 2
            continue
        if op == "=":
            versions.append(ver)
        elif op == ">=":
            ranges.append(make_range(start_incl=ver))
        elif op == ">":
            ranges.append(make_range(start_excl=ver))
        elif op == "<=":
            ranges.append(make_range(end_incl=ver))
        elif op == "<":
            ranges.append(make_range(end_excl=ver))
        # "!=" : exclusion, sans effet sur la liste des versions affectées
        i += 1
    return versions, ranges


def parse_version_spec(text: Any) -> tuple[list[str], list[dict]]:
    """Analyse un texte de versions éditeur : retourne (versions exactes, plages).

    Gère `vers:...`, `<2.9.4`, `>=1.0 and <2.0`, `<=Firmware_6.62`, `1.0 <2.0` (EUVD),
    `1.0 through 1.2`, `prior to 3.1`, `2.0 and earlier`, `all versions`, ou une version seule.
    Un texte non reconnu donne ([], []) : pas d'information de version (pertinence B côté moteur).
    """
    if text is None:
        return [], []
    t = str(text).strip()
    if not t or t.lower() in {"n/a", "unknown", "unspecified", "none", "-", "not specified", "undefined"}:
        return [], []
    tl = t.lower()
    if tl in _ALL_WORDS or tl.startswith("all versions") or re.match(r"^vers:[^/]+/\*$", tl):
        return [], [make_range()]

    m = re.match(r"^vers:[a-z0-9._-]+/(.*)$", t, re.IGNORECASE)
    if m:
        tokens: list[tuple[str, str]] = []
        for part in m.group(1).split("|"):
            part = part.strip()
            if not part:
                continue
            if part == "*":
                return [], [make_range()]
            om = _OP_RE.match(part)
            if om:
                v = clean_version(om.group(2))
                if v:
                    tokens.append((om.group(1), v))
            else:
                v = clean_version(part)
                if v:
                    tokens.append(("=", v))
        return _combine(tokens)

    m = re.match(r"^([^\s<>=!]\S*)\s*(<=|<)\s*([^\s<>=!]\S*)$", t)  # EUVD : "10.0.1 <10.0.9"
    if m:
        lo, op, hi = clean_version(m.group(1)), m.group(2), clean_version(m.group(3))
        return [], [make_range(start_incl=lo, end_incl=hi if op == "<=" else None,
                               end_excl=hi if op == "<" else None)]

    m = re.match(r"^(?:versions?\s+)?(\S*\d\S*)\s+(?:through|thru|to|-)\s+(\S*\d\S*)$", t, re.IGNORECASE)
    if m:
        return [], [make_range(start_incl=clean_version(m.group(1)), end_incl=clean_version(m.group(2)))]

    if _OP_RE.search(t):
        tokens = [(om.group(1), clean_version(om.group(2)) or "") for om in _OP_RE.finditer(t)]
        tokens = [(op, v) for op, v in tokens if v]
        if tokens:
            return _combine(tokens)

    m = re.match(r"^(?:prior to|before|earlier than|older than|lower than)\s+(?:version\s+)?(\S+)$", t, re.IGNORECASE)
    if m:
        return [], [make_range(end_excl=clean_version(m.group(1)))]
    m = re.match(r"^(?:up to and including|up to|through|thru|until)\s+(?:version\s+)?(\S+)$", t, re.IGNORECASE)
    if m:
        return [], [make_range(end_incl=clean_version(m.group(1)))]
    m = re.match(r"^(?:version\s+)?(\S+)\s+(?:and|or)\s+(?:prior|earlier|below|lower|older|before)$", t, re.IGNORECASE)
    if m:
        return [], [make_range(end_incl=clean_version(m.group(1)))]
    m = re.match(r"^(?:version\s+)?(\S+)\s+(?:and|or)\s+(?:later|newer|above|higher|after)$", t, re.IGNORECASE)
    if m:
        return [], [make_range(start_incl=clean_version(m.group(1)))]
    m = re.match(r"^(?:after|later than|newer than)\s+(?:version\s+)?(\S+)$", t, re.IGNORECASE)
    if m:
        return [], [make_range(start_excl=clean_version(m.group(1)))]

    single = clean_version(t)
    if single and re.search(r"\d", single) and len(single) <= 40 and not re.search(r"\s{2,}", single):
        if len(single.split()) <= 3:
            return [single], []
    return [], []


# ---------------------------------------------------------------------------
# Enregistrement normalisé (contrat, section 8)
# ---------------------------------------------------------------------------
def new_record(rid: str, source: str, source_id: str | None = None, **fields: Any) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "id": rid,
        "aliases": [],
        "source_ids": {source: source_id or rid},
        "title": "",
        "summary": "",
        "published": None,
        "modified": None,
        "cvss": None,
        "exploited": {},
        "epss": None,
        "affected": [],
        "fixed_in": [],
        "mitigations": [],
        "references": [],
    }
    rec.update(fields)
    return rec


def truncate(text: Any, limit: int) -> str:
    if not text:
        return ""
    s = re.sub(r"\s+", " ", str(text)).strip()
    return s if len(s) <= limit else s[: limit - 3].rstrip() + "..."


_TYPO = {"\u2019": "'", "\u2018": "'", "\u201c": '"', "\u201d": '"', "\u2013": "-", "\u2014": "-",
         "\u2026": "...", "\u00a0": " ", "\u202f": " "}


def clean_message(text: Any, limit: int = 400) -> str:
    """Message d'erreur affichable : apostrophes droites, pas de tiret long, longueur bornée."""
    s = "".join(_TYPO.get(ch, ch) for ch in str(text))
    return truncate(s, limit)


def first_sentence(text: str, limit: int = 140) -> str:
    s = re.sub(r"\s+", " ", text or "").strip()
    m = re.match(r"^(.+?[.!?])(\s|$)", s)
    out = m.group(1) if m and len(m.group(1)) >= 20 else s
    return truncate(out, limit)


def unique(seq: list[Any]) -> list[Any]:
    seen: set[str] = set()
    out = []
    for item in seq:
        key = json.dumps(item, sort_keys=True, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def merge_affected(entries: list[dict]) -> list[dict]:
    """Regroupe les entrées `affected` par (vendor, product) : union des versions et plages."""
    merged: dict[tuple, dict] = {}
    for e in entries:
        key = (e.get("vendor"), e.get("product"), e.get("cpe") if not e.get("product") else None)
        cur = merged.get(key)
        if cur is None:
            cur = {"vendor": e.get("vendor"), "product": e.get("product")}
            if e.get("cpe"):
                cur["cpe"] = e["cpe"]
            cur["versions"] = []
            cur["ranges"] = []
            cur["text"] = e.get("text", "")
            merged[key] = cur
        cur["versions"] = unique(cur["versions"] + list(e.get("versions") or []))
        cur["ranges"] = unique(cur["ranges"] + list(e.get("ranges") or []))
        if e.get("text") and e["text"] not in cur["text"]:
            cur["text"] = truncate((cur["text"] + " ; " + e["text"]) if cur["text"] else e["text"], 400)
    return list(merged.values())


def merge_records(base: dict, other: dict) -> dict:
    """Fusionne `other` dans `base` (même CVE dans deux avis de la même source)."""
    for key in ("aliases", "fixed_in", "mitigations", "references"):
        base[key] = unique(list(base.get(key) or []) + list(other.get(key) or []))
    base["affected"] = merge_affected(list(base.get("affected") or []) + list(other.get("affected") or []))
    base["source_ids"] = {**other.get("source_ids", {}), **base.get("source_ids", {})}
    ex = dict(base.get("exploited") or {})
    for k, v in (other.get("exploited") or {}).items():
        ex[k] = bool(ex.get(k)) or bool(v) if isinstance(v, bool) else ex.get(k, v)
    base["exploited"] = ex
    if not base.get("cvss") and other.get("cvss"):
        base["cvss"] = other["cvss"]
    elif base.get("cvss") and other.get("cvss") and (other["cvss"].get("score") or 0) > (base["cvss"].get("score") or 0):
        base["cvss"] = other["cvss"]
    if not base.get("summary") and other.get("summary"):
        base["summary"] = other["summary"]
    if not base.get("title") and other.get("title"):
        base["title"] = other["title"]
    pubs = [d for d in (base.get("published"), other.get("published")) if d]
    mods = [d for d in (base.get("modified"), other.get("modified")) if d]
    base["published"] = min(pubs) if pubs else None
    base["modified"] = max(mods) if mods else None
    return base


# ---------------------------------------------------------------------------
# Configuration et cache
# ---------------------------------------------------------------------------
@dataclass
class SourceConfig:
    id: str
    name: str = ""
    kind: str = ""
    enabled: bool = True
    url: str = ""
    urls: list[str] = field(default_factory=list)
    refresh_hours: float = 12.0
    stale_after_hours: float = 48.0
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "SourceConfig":
        def num(key: str, default: float) -> float:
            try:
                return float(d.get(key, default))
            except (TypeError, ValueError):
                return default

        urls = d.get("urls") or []
        return cls(
            id=str(d.get("id", "")).strip(),
            name=str(d.get("name", "") or ""),
            kind=str(d.get("kind", "") or ""),
            enabled=bool(d.get("enabled", True)),
            url=str(d.get("url", "") or "").strip(),
            urls=[str(u).strip() for u in urls if str(u).strip()] if isinstance(urls, list) else [],
            refresh_hours=num("refresh_hours", 12.0),
            stale_after_hours=num("stale_after_hours", 48.0),
            raw=d,
        )

    def option(self, key: str, default: Any = None) -> Any:
        value = self.raw.get(key)
        return default if value is None else value


@dataclass
class Result:
    records: list[dict[str, Any]]
    meta: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    progress: bool = True  # des enregistrements utiles ont été obtenus malgré l'erreur éventuelle


@dataclass
class Ctx:
    root: Path
    cfg: SourceConfig
    cache: dict[str, Any] | None
    now: datetime

    @property
    def feeds_dir(self) -> Path:
        return self.root / "data" / "feeds"

    def cache_meta(self) -> dict[str, Any]:
        meta = (self.cache or {}).get("meta")
        return meta if isinstance(meta, dict) else {}

    def cache_records(self) -> list[dict[str, Any]]:
        recs = (self.cache or {}).get("records")
        return recs if isinstance(recs, list) else []


def read_json_file(path: Path) -> Any | None:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def write_json_atomic(path: Path, data: Any, indent: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=indent, separators=(",", ":") if indent is None else None)
        fh.write("\n")
    os.replace(tmp, path)


def window_cutoff(now: datetime, days: float) -> datetime:
    return now - timedelta(days=days)
