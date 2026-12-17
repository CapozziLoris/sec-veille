"""Lecture des sources normalisées (data/feeds/*.json) et fusion par CVE (docs/CONTRAT.md, section 8)."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from .cpe import parse_cpe
from .util import Warnings, is_cve, norm_cve, norm_id, parse_datetime

# Sources dont l'enregistrement vaut présence dans le catalogue KEV, si `exploited` est absent.
KEV_FEED_FLAGS = {"kev-cisa": "kev_cisa", "kev-enisa": "kev_enisa"}
# Ordre de préférence (puis ordre alphabétique) : titre, CVSS.
TITLE_ORDER = ("cisa-ics", "nvd")
CVSS_ORDER = ("nvd", "cisa-ics")


@dataclass
class FeedLoad:
    records: list[tuple[str, dict]] = field(default_factory=list)   # (id de la source, enregistrement)
    inputs: dict[str, dict] = field(default_factory=dict)           # état par source, pour findings.json


@dataclass
class Entry:
    """Un `affected` normalisé : clés (éditeur, produit) et données de version."""
    keys: set[tuple[str, str]]
    versions: list[str]
    ranges: list[dict]
    text: str
    source: str


@dataclass
class VulnGroup:
    key: str
    vuln_id: str
    is_cve: bool
    aliases: list[str] = field(default_factory=list)
    title: str = ""
    cvss: float | None = None
    epss: float | None = None
    kev_cisa: bool = False
    kev_enisa: bool = False
    ransomware: bool = False
    references: list[dict] = field(default_factory=list)
    fixed_in: list[str] = field(default_factory=list)
    mitigations: list[str] = field(default_factory=list)
    entries: list[Entry] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    @property
    def kev(self) -> bool:
        return self.kev_cisa or self.kev_enisa

    def index(self) -> dict[tuple[str, str], list[Entry]]:
        out: dict[tuple[str, str], list[Entry]] = {}
        for entry in self.entries:
            for key in sorted(entry.keys):
                out.setdefault(key, []).append(entry)
        return out


# ---------------------------------------------------------------------------
# Lecture des fichiers

def _stale_limits(root: Path) -> tuple[dict[str, float], list[str]]:
    """`stale_after_hours` et identifiants des sources activées, depuis config/sources.yml (facultatif)."""
    path = root / "config" / "sources.yml"
    limits: dict[str, float] = {}
    enabled: list[str] = []
    if not path.is_file():
        return limits, enabled
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError:
        return limits, enabled
    for src in data.get("sources") or []:
        if not isinstance(src, dict) or not src.get("id"):
            continue
        if src.get("enabled", True) is False:
            continue
        enabled.append(str(src["id"]))
        hours = src.get("stale_after_hours")
        if isinstance(hours, (int, float)) and not isinstance(hours, bool):
            limits[str(src["id"])] = float(hours)
    return limits, enabled


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_feeds(root: Path, now: datetime, warn: Warnings) -> FeedLoad:
    load = FeedLoad()
    limits, enabled = _stale_limits(root)
    feeds_dir = root / "data" / "feeds"

    status_sources: dict[str, dict] = {}
    status_path = feeds_dir / "status.json"
    if status_path.is_file():
        try:
            data = _read_json(status_path)
            if isinstance(data, dict) and isinstance(data.get("sources"), dict):
                status_sources = {str(k): v for k, v in data["sources"].items() if isinstance(v, dict)}
        except (OSError, ValueError) as exc:
            warn.add(f"data/feeds/status.json illisible ({exc}) : état recalculé depuis les fichiers.")

    files = sorted(p for p in feeds_dir.glob("*.json") if p.name != "status.json") if feeds_dir.is_dir() else []
    for path in files:
        source_id = path.stem
        info: dict[str, Any] = {}
        try:
            payload = _read_json(path)
            if not isinstance(payload, dict):
                raise ValueError("objet JSON attendu")
        except (OSError, ValueError) as exc:
            warn.add(f"Source {source_id} : fichier illisible ({exc}).")
            load.inputs[source_id] = _state(status_sources.get(source_id), {"ok": False, "error": f"fichier illisible : {exc}"}, now, limits.get(source_id))
            continue
        source_id = str(payload.get("source") or source_id)
        info = {"ok": bool(payload.get("ok", True)), "fetched_at": payload.get("fetched_at"), "error": payload.get("error")}
        records = payload.get("records")
        valid = 0
        if isinstance(records, list):
            for rec in records:
                if isinstance(rec, dict) and isinstance(rec.get("id"), str) and rec["id"].strip():
                    load.records.append((source_id, rec))
                    valid += 1
                else:
                    warn.add(f"Source {source_id} : enregistrement sans id ignoré.")
        info["count"] = valid
        load.inputs[source_id] = _state(status_sources.get(source_id), info, now, limits.get(source_id))

    # Sources connues du statut ou activées mais sans fichier : état visible, pas de plantage.
    for source_id in sorted(set(status_sources) | set(enabled)):
        if source_id in load.inputs:
            continue
        info = {"ok": False, "error": f"aucune donnée en cache (data/feeds/{source_id}.json absent)", "count": 0}
        state = _state(status_sources.get(source_id), info, now, limits.get(source_id))
        if source_id not in status_sources:
            state["stale"] = True
        load.inputs[source_id] = state
    load.inputs = dict(sorted(load.inputs.items()))
    return load


def _state(status: dict | None, info: dict, now: datetime, stale_after: float | None) -> dict:
    """État d'une source pour `inputs.feeds` : le statut du `fetch` prime, sinon on le recalcule."""
    status = status or {}
    fetched_at = status.get("fetched_at", info.get("fetched_at"))
    age = status.get("age_hours")
    if not isinstance(age, (int, float)) or isinstance(age, bool):
        moment = parse_datetime(fetched_at) if fetched_at else None
        age = round((now - moment).total_seconds() / 3600, 1) if moment else None
    stale = status.get("stale")
    if not isinstance(stale, bool):
        if age is None:
            stale = True
        elif stale_after is not None:
            stale = age > stale_after
        else:
            stale = False
    ok = status.get("ok", info.get("ok", False))
    return {
        "ok": bool(ok) and bool(info.get("ok", True)),
        "age_hours": age,
        "stale": stale,
        "fetched_at": fetched_at,
        "count": status.get("count", info.get("count", 0)),
        "error": status.get("error") if status.get("error") else info.get("error"),
    }


# ---------------------------------------------------------------------------
# Fusion

def _cves_of(rec: dict) -> list[str]:
    found: list[str] = []
    candidates = [rec.get("id")] + [a for a in (rec.get("aliases") or []) if isinstance(a, str)]
    for value in candidates:
        if is_cve(value):
            cve = norm_cve(value)
            if cve not in found:
                found.append(cve)
    return found


def _rank(order: tuple[str, ...], source: str) -> tuple[int, str]:
    return (order.index(source) if source in order else len(order), source)


def _entries_of(rec: dict, source: str) -> list[Entry]:
    out: list[Entry] = []
    for aff in rec.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        keys: set[tuple[str, str]] = set()
        versions = [str(v) for v in (aff.get("versions") or []) if v is not None]
        vendor, product = norm_id(aff.get("vendor")), norm_id(aff.get("product"))
        if vendor and product:
            keys.add((vendor, product))
        cpe = parse_cpe(aff.get("cpe"))
        if cpe:
            keys.add((cpe["vendor"], cpe["product"]))  # type: ignore[arg-type]
            if cpe["version"] and cpe["version"] not in versions:
                versions.append(cpe["version"])
        if not keys:
            continue
        ranges = [r for r in (aff.get("ranges") or []) if isinstance(r, dict)]
        out.append(Entry(keys=keys, versions=versions, ranges=ranges, text=str(aff.get("text") or ""), source=source))
    return out


def _add_unique(target: list, items: list) -> None:
    for item in items:
        if item not in target:
            target.append(item)


def merge_records(records: list[tuple[str, dict]]) -> list[VulnGroup]:
    """Un groupe par CVE (un avis qui cite plusieurs CVE alimente chacune) ; un avis sans CVE reste seul."""
    buckets: dict[str, list[tuple[str, dict]]] = {}
    for source, rec in records:
        cves = _cves_of(rec)
        keys = cves or [str(rec["id"]).strip()]
        for key in keys:
            buckets.setdefault(key, []).append((source, rec))

    groups: list[VulnGroup] = []
    for key in sorted(buckets):
        members = sorted(buckets[key], key=lambda m: (_rank(TITLE_ORDER, m[0]), str(m[1].get("id"))))
        group = VulnGroup(key=key, vuln_id=key, is_cve=is_cve(key))
        cvss_by_source: list[tuple[tuple[int, str], float]] = []
        epss_values: list[float] = []
        for source, rec in members:
            _merge_member(group, source, rec, cvss_by_source, epss_values)
        if cvss_by_source:
            group.cvss = min(cvss_by_source, key=lambda item: item[0])[1]
        if epss_values:
            group.epss = max(epss_values)
        if not group.title:
            group.title = key
        group.sources = sorted(set(group.sources))
        groups.append(group)
    return groups


def _merge_member(group: VulnGroup, source: str, rec: dict, cvss_by_source: list, epss_values: list) -> None:
    group.sources.append(source)
    rec_id = str(rec["id"]).strip()
    for value in [rec_id] + [a for a in (rec.get("aliases") or []) if isinstance(a, str)]:
        value = value.strip()
        if value and value.upper() != group.key.upper() and not is_cve(value) and value not in group.aliases:
            group.aliases.append(value)
    if not group.title:
        title = rec.get("title")
        if isinstance(title, str) and title.strip():
            group.title = title.strip()

    exploited = rec.get("exploited") if isinstance(rec.get("exploited"), dict) else {}
    flag = KEV_FEED_FLAGS.get(source)
    if flag and flag not in exploited:
        exploited = dict(exploited, **{flag: True})
    group.kev_cisa = group.kev_cisa or exploited.get("kev_cisa") is True
    group.kev_enisa = group.kev_enisa or exploited.get("kev_enisa") is True
    group.ransomware = group.ransomware or exploited.get("ransomware") is True

    cvss = rec.get("cvss")
    if isinstance(cvss, dict):
        score = cvss.get("score")
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            cvss_by_source.append((_rank(CVSS_ORDER, source), float(score)))
    epss = rec.get("epss")
    if isinstance(epss, dict):
        score = epss.get("score")
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            epss_values.append(float(score))

    group.entries.extend(_entries_of(rec, source))
    _add_unique(group.fixed_in, [str(x) for x in (rec.get("fixed_in") or []) if x])
    _add_unique(group.mitigations, [str(x) for x in (rec.get("mitigations") or []) if x])
    refs = [r for r in (rec.get("references") or []) if isinstance(r, dict)]
    normalized = [
        {"source": r.get("source") or source, "id": r.get("id") or rec_id, "url": r.get("url")} for r in refs
    ]
    if not normalized:
        normalized = [{"source": source, "id": rec_id, "url": None}]
    _add_unique(group.references, normalized)
