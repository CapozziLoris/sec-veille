"""NVD, API CVE 2.0, interrogée PAR PRODUIT de l'inventaire (CPE), jamais en masse.

- Version connue du composant : `cpeName` (CVE dont la configuration couvre cette version).
- Version inconnue : `virtualMatchString` vendor:product (toutes versions), pertinence B côté moteur.
- Après le premier passage : `lastModStartDate` / `lastModEndDate` (fenêtre de 120 jours maximum).
- Débit : 5 requêtes / 30 s sans clé, 50 avec la variable d'environnement de `api_key_env`.
"""
from __future__ import annotations

import os
import re
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from . import _common as c

SOURCE_ID = "nvd"
RESULTS_PER_PAGE = 2000
MAX_WINDOW_DAYS = 119  # l'API refuse plus de 120 jours
DEFAULT_MAX_PAGES = 10
NVD_RETRY_STATUS = c.RETRY_STATUS | {403}
NVD_WAITS = (8.0, 35.0)
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"
_PART_BY_TYPE = {"os": "o", "firmware": "o", "hardware": "h", "application": "a"}


# ---------------------------------------------------------------------------
# Produits de l'inventaire
# ---------------------------------------------------------------------------
def _cpe_escape(value: str) -> str:
    return re.sub(r"([:*?\\])", r"\\\1", value)


def load_targets(root: Path) -> list[dict[str, Any]]:
    """Unités d'interrogation déduites de l'inventaire : liste de dicts
    {key, mode ('broad' | 'exact'), vendor, product, part, version}."""
    products: dict[tuple[str, str], dict[str, Any]] = {}
    assets_dir = root / "inventory" / "assets"
    for path in sorted(assets_dir.glob("*.yml")) if assets_dir.is_dir() else []:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            continue
        for asset in (data.get("assets") or []) if isinstance(data, dict) else []:
            for comp in (asset or {}).get("components") or []:
                if not isinstance(comp, dict):
                    continue
                if "*" in f"{comp.get('vendor') or ''}{comp.get('product') or ''}":
                    continue  # joker (famille de produits) : pas de requête NVD par CPE, les avis ICS couvrent ces produits
                vendor, product = c.normalize_vendor(comp.get("vendor")), c.normalize_product(comp.get("product"))
                version = comp.get("version")
                part = _PART_BY_TYPE.get(str(comp.get("type") or ""), "*")
                cpe = comp.get("cpe")
                if cpe:
                    parsed = c.parse_cpe(str(cpe))
                    if parsed and parsed["vendor"] and parsed["product"]:
                        vendor, product = parsed["vendor"], parsed["product"]
                        part = parsed["part"] if parsed["part"] in ("a", "o", "h") else part
                        version = parsed["version"]
                if not vendor or not product:
                    continue  # composant « à identifier » : angle mort, pas de requête
                entry = products.setdefault((vendor, product), {"parts": set(), "versions": set(), "broad": False})
                entry["parts"].add(part)
                ver = str(version).strip().lower() if version not in (None, "") else None
                if ver is None or ver in ("*", "-") or re.search(r"[\s*?]", ver):
                    entry["broad"] = True
                else:
                    entry["versions"].add((part, ver))
    units: list[dict[str, Any]] = []
    for (vendor, product), entry in sorted(products.items()):
        if entry["broad"] or not entry["versions"]:
            units.append({"key": f"b:{vendor}:{product}", "mode": "broad", "vendor": vendor,
                          "product": product, "part": "*", "version": None})
        else:
            for part, ver in sorted(entry["versions"]):
                units.append({"key": f"e:{part}:{vendor}:{product}:{ver}", "mode": "exact", "vendor": vendor,
                              "product": product, "part": part if part != "*" else "a", "version": ver})
    return units


def wanted_pairs(units: list[dict[str, Any]]) -> set[tuple[str, str]]:
    return {(u["vendor"], u["product"]) for u in units}


# ---------------------------------------------------------------------------
# Conversion d'une CVE NVD en enregistrement normalisé
# ---------------------------------------------------------------------------
_METRIC_ORDER = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")


def _pick_cvss(metrics: dict[str, Any]) -> dict[str, Any] | None:
    for key in _METRIC_ORDER:
        items = metrics.get(key) or []
        if not items:
            continue
        items = sorted(items, key=lambda m: 0 if str(m.get("type", "")).lower() == "primary" else 1)
        data = (items[0] or {}).get("cvssData") or {}
        score = data.get("baseScore")
        if isinstance(score, (int, float)):
            return {"score": float(score), "vector": data.get("vectorString"), "version": str(data.get("version") or "")}
    return None


def _english(descriptions: list[dict[str, Any]]) -> str:
    for d in descriptions or []:
        if str(d.get("lang", "")).lower().startswith("en"):
            return str(d.get("value") or "")
    return str((descriptions or [{}])[0].get("value") or "") if descriptions else ""


def _affected_from_config(configurations: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    fixed: list[str] = []

    def walk(node: dict[str, Any]) -> None:
        for match in node.get("cpeMatch") or []:
            if not match.get("vulnerable"):
                continue
            fields = c.split_cpe(match.get("criteria", ""))
            parsed = c.parse_cpe(match.get("criteria", ""))
            if not fields or not parsed or not parsed["vendor"] or not parsed["product"]:
                continue
            key = (parsed["vendor"], parsed["product"])
            g = groups.get(key)
            if g is None:
                base = "cpe:2.3:" + ":".join([fields[0], fields[1], fields[2]] + ["*"] * 8)
                g = {"vendor": key[0], "product": key[1], "cpe": base, "versions": [], "ranges": [],
                     "text": f"{key[0]} {key[1]}"}
                groups[key] = g
            vs, ve = match.get("versionStartIncluding"), match.get("versionEndIncluding")
            xs, xe = match.get("versionStartExcluding"), match.get("versionEndExcluding")
            if any((vs, ve, xs, xe)):
                g["ranges"].append(c.make_range(vs, xs, ve, xe))
                if xe:
                    fixed.append(str(xe))
            elif parsed["version"]:
                ver = parsed["version"]
                if parsed["update"]:
                    ver = f"{ver}-{parsed['update']}"
                g["versions"].append(ver)
            else:
                g["ranges"].append(c.make_range())  # toutes versions
        for child in node.get("children") or []:
            walk(child)

    for conf in configurations or []:
        for node in (conf or {}).get("nodes") or []:
            walk(node)
    out = []
    for g in groups.values():
        g["versions"] = list(dict.fromkeys(g["versions"]))
        g["ranges"] = c.unique(g["ranges"])
        out.append(g)
    return out, list(dict.fromkeys(fixed))


def convert_cve(item: dict[str, Any]) -> dict[str, Any] | None:
    cve = (item or {}).get("cve") or {}
    cid = str(cve.get("id") or "").strip().upper()
    if not cid or str(cve.get("vulnStatus", "")).lower() == "rejected":
        return None
    desc = _english(cve.get("descriptions") or [])
    affected, fixed = _affected_from_config(cve.get("configurations") or [])
    exploited: dict[str, Any] = {}
    if cve.get("cisaExploitAdd"):
        exploited = {"kev_cisa": True, "date_added": str(cve["cisaExploitAdd"])[:10]}
    refs = [{"source": SOURCE_ID, "id": cid, "url": NVD_DETAIL_URL + cid}]
    prio = [r for r in cve.get("references") or [] if {"Patch", "Vendor Advisory", "Mitigation"} & set(r.get("tags") or [])]
    for r in (prio or cve.get("references") or [])[:8]:
        if r.get("url"):
            refs.append({"source": SOURCE_ID, "id": cid, "url": r["url"]})
    return c.new_record(
        cid, SOURCE_ID,
        title=c.truncate(cve.get("cisaVulnerabilityName"), 200) or c.first_sentence(desc),
        summary=c.truncate(desc, 2000),
        published=c.to_iso(cve.get("published")), modified=c.to_iso(cve.get("lastModified")),
        cvss=_pick_cvss(cve.get("metrics") or {}),
        exploited=exploited, affected=affected, fixed_in=fixed, references=c.unique(refs),
    )


# ---------------------------------------------------------------------------
# Interrogation
# ---------------------------------------------------------------------------
def _nvd_date(dt: Any) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def _unit_params(unit: dict[str, Any]) -> dict[str, str]:
    if unit["mode"] == "exact":
        cpe = f"cpe:2.3:{unit['part']}:{_cpe_escape(unit['vendor'])}:{_cpe_escape(unit['product'])}:" \
              f"{_cpe_escape(unit['version'])}:*:*:*:*:*:*:*"
        return {"cpeName": cpe}
    return {"virtualMatchString": f"cpe:2.3:*:{_cpe_escape(unit['vendor'])}:{_cpe_escape(unit['product'])}"}


def _broad(unit: dict[str, Any]) -> dict[str, Any]:
    return {"key": f"b:{unit['vendor']}:{unit['product']}", "mode": "broad", "vendor": unit["vendor"],
            "product": unit["product"], "part": "*", "version": None}


class _Runner:
    def __init__(self, ctx: c.Ctx):
        self.ctx = ctx
        self.api_key = os.environ.get(str(ctx.cfg.option("api_key_env", "NVD_API_KEY")) or "NVD_API_KEY", "").strip()
        self.limiter = c.RateLimiter(50 if self.api_key else 5, 30.0)
        self.max_pages = int(ctx.cfg.option("max_pages_per_product", DEFAULT_MAX_PAGES))
        self.timeout = ctx.cfg.option("timeout")

    def _get(self, params: dict[str, str]) -> dict[str, Any]:
        self.limiter.wait()
        headers = {"apiKey": self.api_key} if self.api_key else {}
        data = c.get_json(self.ctx.cfg.url, params=params, headers=headers, timeout=self.timeout,
                          waits=NVD_WAITS, retry_status=NVD_RETRY_STATUS)
        if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities", []), list):
            raise c.FetchError("format NVD inattendu")
        return data

    def run_unit(self, unit: dict[str, Any], last_mod: str | None) -> tuple[list[dict[str, Any]], int]:
        """Retourne (CVE brutes, total annoncé). Lève HttpError/NetworkError."""
        params = _unit_params(unit)
        c.log().debug("Unité %s : mode %s, %s", unit["key"], unit["mode"],
                      f"incrémental depuis {last_mod}" if last_mod else "passage complet")
        if last_mod:
            params["lastModStartDate"] = last_mod
            params["lastModEndDate"] = _nvd_date(self.ctx.now)
        params["resultsPerPage"] = str(RESULTS_PER_PAGE)
        items: list[dict[str, Any]] = []
        total = 0
        for page in range(self.max_pages):
            params["startIndex"] = str(page * RESULTS_PER_PAGE)
            try:
                data = self._get(params)
            except c.HttpError as exc:
                if exc.status == 404:  # CPE inconnu du dictionnaire ou aucune correspondance
                    c.log().debug("Unité %s : HTTP 404 (CPE inconnu ou aucune correspondance)", unit["key"])
                    if unit["mode"] == "exact" and page == 0:
                        c.log().info("Unité %s : CPE exact inconnu de NVD, repli sur toutes les versions", unit["key"])
                        return self.run_unit(_broad(unit), last_mod)
                    break
                raise
            items.extend(data.get("vulnerabilities") or [])
            total = int(data.get("totalResults") or 0)
            c.log().debug("Unité %s page %d : %d CVE reçues (%d annoncées au total)", unit["key"], page,
                          len(data.get("vulnerabilities") or []), total)
            if (page + 1) * RESULTS_PER_PAGE >= total:
                break
        return items, total


def fetch(ctx: c.Ctx) -> c.Result:
    if not ctx.cfg.url:
        raise c.FetchError("URL non renseignée dans config/sources.yml")
    units = load_targets(ctx.root)
    c.log().debug("Inventaire : %d unité(s) d'interrogation NVD : %s", len(units), ", ".join(u["key"] for u in units))
    meta_in = ctx.cache_meta()
    prev_units: dict[str, Any] = meta_in.get("units") if isinstance(meta_in.get("units"), dict) else {}
    records: dict[str, dict[str, Any]] = {r["id"]: r for r in ctx.cache_records() if isinstance(r, dict) and r.get("id")}
    pairs = wanted_pairs(units)
    runner = _Runner(ctx)
    c.log().debug("Clé API NVD %s : débit %d requêtes / 30 s", "présente" if runner.api_key else "absente",
                  50 if runner.api_key else 5)
    new_state: dict[str, Any] = {}
    errors: list[str] = []
    done = 0
    for unit in units:
        key = unit["key"]
        state = prev_units.get(key) if isinstance(prev_units.get(key), dict) else None
        last_mod = None
        started = c.parse_iso(state.get("queried_at")) if state else None
        if started and (ctx.now - started) < timedelta(days=MAX_WINDOW_DAYS):
            last_mod = _nvd_date(started - timedelta(minutes=5))  # léger recouvrement
        try:
            raw, total = runner.run_unit(unit, last_mod)
        except c.NetworkError as exc:
            c.log().error("Unité %s : réseau en échec, arrêt des interrogations : %s", key, exc)
            errors.append(str(exc))
            break
        except c.HttpError as exc:
            errors.append(f"{key} : {exc}")
            c.log().error("Unité %s : %s", key, exc)
            if exc.status in c.RETRY_STATUS or exc.status == 403:
                c.log().warning("Arrêt des interrogations NVD (limite de débit ou panne) ; reprise au prochain passage")
                break  # limitation de débit ou panne : inutile d'insister
            if state:
                new_state[key] = state
            continue
        except c.FetchError as exc:
            c.log().error("Unité %s : %s", key, exc)
            errors.append(f"{key} : {exc}")
            if state:
                new_state[key] = state
            continue
        for item in raw:
            rec = convert_cve(item)
            if rec:
                records[rec["id"]] = rec
        c.log().info("Unité %s : %d CVE reçues (total annoncé %d)", key, len(raw), total)
        new_state[key] = {"queried_at": c.iso(ctx.now), "total": total, "mode": unit["mode"]}
        done += 1
    for key, state in prev_units.items():  # état des produits non (re)traités : conservé tant qu'ils existent
        if key not in new_state and any(u["key"] == key for u in units) and isinstance(state, dict):
            new_state[key] = state
    kept = {rid: r for rid, r in records.items()
            if any((a.get("vendor"), a.get("product")) in pairs for a in r.get("affected") or [])}
    meta = {"units": new_state, "products": sorted(f"{v}:{p}" for v, p in pairs),
            "api_key": bool(runner.api_key), "requests_units": done}
    if not units:
        meta["note"] = "aucun composant avec vendor et product dans l'inventaire"
    error = " ; ".join(dict.fromkeys(errors)) if errors else None
    return c.Result(records=list(kept.values()), meta=meta, error=error, progress=done > 0)
