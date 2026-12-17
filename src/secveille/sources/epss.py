"""EPSS (FIRST) : scores demandés par lots, uniquement pour les CVE présentes dans les autres sources."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from . import _common as c

SOURCE_ID = "epss"
BATCH_SIZE = 100


def collect_cves(feeds_dir: Path, skip: set[str]) -> list[str]:
    """CVE citées par les autres sources (identifiants et alias), triées."""
    found: set[str] = set()
    for path in sorted(feeds_dir.glob("*.json")):
        if path.stem in skip or path.name == "status.json":
            continue
        data = c.read_json_file(path)
        if not isinstance(data, dict):
            continue
        for rec in data.get("records") or []:
            if not isinstance(rec, dict):
                continue
            for ident in [rec.get("id")] + list(rec.get("aliases") or []):
                if isinstance(ident, str):
                    found.update(m.upper() for m in c.CVE_RE.findall(ident))
    return sorted(found)


def convert_row(row: dict[str, Any]) -> dict[str, Any] | None:
    cve = str(row.get("cve") or "").strip().upper()
    try:
        score, pct = float(row["epss"]), float(row["percentile"])
    except (KeyError, TypeError, ValueError):
        return None
    if not cve:
        return None
    return c.new_record(cve, SOURCE_ID, title=f"EPSS {cve}", epss={"score": score, "percentile": pct},
                        modified=c.to_iso(row.get("date")))


def query(ctx: c.Ctx, cves: list[str]) -> tuple[list[dict[str, Any]], list[str]]:
    """Interroge l'API par lots. Retourne (enregistrements, CVE inconnues de FIRST)."""
    if not ctx.cfg.url:
        raise c.FetchError("URL non renseignée dans config/sources.yml")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for i in range(0, len(cves), BATCH_SIZE):
        batch = cves[i:i + BATCH_SIZE]
        c.log().debug("EPSS lot %d/%d : %d CVE", i // BATCH_SIZE + 1, (len(cves) + BATCH_SIZE - 1) // BATCH_SIZE, len(batch))
        data = c.get_json(ctx.cfg.url, params={"cve": ",".join(batch), "limit": BATCH_SIZE},
                          timeout=ctx.cfg.option("timeout"))
        rows = data.get("data") if isinstance(data, dict) else None
        if not isinstance(rows, list):
            raise c.FetchError("format EPSS inattendu (clé `data` absente)")
        for row in rows:
            rec = convert_row(row) if isinstance(row, dict) else None
            if rec and rec["id"] in batch:  # on ignore ce qui n'a pas été demandé
                out.append(rec)
                seen.add(rec["id"])
        if i + BATCH_SIZE < len(cves):
            c._sleep(0.2)
    return out, [x for x in cves if x not in seen]


def fetch(ctx: c.Ctx, full: bool = True) -> c.Result | None:
    """`full` : on retélécharge tout (cache périmé). Sinon seulement les CVE absentes du cache.
    Retourne None quand il n'y a rien à faire."""
    cves = collect_cves(ctx.feeds_dir, skip={SOURCE_ID})
    meta_in = ctx.cache_meta()
    old = {r["id"]: r for r in ctx.cache_records() if isinstance(r, dict) and r.get("id")}
    unknown_prev = set(meta_in.get("not_scored") or [])
    wanted = set(cves)
    if full:
        todo = cves
        records: dict[str, dict[str, Any]] = {}
        unknown_prev = set()
    else:
        todo = [x for x in cves if x not in old and x not in unknown_prev]
        records = {k: v for k, v in old.items() if k in wanted}
        if not todo and len(records) == len(old):
            return None
    c.log().debug("EPSS : %d CVE citées par les autres sources, %d à interroger (%s)", len(cves), len(todo),
                  "passage complet" if full else "complément")
    fresh, unknown = query(ctx, todo) if todo else ([], [])
    for rec in fresh:
        records[rec["id"]] = rec
    not_scored = sorted((unknown_prev | set(unknown)) & wanted)
    meta = {"cves_requested": len(cves), "not_scored": not_scored}
    return c.Result(records=sorted(records.values(), key=lambda r: r["id"]), meta=meta)
