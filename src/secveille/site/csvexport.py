"""Export CSV des détections (site/findings.csv).

Séparateur point-virgule et UTF-8 avec BOM : s'ouvre directement dans Excel en français.
Les cellules qui commencent par = + - @ sont neutralisées (injection de formules à l'ouverture).
"""
from __future__ import annotations

import csv
import io
from typing import Any

COLUMNS = [
    "id", "vuln_id", "title", "priority", "score", "relevance", "context", "status", "action", "target_days",
    "site", "zones", "asset_id", "asset_name", "component_id", "cvss", "epss", "kev_cisa", "kev_enisa",
    "ransomware", "actors", "fixed_in", "owner", "due", "first_seen", "references",
]


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "oui" if value else "non"
    text = str(value).replace("\r", " ").replace("\n", " ")
    if text[:1] in ("=", "+", "-", "@", "\t"):
        text = "'" + text
    return text


def to_csv(findings: list[dict]) -> str:
    buf = io.StringIO(newline="")
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow(COLUMNS)
    for f in findings:
        det = f.get("status_detail") or {}
        row = {
            "id": f["id"], "vuln_id": f["vuln_id"], "title": f["title"], "priority": f["prio"], "score": f["score"],
            "relevance": f["relevance"], "context": f["ctx"], "status": f["status"], "action": f.get("action"),
            "target_days": f.get("target_days"), "site": f["site_id"] or "",
            "zones": ", ".join(z["id"] for z in f["zones"]), "asset_id": f.get("asset_id"),
            "asset_name": f["asset_name"], "component_id": f.get("component_id"), "cvss": f["cvss_v"],
            "epss": f["epss_v"], "kev_cisa": f["kev"]["cisa"], "kev_enisa": f["kev"]["enisa"],
            "ransomware": f["kev"]["ransomware"], "actors": ", ".join(f["actor_ids"]),
            "fixed_in": ", ".join(f["fixed_in"]), "owner": det.get("owner"), "due": det.get("due") or f.get("due"),
            "first_seen": f.get("first_seen"),
            "references": " ".join(str(r.get("url") or r.get("id") or "") for r in f["references"]).strip(),
        }
        w.writerow([_cell(row[c]) for c in COLUMNS])
    return "﻿" + buf.getvalue()
