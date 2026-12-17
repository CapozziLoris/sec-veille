"""Catalogues de vulnérabilités exploitées : CISA KEV et ENISA / EUVD."""
from __future__ import annotations

import re
from typing import Any

from . import _common as c

KEV_CISA_ID = "kev-cisa"
KEV_ENISA_ID = "kev-enisa"
EUVD_PAGE_SIZE = 100
EUVD_MAX_PAGES = 80
EUVD_VULN_URL = "https://euvd.enisa.europa.eu/vulnerability/"
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"


# ---------------------------------------------------------------------------
# CISA KEV
# ---------------------------------------------------------------------------
def convert_cisa_kev(item: dict[str, Any]) -> dict[str, Any] | None:
    cve = str(item.get("cveID") or "").strip().upper()
    if not cve:
        return None
    added = str(item.get("dateAdded") or "").strip() or None
    added_iso = c.to_iso(added)
    vendor_raw, product_raw = item.get("vendorProject"), item.get("product")
    notes = str(item.get("notes") or "")
    refs = [{"source": KEV_CISA_ID, "id": cve, "url": NVD_DETAIL_URL + cve}]
    for url in re.findall(r"https?://[^\s;,]+", notes):
        refs.append({"source": KEV_CISA_ID, "id": cve, "url": url})
    ransomware = str(item.get("knownRansomwareCampaignUse") or "").strip().lower() == "known"
    return c.new_record(
        cve, KEV_CISA_ID,
        title=c.truncate(item.get("vulnerabilityName") or cve, 200),
        summary=c.truncate(item.get("shortDescription"), 2000),
        published=added_iso, modified=added_iso,
        exploited={"kev_cisa": True, "ransomware": ransomware, "date_added": added},
        affected=[{
            "vendor": c.normalize_vendor(vendor_raw), "product": c.normalize_product(product_raw),
            "versions": [], "ranges": [],
            "text": c.truncate(f"{vendor_raw or ''} {product_raw or ''}", 200),
        }],
        mitigations=[c.truncate(item.get("requiredAction"), 600)] if item.get("requiredAction") else [],
        references=c.unique(refs),
    )


def fetch_cisa_kev(ctx: c.Ctx) -> c.Result:
    url = ctx.cfg.url
    if not url:
        raise c.FetchError("URL non renseignée dans config/sources.yml")
    data = c.get_json(url, timeout=ctx.cfg.option("timeout"))
    vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulns, list):
        raise c.FetchError("format KEV CISA inattendu (clé `vulnerabilities` absente)")
    records = [r for r in (convert_cisa_kev(v) for v in vulns if isinstance(v, dict)) if r]
    c.log().debug("Catalogue KEV CISA : version %s, %d entrées lues, %d converties",
                  data.get("catalogVersion"), len(vulns), len(records))
    meta = {"catalog_version": data.get("catalogVersion"), "date_released": data.get("dateReleased")}
    return c.Result(records=records, meta=meta)


# ---------------------------------------------------------------------------
# ENISA / EUVD
# ---------------------------------------------------------------------------
def euvd_search_url(cfg: c.SourceConfig) -> str:
    """URL de recherche EUVD. Vérifié en ligne : `/api/exploitedvulnerabilities` ne renvoie que les
    8 dernières entrées ; la liste complète vient de `/api/search?exploited=true` (pagination)."""
    explicit = cfg.option("search_url")
    if explicit:
        return str(explicit)
    url = cfg.url.rstrip("/")
    if url.endswith("/exploitedvulnerabilities"):
        return url[: -len("exploitedvulnerabilities")] + "search"
    return url


def convert_euvd(item: dict[str, Any]) -> list[dict[str, Any]]:
    euvd_id = str(item.get("id") or "").strip()
    if not euvd_id:
        return []
    aliases_raw = str(item.get("aliases") or "")
    cves = list(dict.fromkeys(m.upper() for m in c.CVE_RE.findall(aliases_raw)))
    desc = str(item.get("description") or "")
    score = item.get("baseScore")
    cvss = None
    if isinstance(score, (int, float)) and not isinstance(score, bool):
        cvss = {"score": float(score), "vector": item.get("baseScoreVector") or None,
                "version": str(item.get("baseScoreVersion") or "") or None}
    since = c.parse_euvd_date(item.get("exploitedSince"))
    affected: list[dict[str, Any]] = []
    for ep in item.get("enisaIdProduct") or []:
        prod = (ep or {}).get("product") or {}
        vname = ((prod.get("vendor") or {}).get("name"))
        pname = prod.get("name")
        vtext = str((ep or {}).get("product_version") or "").strip()
        versions, ranges = c.parse_version_spec(vtext)
        affected.append({
            "vendor": c.normalize_vendor(vname), "product": c.normalize_product(pname),
            "versions": versions, "ranges": ranges,
            "text": c.truncate(f"{vname or ''} {pname or ''} {vtext}", 300),
        })
    if not affected:
        for ev in item.get("enisaIdVendor") or []:
            vname = ((ev or {}).get("vendor") or {}).get("name")
            if vname:
                affected.append({"vendor": c.normalize_vendor(vname), "product": None,
                                 "versions": [], "ranges": [], "text": c.truncate(vname, 200)})
    refs = [{"source": KEV_ENISA_ID, "id": euvd_id, "url": EUVD_VULN_URL + euvd_id}]
    for line in str(item.get("references") or "").splitlines():
        line = line.strip()
        if line.lower().startswith("http"):
            refs.append({"source": KEV_ENISA_ID, "id": euvd_id, "url": line})
    base = dict(
        title=c.first_sentence(desc), summary=c.truncate(desc, 2000),
        published=c.parse_euvd_date(item.get("datePublished")),
        modified=c.parse_euvd_date(item.get("dateUpdated")),
        cvss=cvss,
        exploited={"kev_enisa": True, "date_added": since[:10] if since else None},
        affected=affected, references=c.unique(refs[:12]),
    )
    ids = cves or [euvd_id]
    return [c.new_record(rid, KEV_ENISA_ID, source_id=euvd_id, **{k: (list(v) if isinstance(v, list) else v)
                                                                 for k, v in base.items()}) for rid in ids]


def fetch_enisa_kev(ctx: c.Ctx) -> c.Result:
    if not ctx.cfg.url and not ctx.cfg.option("search_url"):
        raise c.FetchError("URL non renseignée dans config/sources.yml")
    url = euvd_search_url(ctx.cfg)
    c.log().debug("API EUVD : recherche des vulnérabilités exploitées sur %s", c.safe_url(url))
    items: list[dict[str, Any]] = []
    total = None
    for page in range(EUVD_MAX_PAGES):
        data = c.get_json(url, params={"exploited": "true", "size": EUVD_PAGE_SIZE, "page": page},
                          timeout=ctx.cfg.option("timeout"))
        if isinstance(data, list):  # ancienne forme : liste simple, une seule page
            items.extend(x for x in data if isinstance(x, dict))
            break
        if not isinstance(data, dict) or not isinstance(data.get("items"), list):
            raise c.FetchError("format EUVD inattendu (clé `items` absente)")
        batch = [x for x in data["items"] if isinstance(x, dict)]
        items.extend(batch)
        total = data.get("total", total)
        c.log().debug("EUVD page %d : %d éléments (cumul %d sur %s annoncés)", page, len(batch), len(items), total)
        if len(batch) < EUVD_PAGE_SIZE or (isinstance(total, int) and len(items) >= total):
            break
        c._sleep(0.3)  # politesse envers l'API
    records: dict[str, dict] = {}
    for item in items:
        for rec in convert_euvd(item):
            if rec["id"] in records:
                c.merge_records(records[rec["id"]], rec)
            else:
                records[rec["id"]] = rec
    if not records:
        raise c.FetchError("aucune vulnérabilité exploitée reçue de l'API EUVD")
    return c.Result(records=list(records.values()), meta={"total_reported": total})
