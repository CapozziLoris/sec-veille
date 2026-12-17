"""Avis CSAF 2.0 : CISA ICS (dépôt github.com/cisagov/CSAF) et fournisseurs CSAF génériques.

Découverte (vérifiée en ligne) : le provider-metadata.json de la CISA pointe vers des flux ROLIE
(`.../csaf_files/OT/white/cisa-csaf-ot-feed-tlp-white.json`, ~4000 avis). On ne télécharge que les avis
modifiés dans la fenêtre `window_days` (2 ans par défaut), puis seulement les avis nouveaux ou mis à jour.
Un enregistrement est produit PAR CVE d'un avis (affected, CVSS, correctifs propres à cette CVE) ;
un avis sans CVE produit un enregistrement portant l'identifiant de l'avis.
"""
from __future__ import annotations

import csv
import io
import re
import urllib.parse
from datetime import timedelta
from typing import Any

from . import _common as c

CISA_ICS_ID = "cisa-ics"
DEFAULT_WINDOW_DAYS = 730
DEFAULT_MAX_DOCS = 2500
# Valeur de repli seulement si config/sources.yml ne renseigne pas `feed_url` pour cisa-ics.
DEFAULT_FEEDS = {
    CISA_ICS_ID: "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/"
                 "cisa-csaf-ot-feed-tlp-white.json",
}
_SKIP_NOTE_TITLES = {"recommended practices", "legal notice and terms of use", "advisory conversion disclaimer"}


# ---------------------------------------------------------------------------
# Découverte des documents
# ---------------------------------------------------------------------------
def discovery_url(cfg: c.SourceConfig) -> str:
    explicit = cfg.option("feed_url")
    if explicit:
        return str(explicit)
    url = cfg.url
    parsed = urllib.parse.urlparse(url)
    if cfg.id in DEFAULT_FEEDS and (not url or parsed.netloc.lower() in ("github.com", "www.github.com")):
        return DEFAULT_FEEDS[cfg.id]
    if not url:
        raise c.FetchError("URL non renseignée dans config/sources.yml")
    if parsed.path in ("", "/"):
        return url.rstrip("/") + "/.well-known/csaf/provider-metadata.json"
    return url


def _rolie_entries(feed: dict[str, Any], base: str) -> list[dict[str, str]]:
    out = []
    for e in (feed.get("feed") or {}).get("entry") or []:
        href = ((e.get("content") or {}).get("src")) or next(
            (ln.get("href") for ln in e.get("link") or [] if ln.get("rel") == "self"), None)
        if not href:
            continue
        out.append({"id": str(e.get("id") or href), "url": urllib.parse.urljoin(base, href),
                    "updated": str(e.get("updated") or e.get("published") or "")})
    return out


def _directory_entries(directory_url: str, timeout: Any) -> list[dict[str, str]]:
    base = directory_url.rstrip("/") + "/"
    raw = c.http_get(base + "changes.csv", timeout=timeout).decode("utf-8-sig", "replace")
    out = []
    for row in csv.reader(io.StringIO(raw)):
        if len(row) >= 2 and row[0].strip():
            path = row[0].strip()
            out.append({"id": path, "url": urllib.parse.urljoin(base, path), "updated": row[1].strip()})
    return out


def discover(ctx: c.Ctx) -> list[dict[str, str]]:
    """Liste {id, url, updated} des avis disponibles chez le fournisseur."""
    url = discovery_url(ctx.cfg)
    timeout = ctx.cfg.option("timeout")
    doc = c.get_json(url, timeout=timeout)
    if not isinstance(doc, dict):
        raise c.FetchError("flux CSAF inattendu")
    if "feed" in doc:
        return _rolie_entries(doc, url)
    if "distributions" in doc:
        entries: list[dict[str, str]] = []
        feeds = 0
        for dist in doc.get("distributions") or []:
            for feed in ((dist.get("rolie") or {}).get("feeds") or []):
                if feeds >= 6 or not feed.get("url"):
                    continue
                feeds += 1
                sub = c.get_json(urllib.parse.urljoin(url, feed["url"]), timeout=timeout)
                entries += _rolie_entries(sub, urllib.parse.urljoin(url, feed["url"]))
            if dist.get("directory_url") and not (dist.get("rolie") or {}).get("feeds"):
                entries += _directory_entries(urllib.parse.urljoin(url, dist["directory_url"]), timeout)
        if not entries:
            raise c.FetchError("provider-metadata.json sans flux ROLIE ni directory_url exploitable")
        return entries
    raise c.FetchError("ni flux ROLIE ni provider-metadata.json reconnu")


# ---------------------------------------------------------------------------
# Lecture d'un avis CSAF 2.0
# ---------------------------------------------------------------------------
def _walk_tree(branches: list[dict[str, Any]], path: list[tuple[str, str]], out: dict[str, dict[str, Any]]) -> None:
    for br in branches or []:
        here = path + [(str(br.get("category") or ""), str(br.get("name") or ""))]
        prod = br.get("product")
        if isinstance(prod, dict) and prod.get("product_id"):
            vendor = next((n for cat, n in here if cat == "vendor"), None)
            pname = next((n for cat, n in reversed(here) if cat in ("product_name", "product_family")), None)
            leaf_cat, leaf_name = here[-1]
            version = leaf_name if leaf_cat in ("product_version", "product_version_range", "service_pack",
                                                "patch_level") else None
            cpe = ((prod.get("product_identification_helper") or {}).get("cpe"))
            out[str(prod["product_id"])] = {"vendor": vendor, "product": pname, "version": version,
                                            "full_name": str(prod.get("name") or ""), "cpe": cpe,
                                            "category": leaf_cat}
        _walk_tree(br.get("branches") or [], here, out)


def product_map(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    tree = doc.get("product_tree") or {}
    out: dict[str, dict[str, Any]] = {}
    _walk_tree(tree.get("branches") or [], [], out)
    for fpn in tree.get("full_product_names") or []:
        if isinstance(fpn, dict) and fpn.get("product_id") and str(fpn["product_id"]) not in out:
            cpe = (fpn.get("product_identification_helper") or {}).get("cpe")
            out[str(fpn["product_id"])] = {"vendor": None, "product": fpn.get("name"), "version": None,
                                           "full_name": str(fpn.get("name") or ""), "cpe": cpe, "category": ""}
    for rel in tree.get("relationships") or []:  # produit composé : « X installé sur Y »
        fpn = (rel or {}).get("full_product_name") or {}
        pid = fpn.get("product_id")
        if not pid or str(pid) in out:
            continue
        ref = out.get(str(rel.get("product_reference")), {})
        cpe = (fpn.get("product_identification_helper") or {}).get("cpe") or ref.get("cpe")
        out[str(pid)] = {"vendor": ref.get("vendor"), "product": ref.get("product") or fpn.get("name"),
                         "version": ref.get("version"), "full_name": str(fpn.get("name") or ""), "cpe": cpe,
                         "category": "relationship"}
    return out


def _affected_entry(info: dict[str, Any]) -> dict[str, Any]:
    pname = str(info.get("product") or "")
    vname = str(info.get("vendor") or "")
    if vname and pname.lower().startswith(vname.lower() + " ") and len(pname) > len(vname) + 1:
        pname = pname[len(vname) + 1:]  # « Mitsubishi Electric GX Works3 » -> « GX Works3 » (vocabulaire CPE)
    vendor, product = c.normalize_vendor(info.get("vendor")), c.normalize_product(pname or None)
    cpe = info.get("cpe")
    parsed = c.parse_cpe(cpe) if cpe else None
    versions: list[str] = []
    ranges: list[dict] = []
    if parsed and parsed["vendor"] and parsed["product"]:
        vendor, product = parsed["vendor"], parsed["product"]
        if parsed["version"]:
            versions.append(parsed["version"])
    vtext = info.get("version")
    if vtext:
        v, r = c.parse_version_spec(vtext)
        versions += v
        ranges += r
    if not versions and not ranges and not vtext and info.get("full_name"):
        # le nom complet est de la forme « Produit : plage » chez certains éditeurs
        tail = info["full_name"].rsplit(": ", 1)[-1] if ": " in info["full_name"] else ""
        if tail:
            versions, ranges = c.parse_version_spec(tail)
    entry: dict[str, Any] = {"vendor": vendor, "product": product}
    if cpe:
        entry["cpe"] = cpe
    entry.update(versions=list(dict.fromkeys(versions)), ranges=c.unique(ranges),
                 text=c.truncate(info.get("full_name") or f"{info.get('vendor') or ''} {info.get('product') or ''}", 300))
    return entry


def _best_cvss(scores: list[dict[str, Any]]) -> dict[str, Any] | None:
    best = None
    for key in ("cvss_v3", "cvss_v4", "cvss_v2"):
        for s in scores or []:
            data = s.get(key)
            if not isinstance(data, dict) or not isinstance(data.get("baseScore"), (int, float)):
                continue
            cand = {"score": float(data["baseScore"]), "vector": data.get("vectorString"),
                    "version": str(data.get("version") or "") or None}
            if best is None or cand["score"] > best["score"]:
                best = cand
        if best:
            return best
    return None


_FIX_RE = re.compile(r"(?:version|update to|upgrade to|upgrade|update|fixed in|firmware)\s+v?(\d[\w.\-]*)\s*(?:or later|or higher|and later)?",
                     re.IGNORECASE)


def _fixed_versions(status: dict[str, Any], pmap: dict[str, dict[str, Any]], rems: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for key in ("fixed", "first_fixed", "recommended"):
        for pid in status.get(key) or []:
            info = pmap.get(str(pid)) or {}
            ver = info.get("version") or ""
            if ver and re.search(r"\d", ver) and not ver.lower().startswith(("vers:", "<", ">")):
                out.append(ver.strip())
    for rem in rems:
        if rem.get("category") == "vendor_fix":
            for m in _FIX_RE.finditer(str(rem.get("details") or "")):
                out.append(m.group(1).rstrip(".,;"))
    return list(dict.fromkeys(out))[:12]


def _advisory_refs(doc: dict[str, Any], source_id: str, adv_id: str) -> list[dict[str, str]]:
    selfs = [r for r in (doc.get("document") or {}).get("references") or []
             if r.get("category") == "self" and r.get("url")]
    pages = [r for r in selfs if not str(r["url"]).lower().endswith((".json", ".asc", ".sha512"))]
    chosen = pages or selfs
    refs = [{"source": source_id, "id": adv_id, "url": str(r["url"])} for r in chosen[:3]]
    return c.unique(refs) or [{"source": source_id, "id": adv_id, "url": ""}]


def convert_advisory(doc: dict[str, Any], source_id: str) -> list[dict[str, Any]]:
    """Un avis CSAF 2.0 vers une liste d'enregistrements (un par CVE)."""
    d = doc.get("document") or {}
    track = d.get("tracking") or {}
    adv_id = str(track.get("id") or "").strip()
    if not adv_id:
        return []
    published = c.to_iso(track.get("initial_release_date"))
    modified = c.to_iso(track.get("current_release_date"))
    title = c.truncate(d.get("title") or adv_id, 200)
    summary = ""
    for note in d.get("notes") or []:
        if str(note.get("title", "")).lower() in _SKIP_NOTE_TITLES:
            continue
        if note.get("category") in ("summary", "description") and note.get("text"):
            summary = str(note["text"])
            break
    pmap = product_map(doc)
    refs = _advisory_refs(doc, source_id, adv_id)
    records: list[dict[str, Any]] = []
    vulns = doc.get("vulnerabilities") or []
    for vuln in vulns or [{}]:
        status = vuln.get("product_status") or {}
        affected_ids: list[str] = []
        for key in ("known_affected", "first_affected", "last_affected"):
            affected_ids += [str(p) for p in status.get(key) or []]
        if not vuln and not affected_ids:
            affected_ids = list(pmap)  # avis sans section vulnérabilités : tout l'arbre produit
        affected = c.merge_affected([_affected_entry(pmap[p]) for p in dict.fromkeys(affected_ids) if p in pmap])
        rems = [r for r in vuln.get("remediations") or [] if isinstance(r, dict)]
        mitigations: list[str] = []
        for rem in rems:
            if rem.get("category") in ("mitigation", "workaround", "no_fix_planned", "none_available"):
                text = c.truncate(rem.get("details"), 600)
                if text:
                    mitigations.append(text + (f" ({rem['url']})" if rem.get("url") else ""))
        vsummary = next((str(n.get("text")) for n in vuln.get("notes") or []
                         if n.get("category") in ("summary", "description") and n.get("text")), "")
        vtitle = str(vuln.get("title") or "").strip()
        if c.CVE_RE.fullmatch(vtitle):
            vtitle = ""  # certains éditeurs (Siemens) titrent la vulnérabilité par son seul identifiant
        cves = [str(vuln["cve"]).upper()] if vuln.get("cve") else []
        ids = cves or [adv_id]
        for rid in ids:
            rec = c.new_record(
                rid, source_id, source_id=adv_id,
                title=vtitle or title, summary=c.truncate(vsummary or summary, 2000),
                published=published, modified=modified,
                cvss=_best_cvss(vuln.get("scores") or []),
                affected=[dict(a) for a in affected],
                fixed_in=_fixed_versions(status, pmap, rems),
                mitigations=list(dict.fromkeys(mitigations))[:10],
                references=[dict(r) for r in refs],
            )
            records.append(rec)
    return records


# ---------------------------------------------------------------------------
# Récupération incrémentale
# ---------------------------------------------------------------------------
def _drop_advisory(records: dict[str, dict[str, Any]], docs: dict[str, Any], key: str, source_id: str) -> None:
    """Retire d'une source les traces d'un avis (mis à jour ou sorti de la fenêtre)."""
    info = docs.pop(key, None) or {}
    adv_id = info.get("advisory", key)
    for rid in info.get("records") or []:
        rec = records.get(rid)
        if not rec:
            continue
        rec["references"] = [r for r in rec.get("references") or [] if r.get("id") != adv_id]
        if not any(r.get("source") == source_id for r in rec["references"]):
            records.pop(rid, None)  # plus aucun avis ne porte cette CVE


def fetch(ctx: c.Ctx) -> c.Result:
    source_id = ctx.cfg.id
    window = float(ctx.cfg.option("window_days", DEFAULT_WINDOW_DAYS))
    max_docs = int(ctx.cfg.option("max_documents_per_run", DEFAULT_MAX_DOCS))
    timeout = ctx.cfg.option("timeout")
    cutoff = ctx.now - timedelta(days=window)
    c.log().debug("Découverte CSAF sur %s", c.safe_url(discovery_url(ctx.cfg)))
    entries = discover(ctx)
    in_window: dict[str, dict[str, str]] = {}
    for e in entries:
        updated = c.parse_iso(e["updated"])
        if updated is None or updated >= cutoff:
            in_window[e["id"]] = e
    meta_in = ctx.cache_meta()
    docs: dict[str, Any] = dict(meta_in.get("documents") or {})
    records: dict[str, dict[str, Any]] = {r["id"]: r for r in ctx.cache_records() if isinstance(r, dict) and r.get("id")}
    for adv_id in [a for a in docs if a not in in_window]:  # sortis de la fenêtre
        _drop_advisory(records, docs, adv_id, source_id)
    c.log().debug("Flux CSAF : %d avis publiés, %d dans la fenêtre de %.0f jours", len(entries), len(in_window), window)
    todo = [e for e in in_window.values() if (docs.get(e["id"]) or {}).get("updated") != e["updated"]]
    todo.sort(key=lambda e: e["updated"], reverse=True)  # les plus récents d'abord
    pending = max(0, len(todo) - max_docs)
    c.log().debug("%d avis à télécharger (nouveaux ou mis à jour), plafond %d par passage", len(todo), max_docs)
    if pending:
        c.log().warning("%d avis restent en attente (plafond max_documents_per_run), repris au prochain passage", pending)
    todo = todo[:max_docs]
    error: str | None = None
    fetched = failed = 0
    for e in todo:
        try:
            doc = c.get_json(e["url"], timeout=timeout)
        except c.NetworkError as exc:
            error = str(exc)
            c.log().error("Avis %s : réseau en échec, arrêt : %s", e["id"], exc)
            break
        except c.HttpError as exc:
            if exc.status in c.RETRY_STATUS or exc.status == 403:
                error = str(exc)
                c.log().error("Avis %s : %s, arrêt", e["id"], exc)
                break
            c.log().warning("Avis %s ignoré : %s", e["id"], exc)
            failed += 1
            continue
        except c.FetchError as exc:
            c.log().warning("Avis %s ignoré : %s", e["id"], exc)
            failed += 1
            continue
        if not isinstance(doc, dict):
            failed += 1
            continue
        try:
            recs = convert_advisory(doc, source_id)
        except (KeyError, TypeError, AttributeError, ValueError) as exc:
            c.log().warning("Avis %s illisible (%s : %s), ignoré", e["id"], type(exc).__name__, exc)
            failed += 1
            continue
        adv_id = str(((doc.get("document") or {}).get("tracking") or {}).get("id") or e["id"])
        if e["id"] in docs:
            _drop_advisory(records, docs, e["id"], source_id)
        for rec in recs:
            if rec["id"] in records:
                c.merge_records(records[rec["id"]], rec)
            else:
                records[rec["id"]] = rec
        docs[e["id"]] = {"updated": e["updated"], "records": [r["id"] for r in recs], "advisory": adv_id}
        fetched += 1
        c.log().debug("Avis %s : %d enregistrement(s)", e["id"], len(recs))
        c._sleep(0.05)
    if not error and failed and fetched == 0 and not records:
        error = f"{failed} avis illisibles et aucun récupéré"
    meta = {"window_days": window, "documents": docs, "advisories_in_window": len(in_window),
            "fetched_this_run": fetched, "failed_this_run": failed, "pending": pending}
    return c.Result(records=list(records.values()), meta=meta, error=error,
                    progress=fetched > 0 or bool(records))
