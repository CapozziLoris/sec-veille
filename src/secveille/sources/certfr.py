"""CERT-FR : flux RSS des alertes et des avis.

Les titres ne portent pas de CVE : un enregistrement par avis (CERTFR-AAAA-AVI-NNNN), rattaché à
l'inventaire par nom de produit seulement (pertinence C). L'historique est conservé dans la fenêtre
`window_days` (730 jours par défaut) pour ne pas perdre les avis sortis du flux.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import timedelta
from email.utils import parsedate_to_datetime
from typing import Any

from . import _common as c

SOURCE_ID = "certfr"
DEFAULT_WINDOW_DAYS = 730
_ID_RE = re.compile(r"(CERTFR-\d{4}-(?:AVI|ALE|ACT|CTI|IOC)-\d{3,5})", re.IGNORECASE)
_DATE_SUFFIX_RE = re.compile(r"\s*\((?:\d{1,2}(?:er)?\s+)?[^()]*\d{4}\)\s*$")
_UPDATE_RE = re.compile(r"^\s*\[(?:MàJ|MAJ|Mise à jour)[^\]]*\]\s*", re.IGNORECASE)
_LEAD_RES = (
    re.compile(r"^.*?\bvuln[ée]rabilit[ée]s?\s+(?:\w+\s+)??(?:de |d'|dans |sur |affectant |du |des )\s*", re.IGNORECASE),
    re.compile(r"^.*?\bexploitations?\s+(?:\w+\s+)??(?:de |d'|dans |sur |affectant |du |des )\s*", re.IGNORECASE),
)
_ARTICLE_RE = re.compile(
    r"^(?:l[’']interface d[’']administration des |(?:les |le |la |l[’'])?(?:produits?|[ée]quipements?|services?|"
    r"composants?|logiciels?|solutions?)\s+(?:de |d[’'])?|les |le |la |l[’'])", re.IGNORECASE)


def product_from_title(title: str) -> str | None:
    """« Multiples vulnérabilités dans les produits Mitel (19 novembre 2026) » -> « Mitel »."""
    t = _UPDATE_RE.sub("", title or "")
    t = _DATE_SUFFIX_RE.sub("", t).strip()
    m = next((m for m in (rx.match(t) for rx in _LEAD_RES) if m), None)
    if not m:
        return None
    rest = t[m.end():].strip()
    for _ in range(3):
        new = _ARTICLE_RE.sub("", rest, count=1).strip()
        if new == rest:
            break
        rest = new
    return rest or None


def convert_item(item: ET.Element, source_id: str = SOURCE_ID) -> dict[str, Any] | None:
    def text(tag: str) -> str:
        el = item.find(tag)
        return (el.text or "").strip() if el is not None and el.text else ""

    link, guid, title = text("link"), text("guid"), text("title")
    m = _ID_RE.search(link) or _ID_RE.search(guid) or _ID_RE.search(title)
    if not m:
        return None
    rid = m.group(1).upper()
    published = None
    if text("pubDate"):
        try:
            published = c.iso(parsedate_to_datetime(text("pubDate")))
        except (TypeError, ValueError):
            published = None
    name = product_from_title(title)
    affected: list[dict[str, Any]] = []
    if name:
        words = name.split()
        vendor = c.normalize_vendor(words[0]) if words else None
        product = c.normalize_product(" ".join(words[1:])) if len(words) > 1 else vendor
        affected.append({"vendor": vendor, "product": product, "versions": [], "ranges": [],
                         "text": c.truncate(name, 200)})
    return c.new_record(
        rid, source_id, title=c.truncate(title, 200), summary=c.truncate(text("description"), 2000),
        published=published, modified=published, affected=affected,
        references=[{"source": source_id, "id": rid, "url": link or guid}],
    )


def parse_feed(raw: bytes, source_id: str = SOURCE_ID) -> list[dict[str, Any]]:
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise c.FetchError(f"flux RSS illisible : {exc}") from None
    items = root.findall("./channel/item")
    if not items and root.tag.endswith("rss") is False:
        raise c.FetchError("flux RSS inattendu (pas d'éléments item)")
    return [r for r in (convert_item(i, source_id) for i in items) if r]


def fetch(ctx: c.Ctx) -> c.Result:
    urls = ctx.cfg.urls or ([ctx.cfg.url] if ctx.cfg.url else [])
    if not urls:
        raise c.FetchError("aucune URL dans config/sources.yml")
    window = float(ctx.cfg.option("window_days", DEFAULT_WINDOW_DAYS))
    cutoff = c.iso(ctx.now - timedelta(days=window))
    records: dict[str, dict[str, Any]] = {r["id"]: r for r in ctx.cache_records() if isinstance(r, dict) and r.get("id")}
    errors: list[str] = []
    ok_feeds = 0
    for url in urls:
        try:
            raw = c.http_get(url, timeout=ctx.cfg.option("timeout"))
            parsed = parse_feed(raw, ctx.cfg.id)
            for rec in parsed:
                records[rec["id"]] = rec
            ok_feeds += 1
            c.log().debug("Flux %s : %d avis lus", c.safe_url(url), len(parsed))
        except c.FetchError as exc:
            c.log().warning("Flux %s en échec : %s", c.safe_url(url), exc)
            errors.append(str(exc))
    kept = [r for r in records.values() if not r.get("published") or r["published"] >= cutoff]
    return c.Result(records=kept, meta={"feeds_ok": ok_feeds, "feeds": len(urls)},
                    error=" ; ".join(errors) if errors else None, progress=ok_feeds > 0)
