"""Sources de veille : téléchargement et normalisation (docs/CONTRAT.md, sections 4 et 8).

Point d'entrée : `fetch_all(root, offline=False, only=None)`. Chaque source écrit
`data/feeds/<id>.json` ; l'état de toutes les sources activées est dans `data/feeds/status.json`.

Règles tenues ici :
- le cache n'est pas retéléchargé avant `refresh_hours` ;
- une source en échec ne supprime jamais son cache valide (ok=false et error dans status.json) ;
- `offline=True` : aucun accès réseau, l'état est calculé depuis le cache ;
- les sources de vulnérabilités passent d'abord, EPSS en dernier.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Callable

import yaml

from . import _common as c
from . import certfr, csaf, epss, kev, nvd

__all__ = ["fetch_all", "load_sources", "source_status"]


def _handler_for(cfg: c.SourceConfig) -> Callable[[c.Ctx], c.Result]:
    kind, sid = cfg.kind, cfg.id
    if kind == "kev":
        hint = f"{sid} {cfg.url}".lower()
        if "enisa" in hint or "euvd" in hint:
            return kev.fetch_enisa_kev
        if "cisa" in hint:
            return kev.fetch_cisa_kev
    elif kind == "nvd":
        return nvd.fetch
    elif kind == "csaf":
        return csaf.fetch
    elif kind == "rss":
        return certfr.fetch
    raise c.FetchError(f"type de source non pris en charge : kind={kind!r}, id={sid!r}")


def load_sources(root: Path) -> list[c.SourceConfig]:
    """Sources activées de config/sources.yml, EPSS en dernier."""
    path = Path(root) / "config" / "sources.yml"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except OSError:
        raise FileNotFoundError(f"fichier de configuration introuvable : {path}") from None
    except yaml.YAMLError as exc:
        raise ValueError(f"config/sources.yml illisible : {exc}") from None
    raw = data.get("sources") if isinstance(data, dict) else None
    if not isinstance(raw, list):
        raise ValueError("config/sources.yml : la clé `sources` doit être une liste")
    out: list[c.SourceConfig] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        cfg = c.SourceConfig.from_dict(item)
        if not cfg.enabled or cfg.id in seen:
            continue
        seen.add(cfg.id)
        out.append(cfg)
    return [s for s in out if s.kind != "epss"] + [s for s in out if s.kind == "epss"]


def _age_hours(fetched_at: Any, now) -> float | None:
    dt = c.parse_iso(fetched_at)
    return None if dt is None else round(max(0.0, (now - dt).total_seconds() / 3600.0), 1)


def source_status(cfg: c.SourceConfig, cache: dict[str, Any] | None, now,
                  error: str | None = None) -> dict[str, Any]:
    """Entrée de status.json pour une source, calculée depuis son fichier de cache."""
    if cache is None:
        return {"ok": False, "fetched_at": None, "age_hours": None, "stale": True, "count": 0,
                "error": error or "aucun cache : source jamais téléchargée"}
    age = _age_hours(cache.get("fetched_at"), now)
    recs = cache.get("records")
    ok = bool(cache.get("ok")) and error is None
    err = error if error is not None else (cache.get("error") if not cache.get("ok") else None)
    err = c.clean_message(err) if err else err
    if not ok and not err:
        err = "dernier téléchargement en échec"
    return {"ok": ok, "fetched_at": cache.get("fetched_at"), "age_hours": age,
            "stale": age is None or age > cfg.stale_after_hours,
            "count": len(recs) if isinstance(recs, list) else int(cache.get("count") or 0), "error": err}


def _is_fresh(cfg: c.SourceConfig, cache: dict[str, Any] | None, prev: dict[str, Any] | None, now) -> bool:
    if not cache or not cache.get("ok"):
        return False
    if prev is not None and prev.get("ok") is False:
        return False  # le dernier passage a échoué : on réessaie sans attendre
    age = _age_hours(cache.get("fetched_at"), now)
    return age is not None and age < cfg.refresh_hours


def _nvd_inventory_changed(root: Path, cache: dict[str, Any] | None) -> bool:
    """Vrai si l'inventaire contient un produit (ou une version) que le cache NVD n'a jamais interrogé.

    Sans cela, un produit ajouté à l'inventaire n'apparaîtrait qu'au bout de `refresh_hours` (6 h par défaut).
    """
    try:
        wanted = {u["key"] for u in nvd.load_targets(root)}
    except Exception:  # inventaire illisible : la validation s'en charge, on ne bloque pas la collecte
        return False
    have = set(((cache or {}).get("meta") or {}).get("units") or {})
    return bool(wanted - have)


def _write_feed(path: Path, sid: str, fetched_at: str | None, ok: bool, error: str | None,
                result: c.Result | None) -> None:
    records = result.records if result else []
    doc: dict[str, Any] = {"source": sid, "fetched_at": fetched_at, "ok": ok, "error": error,
                           "count": len(records), "records": records}
    if result and result.meta:
        doc["meta"] = result.meta  # extension : état d'incrémentalité propre à la source
    c.write_json_atomic(path, doc)


def _run_source(ctx: c.Ctx, path: Path, cfg: c.SourceConfig, fresh: bool) -> str | None:
    """Télécharge une source et met son fichier à jour. Retourne le message d'erreur éventuel."""
    try:
        if cfg.kind == "epss":
            result = epss.fetch(ctx, full=not fresh)
            if result is None:
                return None  # rien de nouveau : cache conservé tel quel
        else:
            result = _handler_for(cfg)(ctx)
    except Exception as exc:  # noqa: BLE001 : une source ne doit jamais arrêter les autres
        message = c.clean_message(
            exc if isinstance(exc, c.FetchError) else f"erreur inattendue ({type(exc).__name__}) : {exc}")
        if isinstance(exc, c.FetchError):
            c.log().error("Échec du téléchargement : %s", exc)
        else:
            c.log().error("Échec inattendu : %s", exc, exc_info=True)
        if ctx.cache is not None:
            c.log().error("Cache précédent conservé (%d enregistrements, daté du %s)",
                          len(ctx.cache_records()), ctx.cache.get("fetched_at"))
        if ctx.cache is None:
            _write_feed(path, cfg.id, None, False, message, None)
        return message
    now_iso = c.iso(ctx.now)
    lg = c.log()
    if result.error is None:
        keep = ctx.cache.get("fetched_at") if (cfg.kind == "epss" and fresh and ctx.cache) else None
        _write_feed(path, cfg.id, keep or now_iso, True, None, result)
        return None
    message = c.clean_message(result.error)
    if result.progress:  # succès partiel : on garde ce qui a été obtenu, la source reste en échec
        lg.warning("Source dégradée : résultat partiel conservé (%d enregistrements), cause : %s",
                   len(result.records), message)
        prev_at = (ctx.cache or {}).get("fetched_at")
        _write_feed(path, cfg.id, prev_at or now_iso, False, message, result)
    elif ctx.cache is None:
        _write_feed(path, cfg.id, None, False, message, None)
    return message


def fetch_all(root: Path, offline: bool = False, only: list[str] | None = None, *,
              _http_get: Callable[[str, dict[str, str], float], bytes] | None = None) -> dict[str, Any]:
    """Met à jour `data/feeds/` et retourne le contenu de `status.json`.

    `_http_get` (tests) remplace le transport HTTP : (url, en-têtes, délai) -> octets.
    """
    root = Path(root)
    now = c.utcnow()
    feeds_dir = root / "data" / "feeds"
    feeds_dir.mkdir(parents=True, exist_ok=True)
    configs = load_sources(root)
    selected = set(only) if only else None
    root_log = c.source_logger()
    root_log.info("Veille : %d source(s) activée(s)%s%s", len(configs), ", mode hors ligne" if offline else "",
                  f", limitées à {sorted(selected)}" if selected else "")
    if not offline:
        root_log.debug("Proxy sortant : %s", c.describe_proxy())
    prev_doc = c.read_json_file(feeds_dir / "status.json")
    prev_sources: dict[str, Any] = prev_doc.get("sources", {}) if isinstance(prev_doc, dict) else {}

    saved_transport = c._transport
    if _http_get is not None:
        c._transport = _http_get
    statuses: dict[str, Any] = {}
    try:
        for cfg in configs:
            path = feeds_dir / f"{cfg.id}.json"
            lg = c.set_current_log(cfg.id)
            cache = c.read_json_file(path)
            if not isinstance(cache, dict):
                cache = None
            prev = prev_sources.get(cfg.id) if isinstance(prev_sources.get(cfg.id), dict) else None
            error: str | None = None
            chosen = selected is None or cfg.id in selected
            t0 = c._monotonic()
            action = "cache"
            if not offline and chosen:
                fresh = _is_fresh(cfg, cache, prev, now)
                if fresh and cfg.kind == "nvd" and _nvd_inventory_changed(root, cache):
                    lg.info("Inventaire modifié depuis le dernier passage : produits nouveaux à interroger sur le NVD")
                    fresh = False
                age = _age_hours(cache.get("fetched_at"), now) if cache else None
                lg.debug("Cache : %s ; âge %s h ; refresh_hours %s ; dernier passage %s -> %s",
                         "présent" if cache else "absent", age, cfg.refresh_hours,
                         "en échec" if (prev and prev.get("ok") is False) else "correct ou inconnu",
                         "cache frais, pas de téléchargement" if fresh and cfg.kind != "epss"
                         else "téléchargement nécessaire")
                if cfg.kind == "epss" or not fresh:
                    action = "téléchargé"
                    lg.info("Début : %s", cfg.name or cfg.id)
                    ctx = c.Ctx(root=root, cfg=cfg, cache=cache, now=now)
                    error = _run_source(ctx, path, cfg, fresh)
                    cache = c.read_json_file(path)
                    cache = cache if isinstance(cache, dict) else None
                else:
                    lg.info("Cache utilisé (âge %s h < refresh_hours %s) : %s enregistrement(s)",
                            age, cfg.refresh_hours, len(cache.get("records") or []))
            elif not offline and prev is not None and prev.get("ok") is False:
                error = prev.get("error") or "dernier téléchargement en échec"  # on garde la trace de l'échec
                lg.warning("Source non traitée ce passage ; échec précédent conservé : %s", error)
            elif offline:
                lg.info("Mode hors ligne : %s", "cache lu" if cache else "aucun cache disponible")
            statuses[cfg.id] = source_status(cfg, cache, now, error)
            st = statuses[cfg.id]
            if action == "téléchargé":
                lg.log(logging.INFO if st["ok"] else logging.ERROR,
                       "Fin : %s, %d enregistrement(s), %.1f s%s", "OK" if st["ok"] else "ÉCHEC", st["count"],
                       c._monotonic() - t0, "" if st["ok"] else f" ({st['error']})")
            if st["stale"]:
                lg.warning("Source périmée : âge %s h, seuil stale_after_hours %s", st["age_hours"],
                           cfg.stale_after_hours)
    finally:
        c._transport = saved_transport
    failed = [k for k, v in statuses.items() if not v["ok"]]
    root_log.info("Veille terminée : %d OK, %d en échec%s", len(statuses) - len(failed), len(failed),
                  f" ({', '.join(failed)})" if failed else "")
    status = {"generated_at": c.iso(now), "sources": statuses}
    c.write_json_atomic(feeds_dir / "status.json", status, indent=2)
    return status
