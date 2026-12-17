"""Point d'entrée en ligne de commande. Voir docs/CONTRAT.md, section 4.

Journalisation : stderr, horodatée. Niveau par défaut INFO ; DEBUG avec ``--verbose`` ou
``SECVEILLE_LOG_LEVEL=DEBUG``. Chaque étape annonce son début, sa fin et sa durée ; une erreur
affiche la trace complète (utile quand on ne peut pas se connecter à la machine pour déboguer).
"""
from __future__ import annotations

import argparse
import logging
import os
import platform
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

log = logging.getLogger("secveille.cli")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="secveille", description="Veille et gestion des vulnérabilités IT/OT")
    parser.add_argument("--root", default=".", help="racine du dépôt (défaut : dossier courant)")
    parser.add_argument("-v", "--verbose", action="store_true", help="journal détaillé (équivaut à SECVEILLE_LOG_LEVEL=DEBUG)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("validate", help="contrôle les fichiers YAML")

    fetch = sub.add_parser("fetch", help="télécharge les sources de veille")
    fetch.add_argument("--offline", action="store_true", help="n'utilise que le cache")
    fetch.add_argument("--source", action="append", help="limiter à une source (répétable)")

    sub.add_parser("analyze", help="rapproche inventaire et sources, calcule les scores")
    sub.add_parser("build", help="génère le site statique")

    everything = sub.add_parser("all", help="validate, fetch, analyze, build")
    everything.add_argument("--offline", action="store_true", help="n'utilise que le cache")
    return parser


def _setup_logging(verbose: bool) -> None:
    level_name = "DEBUG" if verbose else os.environ.get("SECVEILLE_LOG_LEVEL", "INFO").strip().upper()
    level = getattr(logging, level_name, None)
    if not isinstance(level, int):
        level = logging.INFO
        level_name = "INFO"
    logging.basicConfig(
        level=level,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        force=True,
    )
    log.debug("niveau de journal : %s", level_name)


def _proxy_summary() -> str:
    """Proxies configurés, sans identifiants (jamais de mot de passe dans les journaux)."""
    parts = []
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"):
        value = os.environ.get(key) or os.environ.get(key.lower())
        if not value:
            continue
        if key != "NO_PROXY":
            try:
                u = urlsplit(value)
                value = f"{u.scheme}://{u.hostname}" + (f":{u.port}" if u.port else "")
            except ValueError:
                value = "(adresse illisible)"
        parts.append(f"{key}={value}")
    return ", ".join(parts) or "aucun proxy"


def _announce(root: Path, command: str) -> None:
    from secveille import __version__

    log.info("sec-veille %s : commande '%s'", __version__, command)
    log.debug("python %s sur %s, racine %s", platform.python_version(), platform.platform(), root)
    log.debug("réseau : %s ; clé NVD %s", _proxy_summary(), "renseignée" if os.environ.get("NVD_API_KEY") else "absente")


def _step(name: str, func, *args, **kwargs):
    """Exécute une étape en la chronométrant ; en cas d'erreur, journalise la trace complète puis relance."""
    log.info("étape '%s' : début", name)
    started = time.monotonic()
    try:
        result = func(*args, **kwargs)
    except Exception:
        log.exception("étape '%s' : ÉCHEC après %.1f s", name, time.monotonic() - started)
        raise
    log.info("étape '%s' : terminée en %.1f s", name, time.monotonic() - started)
    return result


def _validate(root: Path) -> int:
    from secveille.validate import validate_all

    errors = _step("validate", validate_all, root)
    for err in errors:
        print(f"ERREUR : {err}", file=sys.stderr)
    if errors:
        print(f"{len(errors)} erreur(s) de validation.", file=sys.stderr)
        return 1
    print("Validation : OK")
    return 0


def _fetch(root: Path, offline: bool, only: list[str] | None) -> int:
    from secveille.sources import fetch_all

    status = _step("fetch", fetch_all, root, offline=offline, only=only)
    sources = status.get("sources", status)
    failed = [sid for sid, st in sources.items() if isinstance(st, dict) and not st.get("ok", False)]
    for sid, st in sources.items():
        if isinstance(st, dict):
            mark = "OK" if st.get("ok") else "ECHEC"
            print(f"[{mark}] {sid} : {st.get('count', 0)} enregistrement(s)" + (f" ({st['error']})" if st.get("error") else ""))
    # Une source en échec n'arrête pas la suite : le cache précédent est conservé.
    if failed:
        log.warning("sources en échec : %s (le cache précédent est conservé)", ", ".join(failed))
        print(f"Sources en échec : {', '.join(failed)}", file=sys.stderr)
    return 0


def _analyze(root: Path) -> int:
    from secveille.engine import analyze

    out = _step("analyze", analyze, root)
    print(f"Détections écrites : {out}")
    return 0


def _build(root: Path) -> int:
    from secveille.site import build

    out = _step("build", build, root)
    print(f"Site généré : {out}")
    return 0


def _all(root: Path, offline: bool) -> int:
    code = _validate(root)
    if code:
        log.error("validation en échec : le reste n'est pas exécuté")
        return code
    _fetch(root, offline, None)
    _analyze(root)
    return _build(root)


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    _setup_logging(args.verbose)
    root = Path(args.root).resolve()
    _announce(root, args.command)
    started = time.monotonic()
    try:
        if args.command == "validate":
            code = _validate(root)
        elif args.command == "fetch":
            code = _fetch(root, args.offline, args.source)
        elif args.command == "analyze":
            code = _analyze(root)
        elif args.command == "build":
            code = _build(root)
        elif args.command == "all":
            code = _all(root, args.offline)
        else:
            code = 2
    except Exception as exc:  # la trace complète est déjà dans le journal (voir _step)
        log.error("arrêt sur erreur : %s: %s", type(exc).__name__, re.sub(r"\s+", " ", str(exc))[:300])
        return 1
    log.info("terminé en %.1f s (code retour %s)", time.monotonic() - started, code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
