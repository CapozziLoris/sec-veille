"""Validation des fichiers YAML du dépôt. Voir docs/CONTRAT.md, section 11.

Deux étapes : contrôle du format par JSON Schema (dossier `schemas/` à la racine du dépôt),
puis cohérence croisée (identifiants uniques, sites et zones existants, IP dans le CIDR...).

`validate_all(root)` renvoie la liste des erreurs, en français, vide si tout est correct.
Les avertissements (qui n'empêchent pas la suite) sont écrits dans le journal
`secveille.validate` ; `validate_report(root)` renvoie les deux listes.
"""
from __future__ import annotations

import difflib
import ipaddress
import json
import logging
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker

log = logging.getLogger("secveille.validate")

RISKS_FILE = "cti/risques.yml"
TECHNIQUES_FILE = "cti/techniques.yml"
RISK_THRESHOLD_DEFAULTS = (("critique", 12), ("eleve", 8), ("moyen", 4))
DOMAINS = ("internet", "exchange", "security", "it", "industrial", "ot-site")
SOURCE_KNOWN_KEYS = (
    "id", "name", "kind", "enabled", "url", "urls", "refresh_hours", "stale_after_hours", "api_key_env", "note",
)

# ----------------------------------------------------------------------------------------------
# Lecture du YAML (avec numéros de ligne, clés en double, dates tolérantes)
# ----------------------------------------------------------------------------------------------


class _Loader(yaml.SafeLoader):
    """SafeLoader qui note les clés en double et ne plante pas sur une date impossible."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self.duplicates: list[tuple[str, int, int]] = []

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
        seen: dict[str, int] = {}
        for key_node, _ in node.value:
            if isinstance(key_node, yaml.ScalarNode):
                line = key_node.start_mark.line + 1
                if key_node.value in seen:
                    self.duplicates.append((key_node.value, seen[key_node.value], line))
                else:
                    seen[key_node.value] = line
        return super().construct_mapping(node, deep)


def _construct_timestamp(loader: _Loader, node: yaml.ScalarNode) -> Any:
    try:
        return yaml.SafeLoader.construct_yaml_timestamp(loader, node)
    except ValueError:
        # Date impossible (2026-13-45) : on garde le texte, le schéma la refusera avec un message clair.
        return loader.construct_scalar(node)


_Loader.add_constructor("tag:yaml.org,2002:timestamp", _construct_timestamp)


def _normalize(value: Any) -> Any:
    """Convertit les dates que PyYAML a transformées en objets en texte ISO 8601."""
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, dict):
        # Clés numériques (échelles de cti/risques.yml : `1: "Négligeable"`) : le schéma attend du texte.
        return {(str(k) if isinstance(k, int) and not isinstance(k, bool) else k): _normalize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize(v) for v in value]
    return value


_TECHNIQUE_RE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?)?$")

_FORMATS = FormatChecker(formats=())


@_FORMATS.checks("iso-date")
def _is_iso_date(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    if not _DATE_RE.match(value):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00") if value.endswith("Z") else value)
    except ValueError:
        return False
    return True


class _Doc:
    """Un fichier YAML chargé : contenu, arbre pour les numéros de ligne, nom relatif."""

    def __init__(self, rel: str, kind: str) -> None:
        self.rel = rel
        self.kind = kind
        self.data: Any = None
        self.node: yaml.Node | None = None
        self.loaded = False

    # --- numéros de ligne
    def line_of(self, path: list) -> int | None:
        node = self.node
        if node is None:
            return None
        line = node.start_mark.line + 1
        for part in path:
            if isinstance(node, yaml.MappingNode):
                found = None
                for key_node, value_node in node.value:
                    if isinstance(key_node, yaml.ScalarNode) and key_node.value == str(part):
                        found = (key_node, value_node)
                        break
                if found is None:
                    return line
                line = found[0].start_mark.line + 1
                node = found[1]
            elif isinstance(node, yaml.SequenceNode) and isinstance(part, int) and 0 <= part < len(node.value):
                node = node.value[part]
                line = node.start_mark.line + 1
            else:
                return line
        return line

    # --- libellé lisible
    def label(self, path: list) -> tuple[str, list]:
        """Renvoie (contexte lisible, reste du chemin)."""
        data = self.data
        if not path or not isinstance(data, dict):
            return "", path
        head = path[0]
        if self.kind == "assets" and head == "assets" and len(path) >= 2 and isinstance(path[1], int):
            item = _item(data.get("assets"), path[1])
            ident = item.get("id") if isinstance(item, dict) else None
            return (f"équipement {ident}" if isinstance(ident, str) else f"équipement n°{path[1] + 1}"), path[2:]
        if self.kind == "sites" and head in ("sites", "zones") and len(path) >= 2 and isinstance(path[1], int):
            item = _item(data.get(head), path[1])
            ident = item.get("id") if isinstance(item, dict) else None
            word = "site" if head == "sites" else "zone"
            return (f"{word} {ident}" if isinstance(ident, str) else f"{word} n°{path[1] + 1}"), path[2:]
        if self.kind == "actors" and head == "actors" and len(path) >= 2 and isinstance(path[1], int):
            item = _item(data.get("actors"), path[1])
            ident = item.get("id") if isinstance(item, dict) else None
            return (f"acteur {ident}" if isinstance(ident, str) else f"acteur n°{path[1] + 1}"), path[2:]
        if self.kind == "risks" and head == "scenarios" and len(path) >= 2 and isinstance(path[1], int):
            item = _item(data.get("scenarios"), path[1])
            ident = item.get("id") if isinstance(item, dict) else None
            return (f"scénario {ident}" if isinstance(ident, str) else f"scénario n°{path[1] + 1}"), path[2:]
        if self.kind == "techniques" and head == "techniques" and len(path) >= 2 and isinstance(path[1], int):
            item = _item(data.get("techniques"), path[1])
            ident = item.get("id") if isinstance(item, dict) else None
            return (f"technique {ident}" if isinstance(ident, str) else f"technique n°{path[1] + 1}"), path[2:]
        if self.kind == "sources" and head == "sources" and len(path) >= 2 and isinstance(path[1], int):
            item = _item(data.get("sources"), path[1])
            ident = item.get("id") if isinstance(item, dict) else None
            return (f"source {ident}" if isinstance(ident, str) else f"source n°{path[1] + 1}"), path[2:]
        if self.kind == "remediation" and head == "items" and len(path) >= 2 and isinstance(path[1], int):
            item = _item(data.get("items"), path[1])
            if isinstance(item, dict):
                return f"entrée n°{path[1] + 1} ({item.get('vuln_id')}, {item.get('asset_id')})", path[2:]
            return f"entrée n°{path[1] + 1}", path[2:]
        return "", path

    def fmt(self, path: list, message: str) -> str:
        label, rest = self.label(list(path))
        line = self.line_of(list(path))
        parts = [self.rel]
        if line:
            parts.append(f"ligne {line}")
        if label:
            parts.append(label)
        if rest:
            parts.append(_path_text(rest))
        return ", ".join(parts) + " : " + message


def _item(seq: Any, index: int) -> Any:
    if isinstance(seq, list) and 0 <= index < len(seq):
        return seq[index]
    return None


def _path_text(path: list) -> str:
    text = ""
    for part in path:
        if isinstance(part, int):
            text += f"[{part}]"
        else:
            text += ("." if text else "") + str(part)
    return text


_YAML_HINTS = (
    ("found character '\\t'", "tabulation interdite : indenter avec des espaces"),
    ("mapping values are not allowed here", "il manque probablement un espace après les deux-points, ou des guillemets autour d'un texte qui contient ':'"),
    ("could not find expected ':'", "il manque les deux-points après une clé, ou l'indentation est incorrecte"),
    ("did not find expected key", "indentation incohérente (les clés d'un même bloc doivent être alignées)"),
    ("did not find expected '-' indicator", "indentation incohérente dans une liste"),
    ("found unexpected end of stream", "guillemet, crochet ou accolade jamais refermé"),
    ("found unknown escape character", "caractère d'échappement inconnu dans un texte entre guillemets doubles (utiliser des guillemets simples)"),
)


def _yaml_error_text(exc: yaml.YAMLError) -> tuple[int | None, str]:
    mark = getattr(exc, "problem_mark", None)
    problem = str(getattr(exc, "problem", "") or exc)
    for needle, hint in _YAML_HINTS:
        if needle in problem:
            problem = f"{hint} (analyseur : {problem})"
            break
    else:
        problem = f"syntaxe YAML invalide ({problem})"
    return (mark.line + 1 if mark else None), problem


def _load(root: Path, rel: str, kind: str, errors: list[str]) -> _Doc | None:
    """Lit un fichier. En cas de problème, ajoute l'erreur et renvoie None."""
    path = root / rel
    doc = _Doc(rel, kind)
    if not path.is_file():
        errors.append(f"{rel} : fichier introuvable")
        return None
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"{rel} : lecture impossible, enregistrer le fichier en UTF-8 ({exc})")
        return None
    loader = _Loader(text)
    try:
        node = loader.get_single_node()
        data = loader.construct_document(node) if node is not None else None
    except yaml.YAMLError as exc:
        line, problem = _yaml_error_text(exc)
        where = f"{rel}, ligne {line}" if line else rel
        errors.append(f"{where} : {problem}")
        return None
    finally:
        loader.dispose()
    if data is None:
        errors.append(f"{rel} : fichier vide")
        return None
    doc.node = node
    doc.data = _normalize(data)
    doc.loaded = True
    for key, first, second in loader.duplicates:
        errors.append(f"{rel}, ligne {second} : clé '{key}' écrite deux fois dans le même bloc (la première, ligne {first}, serait ignorée)")
    return doc


# ----------------------------------------------------------------------------------------------
# Contrôle JSON Schema, messages en français
# ----------------------------------------------------------------------------------------------

_TYPE_FR = {
    "string": "du texte",
    "integer": "un nombre entier",
    "number": "un nombre",
    "boolean": "true ou false",
    "array": "une liste",
    "object": "un bloc (clé: valeur)",
    "null": "vide (null)",
}


def _describe(value: Any) -> str:
    if value is None:
        return "vide"
    if isinstance(value, bool):
        return f"le booléen {str(value).lower()}"
    if isinstance(value, (int, float)):
        return f"le nombre {value}"
    if isinstance(value, str):
        return f"le texte '{value}'"
    if isinstance(value, list):
        return "une liste"
    if isinstance(value, dict):
        return "un bloc"
    return type(value).__name__


def _show(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return str(value).lower()
    return str(value)


def _join_or(values: list) -> str:
    items = [_show(v) for v in values]
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " ou " + items[-1]


def _schema_errors(doc: _Doc, schema: dict) -> list[tuple[int, str]]:
    validator = Draft202012Validator(schema, format_checker=_FORMATS)
    out: list[tuple[int, str]] = []
    for err in validator.iter_errors(doc.data):
        base = list(err.absolute_path)
        for path, message in _translate(err, base):
            out.append((doc.line_of(path) or 0, doc.fmt(path, message)))
    out.sort(key=lambda t: (t[0], t[1]))
    return out


def _translate(err: Any, path: list) -> list[tuple[list, str]]:
    kind = err.validator
    schema = err.schema if isinstance(err.schema, dict) else {}
    hint = schema.get("x-hint")
    value = err.instance

    if kind == "required":
        match = re.match(r"'(.*)' is a required property", err.message)
        name = match.group(1) if match else "?"
        return [(path, f"clé obligatoire absente : '{name}'")]

    if kind == "additionalProperties":
        allowed = list(schema.get("properties", {}))
        out = []
        if isinstance(value, dict):
            for key in value:
                if key in allowed:
                    continue
                text = f"clé inconnue '{key}'"
                close = difflib.get_close_matches(str(key), allowed, n=1, cutoff=0.6)
                if close:
                    text += f" (faute de frappe pour '{close[0]}' ?)"
                elif allowed:
                    text += f", clés possibles : {', '.join(allowed)}"
                out.append((path + [key], text))
        return out or [(path, err.message)]

    if kind == "enum":
        return [(path, f"valeur '{_show(value)}' inconnue, attendu {_join_or(list(err.validator_value))}")]

    if kind == "type":
        expected = err.validator_value if isinstance(err.validator_value, list) else [err.validator_value]
        wanted = " ou ".join(_TYPE_FR.get(t, t) for t in expected)
        text = f"doit être {wanted}, reçu {_describe(value)}"
        if "string" in expected and isinstance(value, (int, float)) and not isinstance(value, bool):
            text += f" : entourer la valeur de guillemets, par exemple \"{value}\""
        elif "string" in expected and isinstance(value, bool):
            text += " : entourer la valeur de guillemets pour qu'elle reste un texte"
        elif "array" in expected and isinstance(value, str):
            text += f" : écrire [{value}] ou une ligne '- {value}' par élément"
        return [(path, text)]

    if kind in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        low, high = schema.get("minimum"), schema.get("maximum")
        if low is not None and high is not None:
            return [(path, f"valeur {value} hors limites : attendu un nombre entre {low} et {high}")]
        if low is not None:
            return [(path, f"valeur {value} trop petite : attendu au moins {low}")]
        if high is not None:
            return [(path, f"valeur {value} trop grande : attendu au plus {high}")]
        if kind == "exclusiveMinimum":
            return [(path, f"valeur {value} trop petite : attendu strictement plus que {err.validator_value}")]
        return [(path, f"valeur {value} hors limites ({err.message})")]

    if kind in ("pattern", "format"):
        text = f"valeur '{value}' au mauvais format"
        if hint:
            text += f" : {hint}"
        return [(path, text)]

    if kind == "minLength":
        text = "texte vide non autorisé"
        if hint:
            text += f" : {hint}"
        return [(path, text)]

    if kind == "minItems":
        return [(path, "la liste ne doit pas être vide")]

    if kind == "uniqueItems":
        return [(path, "la liste contient un doublon")]

    return [(path, err.message)]


# ----------------------------------------------------------------------------------------------
# Rapport
# ----------------------------------------------------------------------------------------------


class _Report:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def error(self, doc: _Doc, path: list, message: str) -> None:
        self.errors.append(doc.fmt(path, message))

    def warn(self, doc: _Doc, path: list, message: str) -> None:
        self.warnings.append("Avertissement : " + doc.fmt(path, message))


def _dict_items(seq: Any) -> list[tuple[int, dict]]:
    if not isinstance(seq, list):
        return []
    return [(i, v) for i, v in enumerate(seq) if isinstance(v, dict)]


def _str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [v for v in value if isinstance(v, str)]


def _locate_schemas(root: Path) -> Path | None:
    for candidate in (root / "schemas", Path(__file__).resolve().parents[2] / "schemas"):
        if candidate.is_dir():
            return candidate
    return None


def validate_report(root: Path) -> tuple[list[str], list[str]]:
    """Contrôle tout le dépôt. Renvoie (erreurs, avertissements)."""
    root = Path(root)
    rep = _Report()

    schemas_dir = _locate_schemas(root)
    if schemas_dir is None:
        rep.errors.append("schemas/ : dossier introuvable à la racine du dépôt (les schémas JSON sont nécessaires)")
        return rep.errors, rep.warnings

    def load_schema(name: str) -> dict | None:
        path = schemas_dir / name
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            rep.errors.append(f"schemas/{name} : schéma illisible ({exc})")
            return None

    docs: dict[str, list[_Doc]] = {
        k: [] for k in ("sites", "assets", "actors", "risk", "sources", "remediation", "risks", "techniques")
    }
    plan: list[tuple[str, str, str, bool]] = [
        ("sites", "inventory/sites.yml", "inventory-sites.schema.json", True),
        ("actors", "cti/actors.yml", "actors.schema.json", True),
        ("risk", "config/risk.yml", "risk.schema.json", True),
        ("sources", "config/sources.yml", "sources.schema.json", True),
        ("remediation", "remediation/status.yml", "remediation.schema.json", True),
    ]
    # Matrice des risques : fichier facultatif. Absent, on ne contrôle rien et rien n'est signalé.
    if (root / RISKS_FILE).is_file():
        plan.append(("risks", RISKS_FILE, "risks.schema.json", False))
    # Catalogue des techniques MITRE : facultatif lui aussi.
    if (root / TECHNIQUES_FILE).is_file():
        plan.append(("techniques", TECHNIQUES_FILE, "techniques.schema.json", False))
    assets_dir = root / "inventory" / "assets"
    asset_files = sorted(p for p in assets_dir.glob("*") if p.suffix in (".yml", ".yaml")) if assets_dir.is_dir() else []
    if not asset_files:
        rep.errors.append("inventory/assets/ : aucun fichier .yml (l'inventaire est vide)")
    for p in asset_files:
        plan.append(("assets", p.relative_to(root).as_posix(), "inventory-assets.schema.json", True))

    for kind, rel, schema_name, _required in plan:
        doc = _load(root, rel, kind, rep.errors)
        if doc is None:
            continue
        schema = load_schema(schema_name)
        if schema is not None:
            rep.errors.extend(msg for _, msg in _schema_errors(doc, schema))
        docs[kind].append(doc)

    sites_doc = docs["sites"][0] if docs["sites"] else None
    zones = _check_sites(sites_doc, rep) if sites_doc else {}
    site_ids = {z for z in _site_ids(sites_doc)} if sites_doc else set()
    asset_ids = _check_assets(docs["assets"], site_ids, zones, rep, have_sites=sites_doc is not None)
    for doc in docs["actors"]:
        _check_actors(doc, rep)
    for doc in docs["risk"]:
        _check_risk(doc, rep)
    for doc in docs["risks"]:
        _check_risks(doc, docs, zones, rep)
    catalogue = _check_techniques(docs["techniques"], rep)
    if catalogue is not None:
        for doc in docs["actors"]:
            _warn_unknown_techniques(doc, "actors", catalogue, rep)
        for doc in docs["risks"]:
            _warn_unknown_techniques(doc, "scenarios", catalogue, rep)
    for doc in docs["sources"]:
        _check_sources(doc, rep)
    for doc in docs["remediation"]:
        _check_remediation(doc, asset_ids, rep, have_assets=bool(docs["assets"]))
    return rep.errors, rep.warnings


def validate_all(root: Path) -> list[str]:
    """Liste des erreurs de validation, lisibles et en français ; vide si tout est correct.

    Les avertissements ne comptent pas comme des erreurs : ils sont écrits dans le journal `secveille.validate`.
    """
    errors, warnings = validate_report(root)
    for message in warnings:
        log.warning(message)
    return errors


# ----------------------------------------------------------------------------------------------
# Cohérence croisée
# ----------------------------------------------------------------------------------------------


def _site_ids(doc: _Doc | None) -> list[str]:
    if doc is None or not isinstance(doc.data, dict):
        return []
    return [s["id"] for _, s in _dict_items(doc.data.get("sites")) if isinstance(s.get("id"), str)]


def _check_sites(doc: _Doc, rep: _Report) -> dict[str, dict]:
    """Renvoie {id de zone: {site, network, vlan}}."""
    data = doc.data if isinstance(doc.data, dict) else {}
    sites_seen: dict[str, int] = {}
    for i, site in _dict_items(data.get("sites")):
        ident = site.get("id")
        if isinstance(ident, str):
            if ident in sites_seen:
                rep.error(doc, ["sites", i, "id"], f"identifiant '{ident}' déjà utilisé par le site n°{sites_seen[ident] + 1}")
            else:
                sites_seen[ident] = i
    zones: dict[str, dict] = {}
    zone_index: dict[str, int] = {}
    for i, zone in _dict_items(data.get("zones")):
        ident = zone.get("id")
        if isinstance(ident, str):
            if ident in zone_index:
                rep.error(doc, ["zones", i, "id"], f"identifiant '{ident}' déjà utilisé par la zone n°{zone_index[ident] + 1}")
                continue
            zone_index[ident] = i
        site = zone.get("site")
        if isinstance(site, str) and site not in sites_seen:
            rep.error(doc, ["zones", i, "site"], f"site '{site}' inconnu, attendu un id de la liste sites ({', '.join(sites_seen) or 'vide'})")
        network = None
        cidr = zone.get("cidr")
        if isinstance(cidr, str):
            try:
                network = ipaddress.ip_network(cidr, strict=True)
            except ValueError as exc:
                rep.error(doc, ["zones", i, "cidr"], f"réseau '{cidr}' invalide : {_cidr_problem(exc)}")
        if isinstance(ident, str):
            zones[ident] = {"site": site, "network": network, "vlan": zone.get("vlan")}
    return zones


def _cidr_problem(exc: ValueError) -> str:
    text = str(exc)
    if "host bits set" in text:
        return "des bits d'hôte sont à 1 (écrire l'adresse du réseau, par exemple 10.101.40.0/24)"
    return "attendu une adresse suivie de /longueur, par exemple 10.101.40.0/24"


def _check_assets(
    docs: list[_Doc], site_ids: set[str], zones: dict[str, dict], rep: _Report, have_sites: bool
) -> set[str]:
    seen: dict[str, tuple[str, int]] = {}
    ips: dict[tuple[str, str], str] = {}
    for doc in docs:
        data = doc.data if isinstance(doc.data, dict) else {}
        for i, asset in _dict_items(data.get("assets")):
            ident = asset.get("id")
            base = ["assets", i]
            if isinstance(ident, str):
                if ident in seen:
                    other_file, other_index = seen[ident]
                    rep.error(doc, base + ["id"], f"identifiant '{ident}' déjà utilisé ({other_file}, équipement n°{other_index + 1})")
                else:
                    seen[ident] = (doc.rel, i)
            site = asset.get("site")
            if have_sites and isinstance(site, str) and site not in site_ids:
                rep.error(doc, base + ["site"], f"site '{site}' inconnu dans inventory/sites.yml (connus : {', '.join(sorted(site_ids))})")
            _check_interfaces(doc, asset, i, site, zones, ips, rep, have_sites)
            if have_sites:
                for j, zone in enumerate(asset.get("reachable_from") or []):
                    if isinstance(zone, str) and zone not in zones:
                        rep.error(doc, base + ["reachable_from", j], f"zone '{zone}' inconnue dans inventory/sites.yml")
            _check_components(doc, asset, i, rep)
    return set(seen)


def _check_interfaces(
    doc: _Doc, asset: dict, i: int, site: Any, zones: dict[str, dict], ips: dict, rep: _Report, have_sites: bool
) -> None:
    ident = asset.get("id")
    for j, itf in _dict_items(asset.get("interfaces")):
        base = ["assets", i, "interfaces", j]
        zone_id = itf.get("zone")
        zone = zones.get(zone_id) if isinstance(zone_id, str) else None
        if have_sites and isinstance(zone_id, str) and zone is None:
            rep.error(doc, base + ["zone"], f"zone '{zone_id}' inconnue dans inventory/sites.yml (connues : {', '.join(sorted(zones))})")
        if zone is not None and isinstance(site, str) and zone.get("site") and zone["site"] != site:
            rep.warn(doc, base + ["zone"], f"la zone '{zone_id}' appartient au site '{zone['site']}', l'équipement au site '{site}'")
        vlan = itf.get("vlan")
        if zone is not None and isinstance(vlan, int) and isinstance(zone.get("vlan"), int) and vlan != zone["vlan"]:
            rep.warn(doc, base + ["vlan"], f"VLAN {vlan} différent de celui de la zone '{zone_id}' ({zone['vlan']})")
        ip_text = itf.get("ip")
        if not isinstance(ip_text, str):
            continue
        try:
            address = ipaddress.ip_address(ip_text)
        except ValueError:
            rep.error(doc, base + ["ip"], f"adresse IP '{ip_text}' invalide (exemple : 10.101.31.52)")
            continue
        network = zone.get("network") if zone else None
        if network is not None and address.version == network.version and address not in network:
            rep.error(doc, base + ["ip"], f"adresse {ip_text} hors du réseau {network} de la zone '{zone_id}'")
        if isinstance(zone_id, str):
            key = (zone_id, ip_text)
            if key in ips and ips[key] != ident:
                rep.error(doc, base + ["ip"], f"adresse {ip_text} déjà utilisée dans la zone '{zone_id}' par l'équipement '{ips[key]}'")
            else:
                ips[key] = ident if isinstance(ident, str) else "?"


def _check_components(doc: _Doc, asset: dict, i: int, rep: _Report) -> None:
    seen: dict[str, int] = {}
    for j, comp in _dict_items(asset.get("components")):
        base = ["assets", i, "components", j]
        cid = comp.get("id")
        if isinstance(cid, str):
            if cid in seen:
                rep.error(doc, base + ["id"], f"identifiant de composant '{cid}' déjà utilisé dans cet équipement (components[{seen[cid]}])")
            else:
                seen[cid] = j
        vendor, product, version = comp.get("vendor"), comp.get("product"), comp.get("version")
        if vendor is None and product is not None:
            rep.warn(doc, base + ["vendor"], "éditeur (vendor) absent alors que le produit est connu : le rapprochement sera moins fiable")
        if vendor is None and product is None and version is not None and not comp.get("cpe"):
            rep.warn(doc, base + ["version"], "version renseignée sans éditeur ni produit : elle ne sera pas utilisée tant que vendor et product sont à null")
        if comp.get("confidence") == "confirmed" and comp.get("observed") is None:
            rep.warn(doc, base + ["observed"], "confidence 'confirmed' sans date de relevé (observed)")


def _check_actors(doc: _Doc, rep: _Report) -> None:
    data = doc.data if isinstance(doc.data, dict) else {}
    seen: dict[str, int] = {}
    for i, actor in _dict_items(data.get("actors")):
        ident = actor.get("id")
        if isinstance(ident, str):
            if ident in seen:
                rep.error(doc, ["actors", i, "id"], f"identifiant '{ident}' déjà utilisé par l'acteur n°{seen[ident] + 1}")
            else:
                seen[ident] = i
        if actor.get("status") == "validated" and not _str_list(actor.get("sources")):
            rep.error(doc, ["actors", i, "sources"], "un acteur 'validated' doit avoir au moins une source (ou repasser en 'draft')")


def _check_risk(doc: _Doc, rep: _Report) -> None:
    data = doc.data if isinstance(doc.data, dict) else {}
    thr = data.get("thresholds")
    if isinstance(thr, dict):
        values = [thr.get(k) for k in ("critique", "elevee", "moyenne")]
        if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in values):
            if not values[0] > values[1] > values[2]:
                rep.error(doc, ["thresholds"], f"les seuils doivent décroître strictement : critique ({values[0]}) > elevee ({values[1]}) > moyenne ({values[2]})")
    scoring = data.get("scoring")
    if isinstance(scoring, dict):
        expl = scoring.get("exploitation")
        steps = expl.get("epss") if isinstance(expl, dict) else None
        mins = [s.get("min") for _, s in _dict_items(steps)]
        if all(isinstance(m, (int, float)) and not isinstance(m, bool) for m in mins):
            for k in range(1, len(mins)):
                if mins[k] >= mins[k - 1]:
                    rep.error(doc, ["scoring", "exploitation", "epss", k, "min"],
                              f"les paliers EPSS se listent du plus haut seuil au plus bas (min {mins[k]} après min {mins[k - 1]})")
                    break
        rel = scoring.get("relevance_multiplier")
        if isinstance(rel, dict):
            a, b, c = rel.get("A"), rel.get("B"), rel.get("C")
            if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (a, b, c)) and not a >= b >= c:
                rep.warn(doc, ["scoring", "relevance_multiplier"], f"on attend A >= B >= C (A={a}, B={b}, C={c})")


def _check_risks(doc: _Doc, docs: dict[str, list[_Doc]], zones: dict[str, dict], rep: _Report) -> None:
    """Matrice des risques : ids uniques, références connues, probabilité calculable, seuils décroissants."""
    data = doc.data if isinstance(doc.data, dict) else {}

    thr = data.get("thresholds")
    if isinstance(thr, dict):
        values = []
        for key, default in RISK_THRESHOLD_DEFAULTS:
            v = thr.get(key, default)
            values.append(v if isinstance(v, int) and not isinstance(v, bool) else None)
        if None not in values and not values[0] > values[1] > values[2]:
            rep.error(doc, ["thresholds"],
                      f"les seuils doivent décroître strictement : critique ({values[0]}) > eleve ({values[1]}) > moyen ({values[2]})")

    actor_ids: set[str] = set()
    for adoc in docs["actors"]:
        adata = adoc.data if isinstance(adoc.data, dict) else {}
        actor_ids.update(a["id"] for _, a in _dict_items(adata.get("actors")) if isinstance(a.get("id"), str))
    asset_ids: set[str] = set()
    asset_kinds: set[str] = set()
    for adoc in docs["assets"]:
        adata = adoc.data if isinstance(adoc.data, dict) else {}
        for _, a in _dict_items(adata.get("assets")):
            if isinstance(a.get("id"), str):
                asset_ids.add(a["id"])
            if isinstance(a.get("kind"), str):
                asset_kinds.add(a["kind"])
    have_actors, have_assets, have_zones = bool(docs["actors"]), bool(docs["assets"]), bool(docs["sites"])

    seen: dict[str, int] = {}
    for i, sc in _dict_items(data.get("scenarios")):
        base = ["scenarios", i]
        ident = sc.get("id")
        if isinstance(ident, str):
            key = ident.casefold()  # R01 et r01 donneraient la même ancre dans la page
            if key in seen:
                rep.error(doc, base + ["id"], f"identifiant '{ident}' déjà utilisé par le scénario n°{seen[key] + 1} (sans tenir compte des majuscules)")
            else:
                seen[key] = i
        actors = _str_list(sc.get("actors"))
        if have_actors:
            for j, actor in enumerate(sc.get("actors") or []):
                if isinstance(actor, str) and actor not in actor_ids:
                    close = difflib.get_close_matches(actor, sorted(actor_ids), n=1, cutoff=0.6)
                    hint = f" (faute de frappe pour '{close[0]}' ?)" if close else ""
                    rep.error(doc, base + ["actors", j], f"acteur '{actor}' inconnu dans cti/actors.yml{hint}")
        if sc.get("probability") is None and not actors:
            rep.error(doc, base + ["probability"],
                      "aucune probabilité calculable : renseigner 'probability' (1 à 4) ou lier au moins un acteur dans 'actors' (la probabilité en est déduite)")
        scope = sc.get("scope") if isinstance(sc.get("scope"), dict) else {}
        if have_assets:
            for j, asset in enumerate(scope.get("assets") or []):
                if isinstance(asset, str) and asset not in asset_ids:
                    rep.error(doc, base + ["scope", "assets", j], f"équipement '{asset}' inconnu dans l'inventaire (inventory/assets/*.yml)")
            for j, kind in enumerate(scope.get("asset_kinds") or []):
                if isinstance(kind, str) and kind not in asset_kinds:
                    rep.warn(doc, base + ["scope", "asset_kinds", j], f"aucun équipement de type '{kind}' dans l'inventaire : cette entrée du périmètre ne couvre rien")
        if have_zones:
            for j, zone in enumerate(scope.get("zones") or []):
                if isinstance(zone, str) and zone not in zones:
                    rep.error(doc, base + ["scope", "zones", j], f"zone '{zone}' inconnue dans inventory/sites.yml")


def _check_techniques(docs: list[_Doc], rep: _Report) -> set[str] | None:
    """Catalogue des techniques : ids uniques. Renvoie les ids connus, ou None si le catalogue est absent."""
    if not docs:
        return None
    known: set[str] = set()
    for doc in docs:
        data = doc.data if isinstance(doc.data, dict) else {}
        seen: dict[str, int] = {}
        for i, tech in _dict_items(data.get("techniques")):
            ident = tech.get("id")
            if not isinstance(ident, str):
                continue
            if ident in seen:
                rep.error(doc, ["techniques", i, "id"], f"identifiant '{ident}' déjà utilisé par la technique n°{seen[ident] + 1}")
            else:
                seen[ident] = i
                known.add(ident)
            _check_unique_ids(doc, ["techniques", i, "mitigations"], tech.get("mitigations"), "mesure", rep)
            _check_unique_ids(doc, ["techniques", i, "detections"], tech.get("detections"), "détection", rep)
    return known


def _check_unique_ids(doc: _Doc, base: list, items: Any, label: str, rep: _Report) -> None:
    """Une même mesure (ou détection) ne peut figurer qu'une fois dans une technique."""
    seen: dict[str, int] = {}
    for j, item in _dict_items(items):
        ident = item.get("id")
        if not isinstance(ident, str):
            continue
        if ident in seen:
            rep.error(doc, base + [j, "id"], f"{label} '{ident}' déjà listée dans cette technique (n°{seen[ident] + 1}) : une seule fois suffit")
        else:
            seen[ident] = j


def _warn_unknown_techniques(doc: _Doc, key: str, catalogue: set[str], rep: _Report) -> None:
    """Avertit pour chaque technique citée (acteurs ou scénarios) absente du catalogue : le site l'affiche avec son seul identifiant."""
    data = doc.data if isinstance(doc.data, dict) else {}
    for i, item in _dict_items(data.get(key)):
        techniques = item.get("techniques")
        if not isinstance(techniques, list):
            continue
        for j, tid in enumerate(techniques):
            if isinstance(tid, str) and _TECHNIQUE_RE.match(tid) and tid not in catalogue:
                rep.warn(doc, [key, i, "techniques", j],
                         f"technique '{tid}' absente de {TECHNIQUES_FILE} : le site l'affichera avec son seul identifiant (ajouter son nom au catalogue)")


def _check_sources(doc: _Doc, rep: _Report) -> None:
    data = doc.data if isinstance(doc.data, dict) else {}
    seen: dict[str, int] = {}
    for i, src in _dict_items(data.get("sources")):
        base = ["sources", i]
        ident = src.get("id")
        if isinstance(ident, str):
            if ident in seen:
                rep.error(doc, base + ["id"], f"identifiant '{ident}' déjà utilisé par la source n°{seen[ident] + 1}")
            else:
                seen[ident] = i
        for key in src:
            if key not in SOURCE_KNOWN_KEYS:
                close = difflib.get_close_matches(str(key), SOURCE_KNOWN_KEYS, n=1, cutoff=0.7)
                if close:
                    rep.warn(doc, base + [key], f"clé inconnue '{key}' (faute de frappe pour '{close[0]}' ?)")
        if src.get("enabled") is True:
            url = src.get("url")
            urls = _str_list(src.get("urls"))
            if not (isinstance(url, str) and url.strip()) and not urls:
                rep.error(doc, base + ["url"], "source activée sans adresse : renseigner 'url' (ou 'urls'), ou mettre enabled: false")
        refresh, stale = src.get("refresh_hours"), src.get("stale_after_hours")
        if isinstance(refresh, (int, float)) and isinstance(stale, (int, float)) and stale < refresh:
            rep.warn(doc, base + ["stale_after_hours"], f"délai de péremption ({stale} h) inférieur au rythme de rafraîchissement ({refresh} h) : la source serait toujours signalée en retard")


def _check_remediation(doc: _Doc, asset_ids: set[str], rep: _Report, have_assets: bool) -> None:
    data = doc.data if isinstance(doc.data, dict) else {}
    seen: dict[tuple[str, str], int] = {}
    for i, item in _dict_items(data.get("items")):
        vuln, asset = item.get("vuln_id"), item.get("asset_id")
        if isinstance(vuln, str) and isinstance(asset, str):
            key = (vuln, asset)
            if key in seen:
                rep.error(doc, ["items", i], f"le couple {vuln} / {asset} existe déjà (entrée n°{seen[key] + 1}) : un seul suivi par couple")
            else:
                seen[key] = i
            if vuln.lower().startswith("cve-") and not vuln.startswith("CVE-"):
                rep.warn(doc, ["items", i, "vuln_id"], f"écrire '{vuln.upper()}' en majuscules, sinon l'entrée ne sera pas rapprochée de la détection")
        if have_assets and isinstance(asset, str) and asset not in asset_ids:
            rep.warn(doc, ["items", i, "asset_id"], f"équipement '{asset}' absent de l'inventaire : l'entrée ne servira à aucune détection")
