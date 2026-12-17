"""Tests de secveille.validate : hors ligne, sur des copies temporaires du jeu de test."""
from __future__ import annotations

import json
import logging
import shutil
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from secveille.cli import main as cli_main
from secveille.validate import validate_all, validate_report

REPO = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures" / "validate"

ASSETS_P1 = "inventory/assets/paris-1.yml"
ASSETS_N4 = "inventory/assets/normandy-4.yml"
SITES = "inventory/sites.yml"
ACTORS = "cti/actors.yml"
RISK = "config/risk.yml"
SOURCES = "config/sources.yml"
REMED = "remediation/status.yml"
RISKS = "cti/risques.yml"


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    target = tmp_path / "depot"
    shutil.copytree(FIXTURES / "valid", target)
    return target


def replace(root: Path, rel: str, old: str, new: str) -> None:
    path = root / rel
    text = path.read_text(encoding="utf-8")
    assert old in text, f"jeu de test modifié : '{old}' introuvable dans {rel}"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def append(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.write_text(path.read_text(encoding="utf-8") + text, encoding="utf-8")


def errors_text(root: Path) -> str:
    return "\n".join(validate_all(root))


# ---------------------------------------------------------------- cas valides


def test_jeu_valide(repo: Path) -> None:
    errors, warnings = validate_report(repo)
    assert errors == []
    assert warnings == []


def test_depot_reel() -> None:
    """Les schémas acceptent les vraies données du dépôt."""
    assert validate_all(REPO) == []


def test_schemas_sont_des_schemas_valides() -> None:
    files = sorted((REPO / "schemas").glob("*.schema.json"))
    assert len(files) == 8
    for f in files:
        Draft202012Validator.check_schema(json.loads(f.read_text(encoding="utf-8")))


def test_dates_non_guillemetees_acceptees(repo: Path) -> None:
    # eol, observed, due, last_review sont écrites sans guillemets dans le jeu valide.
    text = (repo / ASSETS_P1).read_text(encoding="utf-8")
    assert "eol: 2029-10-13" in text and "observed: 2026-12-01" in text
    assert validate_all(repo) == []


def test_avertissements_journalises(repo: Path, caplog: pytest.LogCaptureFixture) -> None:
    replace(repo, REMED, "asset_id: ter-dc01", "asset_id: fantome")
    with caplog.at_level(logging.WARNING, logger="secveille.validate"):
        assert validate_all(repo) == []
    assert any("fantome" in r.getMessage() for r in caplog.records)


# ---------------------------------------------------------------- erreurs de format et de valeur

CASES = [
    # (fichier, ancien texte, nouveau texte, morceaux attendus dans les erreurs)
    (ASSETS_P1, "confidence: confirmed", "confidence: sur",
     ["inventory/assets/paris-1.yml", "équipement ter-dc01", "components[0].confidence",
      "valeur 'sur' inconnue, attendu confirmed, declared ou assumed"]),
    (ASSETS_P1, "criticality: 4", "criticality: 9", ["équipement ter-dc01", "criticality", "entre 1 et 5"]),
    (ASSETS_P1, "criticality: 4", "criticality: 3.5", ["criticality", "doit être un nombre entier"]),
    (ASSETS_P1, "kind: server\n    role", "kind: serveur\n    role", ["kind", "valeur 'serveur' inconnue"]),
    (ASSETS_P1, "    criticality: 4\n", "", ["équipement ter-dc01", "clé obligatoire absente : 'criticality'"]),
    (ASSETS_P1, "patchable: true", "patchabel: true", ["clé inconnue 'patchabel'", "faute de frappe pour 'patchable'"]),
    (ASSETS_P1, "patchable: true", "patchable: peut-etre", ["patchable", "valeur 'peut-etre' inconnue", "true, false ou unknown"]),
    (ASSETS_P1, "internet_exposed: false", 'internet_exposed: "non"', ["internet_exposed", "true ou false"]),
    (ASSETS_P1, "purdue: 3.5", "purdue: 6", ["purdue", "valeur '6' inconnue"]),
    (ASSETS_P1, 'version: "2022"', "version: 2022", ["components[0].version", "du texte", "guillemets"]),
    (ASSETS_P1, "vendor: microsoft", "vendor: Microsoft", ["components[0].vendor", "minuscules"]),
    (ASSETS_P1, '"cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*"', '"cpe:2.3:o:microsoft"', ["components[0].cpe", "CPE 2.3 complet"]),
    (ASSETS_P1, "eol: 2029-10-13", 'eol: "13/10/2029"', ["eol", "date ISO 8601"]),
    (ASSETS_P1, "observed: 2026-12-01", 'observed: "2026-02-30"', ["components[0].observed", "date ISO 8601"]),
    (ASSETS_P1, "ter-dc01.paris-1.hydroter.co", "ter dc01", ["interfaces[0].fqdn", "sans espace"]),
    (ASSETS_P1, "id: ter-dc01", "id: Ter-DC01", ["id", "identifiant en minuscules"]),
    (ASSETS_N4, "confidence: declared", "confidence: declared, extra: 1", ["inventory/assets/normandy-4.yml"]),
    (ACTORS, "likelihood: 4", "likelihood: 7", ["acteur ransomware-opportuniste", "likelihood", "entre 1 et 4"]),
    (ACTORS, "likelihood: 4", "likelihood: 5", ["acteur ransomware-opportuniste", "likelihood", "valeur 5 hors limites", "entre 1 et 4"]),
    (ACTORS, "likelihood: 4", "likelihood: 0", ["likelihood", "valeur 0 hors limites", "entre 1 et 4"]),
    (ACTORS, "type: crime-organise", "type: malware", ["type", "valeur 'malware' inconnue"]),
    (ACTORS, "status: draft", "status: brouillon", ["status", "draft ou validated"]),
    (ACTORS, "techniques: [T0855, T1190]", "techniques: [0855]", ["techniques[0]", "MITRE ATT&CK"]),
    (ACTORS, "exploited_cves: [CVE-2023-6448]", "exploited_cves: [cve-2023-6448]", ["exploited_cves[0]", "majuscules"]),
    (ACTORS, "[microsoft:windows_server, fortinet:fortios]", "[microsoft]", ["products[0]", "vendor:product"]),
    (ACTORS, "asset_kinds: [server, workstation]", "asset_kinds: [serveur]", ["asset_kinds[0]", "inconnue"]),
    (ACTORS, "vectors: [remote_access, it_to_ot]", "vectors: [wifi]", ["vectors[0]", "inconnue"]),
    (ACTORS, "last_review: 2026-12-10", "last_review: hier", ["last_review", "date ISO 8601"]),
    (ACTORS, "id: hacktivistes-ics", "id: ransomware-opportuniste", ["acteur", "déjà utilisé"]),
    (ACTORS, 'sources: ["https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-335a"]', "sources: []",
     ["acteur hacktivistes-ics", "au moins une source"]),
    (ACTORS, "    name: \"Groupes ransomware\"\n", "", ["clé obligatoire absente : 'name'"]),
    (REMED, "status: planned", "status: fait", ["status", "valeur 'fait' inconnue", "open, planned, mitigated, patched, accepted ou not_applicable"]),
    (REMED, "due: 2026-12-20", 'due: "bientot"', ["entrée n°1 (CVE-2024-0001, ter-dc01)", "due", "date ISO 8601"]),
    (RISK, "kev_cisa: 40", "kev_cisa: -5", ["scoring.exploitation.kev_cisa", "trop petite"]),
    (RISK, "thresholds:", "threshold:", ["clé inconnue 'threshold'", "faute de frappe pour 'thresholds'"]),
    (RISK, "ot-site: 5", "ot_site: 5", ["clé inconnue 'ot_site'"]),
    (RISK, "elevee: 60", "elevee: 85", ["les seuils doivent décroître", "elevee (85)"]),
    (RISK, "elevee: 60", "elevee: 160", ["thresholds.elevee", "entre 0 et 100"]),
    (RISK, "min: 0.10", "min: 0.90", ["les paliers EPSS", "du plus haut seuil au plus bas"]),
    (RISK, "min: 0.50", "min: 50", ["epss[0].min", "entre 0 et 1"]),
    (RISK, "ot_domains: [industrial, ot-site]", "ot_domains: [industrial, ot]", ["ot_domains[1]", "valeur 'ot' inconnue"]),
    (RISK, "target_days: 7", "target_days: sept", ["remediation_policy.it.critique.target_days", "nombre entier"]),
    (RISK, "schema_version: 1", "schema_version: 2", ["schema_version", "valeur '2' inconnue"]),
    (SOURCES, 'url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"', 'url: ""',
     ["source kev-cisa", "source activée sans adresse"]),
    (SOURCES, 'url: "https://www.cisa.gov', 'url: "http://www.cisa.gov', ["source kev-cisa", "url", "https://"]),
    (SOURCES, "id: certfr", "id: kev-cisa", ["déjà utilisé par la source n°1"]),
    (SOURCES, "enabled: true\n    url", "enabled: oui\n    url", ["enabled", "true ou false"]),
    (SOURCES, "api_key_env: NVD_API_KEY", "api_key_env: nvd-api-key", ["api_key_env", "majuscules"]),
    (SOURCES, "refresh_hours: 12", "refresh_hours: 0", ["refresh_hours"]),
    (SITES, 'site: normandy-4, name: "Process LAN"', 'site: normandie-4, name: "Process LAN"', ["zone n4-process", "site 'normandie-4' inconnu"]),
    (SITES, "cidr: 10.101.22.0/24", "cidr: 10.101.22.5/24", ["zone p1-ter-admin", "cidr", "bits d'hôte"]),
    (SITES, "cidr: 10.101.22.0/24", "cidr: dix-point-un", ["cidr", "invalide"]),
    (SITES, "vlan: 212", "vlan: 5000", ["zone p1-ter-admin", "vlan", "entre 1 et 4094"]),
    (SITES, "domain: it,", "domain: lan,", ["domain", "valeur 'lan' inconnue", "internet, exchange, security, it, industrial ou ot-site"]),
    (SITES, "id: p1-ind-z1", "id: p1-ter-admin", ["zone", "déjà utilisé"]),
    (SITES, "id: normandy-4", "id: paris-1", ["site", "déjà utilisé"]),
]


@pytest.mark.parametrize("rel,old,new,expected", CASES, ids=[f"{c[0].split('/')[-1]}:{i}" for i, c in enumerate(CASES)])
def test_erreurs(repo: Path, rel: str, old: str, new: str, expected: list[str]) -> None:
    replace(repo, rel, old, new)
    errors = validate_all(repo)
    assert errors, "une erreur était attendue"
    text = "\n".join(errors)
    for piece in expected:
        assert piece in text, f"'{piece}' absent de :\n{text}"


# ---------------------------------------------------------------- cohérence croisée


def test_site_inconnu(repo: Path) -> None:
    replace(repo, ASSETS_P1, "site: paris-1\n    kind: server\n    role", "site: pariss-1\n    kind: server\n    role")
    assert "équipement ter-dc01, site : site 'pariss-1' inconnu dans inventory/sites.yml" in errors_text(repo)


def test_zone_inconnue(repo: Path) -> None:
    replace(repo, ASSETS_P1, "zone: p1-ter-admin", "zone: p1-ter-adm")
    text = errors_text(repo)
    assert "interfaces[0].zone" in text and "zone 'p1-ter-adm' inconnue" in text


def test_ip_hors_cidr(repo: Path) -> None:
    replace(repo, ASSETS_P1, "ip: 10.101.22.37", "ip: 10.101.23.37")
    text = errors_text(repo)
    assert "interfaces[0].ip" in text and "hors du réseau 10.101.22.0/24" in text


def test_ip_invalide(repo: Path) -> None:
    replace(repo, ASSETS_P1, "ip: 10.101.22.37", "ip: 10.101.22.999")
    assert "adresse IP '10.101.22.999' invalide" in errors_text(repo)


def test_ip_sans_cidr_connu_acceptee(repo: Path) -> None:
    """Zone sans CIDR : aucune vérification d'appartenance."""
    replace(repo, ASSETS_P1, "{ zone: p1-ter-admin, vlan: 212, ip: 10.101.22.37,", "{ zone: p1-sans-plan, ip: 192.168.1.5,")
    assert validate_all(repo) == []


def test_ip_en_double_dans_la_zone(repo: Path) -> None:
    replace(repo, ASSETS_P1, "{ zone: p1-ind-z1, ip: 10.101.31.52 }", "{ zone: p1-ter-admin, ip: 10.101.22.37 }")
    assert "déjà utilisée dans la zone 'p1-ter-admin' par l'équipement 'ter-dc01'" in errors_text(repo)


def test_reachable_from_inconnu(repo: Path) -> None:
    replace(repo, ASSETS_P1, "reachable_from: [ p1-ind-z1 ]", "reachable_from: [ p1-nope ]")
    text = errors_text(repo)
    assert "reachable_from[0]" in text and "zone 'p1-nope' inconnue" in text


def test_id_equipement_en_double_entre_fichiers(repo: Path) -> None:
    replace(repo, ASSETS_N4, "id: plc-n4-01", "id: ter-dc01")
    text = errors_text(repo)
    # normandy-4.yml est lu avant paris-1.yml : l'erreur est signalée sur le second fichier lu.
    assert "inventory/assets/paris-1.yml" in text
    assert "identifiant 'ter-dc01' déjà utilisé (inventory/assets/normandy-4.yml" in text


def test_id_composant_en_double(repo: Path) -> None:
    replace(repo, ASSETS_P1, "id: inconnu", "id: os")
    text = errors_text(repo)
    assert "components[1].id" in text and "composant 'os' déjà utilisé" in text


def test_remediation_en_double(repo: Path) -> None:
    append(repo, REMED, "  - { vuln_id: CVE-2024-0001, asset_id: ter-dc01, status: open }\n")
    assert "le couple CVE-2024-0001 / ter-dc01 existe déjà (entrée n°1)" in errors_text(repo)


# ---------------------------------------------------------------- avertissements


@pytest.mark.parametrize(
    "rel,old,new,expected",
    [
        (REMED, "asset_id: ter-dc01", "asset_id: fantome", "équipement 'fantome' absent de l'inventaire"),
        (REMED, "vuln_id: CVE-2024-0001", "vuln_id: cve-2024-0001", "en majuscules"),
        (ASSETS_P1, "vlan: 212", "vlan: 213", "VLAN 213 différent de celui de la zone 'p1-ter-admin' (212)"),
        (ASSETS_P1, "observed: 2026-12-01", "observed: null", "confidence 'confirmed' sans date de relevé"),
        (ASSETS_P1, "vendor: microsoft", "vendor: null", "éditeur (vendor) absent"),
        (ASSETS_N4, "zone: n4-process", "zone: p1-ind-z1", "appartient au site 'paris-1'"),
        (RISK, "{ A: 1.0, B: 0.7, C: 0.4 }", "{ A: 0.5, B: 0.7, C: 0.4 }", "A >= B >= C"),
        (SOURCES, "stale_after_hours: 48", "stale_after_hours: 6", "toujours signalée en retard"),
    ],
)
def test_avertissements_sans_erreur(repo: Path, rel: str, old: str, new: str, expected: str) -> None:
    replace(repo, rel, old, new)
    errors, warnings = validate_report(repo)
    assert errors == [] or rel == ASSETS_N4  # la zone d'un autre site déclenche aussi une VLAN/IP éventuelle
    assert any(expected in w for w in warnings), warnings


# ---------------------------------------------------------------- YAML qui parse mal


def overlay(root: Path, case: str) -> None:
    src = FIXTURES / "invalid" / case
    for f in src.rglob("*"):
        if f.is_file():
            dest = root / f.relative_to(src)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(f, dest)


def test_tabulation(repo: Path) -> None:
    overlay(repo, "tabulation")
    text = errors_text(repo)
    assert "inventory/assets/paris-1.yml, ligne 3" in text and "tabulation interdite" in text


def test_date_impossible(repo: Path) -> None:
    overlay(repo, "date-impossible")
    text = errors_text(repo)
    assert "remediation/status.yml, ligne 5" in text and "due" in text and "date ISO 8601" in text


def test_cle_en_double(repo: Path) -> None:
    overlay(repo, "cle-en-double")
    text = errors_text(repo)
    assert "cti/actors.yml, ligne 7" in text and "clé 'likelihood' écrite deux fois" in text


def test_fichier_vide(repo: Path) -> None:
    overlay(repo, "fichier-vide")
    assert "config/sources.yml : fichier vide" in errors_text(repo)


def test_guillemet_non_ferme(repo: Path) -> None:
    overlay(repo, "yaml-non-ferme")
    text = errors_text(repo)
    assert "config/sources.yml, ligne" in text


def test_fichier_manquant(repo: Path) -> None:
    (repo / ACTORS).unlink()
    assert "cti/actors.yml : fichier introuvable" in errors_text(repo)


def test_inventaire_absent(repo: Path) -> None:
    shutil.rmtree(repo / "inventory" / "assets")
    assert "inventory/assets/ : aucun fichier" in errors_text(repo)


def test_encodage_invalide(repo: Path) -> None:
    (repo / SITES).write_bytes(b"sites: [\xe9]\n")
    assert "inventory/sites.yml : lecture impossible" in errors_text(repo)


def test_racine_du_mauvais_type(repo: Path) -> None:
    (repo / ACTORS).write_text("- id: x\n", encoding="utf-8")
    text = errors_text(repo)
    assert "cti/actors.yml" in text and "doit être un bloc" in text


def test_liste_vide_au_lieu_de_null(repo: Path) -> None:
    (repo / REMED).write_text("items:\n", encoding="utf-8")
    text = errors_text(repo)
    assert "remediation/status.yml" in text and "items" in text and "une liste" in text


# ---------------------------------------------------------------- ligne de commande


def test_cli_validate(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["--root", str(repo), "validate"]) == 0
    assert "Validation : OK" in capsys.readouterr().out
    replace(repo, ASSETS_P1, "confidence: confirmed", "confidence: sur")
    assert cli_main(["--root", str(repo), "validate"]) == 1
    assert "ERREUR : inventory/assets/paris-1.yml" in capsys.readouterr().err


# ---------------------------------------------------------------- matrice des risques (cti/risques.yml, facultatif)

RISK_CASES = [
    # (ancien texte, nouveau texte, morceaux attendus dans les erreurs)
    ("id: R02", "id: R01", ["cti/risques.yml", "scénario R01", "déjà utilisé par le scénario n°1"]),
    ("id: R02", "id: r01", ["identifiant 'r01' déjà utilisé", "sans tenir compte des majuscules"]),
    ("id: R02", 'id: "R 02"', ["scénario R 02, id", "au mauvais format", "sans espace"]),
    ("    impact: 4\n", "", ["scénario R01", "clé obligatoire absente : 'impact'"]),
    ("    name: \"Rançongiciel sur l'Active Directory\"\n", "", ["clé obligatoire absente : 'name'"]),
    ("impact: 4", "impact: 5", ["scénario R01", "impact", "valeur 5 hors limites", "entre 1 et 4"]),
    ("impact: 4", "impact: 6", ["scénario R01", "impact", "entre 1 et 4"]),
    ("impact: 4", "impact: 0", ["impact", "entre 1 et 4"]),
    ("impact: 4", "impact: 2.5", ["impact", "doit être un nombre entier"]),
    ("impact: 4", "impact: null", ["impact", "doit être un nombre entier"]),
    ("impact: 4", 'impact: "grave"', ["impact", "doit être un nombre entier"]),
    ("probability: 3", "probability: 5", ["scénario R02", "probability", "valeur 5 hors limites", "entre 1 et 4"]),
    ("probability: 3", "probability: 9", ["scénario R02", "probability", "entre 1 et 4"]),
    ("probability: 3", 'probability: "possible"', ["probability", "doit être un nombre entier"]),
    ("actors: [ransomware-opportuniste]", "actors: [ransomware-opportuniste, ransomware-opportuniste]", ["actors", "doublon"]),
    ("actors: [ransomware-opportuniste]", "actors: [ransomware-opportunist]",
     ["scénario R01", "actors[0]", "acteur 'ransomware-opportunist' inconnu dans cti/actors.yml", "faute de frappe pour 'ransomware-opportuniste'"]),
    ("actors: [ransomware-opportuniste]", "actors: [fantome]", ["acteur 'fantome' inconnu"]),
    ("actors: [ransomware-opportuniste]\n    probability: null", "actors: []\n    probability: null",
     ["scénario R01", "probability", "aucune probabilité calculable"]),
    ("assets: [ter-dc01]", "assets: [ter-dc99]", ["scope.assets[0]", "équipement 'ter-dc99' inconnu dans l'inventaire"]),
    ("zones: [p1-ind-z1]", "zones: [p1-nope]", ["scope.zones[0]", "zone 'p1-nope' inconnue dans inventory/sites.yml"]),
    ("asset_kinds: [server]", "asset_kinds: [serveur]", ["asset_kinds[0]", "valeur 'serveur' inconnue"]),
    ("assets: [ter-dc01]", "actifs: [ter-dc01]", ["clé inconnue 'actifs'"]),
    ("techniques: [T0855]", "techniques: [0855]", ["techniques[0]", "MITRE ATT&CK"]),
    ("status: draft", "status: brouillon", ["status", "draft ou validated"]),
    ("last_review: 2026-12-10", "last_review: hier", ["last_review", "date ISO 8601"]),
    ('existing_controls: ["Sauvegardes hors ligne"]', "existing_controls: Sauvegardes", ["existing_controls", "une liste"]),
    ("thresholds: { critique: 12, eleve: 8, moyen: 4 }", "thresholds: { critique: 8, eleve: 8, moyen: 4 }",
     ["thresholds", "les seuils doivent décroître strictement", "critique (8) > eleve (8)"]),
    ("thresholds: { critique: 12, eleve: 8, moyen: 4 }", "thresholds: { critique: 12, eleve: 8, moyen: 12 }",
     ["les seuils doivent décroître", "moyen (12)"]),
    ("thresholds: { critique: 12, eleve: 8, moyen: 4 }", "thresholds: { critique: 17, eleve: 8, moyen: 4 }", ["thresholds.critique", "entre 1 et 16"]),
    ("thresholds: { critique: 12, eleve: 8, moyen: 4 }", "thresholds: { critique: 12, eleve: 8, bas: 4 }", ["clé inconnue 'bas'"]),
    ("thresholds: { critique: 12, eleve: 8, moyen: 4 }", "thresholds: { critique: 12, eleve: 3 }", ["critique (12) > eleve (3) > moyen (4)"]),
    ("    4: \"Critique\"", "    5: \"Critique\"", ["scales.impact", "clé inconnue '5'"]),
    ("    4: \"Critique\"", "    4: \"\"", ["scales.impact.4", "texte vide"]),
    ("scenarios:", "scenario:", ["clé inconnue 'scenario'", "clé obligatoire absente : 'scenarios'"]),
]


def risk_repo(repo: Path, old: str, new: str) -> Path:
    replace(repo, RISKS, old, new)
    return repo


@pytest.mark.parametrize("old,new,expected", RISK_CASES, ids=[f"risques:{i}" for i in range(len(RISK_CASES))])
def test_risques_erreurs(repo: Path, old: str, new: str, expected: list[str]) -> None:
    errors = validate_all(risk_repo(repo, old, new))
    assert errors, "une erreur était attendue"
    text = "\n".join(errors)
    for piece in expected:
        assert piece in text, f"'{piece}' absent de :\n{text}"


def test_risques_jeu_valide_sans_erreur_ni_avertissement(repo: Path) -> None:
    assert (repo / RISKS).is_file()
    assert validate_report(repo) == ([], [])


def test_risques_absent_tout_marche(repo: Path) -> None:
    (repo / RISKS).unlink()
    assert validate_report(repo) == ([], [])


def test_risques_fichier_vide(repo: Path) -> None:
    (repo / RISKS).write_text("", encoding="utf-8")
    assert "cti/risques.yml : fichier vide" in errors_text(repo)


def test_risques_message_avec_fichier_et_ligne(repo: Path) -> None:
    replace(repo, RISKS, "impact: 4\n    scope: { asset_kinds: [plc] }", "impact: 8\n    scope: { asset_kinds: [plc] }")
    line = next(i for i, row in enumerate((repo / RISKS).read_text(encoding="utf-8").splitlines(), 1) if "impact: 8" in row)
    assert f"cti/risques.yml, ligne {line}, scénario R02, impact : valeur 8 hors limites" in errors_text(repo)


def test_risques_probabilite_imposee_sans_acteur_acceptee(repo: Path) -> None:
    replace(repo, RISKS, "actors: [hacktivistes-ics]\n    probability: 3", "actors: []\n    probability: 3")
    assert validate_report(repo) == ([], [])


def test_risques_seuils_par_defaut_et_partiels(repo: Path) -> None:
    replace(repo, RISKS, "thresholds: { critique: 12, eleve: 8, moyen: 4 }", "thresholds: { critique: 14 }")
    assert validate_all(repo) == []  # eleve 8 et moyen 4 par défaut
    replace(repo, RISKS, "thresholds: { critique: 14 }", "thresholds: { critique: 6 }")
    assert "critique (6) > eleve (8)" in errors_text(repo)


def test_risques_type_d_equipement_sans_equipement_avertissement(repo: Path) -> None:
    replace(repo, RISKS, "asset_kinds: [plc]", "asset_kinds: [plc, firewall]")
    errors, warnings = validate_report(repo)
    assert errors == []
    assert any("scénario R02" in w and "scope.asset_kinds[1]" in w and "aucun équipement de type 'firewall'" in w for w in warnings), warnings


def test_risques_references_non_controlees_si_fichier_source_absent(repo: Path) -> None:
    """Sans cti/actors.yml, l'erreur du fichier manquant suffit : pas de cascade sur les acteurs des scénarios."""
    (repo / ACTORS).unlink()
    text = errors_text(repo)
    assert "cti/actors.yml : fichier introuvable" in text
    assert "inconnu dans cti/actors.yml" not in text


def test_risques_cli_validate(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["--root", str(repo), "validate"]) == 0
    replace(repo, RISKS, "impact: 4", "impact: 9")
    assert cli_main(["--root", str(repo), "validate"]) == 1
    assert "ERREUR : cti/risques.yml" in capsys.readouterr().err


# ---------------------------------------------------------------- catalogue des techniques (cti/techniques.yml, facultatif)

TECHNIQUES = "cti/techniques.yml"

TECH_CASES = [
    # (ancien texte, nouveau texte, morceaux attendus dans les erreurs)
    ("id: T1190", "id: T0855", ["cti/techniques.yml", "technique T0855", "déjà utilisé par la technique n°1"]),
    ("id: T1190", 'id: "1190"', ["technique 1190, id", "au mauvais format", "MITRE ATT&CK"]),
    ("id: T1190", "id: 1190", ["technique n°2, id", "doit être du texte", "guillemets"]),
    ("id: T1190", "id: t1190", ["id", "au mauvais format"]),
    ("id: T1190", "id: T11900", ["id", "au mauvais format"]),
    ("id: T1190", "id: T1190.1", ["id", "au mauvais format"]),
    ('    name: "Exploit Public-Facing Application"\n', "", ["technique T1190", "clé obligatoire absente : 'name'"]),
    ('name: "Exploit Public-Facing Application"', 'name: ""', ["technique T1190, name", "texte vide"]),
    ('tactic: "Initial Access"', "tactic: 12", ["tactic", "doit être du texte ou vide (null)"]),
    ("url: null", "url: mitre.org/T0855", ["technique T0855, url", "au mauvais format", "https://"]),
    ("url: null", 'url: "javascript:alert(1)"', ["url", "au mauvais format"]),
    ("tactic:", "tactique:", ["clé inconnue 'tactique'", "faute de frappe pour 'tactic'"]),
    ("techniques:\n", "technique:\n", ["clé inconnue 'technique'", "clé obligatoire absente : 'techniques'"]),
]


@pytest.mark.parametrize("old,new,expected", TECH_CASES, ids=[f"techniques:{i}" for i in range(len(TECH_CASES))])
def test_techniques_erreurs(repo: Path, old: str, new: str, expected: list[str]) -> None:
    replace(repo, TECHNIQUES, old, new)
    errors = validate_all(repo)
    assert errors, "une erreur était attendue"
    text = "\n".join(errors)
    for piece in expected:
        assert piece in text, f"'{piece}' absent de :\n{text}"


def test_techniques_catalogue_valide_sans_erreur_ni_avertissement(repo: Path) -> None:
    assert (repo / TECHNIQUES).is_file()
    assert validate_report(repo) == ([], [])


def test_techniques_sous_technique_et_url_acceptees(repo: Path) -> None:
    append(repo, TECHNIQUES, '  - id: T1059.001\n    name: "PowerShell"\n    url: "https://attack.mitre.org/techniques/T1059/001/"\n')
    assert validate_report(repo) == ([], [])


def test_techniques_message_avec_fichier_et_ligne(repo: Path) -> None:
    replace(repo, TECHNIQUES, "id: T1190", "id: T0855")
    lines = (repo / TECHNIQUES).read_text(encoding="utf-8").splitlines()
    line = [i for i, row in enumerate(lines, 1) if "id: T0855" in row][1]
    assert f"cti/techniques.yml, ligne {line}, technique T0855, id : identifiant 'T0855' déjà utilisé" in errors_text(repo)


def test_techniques_fichier_vide(repo: Path) -> None:
    (repo / TECHNIQUES).write_text("", encoding="utf-8")
    assert "cti/techniques.yml : fichier vide" in errors_text(repo)


def test_techniques_absent_tout_marche_sans_avertissement(repo: Path) -> None:
    """Sans catalogue, les acteurs et scénarios qui citent des techniques ne déclenchent rien."""
    (repo / TECHNIQUES).unlink()
    assert "T0855" in (repo / ACTORS).read_text(encoding="utf-8")
    assert validate_report(repo) == ([], [])


def test_technique_inconnue_dans_un_acteur_avertissement(repo: Path) -> None:
    replace(repo, ACTORS, "techniques: [T0855, T1190]", "techniques: [T0855, T9999]")
    errors, warnings = validate_report(repo)
    assert errors == []
    assert len(warnings) == 1
    assert "cti/actors.yml" in warnings[0] and "acteur ransomware-opportuniste" in warnings[0]
    assert "techniques[1]" in warnings[0] and "technique 'T9999' absente de cti/techniques.yml" in warnings[0]


def test_technique_inconnue_dans_un_scenario_avertissement(repo: Path) -> None:
    replace(repo, RISKS, "techniques: [T0855]", "techniques: [T0855, T0802]")
    errors, warnings = validate_report(repo)
    assert errors == []
    assert len(warnings) == 1
    assert "cti/risques.yml" in warnings[0] and "scénario R01" in warnings[0]
    assert "techniques[1]" in warnings[0] and "technique 'T0802' absente de cti/techniques.yml" in warnings[0]


def test_technique_inconnue_journalisee_sans_erreur(repo: Path, caplog: pytest.LogCaptureFixture) -> None:
    replace(repo, ACTORS, "techniques: [T0855, T1190]", "techniques: [T0855, T9999]")
    with caplog.at_level(logging.WARNING, logger="secveille.validate"):
        assert validate_all(repo) == []
    assert any("T9999" in r.getMessage() for r in caplog.records)


def test_technique_mal_ecrite_dans_un_acteur_erreur_sans_avertissement_en_double(repo: Path) -> None:
    """Une technique au mauvais format est déjà une erreur du schéma des acteurs : pas d'avertissement en plus."""
    replace(repo, ACTORS, "techniques: [T0855, T1190]", 'techniques: [T0855, "1190"]')
    errors, warnings = validate_report(repo)
    assert any("techniques[1]" in e and "MITRE ATT&CK" in e for e in errors)
    assert not any("absente de cti/techniques.yml" in w for w in warnings)


def test_techniques_cli_validate(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["--root", str(repo), "validate"]) == 0
    replace(repo, TECHNIQUES, "id: T1190", "id: T0855")
    assert cli_main(["--root", str(repo), "validate"]) == 1
    assert "ERREUR : cti/techniques.yml" in capsys.readouterr().err

# ---------------------------------------------------------------- type d'acteur (typologie EBIOS RM)

TYPES_ACTEUR = [
    "etatique", "crime-organise", "terroriste", "activiste", "officine", "amateur", "vengeur", "malveillant-pathologique",
]


@pytest.mark.parametrize("code", TYPES_ACTEUR)
def test_type_acteur_accepte(repo: Path, code: str) -> None:
    replace(repo, ACTORS, "type: crime-organise", f"type: {code}")
    assert validate_all(repo) == []


@pytest.mark.parametrize("ancien", ["ransomware", "state", "hacktivist", "insider", "supply-chain"])
def test_ancien_type_acteur_refuse_avec_les_huit_valeurs(repo: Path, ancien: str) -> None:
    replace(repo, ACTORS, "type: crime-organise", f"type: {ancien}")
    text = errors_text(repo)
    assert f"valeur '{ancien}' inconnue" in text
    for code in TYPES_ACTEUR:
        assert code in text


# ---------------------------------------------------------------- exemples de groupes d'un acteur (champ facultatif)

def test_examples_acteur_acceptes(repo: Path) -> None:
    replace(repo, ACTORS, "type: crime-organise", "type: crime-organise\n    examples: [LockBit, Akira]")
    assert validate_all(repo) == []


def test_examples_acteur_liste_vide_acceptee(repo: Path) -> None:
    replace(repo, ACTORS, "type: crime-organise", "type: crime-organise\n    examples: []")
    assert validate_all(repo) == []


@pytest.mark.parametrize(
    "valeur,attendu",
    [
        ("[LockBit, LockBit]", ["examples", "doublon"]),
        ("LockBit", ["examples", "liste"]),
        ('[""]', ["examples[0]", "texte vide"]),
        ("[1]", ["examples[0]"]),
    ],
    ids=["doublon", "non-liste", "chaine-vide", "non-chaine"],
)
def test_examples_acteur_refuses(repo: Path, valeur: str, attendu: list[str]) -> None:
    replace(repo, ACTORS, "type: crime-organise", f"type: crime-organise\n    examples: {valeur}")
    text = errors_text(repo)
    for part in attendu:
        assert part in text, (part, text)
