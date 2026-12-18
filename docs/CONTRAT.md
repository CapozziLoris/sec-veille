# Contrat technique de sec-veille

Document de référence partagé. Tout le code et toute la documentation s'y conforment. Si un besoin oblige à le changer, on modifie ce fichier d'abord, puis le code.

## 1. But

Outil de veille et de gestion des vulnérabilités IT et OT pour HydraChems (TP), sur le datacenter de Paris-1 (IT, sécurité, industriel) et le site OT de Normandy-4.

- Il **tient un inventaire éditable** (équipements, composants, versions).
- Il **collecte des sources de veille**, les **rapproche de l'inventaire**, **priorise** selon l'exploitation, la criticité, l'atteignabilité et les acteurs de menace (CTI).
- Il **suit la remédiation à la main**. **Il n'applique aucun correctif.**
- Il **produit un site statique** lisible dans un navigateur, plus des données JSON pour le rapport du TP.
- Il ne scanne rien en OT et ne se connecte à aucun équipement. L'inventaire se renseigne à la main (YAML) ou par un script de relevé exécuté par un humain.

Tout doit pouvoir changer dans le temps sans toucher au code : inventaire, acteurs, paramètres de risque, sources sont des fichiers YAML dans le dépôt.

## 2. Organisation du dépôt

```
config/risk.yml            paramètres de risque (modifiables)
config/sources.yml         sources de veille activées, URLs, fraîcheur
inventory/sites.yml        sites et zones réseau
inventory/assets/*.yml     équipements et composants (un fichier par site ou par zone)
cti/actors.yml             acteurs de menace (alimenté par la CTI)
cti/risques.yml            matrice des risques, probabilité x impact (facultatif, rédigé avec le service risque ; voir §14)
cti/techniques.yml         catalogue des techniques MITRE ATT&CK : nom, tactique, note (facultatif ; voir §15)
remediation/status.yml     suivi de remédiation tenu à la main
schemas/*.schema.json      JSON Schema de chacun des fichiers ci-dessus, lus par `validate` depuis la racine du dépôt (voir §11)
src/secveille/             code Python
tests/                     tests et jeux de test hors ligne (tests/fixtures/)
docs/                      documentation (dont éditer inventaire, acteurs, paramètres, pages)
deploy/                    Docker et installation Debian
data/                      GÉNÉRÉ, ignoré par git : cache des sources, findings.json
site/                      GÉNÉRÉ, ignoré par git : pages HTML
```

`data/` et `site/` sont recréés à chaque exécution. Le code ne doit jamais écrire ailleurs que dans `data/` et `site/`.

## 3. Contraintes techniques

- Python **3.11 et plus** (image Docker `python:3.13-slim` ; développement local en 3.14).
- Dépendances d'exécution **uniquement** : `PyYAML`, `jsonschema`, `Jinja2`. Tout le reste en bibliothèque standard (`urllib`, `json`, `csv`, `argparse`, `gzip`, `xml.etree`...). Pas de `requests`.
- Test : `pytest`. **Aucun test ne touche le réseau** : les sources sont simulées par des jeux de test dans `tests/fixtures/`.
- Réseau sortant en HTTPS uniquement, via le proxy des variables d'environnement `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` (`urllib` les lit). Délai maximal par requête, nouvelle tentative limitée, `User-Agent: sec-veille/<version>`.
- Aucun secret dans le dépôt. La clé NVD optionnelle vient de la variable `NVD_API_KEY`.
- Pages web : **aucune ressource externe** (pas de CDN, pas de police distante). CSS et JS (facultatif) en fichiers locaux. Lisible sans JavaScript pour l'essentiel.
- Textes de l'interface, messages et documentation en **français**. Identifiants du code et clés YAML/JSON en anglais.
- Dates en ISO 8601 (`2026-12-18` ou `2026-12-18T10:00:00Z`). Identifiants en minuscules, `[a-z0-9._-]`.
- Pas de caractères exotiques dans les textes affichés : apostrophe droite, pas de tiret long, pas d'emoji.

## 4. Commandes (CLI) et fonctions d'entrée

`python -m secveille [--root CHEMIN] <commande>`. `--root` : racine du dépôt (par défaut le dossier courant).

| Commande | Rôle | Fonction appelée |
|---|---|---|
| `validate` | contrôle des YAML contre les schémas et cohérence croisée ; code retour 1 si erreur | `secveille.validate.validate_all(root: Path) -> list[str]` (liste d'erreurs lisibles, vide si OK) |
| `fetch [--offline] [--source ID]` | télécharge les sources vers `data/feeds/` | `secveille.sources.fetch_all(root: Path, offline: bool = False, only: list[str] \| None = None) -> dict` (état par source) |
| `analyze` | rapproche inventaire et sources, calcule score et actions | `secveille.engine.analyze(root: Path) -> Path` (écrit `data/findings.json`) |
| `build` | génère `site/` | `secveille.site.build(root: Path) -> Path` |
| `all [--offline]` | validate, fetch, analyze, build dans cet ordre | |

`--offline` : n'utilise que le cache de `data/feeds/` (ou, en test, les jeux de `tests/fixtures/`). `fetch` ne doit jamais effacer un cache valide quand une source est en échec : il garde l'ancien et note l'échec.

Chaque module est autonome pour ses tests. Le module `secveille.cli` (écrit une fois) appelle ces fonctions ; ne pas le modifier sans mettre ce contrat à jour.

## 5. Inventaire (`inventory/assets/*.yml`)

Racine : `assets:` (liste). Un équipement :

```yaml
- id: ind-sca01                 # unique dans tout l'inventaire
  name: "SCADA Paris-1"
  site: paris-1                 # id dans inventory/sites.yml
  kind: server                  # server | workstation | plc | hmi | safety-plc | firewall | switch | proxy | siem | field-device | other
  role: "SCADA central"
  purdue: 3                     # facultatif : 0 à 5 (3.5 autorisé pour une DMZ)
  interfaces:                   # liste, éventuellement vide ; zone = id dans inventory/sites.yml
    - { zone: p1-ind-z1, vlan: 311, ip: 10.101.31.52, fqdn: ind-sca01.paris-1.hydrodus.co }
  criticality: 5                # 1 (faible) à 5 (process critique)
  safety_related: false         # facultatif (défaut false) : lié à la sécurité des personnes
  patchable: unknown            # true | false | unknown : un correctif peut-il être appliqué à court terme
  internet_exposed: false       # facultatif (défaut false)
  reachable_from: [p1-ter-ix]   # facultatif : zones (ids) depuis lesquelles l'équipement est joignable
  eol: null                     # facultatif : date de fin de support
  tags: []                      # facultatif
  components:                   # ce qui est installé : sert au rapprochement avec les vulnérabilités
    - id: os                    # unique dans l'équipement
      type: os                  # os | firmware | application | hardware
      vendor: microsoft         # minuscules, vocabulaire CPE si possible ; null si inconnu
      product: windows_server   # idem
      version: "2022"           # texte ; null si inconnue
      cpe: null                 # facultatif : CPE 2.3 complet ; prioritaire sur vendor/product/version s'il est donné
      source: docs              # script | manual | docs | passive | active-window
      confidence: assumed       # confirmed | declared | assumed
      observed: null            # date du relevé ; null si jamais relevé
      note: ""                  # facultatif
```

Règles :
- `vendor` et `product` à `null` : le composant est « à identifier » ; il n'est rapproché d'aucune vulnérabilité et apparaît dans la liste des **angles morts** (inventaire incomplet).
- `version: null` avec vendor et product connus : pertinence **B** au mieux, et **uniquement si la CVE est exploitée (KEV CISA ou ENISA)**. Sinon aucune détection n'est créée : elles sont comptées dans un angle mort de type `unknown_version` (champs `count` et `vuln_ids`, 20 premiers identifiants). Raison : sans version, un produit ancien générerait des centaines de détections non qualifiables.
- `product` peut contenir le joker `*` (`simatic_s7-1500*`, comparaison sans casse, `fnmatch`) : il est rapproché des produits des avis dont le nom correspond. Une détection n'est créée qu'une fois par CVE et composant (meilleure pertinence conservée), le produit de l'avis est cité dans `relevance_reason`. Un produit avec joker n'est pas interrogé sur le NVD.
- `observed` vieux de plus de `stale_inventory_days` (90 par défaut, constante du code) : signalé « relevé ancien ».
- Les composants sont décrits au niveau où un correctif s'applique (OS, firmware, application).

### Sites et zones (`inventory/sites.yml`)
Racines `sites:` (id, name, in_lab, note) et `zones:` (id, site, name, domain, cidr, vlan, note). `domain` : `internet | exchange | security | it | industrial | ot-site`.

## 6. Acteurs de menace (`cti/actors.yml`)

Racine `actors:` (liste). Champs : `id`, `name`, `aliases[]`, `examples[]` (facultatif : noms de groupes réels qui illustrent le type, chaînes non vides sans doublon), `type` (`etatique | crime-organise | terroriste | activiste | officine | amateur | vengeur | malveillant-pathologique` ; typologie des sources de risque d'EBIOS RM, libellés et définitions ci-dessous), `status` (`draft | validated`), `motivation`, `targets{sectors[], products[], asset_kinds[]}`, `vectors[]` (`remote_access | supply_chain | it_to_ot | usb | insider`), `techniques[]` (identifiants MITRE ATT&CK, ex. `T0855`), `exploited_cves[]`, `likelihood` (1 à 4, échelle alignée sur la GRC : 1 minime, 2 significative, 3 forte, 4 quasi certaine), `sources[]` (URLs ou références), `last_review` (date ou null), `note`.

Typologie des sources de risque (EBIOS RM), texte de la GRC repris tel quel dans l'interface :

| Valeur de `type` | Libellé affiché | Définition |
|---|---|---|
| `etatique` | Étatique | Agences et services de renseignement. Professionnels, capables d'agir longtemps, d'acheter ou de trouver des failles inconnues et de passer par la chaîne d'approvisionnement. |
| `crime-organise` | Crime organisé | Mafias, gangs. Rançongiciel, fraude, botnets. Kits d'attaque faciles à obtenir, opérations de plus en plus structurées. |
| `terroriste` | Terroriste | Cybermilices. Attaques souvent peu sophistiquées mais déterminées, pour déstabiliser ou détruire, y compris des systèmes industriels. |
| `activiste` | Activiste idéologique | Hacktivistes, groupes d'intérêt. Techniques proches, intentions moins destructrices : porter un message. |
| `officine` | Officine spécialisée | Cybermercenaires très compétents. Vendent des outils ou un service de piratage, pour l'argent. |
| `amateur` | Amateur | Cherche l'amusement ou la reconnaissance. Attaques simples avec des kits en ligne. |
| `vengeur` | Vengeur | Salarié licencié, prestataire mécontent. Déterminé, et connaît les systèmes de l'intérieur. |
| `malveillant-pathologique` | Malveillant pathologique | Concurrent déloyal, escroc, client malhonnête. Agit par opportunisme, seul ou en payant une officine. |

Une autre valeur de `type` (dont les anciennes `ransomware`, `state`, `hacktivist`, `insider`, `supply-chain`) est refusée par `validate`, avec la liste des huit valeurs. Le champ `vectors` est distinct : il décrit le chemin d'attaque, pas la nature de l'acteur.

Un acteur est **rattaché** à une détection si l'une de ces conditions est vraie :
1. la CVE est dans `exploited_cves` ;
2. `vendor:product` du composant concerné (minuscules) est dans `targets.products` ;
3. le `kind` de l'équipement est dans `targets.asset_kinds` **et** (la CVE est exploitée (KEV) **ou** le composant est de type `firmware`) ;
4. l'équipement est `internet_exposed` ou a des `reachable_from`, et l'acteur a le vecteur `remote_access` ou `it_to_ot` **et** la détection est de pertinence A ou KEV.

Les acteurs `draft` comptent mais sont marqués « brouillon (à valider) » dans l'interface. La page Acteurs n'affiche dans son tableau que les acteurs « concernés » : cités par au moins un scénario de `cti/risques.yml` ou rattachés à au moins une détection ; les autres sont dans un bloc replié (nom, définition, exemples). Sans détections disponibles et sans scénario, tous sont affichés. Les `techniques` et les `sources` sont affichées sur le site (page de l'acteur, liste des acteurs, page des techniques) et exportées dans `acteurs.csv` ; le nom et la tactique d'une technique viennent du catalogue facultatif `cti/techniques.yml` (§15).

## 7. Paramètres de risque (`config/risk.yml`)

Voir le fichier : il est la référence des clés (`scoring`, `thresholds`, `remediation_policy`, `ot_domains`). Dans `remediation_policy`, chaque niveau a `target_days` et, facultatif, `exploited_target_days` : délai appliqué à la place quand la vulnérabilité est exploitée (KEV CISA ou ENISA, ou rançongiciels). Le moteur lit **toutes** ses valeurs dans ce fichier ; aucun poids en dur dans le code. Valeur absente : défaut documenté dans le code, signalé dans l'état.

Score d'une détection (0 à 100, plafonné) = (exploitation + sévérité + criticité + exposition + acteurs) × multiplicateur de pertinence, où :
- exploitation = max(kev_cisa, kev_enisa, palier EPSS) + ransomware_known si applicable ;
- sévérité = min(cvss × cvss_points_per_unit, cvss_max_points), CVSS absent = 0 ;
- criticité = criticality × criticality_points_per_level + safety_related_bonus si safety_related ;
- exposition = min(cap, max(internet_exposed si exposé, max des reachable_from_domain des zones de `reachable_from`)) ;
- acteurs = min(cap, points_per_likelihood_level × likelihood maximal des acteurs rattachés) ; avec la `likelihood` de 1 à 4, `points_per_likelihood_level` vaut 2.5 par défaut pour que le niveau maximal atteigne le plafond (4 × 2.5 = 10 = `cap`) ; la valeur peut être décimale ;
- priorité = premier seuil de `thresholds` atteint (`critique`, `elevee`, `moyenne`), sinon `faible`.

Le détail de chaque terme est conservé dans `score_detail` pour l'audit.

## 8. Sources : format normalisé

Chaque source écrit `data/feeds/<id>.json` :

```json
{
  "source": "nvd",
  "fetched_at": "2026-12-18T10:00:00Z",
  "ok": true,
  "error": null,
  "count": 123,
  "records": [ <enregistrement de vulnérabilité> ]
}
```

et `data/feeds/status.json` : `{ "generated_at": ..., "sources": { "<id>": { "ok": bool, "fetched_at": ..., "age_hours": ..., "stale": bool, "count": int, "error": str|null } } }`. `stale` = âgée de plus de `stale_after_hours` (config/sources.yml). Une source désactivée est absente.

### Enregistrement de vulnérabilité (commun à toutes les sources)

```json
{
  "id": "CVE-2024-12345",            // ou identifiant propre (ICSA-24-100-01, EUVD-2024-1234, avis CERT-FR)
  "aliases": ["CVE-2024-12345"],     // CVE associées quand l'id n'en est pas une
  "source_ids": {"nvd": "CVE-2024-12345"},
  "title": "…",
  "summary": "…",
  "published": "2024-05-01T00:00:00Z",
  "modified": "2024-05-10T00:00:00Z",
  "cvss": {"score": 9.8, "vector": "CVSS:3.1/…", "version": "3.1"},    // null si absent
  "exploited": {"kev_cisa": true, "kev_enisa": false, "ransomware": false, "date_added": "2024-05-02"},   // clés absentes = inconnu
  "epss": {"score": 0.42, "percentile": 0.97},                          // null si absent
  "affected": [
    {
      "vendor": "siemens", "product": "simatic_s7-1500",              // minuscules, vocabulaire CPE si possible
      "cpe": "cpe:2.3:o:siemens:…",                                   // facultatif
      "versions": ["V2.9"],                                            // versions exactes affectées (facultatif)
      "ranges": [ {"start_incl": "V2.0", "start_excl": null, "end_incl": null, "end_excl": "V2.9.4"} ],
      "text": "SIMATIC S7-1500 CPU < V2.9.4"                          // texte brut de l'éditeur
    }
  ],
  "fixed_in": ["V2.9.4"],
  "mitigations": ["…"],
  "references": [{"source": "cisa-ics", "id": "ICSA-24-100-01", "url": "https://…"}]
}
```

Le moteur **fusionne par CVE** (ou par alias) les enregistrements de plusieurs sources : `exploited` en OU logique, `cvss` du NVD sinon de la CISA ICS, `affected` en union, `mitigations`, `fixed_in` et `references` en union. Un enregistrement sans CVE (avis CERT-FR) reste séparé, rattaché par produit seulement (pertinence C).

## 9. Rapprochement et pertinence

Pour chaque composant avec `vendor` et `product` (ou `cpe`) connus, chercher les enregistrements dont un `affected` correspond (vendor et product normalisés ; ou CPE).

| Pertinence | Condition |
|---|---|
| **A, touché** | version connue du composant **dans** une plage ou une liste de versions affectées |
| **B, à vérifier** | produit correspond mais version inconnue, plage non comparable ou ouverte, ou version non analysable |
| **C, mention** | produit seulement cité (texte, avis sans CVE), pas de donnée de version |

Version connue **hors** de toutes les plages : **pas de détection**. Comparaison de versions : tolérante aux formats industriels (`V2.9`, `v20`, `21H2`, `9.1R14`, `17.6.3`) par découpage en segments numériques et alphabétiques ; en cas de doute, pertinence B (jamais A).

## 10. Sorties

### `data/findings.json`

```json
{
  "generated_at": "…",
  "inputs": { "inventory_assets": 33, "actors": 7, "feeds": { "<id>": {"ok": true, "age_hours": 3.2, "stale": false} } },
  "summary": { "total": 0, "by_priority": {"critique": 0, "elevee": 0, "moyenne": 0, "faible": 0}, "blind_spots": 0 },
  "findings": [
    {
      "id": "CVE-2024-12345::ind-sca01::os",
      "vuln_id": "CVE-2024-12345",
      "aliases": [],
      "title": "…",
      "asset_id": "ind-sca01",
      "component_id": "os",
      "relevance": "A",
      "relevance_reason": "Version 2022 dans la plage [2019, 2023[",
      "cvss": 9.8, "epss": 0.42,
      "kev": {"cisa": true, "enisa": false, "ransomware": false},
      "references": [{"source": "nvd", "id": "…", "url": "…"}],
      "fixed_in": [], "mitigations": [],
      "score": 87, "priority": "critique",
      "score_detail": { "exploitation": 40, "severity": 20, "asset": 24, "exposure": 8, "actors": 6, "relevance_multiplier": 1.0 },
      "actors": [ {"id": "sandworm", "status": "draft", "reason": "CVE exploitée"} ],
      "context": "it | ot",
      "action": "patch | compensate | maintenance_window | investigate",
      "action_text": "…",
      "target_days": 7,
      "status": "open",
      "status_detail": { "owner": null, "due": null, "note": null, "updated": null },
      "first_seen": "2026-12-18"
    }
  ],
  "blind_spots": [ { "asset_id": "plc-n4-emu01", "component_id": "firmware", "reason": "marque et version inconnues" } ]
}
```

- `context` : `ot` si une interface de l'équipement est dans une zone dont le `domain` est dans `ot_domains`, sinon `it`.
- `action` : `compensate` si `patchable: false` ; sinon `patch` pour `it` ; `maintenance_window` pour `ot` patchable ou inconnu ; `investigate` si pertinence B ou C.
- `status` vient de `remediation/status.yml` (`open` par défaut). Un statut `patched`, `accepted` ou `not_applicable` retire la détection de « à regarder » mais la garde visible.
- `first_seen` : date de la première apparition de la paire ; conservée dans `data/history.json` entre les exécutions (créé par le moteur).
- `blind_spots` : composants sans vendor/product, ou dont le relevé est ancien ; un équipement sans composant est un angle mort. Type `unknown_version` : composant identifié sans version, avec `count` (vulnérabilités potentielles non listées) et `vuln_ids`.

### Remédiation (`remediation/status.yml`)
Racine `items:` : `vuln_id`, `asset_id`, `status` (`open | planned | mitigated | patched | accepted | not_applicable`), `owner`, `due`, `note`, `updated`.

### Site (`site/`)
Pages (HTML + CSS locaux) : accueil (« à regarder maintenant », compteurs, bandeau de fraîcheur des sources), détections (tableau filtrable par priorité, site, zone, statut, acteur), fiche d'une détection, fiche d'un équipement (composants, détections, angles morts), vue par site et par zone, acteurs (et les détections qu'ils visent), angles morts et qualité de l'inventaire, état des sources, paramètres de risque en vigueur, aide (liens vers docs). Une page matrice des risques (§14) et un fichier `site/matrice-risques.csv` pour la GRC. Une page techniques MITRE ATT&CK (`site/techniques.html`), une page Actions CTI (`site/actions-cti.html`) et les fichiers `site/acteurs.csv` et `site/actions-cti.csv` (§15). Un fichier `site/findings.csv` pour export. Une source en retard ou en échec est signalée en tête de **chaque** page.

Contrat HTML de la pagination et des filtres (JavaScript facultatif, `static/app.js` chargé une seule fois par page depuis `base.html`, sans effet sur une page sans tableau paginé ; la page matrice des risques n'en charge pas : elle reste sans JavaScript) : tout `<table class="data" data-paginate="50">` (la valeur est la taille par défaut) reçoit sous lui une barre `<nav class="pager">` avec sélecteur de taille (25, 50, 100, 200, Tout), boutons Première, Précédente, Suivante, Dernière et un message `role="status"` ; pas de barre si le tableau a 25 lignes ou moins. Le serveur écrit **toutes** les lignes (aucun découpage côté serveur) et les CSV restent complets. Tableaux concernés : détections (macro `findings_table`, dont `#det-table`) et équipements (`#assets-table`). Les formulaires de filtres sont `hidden` par défaut et activés par le JS : `#det-filters` (champs `f-q`, `f-priority`, `f-site`, `f-zone`, `f-context`, `f-status`, `f-actor`, `f-reset`, `f-count`) et `#assets-filters` (`a-q`, `a-site`, `a-context`, `a-reset`, `a-count`). Attributs de ligne lus par le JS : détections `data-priority`, `data-site`, `data-zones`, `data-context`, `data-status`, `data-resolved`, `data-actors`, `data-search` ; équipements `data-site`, `data-context`, `data-search` (minuscules). Le filtre écrit son résultat dans `tr.dataset.match` (`"1"` ou `"0"`) et la pagination en déduit `tr.hidden`. La taille choisie est mémorisée dans `localStorage` (`secveille.pageSize`) ; `?per=` et `?page=` sont acceptés sur les pages à filtres.

## 11. Validation (`validate`)

Contrôle de format par JSON Schema (`schemas/`) puis cohérence croisée : identifiants uniques, `site`/`zone` existants, IP dans le CIDR de la zone quand les deux sont connus, `reachable_from` dans des zones connues, valeurs d'énumération, `likelihood` 1 à 4, `criticality` 1 à 5, entrées de remédiation qui visent un équipement existant (avertissement sinon), et, si `cti/risques.yml` existe, ses règles propres (§14) ; si `cti/techniques.yml` existe, ses règles propres (§15). Messages en français, avec fichier et chemin de la clé fautive.

## 12. Déploiement (Debian, Docker, `/opt/sec-veille`)

Machine : VM Debian sans interface graphique, Security Zone de Paris-1. Tout vit dans `/opt/sec-veille`.

Composants installés sur l'hôte (peu) :
- Docker Engine et le plugin Compose, `git`, `ca-certificates`, `curl` ; `systemd` (déjà là).

Conteneurs (`deploy/docker-compose.yml`) :
- `builder` : image construite depuis `deploy/Dockerfile` (base `python:3.13-slim`, installe le paquet avec PyYAML, jsonschema, Jinja2), utilisateur non root, dépôt monté en lecture seule, `data/` et `site/` en écriture. Lancé à la demande par `docker compose run --rm builder` (commande `all`). Reçoit `HTTPS_PROXY`, `NO_PROXY`, `NVD_API_KEY` depuis `/opt/sec-veille/.env` (non versionné).
- `web` : image `caddy:2-alpine`, sert `site/` en lecture seule, TLS interne, authentification de base ; nom d'hôte et mot de passe dans `.env`.

Planification : une unité `systemd` timer sur l'hôte lance, toutes les 2 h, `git pull --ff-only` puis `docker compose run --rm builder`. Le dépôt est public : le clone Git se fait en HTTPS sans authentification (une clé de déploiement en lecture seule ne sert que si le dépôt devient privé).

Dépendances réseau : accès sortant HTTPS via le proxy vers GitHub, les sources de `config/sources.yml` ; à l'installation, accès au registre d'images (Docker Hub) et aux dépôts Debian, ou repli `docker save` / `docker load` et `git bundle` par transfert Guacamole. Entrant : HTTPS 443 depuis les bastions, SSH 22 depuis les bastions uniquement.

Tous les scripts d'installation sont **copiables dans une console Guacamole** : courts, idempotents, qui s'arrêtent à la première erreur (`set -euo pipefail`), qui affichent ce qu'ils font.

## 13. Qualité

- Chaque fonction publique a un test hors ligne. `pytest` doit passer sans réseau.
- Aucun poids de risque, aucune URL de source en dur ailleurs que dans `config/`.
- Documentation (`docs/`) : éditer l'inventaire, les acteurs, les paramètres de risque, la remédiation ; lire les pages ; ajouter une source ; installer et exploiter. Tutoriels à la première personne du pluriel, exemples réels du dépôt, pour quelqu'un qui n'a jamais ouvert le code.

## 14. Matrice des risques (`cti/risques.yml`)

Matrice légère probabilité x impact (échelles de 1 à 4, comme la GRC en EBIOS RM), éditable sans toucher au code, affichée dans le site et exportable pour la GRC. **Ce n'est pas le score des détections** : le moteur, `config/risk.yml` et `data/findings.json` ne sont ni modifiés ni étendus ; le site lit seulement `findings.json` pour compter les détections du périmètre. Guide d'édition : [editer-matrice-risques.md](editer-matrice-risques.md).

Le fichier est **facultatif**. Absent : `validate`, `analyze` et `build` fonctionnent, la page `matrice-risques.html` affiche « Aucune matrice configurée » et `matrice-risques.csv` ne contient que l'en-tête.

### Format

```yaml
scales:                      # facultatif : libellés des niveaux (défauts dans le code, modifiables par niveau)
  probability: { 1: "Minime", 2: "Significative", 3: "Forte", 4: "Quasi certaine" }
  impact:      { 1: "Mineur", 2: "Significatif", 3: "Grave", 4: "Critique" }
thresholds: { critique: 12, eleve: 8, moyen: 4 }    # facultatif ; entiers de 1 à 16, strictement décroissants
scenarios:
  - id: R01                  # obligatoire, unique (sans tenir compte des majuscules), ^[A-Za-z0-9._-]+$
    name: "..."              # obligatoire
    description: "..."
    actors: [ransomware-opportuniste]   # ids présents dans cti/actors.yml ; liste, peut être vide
    probability: null        # null ou absent : dérivée des acteurs ; 1 à 4 : valeur imposée
    probability_note: ""
    impact: 4                # obligatoire, 1 à 4
    impact_note: "..."
    scope: { assets: [], asset_kinds: [], zones: [] }   # ids d'équipements, types d'équipement, ids de zones
    techniques: []           # identifiants MITRE ATT&CK, ex. T0855
    existing_controls: []    # liste de textes
    treatment: ""            # réduire, accepter, transférer ou éviter, avec la mesure
    owner: ""
    status: draft            # draft | validated
    last_review: null        # date ISO ou null
    sources: []
```

Schéma : `schemas/risks.schema.json`. Les clés numériques des échelles (`1:` à `4:`) sont lues comme du texte par le contrôle.

### Validation

Erreurs : types et bornes (1 à 4 pour `probability` et `impact`, 1 à 16 pour les seuils ; une valeur de 5 est refusée avec le message « valeur 5 hors limites : attendu un nombre entre 1 et 4 »), identifiants de scénario en double, `actors` absents de `cti/actors.yml`, `scope.assets` absents de l'inventaire, `scope.zones` absentes de `inventory/sites.yml`, `scope.asset_kinds` hors de l'énumération des types, seuils non strictement décroissants (un seuil omis prend sa valeur par défaut avant la comparaison), et **aucune probabilité calculable** (`probability` vide et aucun acteur lié). Avertissement : un type de `asset_kinds` qui ne correspond à aucun équipement. Les références ne sont contrôlées que si le fichier cible existe (son absence est déjà une erreur).

### Calcul (module `secveille.site.risks`)

- **Probabilité** : `probability` si elle est un entier de 1 à 4 (valeur imposée, elle prime), sinon la `likelihood` maximale des acteurs liés connus (valeur dérivée). Les deux sont conservées pour l'affichage.
- **Impact** : `impact`.
- **Risque** = probabilité x impact (1 à 16). **Niveau** : `critique` si risque >= `thresholds.critique`, sinon `eleve` si >= `thresholds.eleve`, sinon `moyen` si >= `thresholds.moyen`, sinon `faible` (défauts 12, 8 et 4). Des seuils incohérents, qui n'arrivent que si `validate` a été ignoré, font revenir aux défauts.
- **Périmètre** : union sans doublon des équipements de `scope.assets`, des équipements dont le `kind` est dans `scope.asset_kinds` et des équipements ayant une interface dans une zone de `scope.zones`.
- **Détections ouvertes** : détections de `findings.json` sur ces équipements dont le statut n'est ni `patched`, ni `accepted`, ni `not_applicable`, comptées par priorité, dont celles exploitées (KEV CISA ou ENISA). **Angles morts** : entrées de `blind_spots` sur ces équipements. Sans `findings.json`, ces compteurs sont signalés « non calculé » (vides dans le CSV).
- Un scénario sans probabilité ou impact exploitable (cas hors `validate`) n'est pas placé dans la grille : il est listé à part et n'a pas de niveau.
- Tri : risque décroissant, puis impact décroissant, puis identifiant.

### Sorties

- `site/matrice-risques.html` : répartition par niveau, grille 4 x 4 (probabilité de 4 en haut à 1 en bas, impact de 1 à 4), tableau des scénarios, détail par scénario (ancres `r-<id en minuscules>`), échelles et seuils.
- `site/matrice-risques.csv` : une ligne par scénario, mêmes conventions que `findings.csv` (UTF-8 avec BOM, séparateur point-virgule, cellules neutralisées contre l'injection de formules). Colonnes : `id`, `name`, `description`, `status`, `owner`, `last_review`, `probability`, `probability_label`, `probability_origin` (`derivee` ou `imposee`), `probability_imposed`, `probability_derived`, `probability_note`, `impact`, `impact_label`, `impact_note`, `risk`, `level`, `actors`, `actors_draft`, `scope_assets`, `scope_asset_kinds`, `scope_zones`, `assets_in_scope`, `open_findings`, `open_critique`, `open_elevee`, `open_moyenne`, `open_faible`, `open_kev`, `blind_spots`, `techniques`, `existing_controls` (séparées par ` | `), `treatment`, `sources`.

## 15. Techniques MITRE ATT&CK, sources des acteurs et `acteurs.csv`

Les `techniques` des acteurs (§6) et des scénarios (§14) sont des identifiants MITRE ATT&CK (`T0855`, `T1190.001`) ; les `sources` des acteurs sont des adresses ou des références. Le site les rend visibles ; un catalogue **facultatif** apporte les noms. Guide d'édition : [editer-acteurs.md](editer-acteurs.md).

### Catalogue (`cti/techniques.yml`)

```yaml
imported: 2026-12-17           # facultatif : date du dernier import depuis MITRE (AAAA-MM-JJ)
attack_version: "v20.1"        # facultatif : version d'ATT&CK for ICS utilisée
techniques:
  - id: T0855                  # obligatoire, unique, ^T[0-9]{4}(\.[0-9]{3})?$
    name: "Unauthorized Command Message"   # obligatoire : nom MITRE, tel qu'écrit sur attack.mitre.org
    tactic: "Impair Process Control"       # facultatif, texte libre
    note: ""                   # facultatif : explication en français
    url: null                  # facultatif : https://... ; défaut https://attack.mitre.org/techniques/<id>/
    reviewed: 2026-12-18       # facultatif : date de NOTRE analyse ou commentaire de cette technique
    replaced_by: null          # facultatif : identifiant de la technique qui la remplace (affiché « remplacée par T... »)
    mitigations:               # facultatif : mesures de la page MITRE de la technique (copiées, avec la date d'import)
      - { id: M0930, name: "Network Segmentation", note: "résumé court" }   # id ^M[0-9]{4}$, sans doublon dans la technique ; note facultative
    detections:                # facultatif : stratégies de détection MITRE (non affichées sur le site)
      - { id: DET0727, name: "..." }   # id ^DET[0-9]{4}$, ou ^DS[0-9]{4}$ pour une ancienne source de données
```

Schéma : `schemas/techniques.schema.json`. Le fichier est facultatif : absent, `validate`, `analyze` et `build` fonctionnent et le site affiche les identifiants seuls avec le lien MITRE par défaut (la page des techniques le dit). L'adresse par défaut d'une sous-technique remplace le point par une barre : `T1059.001` donne `https://attack.mitre.org/techniques/T1059/001/`. Une `url` qui n'est pas en http ou https est ignorée par le site (aucun lien dangereux n'est produit).

### Validation

Erreurs : format de l'identifiant, `name` obligatoire et non vide, clés inconnues, `url` qui ne commence pas par `http://` ou `https://`, identifiants en double, `imported` ou `reviewed` qui n'est pas une date AAAA-MM-JJ valide, identifiant de mesure ou de détection mal formé, même mesure (ou détection) écrite deux fois dans une technique, `replaced_by` qui n'est pas un identifiant de technique. Avertissement (pas une erreur) : un identifiant cité par `cti/actors.yml` ou `cti/risques.yml` et absent du catalogue ; contrôlé seulement quand le catalogue existe. Mêmes messages que les autres fichiers (fichier, ligne, nom de l'entrée, chemin de la clé).

### Pages et export

- **Acteurs** (`acteurs.html`, `acteurs/<id>.html`) : techniques affichées `T0855 · Unauthorized Command Message`, avec un lien vers la page MITRE (même onglet, `rel="noopener noreferrer"`, flèche et texte masqué « lien externe ») ; sources en liste de liens (texte : domaine et début du chemin, 60 caractères au plus ; adresse complète dans `href` et en infobulle ; une référence qui n'est pas une adresse http(s) reste en texte) ; « aucune source citée » sans source. Le statut `draft` s'affiche « brouillon (à valider) ». Un bloc « Comment sont évalués les acteurs » est en tête de page, avec un lien vers `docs/cti-methode.md` (rendu en `docs/cti-methode.html`) seulement quand ce document existe.
- **Techniques** (`techniques.html`, dans la navigation à côté d'Acteurs) : une ligne par technique citée par un acteur ou un scénario, plus celles du catalogue ; colonnes Technique, Nom, Tactique, Acteurs qui l'utilisent, Scénarios concernés ; tri par identifiant ; ancres `t-<id en minuscules>`. Une technique absente du catalogue est marquée « non catalogué ».
  Si `imported` ou `attack_version` existent, une ligne en tête indique « Données MITRE ATT&CK for ICS v20.1, importées le 17/12/2026 ». La colonne « Mesures MITRE » liste les mesures de la technique (identifiant et nom, lien vers `https://attack.mitre.org/mitigations/<id>/`) ; « Analyse du JJ/MM/AAAA » (`reviewed`) s'affiche à côté de la note ; `replaced_by` donne « remplacée par T... » avec un lien vers la ligne de cette technique.
- **Matrice des risques** : le détail de chaque scénario affiche ses techniques de la même façon, puis une ligne « Mesures MITRE » : les 5 premières mesures de l'agrégat (voir ci-dessous) avec un lien vers la page Actions CTI. La page reste sans JavaScript.
- **Actions CTI** (`actions-cti.html`, dans la navigation après Techniques, sans JavaScript) : les actions viennent uniquement des mesures MITRE des techniques de chaque acteur (ayant au moins une technique) et de chaque scénario de risque (idem). Pour chacun : son nom (lien vers sa fiche ou son détail dans la matrice), sa date d'analyse (`last_review`, « Analyse du JJ/MM/AAAA »), puis un tableau des mesures dédoublonnées : mesure (lien MITRE), « Techniques couvertes » (n sur le total des techniques de la cible, plus la liste des identifiants), note MITRE (la première non vide, par ordre d'identifiant de technique). Tri : nombre de techniques couvertes décroissant, puis identifiant de la mesure. Une ligne « n techniques sans mesure préventive relevée » liste les techniques sans mesure dans le catalogue (non cataloguées comprises). La date d'import MITRE est en tête. Sans acteur ni scénario citant de technique, la page l'indique et n'a aucun tableau.
- **`site/actions-cti.csv`** : une ligne par couple (cible, mesure), acteurs d'abord (ordre de la page Acteurs) puis scénarios (ordre de la matrice). Colonnes : `kind` (`actor` ou `scenario`), `id`, `name`, `analysis_date` (`last_review`, tel qu'écrit dans le fichier), `mitigation_id`, `mitigation_name`, `techniques_covered`, `techniques_total`, `techniques` (séparées par `, `). Mêmes conventions que `findings.csv`. En-tête seul sans technique.
- **`site/acteurs.csv`** : une ligne par acteur, dans l'ordre de la page (vraisemblance décroissante). Mêmes conventions que `findings.csv` (UTF-8 avec BOM, point-virgule, cellules neutralisées contre l'injection de formules). Colonnes : `id`, `name`, `aliases`, `type` (la valeur du fichier, par exemple `crime-organise`), `type_label` (le libellé EBIOS RM, par exemple « Crime organisé »), `status` (`draft` ou `validated`), `motivation`, `sectors`, `products`, `asset_kinds`, `vectors`, `techniques`, `exploited_cves`, `likelihood`, `sources` (séparées par un espace), `last_review`, `note`, `examples` ; les autres listes sont séparées par `, `. Le fichier est complet : il contient aussi les acteurs que la page Acteurs range dans « Types non concernés ». En-tête seul sans acteur.

Rien de tout cela ne modifie le moteur, `config/risk.yml` ni `data/findings.json`.