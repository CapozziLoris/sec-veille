# sec-veille

Outil de veille et de gestion des vulnérabilités IT et OT pour HydraChems (TP) : datacenter de Paris-1 (IT, sécurité, industriel) et site OT de Normandy-4.

Il tient un inventaire éditable (équipements, composants, versions), collecte des sources de veille (CISA KEV, ENISA EUVD, NVD, avis ICS de la CISA, CERT-FR, EPSS), rapproche les deux, et classe les détections selon l'exploitation constatée, la criticité de l'équipement, son exposition et les acteurs de menace de la CTI. Il suit la remédiation à la main. **Il n'applique aucun correctif, ne scanne rien et ne se connecte à aucun équipement.** Il produit un site statique lisible dans un navigateur et des données JSON pour le rapport.

Tout ce qui change dans le temps est un fichier YAML du dépôt : inventaire, acteurs, paramètres de risque, sources, suivi de remédiation. Pas besoin de toucher au code.

## Démarrage rapide en local

Python 3.11 ou plus. Depuis la racine du dépôt (sous Linux ou macOS, remplacer la ligne d'activation par `source .venv/bin/activate`) :

```
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
python -m secveille validate
python -m secveille all --offline
```

Le site généré est dans `site/` (ouvrir `site/index.html`). `--offline` n'utilise que le cache de `data/feeds/` : sans lui, la commande interroge les sources sur Internet (via le proxy des variables `HTTPS_PROXY` si besoin). Les tests se lancent avec `python -m pytest`, sans réseau.

## Comment ça fonctionne

```
 YAML dans le dépôt                     sources de veille (Internet, par le proxy)
 inventory/  cti/  config/  remediation/      CISA KEV, ENISA EUVD, NVD, CISA ICS, CERT-FR, EPSS
        |                                            |
        v                                            v
   validate  --->  fetch  --->  analyze  --->  build
  (schémas JSON)  data/feeds/  data/findings.json   site/ (pages + findings.csv)
```

| Commande | Rôle |
|---|---|
| `validate` | contrôle les YAML contre les schémas de `schemas/` et la cohérence entre fichiers |
| `fetch` | télécharge les sources vers `data/feeds/` (garde l'ancien cache en cas d'échec) |
| `analyze` | rapproche inventaire et sources, calcule score et action, écrit `data/findings.json` |
| `build` | génère `site/` |
| `all` | les quatre, dans cet ordre |

`data/` et `site/` sont générés et ignorés par git. En production, une VM Debian de Paris-1 reprend le dépôt toutes les 2 heures et régénère le site derrière un HTTPS avec mot de passe (Docker, dossier `/opt/sec-veille`).

## Documentation

| Je veux... | Lire |
|---|---|
| comprendre le fonctionnement et les formats en détail | [docs/CONTRAT.md](docs/CONTRAT.md) |
| modifier l'inventaire (équipements, composants, versions, zones) | [docs/editer-inventaire.md](docs/editer-inventaire.md) |
| relever les versions, côté IT par script, côté OT sans scan actif | [docs/releve-inventaire.md](docs/releve-inventaire.md) |
| alimenter les acteurs de menace, leurs sources et leurs techniques MITRE ATT&CK, y compris le catalogue `cti/techniques.yml` (équipe CTI) | [docs/editer-acteurs.md](docs/editer-acteurs.md) |
| changer les poids et seuils de risque | [docs/editer-parametres-risque.md](docs/editer-parametres-risque.md) |
| décrire les scénarios de risque et la matrice probabilité x impact, échelles de 1 à 4 comme la GRC | [docs/editer-matrice-risques.md](docs/editer-matrice-risques.md) |
| suivre une remédiation | [docs/remediation.md](docs/remediation.md) |
| lire les pages | [docs/lire-les-pages.md](docs/lire-les-pages.md) |
| changer l'apparence des pages | [docs/editer-les-pages.md](docs/editer-les-pages.md) |
| comprendre ou ajouter une source de veille | [docs/sources.md](docs/sources.md) |
| installer sur la VM Debian | [docs/installation.md](docs/installation.md) |
| exploiter au quotidien, déboguer sans accès direct à la VM | [docs/exploitation.md](docs/exploitation.md) |
| lister les composants, versions et licences (GRC) | [docs/dependances.md](docs/dependances.md) |

Les fichiers de déploiement (Docker, Caddy, unités systemd, scripts de relevé, repli hors ligne) sont dans `deploy/`.
