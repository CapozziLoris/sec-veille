# Les sources de veille

Les sources sont listées dans `config/sources.yml`. La VM relance l'outil toutes les 2 heures ; l'outil récupère les sources, les range dans `data/feeds/` et les rapproche de l'inventaire. `refresh_hours` indique le rythme visé pour chaque source. Toutes passent par le proxy défini dans `/opt/sec-veille/.env`.

## Ce que nous allons faire

Savoir ce que chaque source apporte, ne pas confondre les trois familles qui se ressemblent (KEV, avis ICS, EUVD), puis en ajouter une.

## 1. Ce que chaque source apporte

| Source (`id`) | Apporte | Ne dit pas |
|---|---|---|
| `kev-cisa` | la liste des CVE **exploitées dans la nature** d'après la CISA (catalogue KEV), avec la date d'ajout et l'usage par des ransomwares | rien sur la gravité technique ni sur les versions |
| `kev-enisa` | la même idée côté européen : les vulnérabilités exploitées recensées par l'ENISA dans sa base EUVD | idem. Les deux catalogues ne se recouvrent pas entièrement : on les cumule |
| `nvd` | la fiche de chaque CVE : description, score CVSS, produits et versions concernés (CPE). Interrogé produit par produit d'après l'inventaire | si la CVE est exploitée |
| `cisa-ics` | les **avis industriels** de la CISA (identifiants `ICSA-AA-JJJ-NN`) : produits et versions affectés, correctifs, mesures de contournement | une exploitation avérée : un avis ICS n'est pas une alerte d'exploitation |
| `certfr` | les alertes et avis du CERT-FR, en français, souvent avant qu'une CVE existe. Sans CVE : rapprochés par nom de produit seulement (pertinence C) | les versions précises |
| `epss` | la probabilité (0 à 1) qu'une CVE soit exploitée dans les 30 jours, calculée par FIRST | l'exploitation constatée |
| `csaf-siemens`, `csaf-schneider` | avis des éditeurs au format CSAF. Désactivées : à activer quand la marque est confirmée dans l'inventaire | |

### KEV, avis ICS, EUVD : la différence

- Un **KEV** répond à « cette faille est-elle déjà exploitée ? ». C'est le signal d'urgence le plus fort : il pèse 40 points dans le score (`config/risk.yml`).
- Un **avis ICS** répond à « quels produits industriels sont touchés, dans quelles versions, que faire ? ». C'est la meilleure source pour les automates, HMI et SCADA, qui ont peu de fiches détaillées ailleurs. Il n'indique pas par lui-même que la faille est exploitée.
- **EUVD** est la base de vulnérabilités de l'ENISA (agence de l'Union européenne). Dans l'outil, la source `kev-enisa` en tire les vulnérabilités marquées comme exploitées : c'est l'équivalent européen du KEV de la CISA. Le format et l'adresse de cette API ont déjà changé (voir la note de `config/sources.yml`) : si la source tombe en échec, le bandeau de fraîcheur le signale.

La source `cisa-ics` lit le flux ROLIE CSAF de la CISA (`feed_url` dans `config/sources.yml`) sur une fenêtre de `window_days` jours (730 par défaut). Le premier passage sur deux ans télécharge beaucoup d'avis et peut durer 3 à 4 minutes ; les suivants sont incrémentaux. Les avis nomment les produits au modèle exact : voir le joker `*` dans [editer-inventaire.md](editer-inventaire.md).

Les enregistrements de plusieurs sources sont fusionnés par CVE : l'exploitation est vraie si un des catalogues la signale, le CVSS vient du NVD sinon de la CISA ICS, les produits affectés, mesures et références sont réunis.

## 2. Fraîcheur et échecs

Chaque source a `refresh_hours` (rythme visé) et `stale_after_hours` (au-delà, elle est signalée « en retard » en tête de chaque page). Quand une source échoue, l'outil garde son ancien cache et note l'échec : on ne perd pas les données. La page d'état des sources donne l'âge et la dernière erreur ([lire-les-pages.md](lire-les-pages.md)).

La clé NVD est facultative : sans elle, l'accès est limité à 5 requêtes par 30 secondes ; avec elle (variable `NVD_API_KEY` dans `.env`), 50.

## 3. Désactiver ou activer une source

Dans `config/sources.yml`, changer `enabled: true` en `enabled: false` (ou l'inverse). Une source activée doit avoir une `url` (ou `urls`) en `https://`. Une source désactivée est absente des pages et de l'état.

## 4. Ajouter une source

**Cas 1 : même type qu'une source existante.** Par exemple un second flux CERT, ou l'avis d'un éditeur au format CSAF. Copier une entrée de `config/sources.yml` du même `kind` et adapter :

```yaml
  - id: csaf-siemens
    name: "Siemens ProductCERT (CSAF)"
    kind: csaf
    enabled: true
    url: "https://adresse-du-provider-metadata.json"
    refresh_hours: 12
    stale_after_hours: 72
```

L'`id` est unique, en minuscules. Vérifier ensuite avec `python -m secveille validate`, puis `python -m secveille fetch --source csaf-siemens` pour tester cette source seule.

**Cas 2 : nouveau type de source.** Une valeur de `kind` nouvelle demande un petit module Python dans `src/secveille/sources/`. Il doit écrire `data/feeds/<id>.json` dans le format normalisé du contrat (section 8) : un objet avec `source`, `fetched_at`, `ok`, `error`, `count` et une liste `records` d'enregistrements de vulnérabilité (`id`, `aliases`, `title`, `published`, `cvss`, `exploited`, `epss`, `affected`, `fixed_in`, `mitigations`, `references`). Une fois ce format respecté, le rapprochement, les scores et les pages fonctionnent sans autre changement. Ce cas demande un développeur ; ouvrir une demande dans le dépôt avec l'adresse de la source et un exemple de sa réponse.

Tests : ils ne touchent jamais le réseau. Un nouveau module s'accompagne d'un exemple de réponse dans `tests/fixtures/`.

## 5. Réseau

Toute source activée doit être joignable par le proxy de la VM. Les destinations à faire ouvrir sont dans [installation.md](installation.md).
