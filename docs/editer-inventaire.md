# Éditer l'inventaire

On modifie ici la liste des équipements et de ce qui est installé dessus. C'est le fichier qui décide de ce que l'outil compare aux vulnérabilités : un composant absent ou sans éditeur ni produit n'est comparé à rien et finit dans les angles morts.

Fichiers concernés :

- `inventory/assets/paris-1.yml` et `inventory/assets/normandy-4.yml` : les équipements, un fichier par site.
- `inventory/sites.yml` : les sites et les zones réseau.

Les fichiers sont du YAML : on indente avec des espaces (jamais de tabulation), `#` commence un commentaire. Pour relever les versions à saisir, voir [releve-inventaire.md](releve-inventaire.md).

## Ce que nous allons faire

Renseigner la version de l'OS de l'AD industriel `ind-dc01` après un relevé, puis ajouter un équipement.

## 1. Retrouver l'équipement

Dans `inventory/assets/paris-1.yml`, l'équipement ressemble à ceci :

```yaml
- id: ind-dc01
  name: "AD industriel Paris-1"
  site: paris-1
  kind: server
  role: "Active Directory industriel"
  purdue: 3
  interfaces: [ { zone: p1-ind-z1, vlan: 311, ip: 10.101.31.37, fqdn: ind-dc01.paris-1.hydrodus.co } ]
  criticality: 4
  patchable: true
  components:
    - { id: os, type: os, vendor: microsoft, product: windows_server, version: null, source: docs, confidence: assumed, note: "Édition et build à relever" }
```

Les champs au niveau de l'équipement :

| Champ | Obligatoire | Valeurs |
|---|---|---|
| `id` | oui | unique dans tout l'inventaire, en minuscules (`a-z`, chiffres, `.`, `_`, `-`) |
| `name` | oui | texte libre |
| `site` | oui | un `id` de `inventory/sites.yml` (`paris-1`, `normandy-4`...) |
| `kind` | oui | `server`, `workstation`, `plc`, `hmi`, `safety-plc`, `firewall`, `switch`, `proxy`, `siem`, `field-device`, `other` |
| `criticality` | oui | entier de 1 (faible) à 5 (process critique) |
| `patchable` | oui | `true`, `false` ou `unknown` : un correctif peut-il être appliqué à court terme ? |
| `role` | non | texte libre |
| `purdue` | non | 0, 1, 2, 3, 3.5 (DMZ), 4 ou 5 |
| `interfaces` | non | liste de `{ zone, vlan, ip, fqdn }` ; `zone` est obligatoire et vient de `sites.yml` |
| `safety_related` | non | `true` si l'équipement touche à la sécurité des personnes (défaut `false`) |
| `internet_exposed` | non | `true` si exposé sur Internet (défaut `false`) |
| `reachable_from` | non | zones depuis lesquelles l'équipement est joignable, par exemple `[ p1-ter-ix, p1-remote-ind ]` |
| `eol` | non | date de fin de support, `2029-10-13` |
| `components` | non | ce qui est installé (voir ci-dessous) |

Un équipement sans composant apparaît dans les angles morts.

## 2. Renseigner un composant

Un composant se décrit au niveau où un correctif s'applique : l'OS, le firmware, une application.

```yaml
- { id: os, type: os, vendor: microsoft, product: windows_server, version: "2022", source: script, confidence: confirmed, observed: 2026-12-18, note: "Windows Server 2022 Standard, build 20348.2113" }
```

| Champ | Rôle |
|---|---|
| `id` | unique dans l'équipement (`os`, `firmware`, `scada`...) |
| `type` | `os`, `firmware`, `application` ou `hardware` |
| `vendor`, `product` | éditeur et produit **en minuscules**, avec le vocabulaire CPE si possible (`microsoft` et `windows_server`, `siemens` et `simatic_s7-1500`). `null` si inconnu |
| `version` | **toujours entre guillemets** : `"2022"`, `"V2.9"`. `null` si inconnue |
| `cpe` | facultatif : CPE 2.3 complet. S'il est donné, il passe avant `vendor`, `product` et `version` |
| `source` | d'où vient l'information : `script`, `manual`, `docs`, `passive`, `active-window` |
| `confidence` | `confirmed` (relevé sur la machine), `declared` (documentation, intégrateur) ou `assumed` (hypothèse à vérifier) |
| `observed` | date du relevé, `2026-12-18`. `null` si jamais relevé |
| `note` | facultatif |

Pour trouver le bon nom de produit, chercher le logiciel dans le dictionnaire CPE du NVD (https://nvd.nist.gov/products/cpe/search) et reprendre les champs éditeur et produit.

Règles à retenir :

- `vendor` et `product` à `null` : le composant est « à identifier », il n'est comparé à rien.
- `version: null` avec éditeur et produit connus : sans version, l'outil ne peut pas dire si une vulnérabilité s'applique. Pour ne pas noyer les priorités sous des centaines de CVE anciennes, **seules les vulnérabilités exploitées (CISA KEV ou ENISA KEV) sont listées**, en pertinence B (« à vérifier »). Les autres sont comptées dans la page Angles morts (« version inconnue : N vulnérabilités potentielles non listées »). Relever la version est ce qui fait apparaître le reste.
- Joker `*` dans `product` : les avis CISA ICS nomment les produits au modèle exact (`simatic_s7-1500_cpu_1518-4_pn_dp_mfp_6es7518-4ax00-1ab0`). `product: "simatic_s7-1500*"` couvre toute la famille dans les avis. C'est large : préférer le nom exact du modèle quand on le connaît. Un produit avec joker n'est pas interrogé sur le NVD (il faut un nom exact pour cela).
- Windows : quand la version est connue, utiliser le nom CPE versionné (`windows_server_2019`, `windows_server_2022`) plutôt que `windows_server` + version. Le NVD ne répond de façon utile que pour les premiers.
- Les avis CISA ICS rangent parfois un produit sous un autre éditeur (FortiOS listé chez `siemens`). Limite connue : ces cas ne sont pas rapprochés avec le bon éditeur.
- Un relevé (`observed`) de plus de 90 jours est signalé « relevé ancien ».
- Avec `confidence: confirmed`, renseigner `observed` : le validateur prévient sinon.

## 3. Ajouter un équipement

Copier un équipement voisin, changer l'`id`, le `name`, l'adresse, puis ses composants. Exemple minimal :

```yaml
- id: ter-ep02
  name: "ERP de secours"
  site: paris-1
  kind: server
  role: "ERP, instance de secours"
  interfaces: [ { zone: p1-ter-app, vlan: 213, ip: 10.101.23.48 } ]
  criticality: 3
  patchable: true
  components:
    - { id: erp, type: application, vendor: null, product: null, version: null, source: docs, confidence: assumed, note: "Produit ERP à relever" }
```

L'adresse IP doit être dans le réseau (`cidr`) de la zone, et deux équipements ne peuvent pas avoir la même adresse dans une même zone.

## 4. Ajouter une zone ou un site

Dans `inventory/sites.yml`, ajouter une ligne sous `zones:` :

```yaml
- { id: p1-ter-app, site: paris-1, name: "Tertiary - Application", domain: it, cidr: 10.101.23.0/24, vlan: 213, note: "ERP et base" }
```

`domain` prend l'une de ces valeurs : `internet`, `exchange`, `security`, `it`, `industrial`, `ot-site`. Il sert à pondérer l'exposition (voir [editer-parametres-risque.md](editer-parametres-risque.md)) et à décider si un équipement est traité comme IT ou comme OT. `cidr` est l'adresse du réseau avec son masque (`10.101.23.0/24`, pas `10.101.23.5/24`).

## 5. Vérifier

```
python -m secveille validate
```

La commande affiche chaque problème avec le fichier, la ligne et la clé. Les messages les plus courants :

| Message | À faire |
|---|---|
| `valeur 'sur' inconnue, attendu confirmed, declared ou assumed` | corriger la valeur |
| `doit être du texte ... entourer la valeur de guillemets` | écrire `version: "2022"` et non `version: 2022` |
| `clé inconnue 'critcality' (faute de frappe pour 'criticality' ?)` | corriger l'orthographe de la clé |
| `clé obligatoire absente : 'criticality'` | ajouter la clé |
| `site 'pariss-1' inconnu` ou `zone ... inconnue` | l'identifiant n'existe pas dans `inventory/sites.yml` |
| `adresse 10.101.23.37 hors du réseau 10.101.22.0/24 de la zone` | mauvaise zone ou mauvaise adresse |
| `identifiant 'ter-dc01' déjà utilisé` | un `id` doit être unique dans tout l'inventaire |
| `tabulation interdite` | remplacer la tabulation par des espaces |

Les lignes `Avertissement` n'empêchent rien (par exemple une zone d'un autre site que l'équipement, ou un VLAN différent de celui de la zone) : à lire quand même.

## 6. Publier la modification

Valider, puis envoyer la modification dans le dépôt (commit et pull request, ou bouton crayon sur GitHub). Le contrôle automatique de GitHub refait la validation. Une fois la modification fusionnée, la VM la récupère à sa prochaine mise à jour (toutes les 2 heures) et les pages sont régénérées.
