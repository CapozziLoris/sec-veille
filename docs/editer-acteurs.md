# Éditer les acteurs de menace (guide pour l'équipe CTI)

Ce guide est écrit pour quelqu'un qui n'a jamais touché au code de l'outil. Il suffit de savoir modifier un fichier texte sur GitHub.

Le fichier à modifier est `cti/actors.yml`. Chaque acteur y est un bloc. L'outil s'en sert pour deux choses :

1. rattacher un acteur aux vulnérabilités qui le concernent (on affiche « cet acteur vise ce produit ou cette CVE ») ;
2. ajouter des points au score d'une détection selon la `likelihood` de l'acteur (de 1 à 5).

Tout ce que vous écrivez est repris à la prochaine mise à jour de la VM (toutes les 2 heures après fusion). Rien ne nécessite de toucher au code.

## Modifier un acteur existant, pas à pas sur GitHub

1. Ouvrir le dépôt sur GitHub, puis le fichier `cti/actors.yml`.
2. Cliquer sur l'icône crayon (Edit this file).
3. Trouver le bloc de l'acteur (Ctrl+F sur son `id`, par exemple `sandworm`) et modifier les lignes voulues.
4. En bas de page, choisir « Create a new branch » et cliquer sur « Propose changes », puis « Create pull request ».
5. Attendre le contrôle automatique (la coche verte). Une croix rouge veut dire que le format est invalide : cliquer sur « Details » pour lire le message, qui donne la ligne et la clé fautive, puis corriger sur la même branche.
6. Faire relire la pull request, puis fusionner.

Une correction mineure peut aussi se faire directement sur la branche principale, si votre équipe l'accepte.

## Anatomie d'un acteur

Voici un bloc réel du fichier, avec le sens de chaque ligne :

```yaml
- id: sandworm                      # identifiant : minuscules, chiffres, tirets. Ne change jamais une fois créé.
  name: "Sandworm"                  # nom affiché dans les pages
  aliases: []                       # autres noms connus, par exemple [TRITON]
  type: state                       # ransomware | state | hacktivist | insider | supply-chain
  status: draft                     # draft = à valider | validated = relu et sourcé
  motivation: "Sabotage et perturbation d'infrastructures énergétiques"
  targets:
    sectors: [energy]               # secteurs visés (texte libre)
    products: []                    # produits visés, forme vendor:product en minuscules
    asset_kinds: [plc, hmi, server] # types d'équipement visés
  vectors: [it_to_ot, supply_chain] # remote_access | supply_chain | it_to_ot | usb | insider
  techniques: []                    # techniques MITRE ATT&CK, par exemple T0855
  exploited_cves: []                # CVE que cet acteur exploite, par exemple [CVE-2023-6448]
  likelihood: 2                     # 1 à 5 : probabilité qu'il nous cible
  sources: []                       # URLs ou références qui justifient cette fiche
  last_review: null                 # date de la dernière relecture : 2026-12-18
  note: "À documenter : malwares ICS connus et CVE associées (CTI)."
```

### Ce que vous pouvez remplir

| Champ | Comment |
|---|---|
| `techniques` | identifiants MITRE ATT&CK : `T0855` (ICS) ou `T1190`, avec sous-technique possible (`T1190.001`). Pas le nom, l'identifiant |
| `exploited_cves` | identifiants CVE en majuscules : `CVE-2023-6448` |
| `targets.products` | `vendor:product` en minuscules, comme dans l'inventaire : `fortinet:fortios`, `unitronics:vision`. Pour trouver l'orthographe, voir la liste des produits de [l'inventaire](editer-inventaire.md) |
| `targets.asset_kinds` | parmi `server`, `workstation`, `plc`, `hmi`, `safety-plc`, `firewall`, `switch`, `proxy`, `siem`, `field-device`, `other` |
| `vectors` | parmi `remote_access`, `supply_chain`, `it_to_ot`, `usb`, `insider` |
| `sources` | une URL par ligne, entre guillemets : `"https://www.cisa.gov/..."` |
| `last_review` | la date du jour au format `2026-12-18`, sans guillemets nécessaires |

### Brouillon ou validé

Les acteurs `draft` comptent dans les scores mais sont marqués « à valider » dans les pages. Pour passer un acteur à `validated` :

1. renseigner au moins une source dans `sources` (le contrôle automatique refuse un acteur `validated` sans source) ;
2. renseigner `last_review` ;
3. remplacer `status: draft` par `status: validated`.

## Comment un acteur est rattaché à une détection

Un acteur est rattaché à une détection si l'une de ces conditions est vraie :

1. la CVE est dans son `exploited_cves` ;
2. le `vendor:product` du composant concerné est dans ses `targets.products` ;
3. le type de l'équipement est dans ses `targets.asset_kinds`, et (la CVE est exploitée connue (KEV) ou le composant est un firmware) ;
4. l'équipement est exposé sur Internet ou joignable depuis d'autres zones, l'acteur a le vecteur `remote_access` ou `it_to_ot`, et la détection est de pertinence A ou KEV.

Conséquence pratique : plus `products` et `exploited_cves` sont précis, plus le rattachement est juste. Une liste d'`asset_kinds` très large rattache l'acteur à beaucoup de détections.

## Ajouter un acteur

Copier un bloc existant à la fin de la liste, avec le même retrait (deux espaces avant le tiret), et changer au minimum `id`, `name`, `type`, `status: draft` et `likelihood`. Exemple minimal :

```yaml
- id: mon-acteur
  name: "Nom de l'acteur"
  type: ransomware
  status: draft
  likelihood: 3
  targets:
    products: [microsoft:windows_server]
  vectors: [remote_access]
  sources: []
```

L'`id` doit être unique. Seuls `id`, `name`, `type`, `status` et `likelihood` sont obligatoires ; les autres champs peuvent être omis.

## Pièges fréquents en YAML

- **Indentation** : des espaces, jamais de tabulation. Tous les champs d'un acteur sont alignés sous `id`.
- **Deux-points dans un texte** : mettre le texte entre guillemets (`motivation: "Gain : financier"`).
- **Liste vide** : `[]`. Une liste avec des éléments : `[a, b]` ou une ligne `- a` par élément.
- **Apostrophe et guillemets** : écrire l'apostrophe droite (`'`) et des guillemets droits (`"`).

## Vérifier avant de proposer

Si vous avez Python : `python -m secveille validate` affiche les problèmes. Sinon, le contrôle automatique de la pull request fait la même chose et affiche le message dans l'onglet Checks. Exemples de messages :

| Message | Signification |
|---|---|
| `acteur sandworm, likelihood : valeur 7 hors limites : attendu un nombre entre 1 et 5` | `likelihood` hors de 1 à 5 |
| `acteur sandworm, techniques[0] : ... identifiant MITRE ATT&CK, par exemple T0855` | écrire `T0855` et non `0855` |
| `acteur initie, sources : un acteur 'validated' doit avoir au moins une source` | ajouter une source ou rester en `draft` |
| `clé inconnue 'vector' (faute de frappe pour 'vectors' ?)` | corriger l'orthographe de la clé |
