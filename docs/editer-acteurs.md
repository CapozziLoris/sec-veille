# Éditer les acteurs de menace (guide pour l'équipe CTI)

Ce guide est écrit pour quelqu'un qui n'a jamais touché au code de l'outil. Il suffit de savoir modifier un fichier texte sur GitHub.

Le fichier à modifier est `cti/actors.yml`. Chaque acteur y est un bloc. L'outil s'en sert pour deux choses :

1. rattacher un acteur aux vulnérabilités qui le concernent (on affiche « cet acteur vise ce produit ou cette CVE ») ;
2. ajouter des points au score d'une détection selon la `likelihood` de l'acteur (de 1 à 4, la même échelle que la GRC : 1 minime, 2 significative, 3 forte, 4 quasi certaine).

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
  examples: [Sandworm, APT28]       # noms de groupes réels qui illustrent le type (facultatif, sans doublon)
  type: etatique                    # source de risque EBIOS RM : voir le tableau ci-dessous
  status: draft                     # draft = à valider | validated = relu et sourcé
  motivation: "Sabotage et perturbation d'infrastructures énergétiques"
  targets:
    sectors: [energy]               # secteurs visés (texte libre)
    products: []                    # produits visés, forme vendor:product en minuscules
    asset_kinds: [plc, hmi, server] # types d'équipement visés
  vectors: [it_to_ot, supply_chain] # remote_access | supply_chain | it_to_ot | usb | insider
  techniques: []                    # techniques MITRE ATT&CK (identifiants), par exemple T0855
  exploited_cves: []                # CVE que cet acteur exploite, par exemple [CVE-2023-6448]
  likelihood: 2                     # 1 à 4 : probabilité qu'il nous cible
  sources: []                       # URLs ou références qui justifient cette fiche
  last_review: null                 # date de la dernière relecture : 2026-12-18
  note: "À documenter : malwares ICS connus et CVE associées (CTI)."
```

### Le type : sources de risque d'EBIOS RM

Le champ `type` suit la typologie des sources de risque d'EBIOS RM, fournie par la GRC. Huit valeurs, pas d'autre. Un acteur est un type, pas un groupe nommé : les noms de groupes vont dans `examples` (liste de chaînes, sans doublon, facultative). La page Acteurs affiche une ligne par type avec sa définition en texte discret sous le nom, et ses exemples. Elle n'affiche que les types concernés, c'est-à-dire rattachés à au moins un scénario de la matrice des risques (`cti/risques.yml`) ou à au moins une détection ; les autres sont dans un bloc replié « Types non concernés pour l'instant ». Sans détections disponibles et sans scénario, tous les types sont affichés. L'export `acteurs.csv` est complet (tous les acteurs) et donne la valeur du type, son libellé et les exemples.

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

En cas d'hésitation entre deux types, choisir celui qui décrit le mieux la **motivation** et les **moyens** de l'acteur, et préciser le reste dans `motivation` ou `note`. Les anciennes valeurs (`ransomware`, `state`, `hacktivist`, `insider`, `supply-chain`) sont refusées par le contrôle, qui liste les huit valeurs admises.

### Ce que vous pouvez remplir

| Champ | Comment |
|---|---|
| `techniques` | identifiants MITRE ATT&CK : `T0855` (ICS) ou `T1190`, avec sous-technique possible (`T1190.001`). Pas le nom, l'identifiant |
| `exploited_cves` | identifiants CVE en majuscules : `CVE-2023-6448` |
| `targets.products` | `vendor:product` en minuscules, comme dans l'inventaire : `fortinet:fortios`, `unitronics:vision`. Pour trouver l'orthographe, voir la liste des produits de [l'inventaire](editer-inventaire.md) |
| `targets.asset_kinds` | parmi `server`, `workstation`, `plc`, `hmi`, `safety-plc`, `firewall`, `switch`, `proxy`, `siem`, `field-device`, `other` |
| `vectors` | parmi `remote_access`, `supply_chain`, `it_to_ot`, `usb`, `insider` |
| `sources` | une URL par ligne, entre guillemets : `"https://www.cisa.gov/..."`. Sur le site, chaque URL devient un lien cliquable dont le texte est le domaine suivi du début du chemin ; une référence qui n'est pas une adresse (`"rapport interne 2026-11"`) s'affiche en texte simple |
| `last_review` | la date du jour au format `2026-12-18`, sans guillemets nécessaires |

## Techniques MITRE ATT&CK et catalogue

Sur le site, les techniques d'un acteur (et celles d'un scénario de la matrice des risques) s'affichent sous la forme `T0855 · Unauthorized Command Message`, avec un lien vers la fiche sur attack.mitre.org. La page [Techniques](lire-les-pages.md) les regroupe : pour chacune, les acteurs qui l'utilisent et les scénarios concernés.

L'acteur ne porte que l'identifiant. Le nom, la tactique et une note en français viennent d'un fichier **facultatif**, `cti/techniques.yml`, le catalogue des techniques. Sans lui, tout fonctionne : le site affiche l'identifiant seul, avec le lien MITRE.

### Ajouter une technique à un acteur

1. Trouver l'identifiant sur [attack.mitre.org](https://attack.mitre.org/) : ouvrir la matrice ICS (menu Matrices, puis ICS) ou la page du groupe (`attack.mitre.org/groups/G0034`), cliquer sur la technique ; l'identifiant est dans le titre de la page et dans l'adresse (`attack.mitre.org/techniques/T0855/`). Pour une sous-technique, il se termine par un point et trois chiffres : `T1059.001`.
2. L'ajouter à la liste `techniques` de l'acteur : `techniques: [T0855, T0836]`.
3. Ajouter la technique au catalogue (voir ci-dessous), sinon le contrôle affiche un avertissement et le site n'affiche que l'identifiant.

### Ajouter une technique au catalogue

Le catalogue est la liste `techniques` de `cti/techniques.yml` (à créer au besoin, avec cette seule clé à la racine). Une entrée :

```yaml
techniques:
  - id: T0855                          # obligatoire, unique : T suivi de 4 chiffres, éventuellement .001
    name: "Unauthorized Command Message"   # obligatoire : le nom exact affiché sur attack.mitre.org
    tactic: "Impair Process Control"   # facultatif : la tactique, en texte libre
    note: "Commande envoyée à un équipement sans autorisation."   # facultatif : explication en français
    url: null                          # facultatif : par défaut https://attack.mitre.org/techniques/T0855/
```

Règles :

- recopier le **nom** et la **tactique** tels qu'ils sont sur la page MITRE (en anglais) ; la `note` est l'endroit pour l'explication en français ;
- `url` ne sert que si la fiche n'est pas à l'adresse habituelle (une adresse `https://...` complète) ; laisser `null` sinon. Pour une sous-technique, l'adresse par défaut est calculée (`T1059.001` donne `.../techniques/T1059/001/`) ;
- l'identifiant doit être unique dans le fichier ; le contrôle refuse un doublon et un format incorrect (`0855`, `t0855`) ;
- une technique du catalogue que personne ne cite est acceptée : elle apparaît sur la page Techniques avec « aucun » acteur ;
- une technique citée par un acteur ou un scénario mais absente du catalogue n'est **pas une erreur** : avertissement au contrôle (`technique 'T0802' absente de cti/techniques.yml`), identifiant seul sur le site.

### Ajouter les mesures MITRE d'une technique

Les actions de la page [Actions CTI](lire-les-pages.md) viennent **uniquement** des mesures de mitigation que MITRE associe à chaque technique : nous ne les inventons pas. Pour renseigner une technique :

1. ouvrir sa page sur attack.mitre.org (`https://attack.mitre.org/techniques/T0855/`) et descendre au tableau « Mitigations » ;
2. recopier chaque ligne dans la liste `mitigations` de la technique : `id` (`M0930`), `name` (le nom anglais exact) et, si utile, une `note` d'une phrase qui résume ce que MITRE demande pour cette technique ;
3. à la racine du catalogue, mettre à jour `imported` (date du jour de la copie) et `attack_version` (par exemple `"v20.1"`) : le site les affiche pour que le lecteur sache de quand date l'information ;
4. si vous avez commenté ou relu la technique, noter la date dans `reviewed` ; si la page MITRE indique qu'elle est remplacée, renseigner `replaced_by`.

```yaml
imported: 2026-12-17
attack_version: "v20.1"
techniques:
  - id: T0855
    name: "Unauthorized Command Message"
    reviewed: 2026-12-18
    mitigations:
      - { id: M0930, name: "Network Segmentation", note: "Isoler les automates des réseaux de l'entreprise." }
      - { id: M0937, name: "Filter Network Traffic" }
    detections:                    # facultatif, non affiché : stratégies de détection (DET0727) ou anciennes sources de données (DS0029)
      - { id: DET0727, name: "..." }
```

Le contrôle refuse un identifiant de mesure qui n'a pas la forme `M` suivie de 4 chiffres, une même mesure écrite deux fois dans une technique, et une date qui n'est pas `AAAA-MM-JJ`. Une technique sans `mitigations` est acceptée : la page Actions CTI la compte dans « n techniques sans mesure préventive relevée ».

### Brouillon ou validé

Les acteurs `draft` comptent dans les scores mais sont marqués « brouillon (à valider) » dans les pages. Pour passer un acteur à `validated` :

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
  type: crime-organise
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
| `acteur sandworm, likelihood : valeur 7 hors limites : attendu un nombre entre 1 et 4` | `likelihood` hors de 1 à 4 (un 5 est refusé aussi) |
| `acteur sandworm, techniques[0] : ... identifiant MITRE ATT&CK, par exemple T0855` | écrire `T0855` et non `0855` |
| `acteur initie, sources : un acteur 'validated' doit avoir au moins une source` | ajouter une source ou rester en `draft` |
| `Avertissement : ... technique 'T0802' absente de cti/techniques.yml` | ajouter la technique au catalogue (voir plus haut) ; ce n'est pas bloquant |
| `cti/techniques.yml, ligne 12, technique T0855, id : identifiant 'T0855' déjà utilisé par la technique n°1` | une technique est écrite deux fois dans le catalogue |
| `technique T0855, mitigations[2].id : mesure 'M0930' déjà listée dans cette technique (n°1)` | une mesure est recopiée deux fois : supprimer la ligne en trop |
| `clé inconnue 'vector' (faute de frappe pour 'vectors' ?)` | corriger l'orthographe de la clé |
