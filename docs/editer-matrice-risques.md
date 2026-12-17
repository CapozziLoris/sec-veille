# Éditer la matrice des risques

On décrit ici les scénarios de risque (« que peut-il arriver, à quel point c'est probable, quelle gravité ») dans un seul fichier, `cti/risques.yml`. L'outil en fait une grille 4 x 4 lisible dans le site (page « Matrice des risques ») et un export `matrice-risques.csv` pour la GRC. Aucun code à toucher.

Cette matrice est **indépendante du score des détections** (`config/risk.yml`, voir [editer-parametres-risque.md](editer-parametres-risque.md)). Le score classe des vulnérabilités techniques une par une ; la matrice classe des scénarios métier, du point de vue du service risque. L'outil met les deux côte à côte (détections ouvertes et angles morts du périmètre de chaque scénario) sans jamais mélanger leurs calculs.

Le fichier est **facultatif** : s'il est absent, tout fonctionne et la page affiche « Aucune matrice configurée ».

## Ce que nous allons faire

Écrire un scénario de rançongiciel sur l'AD industriel, lire sa case dans la grille, puis comprendre d'où vient sa probabilité.

## 1. Le format du fichier

```yaml
scales:                      # facultatif : libellés des niveaux (les défauts ci-dessous s'appliquent si absent)
  probability: { 1: "Minime", 2: "Significative", 3: "Forte", 4: "Quasi certaine" }
  impact:      { 1: "Mineur", 2: "Significatif", 3: "Grave", 4: "Critique" }
thresholds: { critique: 12, eleve: 8, moyen: 4 }   # seuils sur probabilité x impact ; en dessous : faible
scenarios:
  - id: R01
    name: "Rançongiciel sur l'AD industriel"
    description: "Chiffrement du contrôleur de domaine industriel par un groupe opportuniste, via l'AD tertiaire."
    actors: [ransomware-opportuniste]
    probability: null        # null : dérivée des acteurs (voir plus bas) ; 1 à 4 : valeur imposée
    probability_note: ""
    impact: 4
    impact_note: "Perte de l'authentification sur toute la zone industrielle du datacenter."
    scope: { assets: [ind-dc01], asset_kinds: [], zones: [p1-ind-z1] }
    techniques: [T0855]
    existing_controls: ["Sauvegardes hors ligne de l'AD", "Filtrage entre tertiaire et industriel"]
    treatment: "Réduire : durcir l'AD et restreindre les flux depuis p1-ter-ix."
    owner: "RSSI"
    status: draft            # draft = à valider | validated
    last_review: null        # date ISO (2026-12-18) ou null
    sources: []
```

| Champ | Obligatoire | Rôle |
|---|---|---|
| `id` | oui | identifiant unique du scénario : lettres, chiffres, point, tiret ou underscore, sans espace (`R01`). `R01` et `r01` comptent pour le même |
| `name` | oui | titre affiché |
| `description` | non | le scénario en une ou deux phrases |
| `actors` | non | acteurs de menace liés, par leur `id` dans `cti/actors.yml` |
| `probability` | non | `null` (ou absent) : dérivée des acteurs ; 1 à 4 : valeur imposée par le service risque |
| `probability_note` | non | pourquoi cette valeur, surtout si elle est imposée |
| `impact` | oui | de 1 à 4 |
| `impact_note` | non | ce qui justifie l'impact |
| `scope` | non | périmètre exposé (voir plus bas) |
| `techniques` | non | techniques MITRE ATT&CK, par identifiant (`T0855`) ; le nom vient du catalogue `cti/techniques.yml` ([editer-acteurs.md](editer-acteurs.md)) |
| `existing_controls` | non | liste des mesures qui existent déjà, en texte |
| `treatment` | non | traitement retenu : réduire, accepter, transférer ou éviter, avec la mesure |
| `owner` | non | qui porte le risque |
| `status` | non | `draft` (par défaut) ou `validated` |
| `last_review` | non | date de la dernière relecture, ou `null` |
| `sources` | non | URLs ou références qui appuient le scénario |

## 2. D'où vient la probabilité

- **`probability: null`** (le cas courant) : la probabilité est la **vraisemblance maximale** (`likelihood`, de 1 à 4) des acteurs liés dans `actors`. Dans notre exemple, `ransomware-opportuniste` a une `likelihood` de 4 dans `cti/actors.yml` : le scénario a donc une probabilité de 4. Si on lie aussi `sandworm` (`likelihood` 2), le maximum reste 4. Quand la CTI révise la `likelihood` d'un acteur, les scénarios qui en dépendent suivent au prochain build ([editer-acteurs.md](editer-acteurs.md)).
- **`probability: 3`** (une valeur de 1 à 4) : le service risque **impose** sa valeur. Elle prime toujours sur la dérivée, même plus basse ou plus haute. La page affiche alors les deux (« valeur imposée, les acteurs liés donneraient 4 »). On explique le choix dans `probability_note`.
- **Ni l'un ni l'autre** (`probability: null` et `actors: []`) : la probabilité n'est pas calculable, `validate` refuse le fichier avec un message clair.

Les acteurs encore `draft` comptent dans le calcul, mais la page les marque « à valider » : une probabilité fondée sur un acteur à valider reste à confirmer.

## 3. Le risque et les niveaux

**Risque = probabilité x impact**, de 1 à 16. Les échelles de 1 à 4 sont celles de la GRC (EBIOS RM) : probabilité 1 minime, 2 significative, 3 forte, 4 quasi certaine ; impact 1 mineur, 2 significatif, 3 grave, 4 critique. Le niveau se lit avec les seuils (`thresholds`) :

| Niveau | Risque (seuils par défaut) |
|---|---|
| Critique | 12 et plus |
| Élevé | de 8 à 11 |
| Moyen | de 4 à 7 |
| Faible | moins de 4 |

Un seuil atteint compte : 12 est critique, 8 est élevé, 4 est moyen. Les seuils doivent décroître strictement (`critique` > `eleve` > `moyen`). Tous sont facultatifs ; un seuil absent garde sa valeur par défaut. Exemple pour être plus strict : `thresholds: { critique: 9, eleve: 6, moyen: 3 }`.

## 4. Lire la grille

La page « Matrice des risques » montre :

1. **la répartition** des scénarios par niveau ;
2. **la grille 4 x 4** : la probabilité en ligne (4 en haut, 1 en bas), l'impact en colonne (1 à gauche, 4 à droite). Chaque case est colorée (vert faible, jaune moyen, orange élevé, rouge critique) **et** porte son niveau écrit et son score : on peut la lire sans les couleurs, ou imprimée en noir et blanc. Les identifiants des scénarios sont dans leur case et mènent à leur détail ;
3. **le tableau des scénarios**, du risque le plus élevé au plus faible, avec acteurs liés, nombre d'équipements, détections ouvertes (par priorité) dont celles exploitées (KEV), et angles morts du périmètre ;
4. **le détail de chaque scénario** : description, origine de la probabilité, acteurs liés (avec leur statut) et liens vers leurs pages, mesures existantes, traitement, et les détections ouvertes du périmètre (les dix premières par score, le reste est compté).

Notre `R01` (probabilité 4, impact 4) est dans la ligne 4, colonne 4, case « Critique (16) ».

## 5. Le périmètre (`scope`)

Le périmètre dit quels équipements le scénario expose. C'est l'**union** des trois listes (un équipement n'est compté qu'une fois) :

| Clé | Contenu | Exemple |
|---|---|---|
| `assets` | identifiants d'équipements de l'inventaire | `[ind-dc01, ind-sca01]` |
| `asset_kinds` | types d'équipement : `server`, `workstation`, `plc`, `hmi`, `safety-plc`, `firewall`, `switch`, `proxy`, `siem`, `field-device`, `other` | `[plc, hmi]` |
| `zones` | identifiants de zones de `inventory/sites.yml` (équipements ayant une interface dans la zone) | `[n4-process]` |

À partir du périmètre, la page compte les équipements, les **détections ouvertes** (statut ni corrigé, ni risque accepté, ni non applicable ; voir [remediation.md](remediation.md)) par priorité, dont celles exploitées (KEV), et les **angles morts** (composants non identifiés ou relevés anciens). Un périmètre vide est permis : le scénario s'affiche alors sans chiffres de détections.

Les compteurs de détections viennent de la dernière analyse : tant que `secveille analyze` n'a pas tourné, ils sont signalés « non calculé ».

## 6. Valider et publier

1. Modifier `cti/risques.yml` (sur GitHub : crayon, branche, pull request, comme pour [les acteurs](editer-acteurs.md)).
2. Contrôler avec `python -m secveille validate` ou avec le contrôle automatique de la pull request.
3. Après fusion, le site se régénère à la prochaine mise à jour de la VM (toutes les 2 heures).

Le contrôle (`validate`) refuse :

| Message | Signification |
|---|---|
| `scénario R01, actors[0] : acteur 'ransomware-opportunist' inconnu dans cti/actors.yml (faute de frappe pour ...)` | l'acteur n'existe pas, ou faute de frappe |
| `scénario R01, scope.assets[0] : équipement 'ind-dc99' inconnu dans l'inventaire` | l'équipement n'existe pas |
| `scénario R01, scope.zones[0] : zone 'p1-nope' inconnue dans inventory/sites.yml` | la zone n'existe pas |
| `scénario R01, probability : aucune probabilité calculable ...` | ni acteur lié, ni probabilité imposée |
| `scénario R01, impact : valeur 5 hors limites : attendu un nombre entre 1 et 4` | niveau hors de 1 à 4 (un 5 est refusé) |
| `identifiant 'R01' déjà utilisé par le scénario n°1` | identifiants en double |
| `les seuils doivent décroître strictement ...` | `thresholds` incohérents |

Il avertit (sans bloquer) quand un type de `asset_kinds` ne correspond à aucun équipement de l'inventaire : l'entrée ne couvre rien.

## 7. Qui valide

Le scénario est `draft` tant que le service risque ne l'a pas relu. Quand il l'a fait : renseigner `owner` et `last_review`, puis passer `status` à `validated`. La CTI valide les **acteurs** (`cti/actors.yml`) ; le service risque (GRC) valide les **scénarios**, leur impact et les probabilités imposées. Les deux statuts sont distincts et visibles dans la page : un scénario `validated` peut s'appuyer sur un acteur encore « à valider », et la page le dit.

## 8. L'export pour la GRC

`matrice-risques.csv` (lien sur la page) contient une ligne par scénario, triée du risque le plus élevé au plus faible, avec : identifiant, titre, description, statut, responsable, dernière revue, probabilité (valeur, libellé, origine `derivee` ou `imposee`, valeur dérivée et valeur imposée, note), impact, risque, niveau, acteurs liés (dont ceux à valider), périmètre déclaré et nombre d'équipements concernés, détections ouvertes par priorité, exploitées, angles morts, techniques, mesures existantes, traitement et sources. Même format que `findings.csv` : UTF-8 avec BOM, séparateur point-virgule, ouvrable directement dans un tableur.
