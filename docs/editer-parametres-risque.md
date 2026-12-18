# Éditer les paramètres de risque

Le fichier `config/risk.yml` contient tous les poids et seuils qui calculent le score d'une détection. Aucun poids n'est écrit dans le code : on change ce fichier, par exemple après une analyse de risque de l'autre service, et le prochain calcul en tient compte.

## Ce que nous allons faire

Comprendre le calcul, puis modifier un poids en laissant une trace de la raison.

## Le calcul

Le score d'une détection va de 0 à 100 (il est plafonné). Il vaut :

```
(exploitation + sévérité + criticité + exposition + acteurs) x multiplicateur de pertinence
```

| Terme | Clé de `risk.yml` | Valeurs actuelles |
|---|---|---|
| exploitation | `scoring.exploitation` | `kev_cisa` 40, `kev_enisa` 40 (on retient le plus haut des deux et du palier EPSS), `ransomware_known` +10, `epss` : 25 points à partir de 0.50, 15 à partir de 0.10, 5 à partir de 0.01 |
| sévérité | `scoring.severity` | CVSS x `cvss_points_per_unit` (2), plafonné à `cvss_max_points` (20) ; pas de CVSS = 0 |
| criticité | `scoring.asset` | criticité de l'équipement x `criticality_points_per_level` (4) + `safety_related_bonus` (10) si lié à la sécurité des personnes |
| exposition | `scoring.exposure` | `internet_exposed` 15 ; sinon le plus haut des points `reachable_from_domain` des zones d'où l'équipement est joignable ; plafonné à `cap` (15) |
| acteurs | `scoring.actors` | `points_per_likelihood_level` (2.5, valeur décimale acceptée) x la `likelihood` la plus haute (de 1 à 4) des acteurs rattachés, plafonné à `cap` (10) : le niveau 4 atteint exactement le plafond |
| pertinence | `scoring.relevance_multiplier` | A (version touchée) 1.0, B (à vérifier) 0.7, C (simple mention) 0.4 |

La priorité vient de `thresholds` : `critique` à partir de 80, `elevee` à partir de 60, `moyenne` à partir de 40, sinon `faible`.

### Exemple chiffré

SCADA de Paris-1 (`ind-sca01`, criticité 5, joignable depuis `p1-ter-ix` et `p1-remote-ind`), vulnérabilité présente dans le catalogue KEV de la CISA, CVSS 9.8, version touchée (A), un acteur rattaché de `likelihood` 4 :

- exploitation : 40
- sévérité : 9.8 x 2 = 19.6
- criticité : 5 x 4 = 20
- exposition : zones de domaine `it` (8) et `industrial` (8), donc 8
- acteurs : 4 x 2.5 = 10 (le plafond)
- total : 97.6 x 1.0, priorité `critique`

Si la version n'était pas connue (pertinence B) : 97.6 x 0.7 = 68.32, priorité `elevee`. Ce calcul est fait à la main d'après les règles ci-dessus ; la fiche de chaque détection affiche le détail réellement calculé (`score_detail`), c'est lui qui fait foi.

## Délais et actions : `remediation_policy`

Pour chaque contexte (`it` ou `ot`) et chaque priorité, on indique un délai cible en jours (`target_days`, ou `null`) et une note. `exploited_target_days` (facultatif) donne un délai plus court quand la vulnérabilité est exploitée (KEV CISA ou ENISA, ou usage par des rançongiciels) : sans lui, `target_days` s'applique à toutes. Les valeurs par défaut du dépôt sont, en IT : critique 3 jours (1 si exploitée), élevée 7 (3), moyenne 30 (7), faible 90 (30). Ces textes sont affichés, jamais appliqués. Un équipement `patchable: false` reçoit toujours l'action « mesure compensatoire ».

`ot_domains` liste les domaines de zone traités comme OT (`industrial`, `ot-site`) : c'est ce qui choisit entre la politique `it` et la politique `ot`.

## Modifier un poids

1. Ouvrir `config/risk.yml`.
2. Changer la valeur, par exemple `kev_enisa: 40` en `kev_enisa: 35`.
3. Mettre à jour l'en-tête, pour garder la trace :

```yaml
updated: "2026-12-18"
updated_by: "prénom"
reason: "Analyse de risque du 18/12 : l'exploitation européenne pèse moins que celle de la CISA."
```

4. Lancer `python -m secveille validate`.
5. Proposer la modification (commit, pull request). Le message du commit reprend la raison.

Les scores sont recalculés à chaque exécution : une modification s'applique à toutes les détections, y compris celles déjà connues.

## Ce que le contrôle vérifie

- les clés sont connues : une faute de frappe (`threshold` au lieu de `thresholds`) est signalée, sinon le moteur utiliserait silencieusement sa valeur par défaut ;
- les poids sont des nombres positifs ; `thresholds` entre 0 et 100 ;
- les seuils décroissent : `critique` > `elevee` > `moyenne` ;
- les paliers `epss` sont du plus haut seuil au plus bas, avec `min` entre 0 et 1 ;
- les domaines de `reachable_from_domain` et de `ot_domains` existent (`internet`, `exchange`, `security`, `it`, `industrial`, `ot-site`) ;
- avertissement si les multiplicateurs ne respectent pas A >= B >= C.

Une valeur absente n'est pas une erreur : le moteur prend alors la valeur par défaut documentée dans le code et la signale dans l'état des paramètres.

## Voir ce qui est en vigueur

Les pages contiennent une vue des paramètres de risque en vigueur (voir [lire-les-pages.md](lire-les-pages.md)).
