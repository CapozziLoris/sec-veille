# Suivre la remédiation

L'outil ne corrige rien : il ne se connecte à aucun équipement et n'applique aucun correctif. Le suivi de ce qui est fait se tient à la main dans `remediation/status.yml`, et les pages l'affichent à côté de chaque détection.

## Ce que nous allons faire

Déclarer qu'un correctif est prévu pour une détection, puis le clore quand il est appliqué.

## 1. Retrouver la détection

Dans les pages, la fiche d'une détection donne son identifiant de vulnérabilité (`vuln_id`, par exemple `CVE-2024-0001`) et l'équipement (`asset_id`, par exemple `ter-dc01`). Le suivi se fait par couple (vulnérabilité, équipement) : la même CVE sur deux équipements demande deux entrées.

## 2. Ajouter une entrée

Dans `remediation/status.yml`, sous `items:` (remplacer `items: []` par une vraie liste la première fois) :

```yaml
items:
  - vuln_id: CVE-2024-0001
    asset_id: ter-dc01
    status: planned
    owner: "prénom"
    due: "2026-12-20"
    note: "Patch prévu lors de la fenêtre du samedi"
    updated: "2026-12-18"
```

(L'identifiant `CVE-2024-0001` est l'exemple fictif du fichier.)

| Champ | Obligatoire | Contenu |
|---|---|---|
| `vuln_id` | oui | identifiant exact de la détection. Une CVE s'écrit en majuscules |
| `asset_id` | oui | `id` de l'équipement dans l'inventaire |
| `status` | oui | voir ci-dessous |
| `owner` | non | qui s'en occupe |
| `due` | non | échéance, `2026-12-20` |
| `note` | non | contexte, référence du ticket, raison d'une acceptation |
| `updated` | non | date de la dernière modification de l'entrée |

## 3. Choisir le statut

| Statut | Sens | Effet sur la liste « à regarder » |
|---|---|---|
| `open` | rien de décidé (valeur par défaut, sans entrée) | reste à regarder |
| `planned` | correctif ou mesure planifié | reste à regarder |
| `mitigated` | mesure compensatoire en place, le correctif reste à faire | reste à regarder |
| `patched` | correctif appliqué | retirée, mais visible |
| `accepted` | risque accepté, avec la raison dans `note` | retirée, mais visible |
| `not_applicable` | ne s'applique pas (faux positif, fonction non activée) | retirée, mais visible |

Une détection retirée de « à regarder » reste consultable dans les pages avec son statut.

## 4. Vérifier et publier

```
python -m secveille validate
```

Le contrôle refuse un statut inconnu, une date invalide, et deux entrées pour le même couple. Il avertit (sans bloquer) quand `asset_id` n'existe pas dans l'inventaire, ou qu'une CVE est écrite en minuscules : dans les deux cas l'entrée ne serait rapprochée d'aucune détection. Puis commit et pull request comme pour les autres fichiers ; après fusion, la VM met les pages à jour à sa prochaine exécution (toutes les 2 heures).

## En OT

Pour un équipement OT, `planned` renvoie normalement à une fenêtre de maintenance (voir `remediation_policy.ot` dans [editer-parametres-risque.md](editer-parametres-risque.md)). Mettre la date de la fenêtre dans `due` et, si une mesure compensatoire est posée en attendant (filtrage, segmentation, supervision), passer en `mitigated` en la décrivant dans `note`.
