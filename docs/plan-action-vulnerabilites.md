# Plan d'action : gestion des vulnérabilités et des correctifs

Plan d'action : [vue d'ensemble](plan-action.md)

Cette thématique met en oeuvre la [politique de gestion des vulnérabilités](politique-gestion-vulnerabilites.md), qui fixe les règles, les délais et les rôles. Elle est rédigée par le groupe veille. Elle est découpée par sujet, et chaque sujet est placé dans le calendrier commun avec la CTI (`M0` est la date où la direction valide la politique et ce plan).

## 1. Les 72 premières heures

Avant tout le reste, on commence par ces actions. Elles ne demandent aucun patch OT.

| Délai | Action | Responsable |
|---|---|---|
| 24 h | désigner un référent IT et un référent OT, et confier l'arbitrage à la direction ; geler tout patch OT non urgent ; sauvegarder configurations et programmes avant toute action | direction, exploitation |
| 24 h | **aucun scan actif en OT** ; on s'en tient aux relevés passifs et aux données déjà reçues | veille |
| 48 h | vérifier ce qui est joignable depuis Internet, le tertiaire et les prestataires, et fermer ce qui n'a pas à l'être | exploitation IT, réseau |
| 48 h | vulnérabilités exploitées (KEV) sur les équipements IT joignables : par exemple le service WSUS (CVE-2025-59287) sur `ter-up01` si le rôle est actif, et l'interface Webmin de `dns01-p1` (port 10000) à restreindre | exploitation IT |
| 48 h | poste d'ingénierie de Normandy-4 sous Windows 7 : isoler (pas d'accès à Internet, accès seulement depuis le bastion, ports USB contrôlés) et lancer son remplacement ; le risque est toléré tant que ce plan existe | exploitation OT |
| 72 h | relever la révision de chaque Windows (`winver`), revoir les détections critiques et exploitées, et inscrire une décision pour chacune dans `remediation/status.yml` (`planned`, `mitigated` ou, pour la direction, `accepted`) | veille, exploitation |

## 2. Ressource dédiée

**Il n'y a pas d'équipe cyber dédiée aujourd'hui.** Sans une personne dédiée à la gestion des vulnérabilités et des correctifs, les délais de la section 5.1 de la politique seront très difficiles à tenir : revue quotidienne des vulnérabilités exploitées, qualification des détections, relevés d'inventaire, suivi des décisions, coordination entre l'exploitation IT, l'exploitation OT et l'intégrateur.

- **Action :** recruter, ou affecter, un responsable des vulnérabilités et des correctifs (*vulnerability and patch manager*). **Le minimum est un mi-temps** dédié à ce sujet ; un temps plein est préférable. La direction décide.
- **Première ressource du programme CTI :** ce poste est aussi la ressource de la phase 1 de la CTI : le temps qui reste après les vulnérabilités, environ la moitié, va à la CTI (voir [phases de la CTI](plan-action-cti-phases.md)). **Le niveau avancé de la CTI (phases 2 et 3) exige un analyste CTI dédié**, qui s'ajoute à ce poste.
- **En attendant :** un référent IT et un référent OT désignés, avec un temps dédié et un remplaçant, pour que la revue des vulnérabilités exploitées ne s'arrête jamais.
- **Sans ce poste :** les délais IT sont des objectifs non garantis, et la fenêtre OT n'est pas préparée à l'avance.

## 3. Calendrier par thème

Les échéances sont décidées par la direction, sur conseil de la GRC. Le calendrier ci-dessous les place les unes par rapport aux autres.

| Thème | M0 à M5 | M5 à M13 | Ensuite |
|---|---|---|---|
| Inventaire et lecture des détections | compléter l'inventaire : versions des automates, IHM, switches, révisions Windows, logiciel du SCADA, ERP, historian ; filtre « correctif disponible ou non » et colonne « prochaine fenêtre » | relevés tenus à jour, à chaque fenêtre OT et chaque mois en IT | revue annuelle |
| Correction IT | premier cycle de correctifs manuel, suivi dans `remediation/status.yml`, revue hebdomadaire des détections critiques | solution de gestion centralisée des correctifs (section 5.1 de la politique) avec WSUS pour les Windows et mises à jour de sécurité automatiques pour les Debian, avec anneaux de test | amélioration continue |
| Correction OT | fixer la date de la fenêtre annuelle, préparer la liste de correctifs et les mesures compensatoires entre deux fenêtres | première fenêtre, relevé des nouvelles versions | une fenêtre par an, avec la revue de la politique |
| Supervision | définir les alertes sur une CVE exploitée nouvelle | journaux de l'outil et traces de correctifs vers le SIEM (`sec-se01`), en commun avec les alertes de la CTI | corrélation avec les incidents |
| Fin de vie | inventorier les dates de fin de support | plan de migration des OS et logiciels dépréciés, durée de vie des automates | objectif zéro hors support |
| Sensibilisation | première session (postes Windows, versions figées) | sessions par public (voir plus bas) | rappel annuel |
| IA assistée | démarrage de la première année d'analyses assistées | analyses conservées et relues | bilan à M12, puis cadrage plus poussé |

L'automatisation ne concerne **que l'IT**. L'OT reste manuel : l'automatiser n'est pas envisagé.

## 4. Liens avec le programme de CTI

La veille de vulnérabilités et la CTI partagent la même chaîne : la CTI cherche tôt, la gestion des vulnérabilités décide et corrige.

| Sujet | Lien |
|---|---|
| Besoin de renseignement 1 (vulnérabilités de notre inventaire) | c'est le besoin que `sec-veille` couvre déjà, voir le [cadrage de la CTI](plan-action-cti-cadrage.md) |
| Flash d'alerte sous 24 h | il déclenche les délais de la politique : 24 h si la vulnérabilité est exploitée et critique, 72 h sinon (section 5.1) |
| Plateforme CTI de la phase 2 | l'inventaire de `sec-veille` devient la liste des produits surveillés ; une faille exploitée sur un produit inventorié déclenche une alerte |
| Alertes vers le SIEM | une seule chaîne pour la CTI et pour les correctifs, vers `sec-se01` |
| Indicateurs de compromission | alerte seulement en OT, jamais de blocage automatique (politique 5.2 et 5.5) |
| Acteurs et risques | les résultats de la CTI mettent à jour `cti/actors.yml` (les 8 types de sources de risque de la GRC) et la matrice des risques |

## 5. Sensibilisation et formation

Une politique de correctifs ne tient que si les personnes suivent. Ces actions peuvent aussi vivre dans un plan de sensibilisation à part.

| Public | Message ou formation |
|---|---|
| Collaborateurs avec un poste Windows | éteindre ou verrouiller le poste en fin de journée selon la consigne, pour que les mises à jour s'appliquent la nuit ; ne pas repousser les redémarrages demandés |
| Équipes qui installent leurs outils (R&D si elle existe dans le périmètre, ingénierie) | utiliser un gestionnaire de paquets (par exemple `winget`) pour tenir leurs logiciels à jour plutôt que des installateurs téléchargés à la main |
| Équipes techniques IT et OT | ne pas mettre `latest` partout, figer des versions, respecter la quarantaine de la section 5.4 de la politique, notamment en production et côté OT |
| Exploitation OT et intégrateur | préparer une fenêtre : sauvegardes, retour arrière, liste de correctifs, mesures compensatoires entre deux fenêtres |
| Équipe veille, analystes CTI et relecteurs | lire une détection (pertinence, exploitation, joignabilité) et relire un texte rédigé par une IA |

## 6. IA assistée

La première année, l'IA fait une première analyse de chaque détection et une personne confirme, corrige ou refuse. Toutes les analyses et toutes les décisions sont conservées. Le bilan à M12 mesure la part des propositions retenues, puis on planifie un cadrage plus poussé, par exemple un modèle entraîné ou ajusté sur notre historique, pour automatiser davantage d'étapes. Le détail des règles est dans la section 9 de la politique. La CTI applique la même règle : une personne valide avant toute diffusion (voir [phases de la CTI](plan-action-cti-phases.md)).
