# Politique de gestion des vulnérabilités HydraChems

Version de travail du 18/12/2026, rédigée par le groupe veille.

Ce document dit qui fait quoi, dans quels délais et avec quelles règles, pour le domaine IT et le domaine OT, site par site. Il sert aussi de plan d'action : la section 7 donne les étapes pour passer du manuel à l'automatique. Il s'appuie sur l'outil `sec-veille` (détection et priorisation), qui n'applique aucun correctif.

## 1. Objet et périmètre

- **But :** repérer les vulnérabilités qui touchent nos équipements, décider quoi en faire et le tracer, sans mettre la production ni la sûreté en danger.
- **Périmètre :** tous les équipements de `inventory/assets/` (Paris-1 et Normandy-4 à ce jour).
- **Hors périmètre :** les équipements absents de l'inventaire. Le premier chantier est donc de le compléter (section 7, phase 0).

## 2. Principes

1. **Le risque se décide, il ne se subit pas.** Pour chaque détection : corriger, atténuer, tolérer le temps d'un plan d'action, ou accepter avec une justification et une date de revue.
2. **La sûreté passe avant le correctif.** On n'applique jamais un patch sur un automate de sécurité ou un équipement de process hors de sa fenêtre planifiée, sauf procédure d'urgence validée (section 5.3).
3. **L'outil propose, des personnes décident.** Les scores et les délais affichés sont des recommandations. Le suivi est tenu à la main dans `remediation/status.yml`.
4. **Une vulnérabilité exploitée passe avant une vulnérabilité notée.** Une CVE du catalogue KEV (CISA ou ENISA) sur un équipement joignable est traitée avant une CVE à fort score mais sans exploitation connue.
5. **Ce qui est inconnu est dit comme tel.** Une version non relevée, un correctif non confirmé, une analyse rédigée par IA : on l'écrit.
6. **Un correctif appliqué trop tôt peut faire plus de dégâts qu'une vulnérabilité active.** En OT surtout, un correctif posé sans test ni fenêtre peut arrêter le process ou dégrader la sûreté, alors qu'une vulnérabilité bien réelle peut être contenue par des mesures compensatoires. On corrige quand c'est sûr, on atténue en attendant.

## 3. Domaines et sites

Le domaine d'un équipement vient de sa zone dans `inventory/sites.yml`.

| Site | Zone | Domaine | Équipements (exemples) | Mode de correction |
|---|---|---|---|---|
| Paris-1 | Exchange, Security | IT | pare-feu cœur, DNS/proxy, SIEM, VM de veille | manuel au début, puis automatisé |
| Paris-1 | Tertiary (Administration, Application) | IT | AD tertiaire, WSUS, bastions, ERP et base | manuel au début, puis automatisé |
| Paris-1 | Tertiary, échange industriel | **Frontière IT/OT** | Data Historian | traité comme l'OT : manuel, avec l'accord de l'exploitation |
| Paris-1 | Industrial 1 et 2 | OT | AD industriel, SCADA central, pare-feu industriel | manuel, fenêtre planifiée |
| Normandy-4 | Process, Safety, Maintenance | OT | automates, IHM, switches, SCADA local, poste d'ingénierie | manuel, fenêtre planifiée |

Règle de classement : un équipement dont la panne arrête le process, ou qui parle à un automate, est traité comme de l'OT, même s'il tourne sous Windows ou Linux.

## 4. Rôles

On ne cite que les rôles, pas les noms.

| Rôle | Responsabilité |
|---|---|
| Direction | porte le risque : elle accepte ou refuse les risques résiduels, décide des moyens (dont le poste dédié, section 7) et valide la politique |
| GRC | conseille la direction sur les risques, relit la politique et suit les indicateurs |
| Responsable des vulnérabilités et des correctifs | tient l'outil de veille, qualifie les détections, propose priorités et délais, suit les décisions et relance. Poste dédié à créer (section 7) |
| Exploitation IT | applique les correctifs IT, tient WSUS et les mises à jour des serveurs |
| Exploitation OT et intégrateur | décide de la fenêtre, teste, applique sur l'OT, fournit les versions des automates |
| Audit | contrôle que les relevés sont à jour et que les décisions sont tracées |

## 5. Règles par domaine

### 5.1 IT (Paris-1)

Phase de démarrage : **manuel.** Un responsable applique les correctifs après décision, par exemple `apt upgrade` sur les Debian et WSUS sur les Windows. Chaque action est notée dans `remediation/status.yml`.

**Les vulnérabilités exploitées passent en premier.** Une vulnérabilité du catalogue KEV (CISA ou ENISA) ou utilisée par des rançongiciels est traitée avant toutes les autres, à niveau de priorité égal. Les délais ci-dessous sont des objectifs, fixés sans tenir compte de l'effectif IT actuel. Ils sont dans `config/risk.yml` (`target_days` et `exploited_target_days`). Les tenir suppose une personne dédiée à la gestion des vulnérabilités (section 7).

| Niveau de priorité | Vulnérabilité exploitée (KEV) | Non exploitée |
|---|---|---|
| Critique | **24 h**, en urgence | **72 h** |
| Élevée | 72 h | 7 jours |
| Moyenne | 7 jours | 30 jours |
| Faible | 30 jours | 90 jours, au prochain cycle de correctifs |

Quand le délai ne peut pas être tenu, on applique tout de suite une mesure compensatoire et on inscrit la décision dans `remediation/status.yml`.

Test avant production : un serveur pilote d'abord, puis le reste, avec une sauvegarde ou un instantané de la machine virtuelle avant l'intervention.

**Outil de déploiement.** Au démarrage, les correctifs Windows passent par WSUS et ceux de Debian par `apt`. Pour aller vers l'automatique, on prévoit une solution de gestion centralisée des correctifs, comme ManageEngine Endpoint Central. Trois pistes, à choisir selon l'effectif IT, le budget et la couverture Linux :

| Solution | Couverture | Remarque |
|---|---|---|
| ManageEngine Endpoint Central (Patch Manager Plus) | Windows, macOS, Linux, logiciels tiers | installable sur site, rapport de conformité |
| Microsoft Configuration Manager (avec WSUS) | Windows, logiciels Microsoft, et tiers via catalogues | s'intègre à l'Active Directory, Linux non couvert |
| NinjaOne | Windows, macOS, Linux, logiciels tiers | service hébergé : les données de parc sortent du réseau |

Quelle que soit la solution, elle est elle-même une cible : plusieurs produits ManageEngine figurent au catalogue KEV, par exemple. On l'inventorie, on la met à jour en priorité et son accès d'administration est restreint aux bastions.

### 5.2 OT (Paris-1 industriel, Normandy-4)

Mode : **manuel, une fenêtre planifiée par an** (arrêt annuel).

Contraintes propres à l'OT :

- **Disponibilité et sûreté d'abord :** un redémarrage ou une mise à jour peut arrêter la production ou désactiver une protection. Aucun arrêt hors fenêtre sans accord de l'exploitation.
- **Compatibilité :** un correctif doit être validé par l'éditeur ou l'intégrateur pour la version exacte de l'automate, de l'IHM et du logiciel d'ingénierie. Un patch non validé peut rendre le process inutilisable.
- **Matériel ancien et durée de vie longue :** des équipements de plus de dix ans, parfois sans correctif ni support, restent en service. C'est la mesure compensatoire qui les protège, pas le patch.
- **Intervention sur place limitée :** l'exploitant ne peut pas toujours se déplacer, ce qui rallonge les relevés et les interventions.
- **Pas de retour arrière rapide :** sauvegarde des programmes et configuration avant toute modification, et un plan de retour arrière écrit.

- **Pas de délai cible en jours** pour l'OT : l'outil affiche « fenêtre de maintenance planifiée » et non un nombre de jours. Un correctif OT se pose pendant la fenêtre, pas dans un délai de 7 ou 30 jours.
- **Entre deux fenêtres, la réponse est la mesure compensatoire :** filtrage par le pare-feu, coupure d'un accès distant, restriction des comptes, surveillance renforcée, retrait d'un équipement d'Internet.
- **Avant la fenêtre :** préparer la liste des correctifs, vérifier leur compatibilité avec l'éditeur ou l'intégrateur, les tester sur une maquette ou un équipement de rechange, prévoir la sauvegarde des programmes et un retour arrière.
- **Après la fenêtre :** vérifier le fonctionnement, relever les nouvelles versions dans l'inventaire, clore les entrées de suivi.
- **Revue annuelle de la politique :** elle a lieu en même temps que la fenêtre de patch, une fois par an. On y relit les délais, les rôles, les mesures compensatoires et les décisions d'acceptation de risque.
- **Pas de version « latest » en production :** on installe une version précise, jamais la dernière publiée sans contrôle. Voir la quarantaine en 5.4.
- **Automate de sécurité (safety) :** aucun correctif ni interrogation active hors fenêtre, validation de la sûreté obligatoire.

### 5.3 Urgence hors fenêtre (OT)

Seule une vulnérabilité **exploitée** (KEV), sur un équipement **joignable depuis une zone moins fiable**, sans mesure compensatoire suffisante, peut déclencher une intervention hors fenêtre. Elle exige l'accord de l'exploitation OT et de la direction, un plan de retour arrière, et elle est tracée avec sa justification.

### 5.4 Quarantaine des nouvelles versions

La quarantaine ne concerne que les **mises à jour hors urgence**, c'est-à-dire sans enjeu de sécurité : pas de CVE élevée ni critique corrigée, par exemple une nouvelle version fonctionnelle ou un correctif mineur. On ne les applique pas le jour de leur sortie en production : on attend un **délai de quarantaine** pour laisser apparaître une régression, un retrait de version ou une compromission de la chaîne d'approvisionnement.

- **Aucune quarantaine pour un correctif de CVE élevée ou critique,** exploitée ou non : les délais de la section 5.1 s'appliquent (en OT, la fenêtre de la section 5.2). Le correctif reste testé sur un serveur pilote avant la production, mais on n'attend pas.
- **Durée selon le domaine :** courte en IT, plus longue en OT et en production. Elle est fixée avec l'exploitation, puis inscrite dans `config/risk.yml`.
- **Versions figées :** les images et paquets de la production sont épinglés sur une version précise ; on change cette version volontairement, pas à chaque reconstruction.

### 5.5 Scans actifs

- **En OT, pas de scan actif par défaut.** Un scan réseau peut faire planter un automate ou saturer un équipement ancien. On préfère l'écoute passive du trafic, les exports de l'outil d'ingénierie et les relevés manuels.
- **Si un scan actif est nécessaire :** pendant une fenêtre, sur un périmètre précis, avec l'accord de l'exploitation OT, à débit limité, jamais sur l'automate de sécurité.
- **En IT :** scans autorisés à débit limité, hors des heures critiques, et annoncés à l'exploitation. Un serveur du domaine industriel (AD, SCADA) est traité comme de l'OT.
- **Chaque relevé indique sa source** dans l'inventaire (`script`, `manual`, `passive`, `active-window`), pour savoir comment il a été obtenu.

### 5.6 Fin de vie et durée de vie

**Objectif : aucun équipement ni logiciel hors support sur le périmètre.** On suit les dates de fin de support de tout ce qui est dans l'inventaire : systèmes d'exploitation, logiciels, firmwares, pare-feu, automates et IHM, en IT comme en OT.

- **Suivi :** la date de fin de support (ou de fin de commercialisation) de chaque composant est notée dans l'inventaire. Un champ dédié reste à ajouter à l'outil ; en attendant, elle se note dans `note`.
- **Anticiper :** un composant dont le support se termine dans moins de douze mois entre dans un plan de migration daté, en IT comme en OT.
- **Déjà hors support :** on n'accepte pas le risque. On le **tolère le temps du remplacement**, à trois conditions : un plan d'action daté (remplacement), des mesures compensatoires en place, et une revue à chaque échéance. Le composant passe en `patchable: false`. Par exemple le poste d'ingénierie de Normandy-4 sous Windows 7 (hors support depuis 2020), avec son remplacement à planifier.
- **À surveiller :** Windows Server 2016 (fin du support étendu le 12 janvier 2027), Debian 12 (fin du support en juin 2028) et Windows Server 2019 (janvier 2029).
- **Automates et équipements de terrain :** vérifier la durée de vie annoncée par l'éditeur, son statut commercial et la disponibilité des pièces et des correctifs. Prévoir le remplacement à l'arrêt annuel, avec son budget, avant que le matériel ne soit plus supporté.
- **Revue au moins annuelle,** avec la revue de la politique et la fenêtre de patch.

## 6. Décider quoi faire d'une détection

Pour chaque détection, répondre dans cet ordre :

1. **L'équipement est-il bien concerné ?** Version relevée ? Les correctifs Debian rétroportés peuvent rendre une CVE sans objet : on le contrôle avant de s'inquiéter.
2. **La vulnérabilité est-elle exploitée ?** Présente dans le KEV de la CISA ou de l'ENISA ? Un acteur de la CTI l'utilise-t-il ?
3. **L'équipement est-il joignable ?** Depuis Internet, depuis une autre zone, depuis un prestataire.
4. **Peut-on corriger ?** On utilise un état de correctif :

| État | Sens | Réponse type |
|---|---|---|
| Correctif disponible | l'éditeur a publié une version corrigée | planifier le patch (IT : délai, OT : fenêtre) |
| Contournement seulement | l'éditeur propose une atténuation | appliquer la mesure, suivre le correctif |
| Pas de correctif prévu | produit en fin de vie ou abandonné | mesure compensatoire, plan de remplacement du matériel |
| Pas de correctif pour l'instant | l'éditeur n'a rien publié | mesure compensatoire, surveiller l'avis |
| Inconnu | aucune information | demander à l'éditeur, noter la date de la demande |

Ces états existent déjà partiellement dans les avis CISA ICS (CSAF). L'outil ne les affiche pas encore sous forme de filtre : c'est une évolution prévue (section 7, phase 1).

5. **Décider :** corriger, atténuer, tolérer ou accepter. Une **tolérance** est temporaire : elle exige un plan d'action daté (par exemple un remplacement) et des mesures compensatoires, et on la suit en `planned`. Une **acceptation** est une décision de la direction, conseillée par la GRC : elle porte un nom, une raison et une date de revue. Un composant hors support n'est jamais accepté.

Le suivi utilise les statuts de l'outil : `open`, `planned`, `mitigated`, `patched`, `accepted`, `not_applicable`.

## 7. Plan d'action

### Les 72 premières heures

Avant de dérouler les phases, on commence par ces actions. Elles ne demandent aucun patch OT.

| Délai | Action | Responsable |
|---|---|---|
| 24 h | désigner un référent IT et un référent OT, et confier l'arbitrage à la direction ; geler tout patch OT non urgent ; sauvegarder configurations et programmes avant toute action | direction, exploitation |
| 24 h | **aucun scan actif en OT** ; on s'en tient aux relevés passifs et aux données déjà reçues | veille |
| 48 h | vérifier ce qui est joignable depuis Internet, le tertiaire et les prestataires, et fermer ce qui n'a pas à l'être | exploitation IT, réseau |
| 48 h | vulnérabilités exploitées (KEV) sur les équipements IT joignables : par exemple le service WSUS (CVE-2025-59287) sur `ter-up01` si le rôle est actif, et l'interface Webmin de `dns01-p1` (port 10000) à restreindre | exploitation IT |
| 48 h | poste d'ingénierie de Normandy-4 sous Windows 7 : isoler (pas d'accès à Internet, accès seulement depuis le bastion, ports USB contrôlés) et lancer son remplacement ; le risque est toléré tant que ce plan existe | exploitation OT |
| 72 h | relever la révision de chaque Windows (`winver`), revoir les détections critiques et exploitées, et inscrire une décision pour chacune dans `remediation/status.yml` (`planned`, `mitigated` ou, pour la direction, `accepted`) | veille, exploitation |

### Ressource dédiée

**Il n'y a pas d'équipe cyber dédiée aujourd'hui.** Sans une personne dédiée à la gestion des vulnérabilités et des correctifs, les délais de la section 5.1 seront très difficiles à tenir : revue quotidienne des vulnérabilités exploitées, qualification des détections, relevés d'inventaire, suivi des décisions, coordination entre l'exploitation IT, l'exploitation OT et l'intégrateur.

- **Action :** recruter, ou affecter à temps plein, un responsable des vulnérabilités et des correctifs (*vulnerability and patch manager*). La direction décide.
- **En attendant :** un référent IT et un référent OT désignés, avec un temps dédié et un remplaçant, pour que la revue des vulnérabilités exploitées ne s'arrête jamais.
- **Sans ce poste :** les délais IT sont des objectifs non garantis, et la fenêtre OT n'est pas préparée à l'avance.

Les phases suivantes sont ordonnées mais sans dates : les échéances sont décidées par la direction, sur conseil de la GRC.

| Phase | Contenu | Livrable | Responsable |
|---|---|---|---|
| 0. Socle | compléter l'inventaire : versions des automates, IHM, switches, révisions Windows (`winver`), logiciel du SCADA, ERP, historian | inventaire à jour | veille, Audit, intégrateur |
| 1. Lecture des détections | filtres par site et par domaine IT ou OT (déjà en place), ajout d'un filtre « correctif disponible ou non », colonne « prochaine fenêtre » | page détections enrichie | veille |
| 2. IT manuel | premier cycle de correctifs sur les serveurs IT, suivi dans `remediation/status.yml`, revue hebdomadaire des détections critiques | premier cycle documenté | exploitation IT |
| 3. OT planifié | fixer la date de la fenêtre annuelle, préparer la liste de correctifs et les mesures compensatoires entre deux fenêtres ; revue de la politique à la même date | calendrier de la fenêtre | exploitation OT, direction |
| 4. IT automatisé | solution de gestion centralisée des correctifs (section 5.1) avec WSUS pour les Windows, mises à jour de sécurité automatiques pour les Debian, avec anneaux de test | correctifs IT planifiés | exploitation IT |
| 5. Supervision | envoi des journaux de l'outil et des traces de correctifs vers le SIEM (`sec-se01`), alertes sur une CVE exploitée nouvelle | tableau de bord SIEM | veille, sécurité |
| 6. Sensibilisation et formation | voir la section 7.1 | supports et sessions | GRC, exploitation |
| 7. IA assistée | première année : analyse assistée de chaque détection, confirmation humaine, conservation des analyses ; bilan puis cadrage plus poussé (section 9) | bilan à un an | responsable des vulnérabilités, GRC |
| 8. Fin de vie | inventorier les dates de fin de support, plan de migration des OS et logiciels dépréciés, durée de vie des automates (section 5.6) | tableau de fin de vie | veille, exploitation |

L'automatisation ne concerne **que l'IT**. L'OT reste manuel : l'automatiser n'est pas envisagé.

### 7.1 Sensibilisation et formation

Une politique de correctifs ne tient que si les personnes suivent. Ces actions peuvent aussi vivre dans un plan de sensibilisation à part.

| Public | Message ou formation |
|---|---|
| Collaborateurs avec un poste Windows | éteindre ou verrouiller le poste en fin de journée selon la consigne, pour que les mises à jour s'appliquent la nuit ; ne pas repousser les redémarrages demandés |
| Équipes qui installent leurs outils (R&D si elle existe dans le périmètre, ingénierie) | utiliser un gestionnaire de paquets (par exemple `winget`) pour tenir leurs logiciels à jour plutôt que des installateurs téléchargés à la main |
| Équipes techniques IT et OT | ne pas mettre `latest` partout, figer des versions, respecter la quarantaine de la section 5.4, notamment en production et côté OT |
| Exploitation OT et intégrateur | préparer une fenêtre : sauvegardes, retour arrière, liste de correctifs, mesures compensatoires entre deux fenêtres |
| Équipe veille et relecteurs | lire une détection (pertinence, exploitation, joignabilité) et relire un texte rédigé par une IA |

## 8. Indicateurs

- Nombre de détections ouvertes par site, par domaine et par niveau de priorité.
- Détections exploitées (KEV) ouvertes, avec leur âge.
- Part des détections dans le délai cible (IT) et part traitée à la dernière fenêtre (OT).
- Part des composants dont la version est inconnue (angles morts).
- Nombre d'acceptations de risque et leur date de revue.
- Équipements et logiciels hors support : objectif zéro. Chacun a un plan de migration daté, en IT comme en OT, suivi à chaque revue.

## 9. Usage de l'IA

L'IA aide à analyser et à rédiger des notes sur les vulnérabilités qui ressortent. Elle ne décide rien.

- **La décision est humaine :** un rôle de la section 4 relit et tranche (corriger, atténuer, tolérer), et l'acceptation d'un risque reste à la direction. Un texte rédigé avec une IA est signalé comme tel et relu avant tout envoi. Cette politique l'est.
- **Première année :** l'IA fait une première analyse de chaque détection (résumé, pertinence pour nos équipements, mesure compensatoire proposée) à partir de consignes cadrées. Une personne confirme, corrige ou refuse. Toutes les analyses et toutes les décisions humaines sont conservées pendant un an.
- **Bilan après un an :** ces analyses confirmées servent de base pour juger la qualité de l'IA (part des propositions retenues, erreurs fréquentes) et pour entraîner l'équipe à relire de façon critique.
- **Ensuite :** on planifie un meilleur cadrage de l'IA, par exemple un modèle entraîné ou ajusté sur notre historique et notre inventaire, pour automatiser davantage d'étapes. Les décisions de correction restent humaines tant que ce bilan ne les a pas justifiées.
- **Données :** l'IA ne reçoit ni mot de passe, ni jeton, ni donnée de l'inventaire qui n'a pas à sortir.
