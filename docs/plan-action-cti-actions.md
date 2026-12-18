# Plan d'action CTI : les actions tirées de MITRE ATT&CK for ICS

Plan d'action : [vue d'ensemble](plan-action.md)

Ce volet répond à une question simple : **à partir des acteurs de menace, que fait-on concrètement ?** Les actions viennent uniquement de MITRE ATT&CK for ICS. Nous n'y ajoutons pas notre avis : une mesure n'apparaît ici que si elle figure sur la page MITRE d'une technique de l'acteur ou du scénario. Les données sont dans l'outil : pages [Techniques](techniques.html) et [Actions CTI](actions-cti.html), avec une date d'import MITRE et une date d'analyse. Voir aussi la [méthode CTI](cti-methode.md).

## 1. La méthode, en cinq étapes

| Étape | Ce qu'on fait | Où dans l'outil |
|---|---|---|
| 1. Acteurs | huit types de sources de risque (EBIOS RM), avec leur vraisemblance, leurs sources et leurs groupes cités en exemples | page Acteurs, `cti/actors.yml` |
| 2. Techniques | pour chaque type, les techniques ATT&CK for ICS que les groupes et logiciels MITRE associés utilisent (24 entrées MITRE pour les États, 10 pour le crime organisé) | page Techniques, `cti/techniques.yml` |
| 3. Mesures | pour chaque technique, le tableau « Mitigations » de sa page MITRE, recopié avec une note courte | page Techniques |
| 4. Actions | les mesures sont regroupées par acteur et par scénario de risque, sans doublon, triées par nombre de techniques couvertes | page Actions CTI, `actions-cti.csv` |
| 5. Plan | les actions deviennent des tâches du plan, avec un porteur et une échéance (section 5) | ce document |

Le catalogue compte 41 techniques, importées le 18/12/2026 depuis la version v20.1 de MITRE ATT&CK for ICS. Chaque technique porte la date de notre analyse (`reviewed`), et chaque acteur ou scénario sa date de revue (`last_review`). Pour rafraîchir : relire la page MITRE de la technique, recopier les mesures, mettre à jour `imported` et `reviewed` (voir [éditer les acteurs](editer-acteurs.md)).

## 2. Ce que MITRE documente, et ce qu'il ne documente pas

| Type de source de risque | Entrées MITRE ICS | Techniques retenues |
|---|---|---|
| État (renseignement) | 24 (Sandworm, Dragonfly, TEMP.Veles, ALLANITE, OilRig, APT33, Lazarus, APT38, CyberAv3ngers ; Industroyer, Industroyer2, Triton, NotPetya, VPNFilter et d'autres) | 25 sur 60 documentées : celles que la CTI a retenues dans ses sources |
| Crime organisé | 10 (FIN6, FIN7, GOLD SOUTHFIELD, Wizard Spider ; REvil, LockerGoga, Ryuk, EKANS, WannaCry, BlackEnergy) | 14 |
| Terroriste, activiste, officine, amateur, vengeur, malveillant pathologique | aucune | 0 |

**Pour six types, MITRE ne documente aucune technique ICS.** Nous ne comblons pas ce vide : il n'y a donc pas d'action issue de MITRE pour ces types, et c'est dit tel quel dans l'outil. Les scénarios qui s'en réclament (R05, R07) prennent leurs techniques dans les pages MITRE qui décrivent leur situation (équipements exposés, support amovible), pas dans une attribution à un acteur. Volt Typhoon n'est pas retenu : sa page MITRE ne cite que des techniques Enterprise.

## 3. Actions par type d'acteur

Les huit mesures les plus fréquentes. La liste complète est sur la page [Actions CTI](actions-cti.html).

### État (25 techniques)

| Mesure MITRE | Techniques couvertes | Lesquelles |
|---|---|---|
| M0930 Network Segmentation | 10 sur 25 | T0802, T0806, T0816, T0830, T0843.003, T0858, T0881, T0886, T1692.001, T1693.001 |
| M0807 Network Allowlists | 8 sur 25 | T0802, T0806, T0816, T0843.003, T0858, T0886, T1692.001, T1693.001 |
| M0813 Software Process and Device Authentication | 8 sur 25 | T0806, T0816, T0830, T0843.003, T0858, T0886, T1692.001, T1693.001 |
| M0802 Communication Authenticity | 7 sur 25 | T0816, T0830, T0831, T0843.003, T0858, T1692.001, T1693.001 |
| M0804 Human User Authentication | 7 sur 25 | T0816, T0821, T0836, T0843.003, T0858, T0886, T1693.001 |
| M0937 Filter Network Traffic | 7 sur 25 | T0806, T0816, T0843.003, T0859, T0886, T1692.001, T1693.001 |
| M0947 Audit | 7 sur 25 | T0821, T0830, T0836, T0843.003, T0859, T0862, T1693.001 |
| M0800 Authorization Enforcement | 6 sur 25 | T0816, T0821, T0836, T0843.003, T0858, T0886 |

La technique T0801 n'a pas de mesure préventive : MITRE écrit que les contrôles préventifs sont peu efficaces contre elle (mesure M0816, que nous ne comptons pas comme une action).

### Crime organisé (14 techniques)

| Mesure MITRE | Techniques couvertes | Lesquelles |
|---|---|---|
| M0930 Network Segmentation | 4 sur 14 | T0866, T0869, T0881, T0886 |
| M0931 Network Intrusion Prevention | 4 sur 14 | T0863, T0865, T0867, T0869 |
| M0918 User Account Management | 3 sur 14 | T0859, T0881, T0886 |
| M0922 Restrict File and Directory Permissions | 3 sur 14 | T0849, T0881, T0882 |
| M0953 Data Backup | 3 sur 14 | T0827, T0828, T0829 |
| M0801 Access Management | 2 sur 14 | T0859, T0886 |
| M0807 Network Allowlists | 2 sur 14 | T0869, T0886 |
| M0810 Out-of-Band Communications Channel | 2 sur 14 | T0827, T0829 |

La technique T0840 est dans le même cas que T0801.

## 4. Actions par scénario de risque

| Scénario | Techniques MITRE | Mesures MITRE les plus fréquentes |
|---|---|---|
| R01 Rançongiciel qui passe de l'IT à l'OT | T0859, T0866, T0886 | M0801 Access Management, M0918 User Account Management, M0926 Privileged Account Management, M0927 Password Policies |
| R02 Perte ou contournement des fonctions de sécurité (safety) | T0821, T0858, T0880, T1692.001 | M0800 Authorization Enforcement, M0802 Communication Authenticity, M0804 Human User Authentication, M0807 Network Allowlists |
| R03 Compromission d'un pare-feu de bordure ou d'un accès distant | T0819, T0822, T0883 | M0930 Network Segmentation, M0916 Vulnerability Scanning, M0918 User Account Management, M0926 Privileged Account Management |
| R04 Rebond par un prestataire ou un accès de maintenance | T0843, T0847, T0859, T0862, T0886, T0889 | M0947 Audit, M0800 Authorization Enforcement, M0801 Access Management, M0804 Human User Authentication |
| R05 Automates et IHM exposés avec des mots de passe par défaut | T0823, T0883, T1694.001 | M0801 Access Management, M0927 Password Policies, M0930 Network Segmentation |
| R06 Sabotage ciblé des automates par un acteur étatique | T0831, T0836, T0881 | M0800 Authorization Enforcement, M0802 Communication Authenticity, M0804 Human User Authentication, M0810 Out-of-Band Communications Channel |
| R07 Erreur ou malveillance d'un initié (manipulation, clé USB) | T0847, T0858, T0889 | M0800 Authorization Enforcement, M0804 Human User Authentication, M0801 Access Management, M0802 Communication Authenticity |

Les scénarios R08 et R09 n'ont pas de technique : pas d'action issue de MITRE. Le détail de chaque scénario est sur la page [Matrice des risques](matrice-risques.html), avec ses cinq premières mesures.

## 5. Ce qu'on en fait

Les mesures qui reviennent chez plusieurs acteurs et plusieurs scénarios sont celles à lancer en premier. Chaque ligne cite la mesure MITRE qui la fonde.

| Action | Mesure MITRE | Pourquoi (acteurs et scénarios) | Porteur proposé |
|---|---|---|---|
| Segmenter et filtrer les flux entre IT, OT et accès distants, en liste d'autorisation | M0930, M0807, M0937 | première mesure chez les États (10 techniques sur 25) et le crime organisé ; R03 | architecture et réseau (hors périmètre veille, à transmettre) |
| Authentifier les accès aux automates et les ordres reçus ; contrôler qui peut modifier l'état et les programmes | M0813, M0804, M0800, M0802, M0801 | États ; R02, R04, R06, R07 | exploitation OT |
| Gérer les comptes : droits par rôle, comptes privilégiés audités, mots de passe par défaut changés | M0918, M0926, M0927 | crime organisé ; R01, R03, R05 | exploitation IT et OT |
| Auditer les accès et les changements de programmes | M0947 | États (7 techniques) ; R04 (4 techniques sur 6) | exploitation OT, GRC |
| Sauvegarder serveurs, postes et configurations d'automates, hors ligne | M0953 | crime organisé (3 techniques) ; États (5 techniques) | exploitation IT et OT |
| Prévoir une communication et une reprise de main hors bande, et des équipements de secours | M0810, M0811 | États ; crime organisé ; R06 | exploitation OT |
| Bloquer les contenus et exécutables inutiles, prévenir les intrusions | M0931, M0921, M0938 | crime organisé | exploitation IT |
| Mettre à jour les logiciels exposés et surveiller les vulnérabilités | M0951, M0916 | R03 (technique T0819, application exposée) | veille, selon la [politique](politique-gestion-vulnerabilites.md) |
| Sensibiliser les utilisateurs au hameçonnage | M0917 | crime organisé | direction, exploitation IT |

Deux précisions sur la mise à jour des logiciels et l'analyse de vulnérabilités :

- MITRE recommande l'analyse de vulnérabilités (M0916). Chez nous, la politique interdit le scan actif en OT par défaut : on s'en tient au rapprochement de l'inventaire avec les catalogues de vulnérabilités, que fait l'outil.
- Le calendrier des correctifs est celui de la [politique](politique-gestion-vulnerabilites.md) et du [plan vulnérabilités](plan-action-vulnerabilites.md). Les correctifs en urgence hors fenêtre OT restent réservés aux cas décrits dans la politique.

## 6. Calendrier proposé

Le plan doit d'abord être approuvé, et on laisse du temps au début : on ne lance rien d'ambitieux avant M0.

| Quand | Action CTI |
|---|---|
| M0 | la direction approuve le plan ; les actions de la section 5 sont attribuées |
| M0 à M3 | revue des actions avec l'exploitation, rattachement aux chantiers déjà prévus (réseau, comptes, sauvegardes) ; première mise à jour du catalogue |
| M3 | point d'avancement : actions lancées, reportées, refusées (avec la raison) |
| ensuite | réimport du catalogue à chaque nouvelle version d'ATT&CK ; revue des acteurs et des scénarios au moins une fois par an, comme la politique |

Les phases de la CTI (veille manuelle, automatisée, équipe dédiée) restent celles de [plan-action-cti-phases.md](plan-action-cti-phases.md).

## 7. Ce que nous n'avons pas fait : Shodan

**Nous n'avons pas utilisé Shodan** (ni Censys), faute de temps et parce qu'un compte est nécessaire. Conséquence : **nous ne savons pas si des équipements d'HydraChems sont exposés sur Internet**, et nous ne l'affirmons pas. Le scénario R05 garde sa probabilité « à vérifier » pour cette raison.

Ce que nous ferons ensuite, en lecture seule et sans toucher aux équipements :

1. lister les adresses publiques et les domaines de l'entreprise (liste tenue hors du dépôt) ;
2. chercher dans Shodan ces adresses et les ports industriels courants (502 Modbus, 102 S7, 44818 EtherNet/IP, 20256) ;
3. noter les résultats dans l'outil (équipement concerné, port, date de relevé) et fermer ce qui n'a pas à être exposé, en lien avec les mesures M0930 et M0807 ;
4. refaire ce contrôle à chaque revue.

## 8. Limites

- Les mesures MITRE sont génériques : elles disent quoi faire, pas comment le faire chez HydraChems. Le porteur adapte.
- Un groupe cité par MITRE n'est pas une preuve qu'il vise HydraChems : ce sont des exemples documentés.
- Les stratégies de détection MITRE (DET) sont relevées dans le catalogue mais pas encore affichées : elles serviront au chantier SOC OT.
- Les données viennent de la lecture des pages MITRE le 18/12/2026 ; un recopiage peut contenir une erreur de notre part, d'où le lien vers la page MITRE sur chaque mesure.
