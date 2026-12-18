# Plan d'action HydraChems : vulnérabilités, correctifs et CTI

Ce plan met en oeuvre la [politique de gestion des vulnérabilités](politique-gestion-vulnerabilites.md). Il réunit deux travaux : le plan du groupe veille (vulnérabilités et correctifs) et le programme de CTI proactive du groupe CTI, adapté à notre contexte et à la politique. Il est découpé par thématique.

Contexte retenu : il n'y a pas d'équipe cyber dédiée. La direction porte le risque, la GRC la conseille. Les rôles sont cités sans noms.

## Les thématiques

| Thématique | Contenu | Fichier |
|---|---|---|
| Gestion des vulnérabilités et des correctifs | 72 premières heures, poste dédié, calendrier IT et OT, fin de vie, sensibilisation, IA assistée | [plan-action-vulnerabilites.md](plan-action-vulnerabilites.md) |
| CTI : actions issues de MITRE | méthode acteurs, techniques, mesures, actions ; actions par acteur et par scénario ; calendrier ; ce qui n'est pas fait (Shodan) | [plan-action-cti-actions.md](plan-action-cti-actions.md) |
| CTI : cadrage et sources | objectifs, besoins prioritaires en renseignement, cycle, panorama des sources | [plan-action-cti-cadrage.md](plan-action-cti-cadrage.md) |
| CTI : cadre juridique et OPSEC | ce qui est autorisé et interdit, données personnelles, règles de sécurité de la CTI | [plan-action-cti-juridique-opsec.md](plan-action-cti-juridique-opsec.md) |
| CTI : les trois phases | veille manuelle, collecte automatisée, équipe dédiée | [plan-action-cti-phases.md](plan-action-cti-phases.md) |
| CTI : moyens isolés et comptes de légende | matériel, comptes de légende, Telegram, marchés et forums | [plan-action-cti-moyens-isoles.md](plan-action-cti-moyens-isoles.md) |
| Menace physique et partage | menace contre les sites, ISAC, CERT | [plan-action-menace-physique-partage.md](plan-action-menace-physique-partage.md) |
| Annexes | fiche de renseignement, liste OPSEC, fiche de légende, équivalence des rôles | [plan-action-annexes.md](plan-action-annexes.md) |

## Synthèse

HydraChems fait aujourd'hui de la **veille réactive** : l'outil `sec-veille` rapproche l'inventaire des catalogues de vulnérabilités (NVD, KEV, EPSS, CERT-FR). Le plan fait deux choses ensemble :

1. **Tenir la gestion des vulnérabilités et des correctifs** selon la politique : délais de 24 h et 72 h en IT, fenêtre annuelle en OT, objectif zéro équipement hors support.
2. **Passer à une CTI proactive** : chercher la menace avant qu'elle touche l'entreprise, y compris la menace physique contre les sites.

Les deux partagent une même ressource de départ (au minimum un mi-temps pour les vulnérabilités et les correctifs ; un analyste CTI dédié devient nécessaire dès le niveau avancé), le responsable des vulnérabilités et des correctifs, une même plateforme et une même chaîne d'alertes vers le SIEM.

| Phase | Durée | Moyens | Ordre de grandeur hors salaires |
|---|---|---|---|
| 1. Manuel | M0 à M5 | responsable des vulnérabilités et des correctifs (poste dédié, au minimum à mi-temps), le reste de son temps sur la CTI ; outils gratuits ; `sec-veille` | moins de 5 k€ |
| 2. Automatisé | M5 à M13 | un analyste CTI dédié à temps plein s'ajoute (nécessaire pour le niveau avancé) ; plateforme CTI (OpenCTI ou MISP) ; collecte automatique ; solution de gestion centralisée des correctifs en IT | 15 à 30 k€ par an |
| 3. Équipe dédiée | M12 à M36 | 3 à 4 analystes ; matériel et réseau isolés ; comptes de légende ; fournisseur d'accès au dark web | 320 à 450 k€ par an, salaires compris |

`M0` est la date où la direction valide la politique et ce plan. Chaque phase a des critères de sortie : on ne passe à la suivante que si la précédente produit un résultat mesuré.

## Calendrier commun

| Période | Gestion des vulnérabilités et des correctifs | CTI |
|---|---|---|
| J0 à J3 | 72 premières heures (voir [vulnérabilités](plan-action-vulnerabilites.md)) | |
| M0 | validation de la politique et du plan par la direction ; lancement du recrutement du poste dédié | validation des besoins en renseignement, du cadre juridique et de la charte ; poste dédié = ressource de la phase 1 |
| M0 à M5 | inventaire complété, premiers cycles IT manuels, date de la fenêtre OT, première sensibilisation, IA assistée démarrée | phase 1 : sources, rituels, premiers bulletins, mesure du temps |
| M5 | revue de fin de phase | décision de lancer la phase 2 |
| M5 à M9 | correctifs IT automatisés (solution centralisée, WSUS, `apt`) | installation d'OpenCTI ou MISP, connecteurs officiels, intégration de `sec-veille` |
| M7 | | début de l'incubation des comptes de légende, compte technique Telegram |
| M9 à M13 | alertes et traces de correctifs vers le SIEM | collecte Telegram, surveillance de l'exposition et des fuites, alertes vers le SIEM, adhésion à l'ISAC |
| M12 | bilan de la première année d'IA assistée ; première fenêtre annuelle OT et revue de la politique | revue de fin de phase 2, analyse d'impact (AIPD), décision et budget de la phase 3 |
| M12 à M16 | | recrutements, matériel, infrastructure isolée, choix du fournisseur dark web |
| M16 à M24 | plan de migration des équipements en fin de vie en cours | comptes de légende actifs, Telegram semi-fermé, menace physique, partage ISAC |
| M24 à M36 | régime de croisière ; une fenêtre OT et une revue par an | régime de croisière, premier audit du programme (juridique, OPSEC, efficacité) |

## Budget récapitulatif

Les montants sont des ordres de grandeur pour une entreprise industrielle française de taille intermédiaire, à chiffrer par devis avant décision.

| Poste | Phase 1 | Phase 2 | Phase 3 (par an) |
|---|---|---|---|
| Personnel (coûts chargés) | 0,5 ETP de CTI pris sur le poste dédié | 1 ETP de CTI (environ 65 à 75 k€) | 3 à 4 ETP (environ 220 à 300 k€) |
| Matériel et infrastructure | moins de 2 k€ | 3 à 6 k€ | 15 à 25 k€ la première année, puis 5 à 8 k€ |
| Abonnements et sources | moins de 1 k€ | 3 à 11 k€ | 30 à 90 k€ (dont fournisseur dark web) |
| Formation et adhésions | moins de 2 k€ | 4 à 10 k€ | 15 à 25 k€ |
| Juridique (conseil, AIPD) | interne | 2 à 5 k€ | 5 à 10 k€ |
| **Total indicatif** | **moins de 5 k€ + temps** | **environ 80 à 105 k€** | **environ 320 à 450 k€** |

À ajouter à ce tableau : le **poste dédié à la gestion des vulnérabilités et des correctifs** de la politique, qui n'est pas dans le programme de CTI. Pour fixer un ordre de grandeur, un équivalent temps plein de la phase 2 est estimé à 65 à 75 k€ chargés. La **solution de gestion centralisée des correctifs** en IT (par exemple ManageEngine, voir la section 5.1 de la politique) est aussi à chiffrer par devis.

Pour un budget plus serré, la phase 3 peut être **mutualisée** avec la supervision : 2 analystes CTI et 1 analyste de supervision à temps partiel, avec un fournisseur dark web d'entrée de gamme, soit environ 200 à 250 k€ par an.

## Gouvernance

| Instance | Participants | Rythme | Objet |
|---|---|---|---|
| Point des détections critiques | responsable des vulnérabilités et des correctifs, exploitation IT, exploitation OT | hebdomadaire | décisions sur les détections critiques et exploitées |
| Comité CTI et vulnérabilités | direction ou son représentant, GRC, responsable des vulnérabilités et des correctifs (puis responsable CTI), supervision, exploitation OT, sûreté des sites | mensuel | alertes, retours, besoins en renseignement, avancement du plan |
| Comité éthique et juridique | direction juridique, DPO, GRC | semestriel | comptes de légende, interactions validées, journal d'activité |
| Revue annuelle | direction, conseillée par la GRC | annuel, à la date de la fenêtre de patch OT | politique, plan, délais, rôles, risques acceptés ou tolérés, fin de vie |

## Indicateurs

| Indicateur | Cible |
|---|---|
| Délai entre l'entrée d'une faille au catalogue KEV et l'alerte, pour un produit inventorié | moins de 24 h |
| Détections exploitées traitées dans le délai de la politique (IT) | 24 h si critique, 72 h sinon |
| Détections OT traitées à la dernière fenêtre, mesures compensatoires en place entre deux fenêtres | suivi à chaque fenêtre |
| Équipements et logiciels hors support | zéro ; chacun a un plan de migration daté |
| Part des composants dont la version est inconnue | en baisse à chaque revue |
| Part des alertes CTI ayant mené à une action (correctif, blocage, mesure de sûreté) | plus de 30 % |
| Menaces ou fuites détectées avant leur exploitation | suivi en nombre et en exemples |
| Satisfaction des destinataires des bulletins | plus de 75 % |
| Nombre de sources actives et cotées | en hausse, revu chaque trimestre |
| Incidents d'OPSEC (identité grillée, fuite de la CTI) | 0, chacun analysé |

## Risques du plan

| Risque | Mesure |
|---|---|
| Pas de ressource dédiée : délais non tenus, fenêtre OT mal préparée | poste dédié décidé par la direction ; référents IT et OT avec remplaçant en attendant |
| Un correctif appliqué trop tôt cause plus de dégâts que la vulnérabilité | quarantaine pour les mises à jour sans enjeu, test sur serveur pilote, fenêtre et retour arrière en OT |
| Scan actif sur un équipement OT | aucun scan actif en OT par défaut, relevés passifs d'abord |
| Équipement hors support non remplacé | plan de remplacement daté, mesures compensatoires, revue annuelle |
| Infraction involontaire (recel, accès frauduleux, incitation) | cadre juridique validé, charte signée, interactions validées, fournisseur pour les espaces fermés |
| Identité de légende découverte, qui révèle l'intérêt d'HydraChems | cloisonnement strict, plusieurs identités par plateforme, procédure de fermeture |
| Infection d'un poste par un fichier piégé | machines virtuelles jetables, bac à sable, postes hors réseau de l'entreprise |
| Fuite de la CTI elle-même | classement TLP, stockage chiffré, dépôts privés (le dépôt `sec-veille` public du TP ne reçoit aucun besoin en renseignement, rapport ni inventaire réel) |
| Trop d'informations, pas assez d'analyse | besoins en renseignement stricts, automatisation du tri, indicateurs d'usage |
| Dépendance à un fournisseur | contrat réversible, export des données, compétences gardées en interne |
| Usure des analystes | rotation des sujets, suivi psychologique, limites d'exposition |
| Atteinte à la réputation (surveillance perçue de militants) | périmètre limité aux menaces d'atteinte, AIPD, contrôle du DPO |
| Texte rédigé par une IA adopté sans relecture | une personne valide avant toute décision ou diffusion |
