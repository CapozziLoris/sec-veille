# Plan d'action CTI : les trois phases

Plan d'action : [vue d'ensemble](plan-action.md)

Cette page décrit comment la CTI proactive monte en puissance, du manuel à l'équipe dédiée, d'après le programme de CTI proactive du groupe CTI, adapté à notre contexte : pas d'équipe cyber dédiée, pas de RSSI, une direction qui décide sur conseil de la GRC. Le calendrier fusionné, le budget récapitulatif et la gouvernance sont dans la [vue d'ensemble](plan-action.md).

Autres pages de la CTI : [cadrage](plan-action-cti-cadrage.md) (objectifs, besoins en renseignement, sources), [cadre juridique et OPSEC](plan-action-cti-juridique-opsec.md), [moyens isolés](plan-action-cti-moyens-isoles.md), [menace physique et partage](plan-action-menace-physique-partage.md). La gestion des vulnérabilités et des correctifs est dans [plan-action-vulnerabilites.md](plan-action-vulnerabilites.md) et dans la [politique](politique-gestion-vulnerabilites.md), qui fait foi pour les rôles, les délais et les principes.

## Vue d'ensemble des trois phases

Chaque phase a des critères de sortie : on ne passe à la suivante que si la précédente produit du renseignement utile et mesuré. Le cadre juridique s'applique dès la phase 1 et devient déterminant en phase 3 ([cadre juridique et OPSEC](plan-action-cti-juridique-opsec.md)). La décision de passer d'une phase à l'autre appartient à la direction, conseillée par la GRC.

| Phase | Durée | Moyens | Critères de sortie |
|---|---|---|---|
| 1. Manuelle | M0 à M5 | le responsable des vulnérabilités et des correctifs (au minimum à mi-temps sur les vulnérabilités), pour le reste de son temps ; outils gratuits ou presque ; `sec-veille` | PIR validées ; cadre juridique validé et charte signée ; au moins 100 sources qualifiées et cotées ; 12 bulletins diffusés avec retours ; temps passé mesuré par type de tâche |
| 2. Automatisée | M5 à M13 | un analyste CTI à temps plein en plus ; plateforme CTI (OpenCTI ou MISP) intégrée à `sec-veille` ; collecte automatique | 80 % de la collecte automatisée ; détection d'une faille exploitée sur l'inventaire sous 24 h ; au moins un cas où la CTI a déclenché une action ; besoins non couverts identifiés |
| 3. Équipe dédiée | M12 à M36 | 3 à 4 analystes ; matériel et réseau isolés ; comptes de légende ; fournisseur d'accès au dark web | pas de sortie : régime de croisière, avec un premier audit du programme (juridique, OPSEC, efficacité) entre M24 et M36 |

Les coûts par poste de chaque phase sont donnés dans les sections ci-dessous. Leur total figure dans la [vue d'ensemble](plan-action.md).

## Phase 1 : veille manuelle (M0 à M5)

**But :** prouver la valeur de la CTI avec peu de moyens, construire la méthode et la liste des sources, mesurer le temps passé pour justifier l'automatisation.

### Organisation

- **Le responsable des vulnérabilités et des correctifs** (poste dédié à créer, voir [plan-action-vulnerabilites.md](plan-action-vulnerabilites.md)) consacre à la CTI le temps qui reste après la gestion des vulnérabilités et des correctifs, environ la moitié (le minimum pour les vulnérabilités est un mi-temps). Le programme d'origine prévoyait un analyste à mi-temps pris sur le SOC ou le groupe veille ; nous n'avons pas d'équipe cyber dédiée. Ses productions sont relues par la GRC, qui conseille la direction.
- **Rituel quotidien (1 h) :** avis officiels, KEV, flux RSS, listes de réseaux sociaux, agrégateurs de rançongiciels.
- **Rituel hebdomadaire (2 h) :** rapports CTI, revue de presse des sites, mise à jour du suivi.
- **Point mensuel** avec la GRC et un représentant de la sûreté des sites. La direction reçoit le compte rendu.

### Outils (gratuits ou presque)

- Lecteur de flux RSS auto-hébergé (FreshRSS) ou gratuit.
- Alertes de mots-clés : nom de l'entreprise, noms des sites, noms de domaine internes, et le mot « hydrogène » associé aux noms des communes des sites. La liste est tenue hors du dépôt, qui est public.
- Listes de comptes sur X, Mastodon et Bluesky, consultées depuis un **compte de veille déclaré** (pas encore de légende).
- L'outil `sec-veille` existant pour la correspondance entre l'inventaire et les vulnérabilités.
- Un tableur de suivi des renseignements et un modèle de fiche (voir [annexes](plan-action-annexes.md)).

### Livrables

Dans cette phase, la supervision désigne le SOC interne ou un prestataire, selon la décision de la direction.

| Produit | Fréquence | Destinataires |
|---|---|---|
| Flash d'alerte | sous 24 h quand une faille exploitée touche l'inventaire ou qu'une menace vise un site | supervision, exploitation IT et OT, sûreté des sites, direction |
| Bulletin de veille | hebdomadaire | supervision, GRC, exploitation IT et OT |
| Note de menace physique | mensuelle, ou à la demande avant un événement | directeurs de site, sûreté des sites |
| Synthèse de la menace | trimestrielle | direction, GRC |

**Le flash d'alerte est le déclencheur des délais de la politique.** Sa diffusion fait partir le délai de traitement de la [section 5.1](politique-gestion-vulnerabilites.md) : 24 h pour une vulnérabilité critique exploitée, 72 h pour une critique non exploitée, puis les délais du tableau pour les autres niveaux. En OT, il n'y a pas de délai en jours : le flash déclenche l'examen des mesures compensatoires et, si les conditions de la section 5.3 sont réunies, la procédure d'urgence hors fenêtre.

Une alerte immédiate (accès à l'entreprise en vente, données en fuite, revendication) va à la direction et à l'exploitation, avec le DPO s'il s'agit de données personnelles.

### Budget et critères de sortie

**Budget :** moins de 5 k€ hors salaires (un petit serveur ou une VM, un abonnement éventuel). Le coût réel est le temps du responsable des vulnérabilités et des correctifs. Les montants de cette page sont des ordres de grandeur.

Critères de sortie :

- PIR validées par la direction, conseillée par la GRC.
- Cadre juridique validé par la direction juridique et le DPO, et charte signée par la personne qui fait la CTI.
- Au moins 100 sources qualifiées et cotées.
- 12 bulletins diffusés, avec retours des destinataires.
- Temps passé mesuré par type de tâche : c'est ce qui sera automatisé.

## Phase 2 : collecte et traitement automatisés (M5 à M13)

**But :** que les machines collectent, trient et dédoublonnent, pour que l'analyste passe son temps à analyser.

**Équipe :** un analyste CTI dédié à temps plein, nécessaire pour le niveau avancé, s'ajoute au responsable des vulnérabilités et des correctifs, qui garde la gestion des vulnérabilités. Autre option, que la direction peut retenir : le poste évolue vers la CTI à temps plein, à condition que la gestion des vulnérabilités soit reprise par une autre personne. Sans cela, les délais de la [politique](politique-gestion-vulnerabilites.md) ne sont plus tenus.

### Plateforme

- **OpenCTI** (ou MISP), auto-hébergé sur une VM de la zone sécurité, avec une sortie Internet par le proxy. OpenCTI convient mieux à l'analyse, MISP au partage ; les deux se connectent entre eux.
- **Connecteurs :** NVD, CISA KEV, EPSS, CERT-FR, MITRE ATT&CK for ICS, abuse.ch, AlienVault OTX, flux MISP de l'ISAC.
- **Intégration à `sec-veille` :**
  - l'inventaire (`inventory/assets/`) devient la liste des produits surveillés ; une faille exploitée sur un produit inventorié déclenche une alerte ;
  - les alertes et les indicateurs partent vers le SIEM (`sec-se01`) et l'outil de tickets ;
  - les résultats de la CTI alimentent `cti/actors.yml`, dont les acteurs sont les 8 types de sources de risque d'EBIOS RM retenus par la GRC (voir [cti-methode.md](cti-methode.md)), et la matrice des risques.

> Les indicateurs de compromission peuvent bloquer automatiquement sur les pare-feux IT et de bordure. **Jamais sur les pare-feux OT** : un faux positif y couperait la supervision du process. En OT, l'indicateur crée une alerte, une personne décide. C'est la règle de la politique : l'OT reste manuel ([section 5.2](politique-gestion-vulnerabilites.md)) et aucun scan actif n'y est lancé par défaut ([section 5.5](politique-gestion-vulnerabilites.md)).

### Collecte automatique

- **Flux et sites :** chaînes d'automatisation (n8n ou scripts Python) qui lisent les RSS, les pages d'éditeurs et les dépôts GitHub, et extraient CVE, produits et versions.
- **Telegram public :** lecture automatique des canaux publics d'hacktivistes et de revendications (bibliothèque Telethon), avec un **compte technique** au nom de l'entreprise, sur un téléphone dédié. Archivage horodaté des messages.
- **Traduction et tri :** mots-clés en français, anglais et russe ou autre ; traduction automatique ; classement par PIR. Un modèle de langage peut résumer et classer, mais **une personne valide** avant diffusion, comme le prévoit la [section 9 de la politique](politique-gestion-vulnerabilites.md).
- **Surveillance de notre exposition :** Shodan Monitor et Censys sur nos plages d'adresses publiques ; journaux de transparence des certificats pour repérer les domaines imitant les nôtres ; Have I Been Pwned pour nos domaines. Ces services observent l'extérieur : nous ne lançons aucun scan nous-mêmes.
- **Recherche de fuites :** recherche régulière de nos noms de domaine, noms de machines et adresses internes dans le code public (GitHub, GitLab) et les sites de « paste ». Les listes de termes sont tenues hors du dépôt.

### Préparer la phase 3 dès maintenant

Un compte de légende crédible demande **plusieurs mois d'ancienneté et d'activité**. On commence donc à les « incuber » dès la phase 2, en lecture et en activité anodine uniquement, selon les règles des [moyens isolés](plan-action-cti-moyens-isoles.md).

### Budget et critères de sortie

| Poste | Coût indicatif |
|---|---|
| Serveur ou VM pour la plateforme (stockage compris) | 3 à 6 k€ (une fois) |
| Abonnements : Shodan, Censys, flux commerciaux légers | 2 à 8 k€ par an |
| API de traduction et de modèle de langage | 1 à 3 k€ par an |
| Adhésion à un ISAC et formation (OpenCTI, OSINT) | 4 à 10 k€ |
| Téléphone et ligne du compte technique | moins de 1 k€ |
| **Total hors salaires** | **15 à 30 k€ la première année** |

Critères de sortie :

- 80 % de la collecte automatisée.
- Temps de détection d'une faille exploitée sur l'inventaire inférieur à 24 h. C'est ce qui rend tenables les délais de la politique : 24 h si la faille est critique et exploitée, 72 h si elle est critique sans exploitation ([section 5.1](politique-gestion-vulnerabilites.md)). Le flash d'alerte marque le début de ces délais.
- Au moins un cas concret où la CTI a déclenché une action (correctif avancé, blocage, alerte de sûreté).
- Besoins non couverts identifiés (forums fermés, langues, menace physique) : ils justifient la phase 3.

## Phase 3 : équipe et moyens dédiés (M12 à M36)

**But :** aller chercher la menace là où elle se prépare (canaux Telegram, forums, marchés), avec une équipe formée, du matériel isolé et des identités de légende entretenues.

**Conditions d'entrée :** la revue de fin de phase 2, l'analyse d'impact relative à la protection des données (AIPD) et le cadre juridique renforcé, décrits dans [cadre juridique et OPSEC](plan-action-cti-juridique-opsec.md). La direction décide du lancement et du budget, sur conseil de la GRC.

La suite de la phase 3 est détaillée dans deux autres pages :

- [moyens isolés](plan-action-cti-moyens-isoles.md) : matériel et infrastructure isolés, comptes de légende, Telegram, marchés et forums ;
- [menace physique et partage](plan-action-menace-physique-partage.md) : menace physique, partage et coopération.

### Équipe

| Rôle | Profil | Mission |
|---|---|---|
| Responsable CTI | analyste confirmé, 5 ans et plus | PIR, méthode, relation avec la direction, le juridique et les autorités, validation des diffusions |
| Analyste cyber et dark web | OSINT, cybercriminalité, idéalement russophone | Telegram, sites de fuite, forums, comptes de légende, fournisseur dark web |
| Analyste OT et secteur | connaissance des automates et du SCADA | vulnérabilités OT, hacktivisme industriel, lien avec l'exploitation OT |
| Analyste menace physique (temps partiel ou mutualisé avec la sûreté des sites) | sûreté, renseignement d'origine sources ouvertes | mobilisations, appels à action, drones, lien avec les sites, la gendarmerie et la préfecture |

Les personnes déjà en poste en phases 1 et 2 peuvent être reprises dans cette équipe. Le responsable des vulnérabilités et des correctifs garde la gestion des vulnérabilités et reste le lien avec les exploitations IT et OT.

Prévoir : enquête de moralité à l'embauche, charte signée, formations (OSINT, SANS FOR578, CTI ICS), et un **suivi psychologique** : l'exposition prolongée à des contenus violents ou haineux use les analystes.
