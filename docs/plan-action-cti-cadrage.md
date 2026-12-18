# Plan d'action CTI : cadrage et sources

Plan d'action : [vue d'ensemble](plan-action.md)

Cette page porte la thématique du cadrage de la CTI proactive : à quoi elle sert, les questions auxquelles elle répond (PIR), le cycle du renseignement et le panorama des sources. Elle vient du programme de CTI proactive du groupe CTI, adapté à notre contexte (pas d'équipe cyber dédiée, pas de RSSI) et à notre [politique de gestion des vulnérabilités](politique-gestion-vulnerabilites.md), qui fait foi pour les rôles, les délais et les principes.

Pages liées : [phases](plan-action-cti-phases.md), [cadre juridique et OPSEC](plan-action-cti-juridique-opsec.md), [moyens isolés](plan-action-cti-moyens-isoles.md), [menace physique et partage](plan-action-menace-physique-partage.md), [annexes](plan-action-annexes.md).

## 1. Cadrage : à quoi sert la CTI

HydraChems fait aujourd'hui de la veille réactive : l'outil `sec-veille` rapproche l'inventaire des catalogues de vulnérabilités (NVD, KEV, EPSS, CERT-FR). La CTI proactive cherche la menace avant qu'elle ne touche l'entreprise, y compris là où elle se prépare (réseaux sociaux, canaux Telegram, sites de fuite, forums), et couvre aussi la menace physique contre les sites industriels.

### 1.1 Objectifs

- **Anticiper** l'exploitation des vulnérabilités qui touchent notre parc, avant leur publication officielle quand c'est possible (preuves de concept, discussions, ventes d'exploits).
- **Détecter** les menaces qui visent HydraChems ou son secteur : hacktivistes s'en prenant aux systèmes industriels, rançongiciels, espionnage de la R&D.
- **Prévenir** les atteintes physiques aux sites : appels à action contre des sites hydrogène ou chimiques, intrusions, survols de drones, sabotage.
- **Repérer les fuites** : identifiants, documents internes, plans réseau, accès revendus.
- **Éclairer les décisions** : priorités de correction, mesures compensatoires en OT, sûreté des sites, investissements.

### 1.2 Besoins prioritaires en renseignement (PIR)

Les PIR sont les questions auxquelles la CTI doit répondre. La direction, conseillée par la GRC, les valide et les revoit tous les 6 mois. Les destinataires sont des rôles, pas des personnes.

| PIR | Question | Destinataires |
|---|---|---|
| PIR 1 | Quelles vulnérabilités des produits de notre inventaire sont exploitées, ou en passe de l'être (pare-feux OPNsense, Windows Server, Debian, Webmin, Guacamole, logiciels SCADA, automates) ? | responsable des vulnérabilités et des correctifs, supervision, exploitation IT et OT |
| PIR 2 | Quels groupes hacktivistes ou étatiques ciblent les systèmes industriels du secteur énergie, hydrogène et chimie en France et en Europe ? Avec quelles techniques ? | direction (conseillée par la GRC), supervision, exploitation OT |
| PIR 3 | Quels rançongiciels attaquent notre secteur ? HydraChems, ses filiales ou ses fournisseurs apparaissent-ils sur un site de fuite ou dans une vente d'accès ? | direction (conseillée par la GRC), cellule de crise |
| PIR 4 | Des actions physiques sont-elles annoncées ou préparées contre nos sites ou des sites comparables (manifestations, intrusions, sabotage, drones) ? | directeurs de site, sûreté des sites |
| PIR 5 | Des données d'HydraChems circulent-elles (identifiants, documents, plans réseau, code source) ? | direction (conseillée par la GRC), supervision, DPO |
| PIR 6 | La R&D d'Azur-6 fait-elle l'objet d'un intérêt d'espionnage (recrutements ciblés, hameçonnage, campagnes connues) ? | direction R&D, direction |

Sur Azur-6 : ce site figure dans `inventory/sites.yml` mais n'est pas documenté dans le lab. Le PIR 6 reste donc une question de veille, sans équipement à rapprocher pour l'instant.

#### Liens entre les PIR et notre démarche

- **PIR 1** est traité par la politique et par le [plan d'action vulnérabilités](plan-action-vulnerabilites.md) : l'inventaire est la liste des produits surveillés, et la CTI dit quelles vulnérabilités sont exploitées.
- **PIR 2 et 3** s'expriment en **types d'acteurs**, ceux des 8 sources de risque d'EBIOS RM retenues par la GRC (voir [CTI : démarche, sources et évaluation](cti-methode.md)). Ils ne s'expriment pas en liste de groupes nommés.

| PIR | Types d'acteurs concernés (typologie GRC) |
|---|---|
| PIR 2 | activiste idéologique, étatique, terroriste |
| PIR 3 | crime organisé, officine spécialisée (vente d'accès initiaux) |

Les huit types sont : étatique, crime organisé, terroriste, activiste idéologique, officine spécialisée, amateur, vengeur, malveillant pathologique. Les groupes nommés qu'on observe (par exemple des rançongiciels ou des milices pro-russes) servent d'exemples dans la `note` de chaque acteur.

### 1.3 Cycle du renseignement

Toutes les phases suivent le même cycle. Seuls les moyens changent.

1. **Orientation** : les PIR disent quoi chercher.
2. **Collecte** : sources de la section 3.
3. **Traitement** : tri, traduction, dédoublonnage, archivage horodaté.
4. **Analyse** : pertinence pour HydraChems, fiabilité de la source et de l'information (cotation de l'Amirauté, A1 à F6), impact.
5. **Diffusion** : au bon destinataire, avec un niveau de partage TLP (CLEAR, GREEN, AMBER, RED).
6. **Retour** : le destinataire dit si l'information a servi, ce qui ajuste les PIR.

#### Où va le renseignement chez nous

| Sortie de la CTI | Destination dans `sec-veille` et dans la politique |
|---|---|
| Flash d'alerte sous 24 h quand une faille exploitée touche l'inventaire (livrable de la phase 1, voir [phases](plan-action-cti-phases.md)) | point de départ des délais de la politique, section 5.1 : **24 h** si la vulnérabilité est exploitée et critique, **72 h** sinon |
| Acteurs et techniques observés, vraisemblance pour HydraChems | `cti/actors.yml`, par type d'acteur, avec une `note` et des sources datées ; méthode dans [cti-methode.md](cti-methode.md) |
| Scénarios et probabilités | matrice des risques, `cti/risques.yml` |
| Menace physique crédible | sûreté des sites et directeurs de site (voir [menace physique et partage](plan-action-menace-physique-partage.md)) |
| Retour des destinataires | ajuste les PIR, relus tous les 6 mois |

Le retour de la CTI nourrit donc les acteurs et la matrice des risques : une information utile change une vraisemblance, qui change à son tour le score des détections liées à l'acteur.

#### Règles OT pour tout ce qui sort de la CTI

- **Aucun blocage automatique en OT.** Un indicateur de compromission peut bloquer sur les pare-feux IT et de bordure, jamais sur les pare-feux OT : un faux positif y couperait la supervision du process. En OT, l'indicateur crée une alerte et une personne décide.
- **Aucun scan actif en OT** (politique, section 5.5). La surveillance de notre exposition passe par des sources externes (Shodan, Censys, journaux de transparence des certificats), jamais par un scan de nos automates.
- Un correctif OT se pose dans la fenêtre planifiée (politique, section 5.2). Entre deux fenêtres, la réponse à un renseignement est une mesure compensatoire.

## 3. Panorama des sources

La colonne « Phase » dit quand la source entre en service, selon [les phases du programme](plan-action-cti-phases.md). Les listes propres à l'entreprise (noms de domaine, noms de machines, mots-clés d'alerte, plages d'adresses publiques) sont tenues hors du dépôt, qui est public.

| Catégorie | Exemples | Phase |
|---|---|---|
| Avis officiels de vulnérabilités | CERT-FR (avis et alertes), CISA KEV et avis ICS (CSAF), ENISA EUVD, NVD, EPSS | 1 |
| Éditeurs (PSIRT) | Siemens ProductCERT, Schneider Electric, Rockwell, ABB, Microsoft MSRC, OPNsense, Debian Security, Apache | 1 |
| Preuves de concept et exploits | GitHub (recherche de « CVE- » + produit), Exploit-DB, Packet Storm, Nuclei templates, Metasploit | 1 puis 2 |
| Recherche et rapports CTI | Dragos, Claroty Team82, Nozomi Labs, Mandiant, Sekoia, ANSSI (état de la menace), ENISA Threat Landscape | 1 |
| Réseaux sociaux spécialisés | Listes de chercheurs sur X, Mastodon (infosec.exchange), Bluesky, LinkedIn ; Reddit (r/netsec, r/PLC, r/sysadmin) | 1 puis 2 |
| Hacktivisme | Canaux Telegram publics de groupes pro-russes connus pour viser des IHM et automates (NoName057(16), Cyber Army of Russia Reborn et suivants), suivis de revendications | 2 puis 3 |
| Rançongiciels | Agrégateurs de sites de fuite (ransomware.live, RansomLook), puis sites de fuite eux-mêmes en lecture | 1 puis 3 |
| Forums cybercriminels et marchés | Forums russophones et anglophones de vente d'accès initiaux, d'exploits et de bases de données ; marchés de journaux d'infostealers | 3 (via fournisseur) |
| Fuites | Have I Been Pwned (domaine), sites de « paste », recherche de code sur GitHub et GitLab (noms de domaine internes, noms de machines : liste tenue hors du dépôt) | 1 puis 2 |
| Notre propre exposition | Shodan, Censys, journaux de transparence des certificats (typosquatting), DNS passif ; plages d'adresses publiques : liste tenue hors du dépôt | 2 |
| Menace physique | Presse locale des sites, arrêtés préfectoraux, agendas publics de mobilisations, réseaux sociaux publics, retours des gardiens et de la sûreté | 1 puis 3 |
| Partage entre pairs | EE-ISAC (énergie), CERT-FR, InterCERT France, CLUSIF, communautés MISP, référents sûreté de la gendarmerie | 2 |

Les sources officielles priment sur un article qui les reprend, et chaque source retenue est cotée (fiabilité et crédibilité). La démarche de lecture, les sources déjà lues et leurs limites sont dans [cti-methode.md](cti-methode.md). Le partage entre pairs est détaillé dans [menace physique et partage](plan-action-menace-physique-partage.md).
