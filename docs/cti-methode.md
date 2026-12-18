# CTI : démarche, sources et évaluation

Cette page explique d'où viennent les acteurs de `cti/actors.yml` et comment on évalue leur vraisemblance. Elle sert à la CTI et à la GRC pour relire, contester ou compléter.

## Typologie : les 8 sources de risque d'EBIOS RM

Sur demande de la GRC (17/12/2026), les acteurs suivent la typologie des sources de risque d'EBIOS RM, et non plus une liste de groupes nommés. Chaque acteur regroupe les groupes réels qui l'illustrent, détaillés dans sa `note` avec leurs sources.

| Acteur | Définition (GRC) | Groupes et sources rattachés | Vraisemblance |
|---|---|---|---|
| Étatique | Agences et services de renseignement : professionnels, durables, failles inconnues, chaîne d'approvisionnement | Sandworm, Dragonfly, Volt Typhoon, XENOTIME | 4 (consigne GRC) |
| Crime organisé | Mafias, gangs : rançongiciel, fraude, botnets | Rançongiciels visant l'industrie (Dragos), CVE du KEV | 4 |
| Terroriste | Attaques peu sophistiquées mais déterminées, déstabiliser ou détruire | Milices pro-russes (barrage norvégien) | 3 |
| Activiste idéologique | Hacktivistes : porter un message | CyberAv3ngers (Unitronics) | 2 |
| Officine spécialisée | Cybermercenaires : vendent outils ou accès | Courtiers en accès initiaux (SYLVANITE, Ivanti EPMM) | 3 |
| Amateur | Amusement, reconnaissance, kits en ligne | Profil générique GRC, sans source | 2 |
| Vengeur | Salarié licencié, prestataire mécontent | Profil générique GRC, sans source | 2 |
| Malveillant pathologique | Concurrent déloyal, escroc, client malhonnête | Profil générique GRC, sans source | 2 |

Statut : tous les acteurs et tous les scénarios de la matrice sont en `validated` depuis le retour de la GRC du 17/12/2026. C'est une validation provisoire, à revoir à la prochaine revue.

## Démarche

1. **Sources.** On part des avis officiels (CISA, MITRE ATT&CK, CERT nationaux, éditeurs), puis des bilans sectoriels (Dragos), puis de la presse spécialisée. Une source officielle prime sur un article qui la reprend.
2. **Lecture.** Chaque page citée est lue en entier quand l'outil le permet. Quand la page est tronquée, vide ou bloquée, on le note dans le tableau ci-dessous et on ne reprend rien qui ne soit pas dans la partie lue.
3. **Reprise.** Un champ (`techniques`, `exploited_cves`, `targets`) n'est rempli que si une source le dit. Les doutes et les attributions contestées sont écrits dans `note`. Les CVE sont recoupées avec le catalogue KEV de notre propre flux.
4. **Statut.** Un acteur est `validated` quand la CTI a relu et que le service risque a fixé la vraisemblance, avec au moins une source (c'est une règle du validateur). Les acteurs génériques de la GRC (amateur, vengeur, malveillant pathologique) citent la typologie de la GRC comme source.

## Comment la vraisemblance est évaluée

`likelihood` (1 à 4, comme la GRC) est un **jugement pour HydraChems**, pas une donnée des sources. On la pose avec trois critères, les mêmes que ceux du groupe CTI de la GRC :

| Critère | Question |
|---|---|
| Motivation | L'acteur vise-t-il l'énergie, l'hydrogène ou la chimie, ou toute industrie exposée ? |
| Ressources | A-t-il les moyens de s'attaquer à de l'OT (techniques ICS documentées) ? |
| Activité | Des campagnes datées, récentes, en Europe ou contre des cibles comparables ? |

Chaque valeur doit pouvoir se justifier par une source datée dans `note`. Elle alimente deux choses : le score des détections liées à l'acteur (`config/risk.yml`) et la probabilité des scénarios de la matrice des risques (`cti/risques.yml`). Le service risque peut imposer une autre probabilité sur un scénario.

Les échelles sont alignées sur la GRC (1 à 4, EBIOS RM). Les valeurs viennent du croisement de nos sources et des cotations du groupe CTI de la GRC (CTI-02 et CTI-07) ; en cas d'écart, la note de l'acteur le dit.

## Sources lues

Lecture : **complète** (page lue jusqu'au bout), **partielle** (texte tronqué par l'outil de lecture), **non lue** (page vide ou bloquée).

| Source | Date | Lecture | Sert pour |
|---|---|---|---|
| CISA, avis AA24-038A | 07/02/2024 | partielle | Volt Typhoon, CVE-2022-42475 |
| CISA, avis AA23-335A | 01/12/2023, révisé 18/12/2024 | partielle | CyberAv3ngers |
| CISA, catalogue KEV (notre flux) | 17/12/2026 | complète | CVE, usage par rançongiciels |
| CISA, bulletin WSUS CVE-2025-59287 | 24/10/2025 | complète | WSUS de ter-up01 |
| MITRE G0088, S1009, S1072, C0030 | ATT&CK v20.1 | complète | XENOTIME, TRITON, Industroyer2 |
| MITRE G0034, G1017 | ATT&CK v20.1 | partielle | Sandworm, Volt Typhoon |
| MITRE, 41 pages de techniques, avec mesures de protection | ATT&CK v20.1, relevé du 18/12/2026 | complète ; T0855 et T0812 redirigent vers T1692.001 et T1694.001 | catalogue `cti/techniques.yml` |
| Dragos, bilan 2025 | 17/02/2026 | complète | rançongiciels, SYLVANITE, VOLTZITE |
| Dragos, fiche XENOTIME | sans date | complète | XENOTIME |
| Mandiant, TRITON | 14/12/2017 | complète | chemin d'attaque vers le SIS |
| Trend Micro, second site TRITON | 11/04/2019 | complète | XENOTIME |
| MIT Technology Review, TRITON | 05/03/2019 | complète | XENOTIME |
| CERT Polska, incident énergie | 30/01/2026 | page complète, PDF non lu | Pologne, décembre 2025 |
| Help Net Security, Pologne | 06/02/2026 | complète | Pologne, VPN sans MFA |
| Help Net Security, rapport Dragos | 17/02/2026 | complète | KAMACITE, SYLVANITE |
| Hackread, barrage norvégien | 14/08/2025 | complète | hacktivistes pro-russes |
| TechCrunch, Suède | 15/04/2026 | complète | attribution russe |
| BankInfoSecurity, alerte CISA et FBI | 25/09/2026 | complète | prestataires ; l'avis original n'a pas été lu |
| GovInfoSecurity, ENISA | 29/09/2026 | partielle | hacktivisme, chiffres à confirmer |
| Group-IB, OT et ICS | 10/06/2026 | partielle | accès initiaux, article commercial |
| ANSSI, Panorama 2025 | 11/03/2026 | non lue | à lire dans un navigateur |
| SecurityWeek, Infosecurity Magazine, The Hacker News, dig.watch | | non lues (accès refusé) | |
| Waterfall, rapport 2026 | | partielle, sans le passage sur JLR | à confirmer |

## Des techniques aux actions

Les actions CTI viennent uniquement de MITRE ATT&CK for ICS, sans avis de notre part.

1. Chaque acteur et chaque scénario de risque cite des techniques ATT&CK for ICS (pages [Acteurs](acteurs.html) et [Matrice des risques](matrice-risques.html)). Une technique n'est inscrite que si une source le dit : pour six types de sources de risque, MITRE ne documente aucune technique ICS, et la liste reste vide.
2. Le catalogue `cti/techniques.yml` recopie, pour chaque technique, le tableau « Mitigations » de sa page MITRE (identifiant, nom, résumé court) et les stratégies de détection, avec la date d'import (`imported`, version `attack_version`) et la date de notre analyse (`reviewed`).
3. La page [Actions CTI](actions-cti.html) regroupe sans doublon les mesures de chaque acteur et scénario, triées par nombre de techniques couvertes (export `actions-cti.csv`). La mesure M0816 (« limited or not effective ») n'est pas comptée comme une action.
4. Les actions retenues, leur porteur et le calendrier sont dans le [plan d'action CTI](plan-action-cti-actions.md).

## Limites

- Shodan n'a pas été utilisé (voir le [plan d'action CTI](plan-action-cti-actions.md)) : on ne sait pas si des équipements sont exposés.
- Les attributions (qui a fait quoi) sont des hypothèses d'analystes, pas des preuves : elles sont signalées comme telles dans `note`.
- Certains identifiants de techniques ICS ont changé dans ATT&CK v20 (T1692.001 remplace T0855 et T1694.001 remplace T0812, d'après les redirections du site MITRE). Vérifier sur attack.mitre.org avant de citer un identifiant.
- L'acteur d'espionnage industriel (vol de R&D) vient du groupe CTI de la GRC : sa source, le Panorama ANSSI, n'a pas pu être lue par nos outils, il reste à sourcer.
