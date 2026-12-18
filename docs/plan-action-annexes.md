# Plan d'action : annexes

Plan d'action : [vue d'ensemble](plan-action.md)

Cette page réunit les annexes du plan d'action CTI : modèle de fiche de renseignement, liste de contrôle OPSEC, modèle de fiche de légende, et le tableau d'équivalence des rôles. Elle vient du programme de CTI proactive du groupe CTI, adapté à notre contexte. Les annexes A à C sont des modèles vides : une fiche remplie ne va jamais dans ce dépôt public.

Pages liées : [cadrage et sources](plan-action-cti-cadrage.md), [cadre juridique et OPSEC](plan-action-cti-juridique-opsec.md), [phases](plan-action-cti-phases.md), [moyens isolés](plan-action-cti-moyens-isoles.md).

## A. Modèle de fiche de renseignement

| Champ | Contenu |
|---|---|
| Référence et date | CTI-2027-001, date et heure de collecte |
| PIR concernée | PIR 1 à 6 (voir [cadrage](plan-action-cti-cadrage.md)) |
| Résumé | 3 lignes maximum : quoi, qui, quel impact pour HydraChems |
| Source et cotation | Source (sans dévoiler l'identité de légende utilisée), fiabilité A à F, crédibilité 1 à 6 |
| Éléments techniques | CVE, produits et versions, indicateurs, techniques MITRE ATT&CK |
| Équipements ou sites concernés | Identifiants de l'inventaire, sites |
| Recommandation | Action proposée et délai. Pour une vulnérabilité exploitée sur un équipement de l'inventaire, le délai est celui de la politique (24 h si critique, 72 h sinon, section 5.1) ; en OT, mesure compensatoire puis fenêtre planifiée |
| Diffusion | Destinataires et niveau TLP (AMBER au minimum, voir [cadre OPSEC](plan-action-cti-juridique-opsec.md)) |
| Retour | Action menée par le destinataire. Un retour utile met à jour `cti/actors.yml` et la matrice des risques (`cti/risques.yml`) |

## B. Liste de contrôle OPSEC avant une session

- Poste dédié, hors réseau de l'entreprise ; VM restaurée depuis un instantané propre.
- Sortie réseau propre à l'identité utilisée ; vérification de l'adresse IP visible.
- Bonne identité, bon téléphone, bon horaire ; aucun autre compte ouvert.
- Journal d'activité ouvert ; capture et archivage horodaté prêts.
- Fin de session : export des preuves, fermeture, restauration de la VM.

Cette liste concerne surtout la phase 3 et ses [moyens isolés](plan-action-cti-moyens-isoles.md).

## C. Modèle de fiche de légende

| Champ | Contenu |
|---|---|
| Nom d'usage et pseudonymes | Inventés, vérifiés comme ne correspondant à personne de connu |
| Histoire | Âge, pays, métier supposé, centres d'intérêt, langue et niveau |
| Moyens attachés | Téléphone, numéro, adresse e-mail, VM, sortie réseau |
| Plateformes et comptes | Liste, dates de création |
| Calendrier d'entretien | Activités prévues et réalisées |
| Interactions validées | Date, objet, validateur |
| Statut | En incubation, active, grillée, fermée |

## D. Équivalence des rôles

Le programme du groupe CTI suppose un RSSI et un SOC. Notre contexte n'a ni l'un ni l'autre, et pas d'équipe cyber dédiée. Ce tableau donne, pour chaque rôle de la source, le rôle qui le remplace dans nos documents. Les rôles sont ceux de la [politique de gestion des vulnérabilités](politique-gestion-vulnerabilites.md) (section 4).

| Rôle de la source | Rôle dans notre contexte |
|---|---|
| RSSI | Direction, conseillée par la GRC. Elle valide les PIR, le cadre juridique et la charte, et porte le risque. |
| SOC | Supervision (SOC interne ou prestataire, selon la décision de la direction). |
| Analyste de la phase 1, issu du SOC ou du groupe veille | Responsable des vulnérabilités et des correctifs (poste dédié à créer), qui consacre à la CTI le temps restant après les vulnérabilités (au minimum un mi-temps pour les vulnérabilités). Tant que le poste n'existe pas, le groupe veille et les référents IT et OT assurent l'intérim. |
| Direction (revue annuelle du programme) | Direction, conseillée par la GRC. |
| DPO | DPO (inchangé). |
| Direction juridique | Direction juridique (inchangé). |
| Sûreté des sites, directeurs de site | Sûreté des sites, directeurs de site (inchangés). |
| Exploitation IT, exploitation OT | Exploitation IT, exploitation OT (inchangées). L'exploitation OT travaille avec l'intégrateur. |
| Direction R&D | Direction R&D (inchangée, pour le PIR 6). |
| Cellule de crise | Cellule de crise (inchangée). |
| Responsable CTI et équipe CTI de la phase 3 | Responsable CTI (phase 3), avec ses analystes (inchangés). |
