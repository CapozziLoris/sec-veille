# Plan d'action CTI : cadre juridique, éthique et OPSEC

Plan d'action : [vue d'ensemble](plan-action.md)

Cette page porte la thématique du cadre juridique, du RGPD, de la menace physique et du militantisme, et des règles d'OPSEC de la CTI proactive. Elle vient du programme de CTI proactive du groupe CTI, adapté à notre contexte (pas d'équipe cyber dédiée, pas de RSSI).

Pages liées : [cadrage et sources](plan-action-cti-cadrage.md), [phases](plan-action-cti-phases.md), [moyens isolés](plan-action-cti-moyens-isoles.md), [menace physique et partage](plan-action-menace-physique-partage.md), [annexes](plan-action-annexes.md), [politique de gestion des vulnérabilités](politique-gestion-vulnerabilites.md).

## 2. Cadre juridique, éthique et OPSEC

La CTI proactive touche à des zones sensibles : comptes sous fausse identité, canaux criminels, surveillance de militants. Ce cadre est validé par la direction juridique et le DPO **avant** la phase 1, puis approuvé par la direction, conseillée par la GRC. Il est renforcé avant la phase 3.

### Qui valide et qui porte quoi

La direction porte le risque, comme dans la politique de gestion des vulnérabilités. La GRC la conseille.

| Rôle | Place dans le cadre |
|---|---|
| Direction, conseillée par la GRC | valide les PIR, le cadre juridique et la charte ; fait la revue annuelle du programme |
| Direction juridique | valide le cadre juridique avant la phase 1, puis avant la phase 3 |
| DPO | valide le cadre juridique, tient le registre, conduit l'analyse d'impact (AIPD) avant la phase 3, contrôle le périmètre |
| Responsable CTI (phase 3) | valide la création et la fermeture des comptes de légende, valide les interactions et les diffusions |
| Sûreté des sites | reçoit toute information sur une menace physique crédible |
| Cellule de crise | négocie, si c'est décidé, avec un groupe de rançongiciel (avec avocat et assureur) ; jamais l'équipe CTI |
| Analyste CTI | signe la charte |

### Autorisé et interdit

| Autorisé | Interdit |
|---|---|
| Lire des sources ouvertes : sites officiels, presse, réseaux sociaux publics, canaux Telegram publics | Acheter des données volées, même « pour vérifier » : c'est du **recel** (article 321-1 du Code pénal) |
| Observer passivement des forums et sites de fuite accessibles sans transaction ni contribution | Accéder à un système sans autorisation ou réutiliser des identifiants trouvés (articles 323-1 et suivants) |
| Utiliser des comptes de légende pour lire, selon une charte validée | Usurper l'identité d'une personne réelle (article 226-4-1) ou d'une autre entreprise |
| S'abonner à un fournisseur de CTI qui a déjà accès aux forums fermés | Inciter à commettre une infraction, fournir des outils, contribuer à un forum criminel pour gagner en réputation |
| Signaler aux autorités (CERT-FR, Pharos, gendarmerie ou police, DGSI pour l'espionnage) | Négocier avec un groupe de rançongiciel depuis l'équipe CTI (c'est le rôle de la cellule de crise, avec avocat et assureur) |
| Collecter des informations sur une menace précise contre un site | Ficher des personnes pour leurs opinions politiques, syndicales ou religieuses (article 9 du RGPD) |
| Analyser un échantillon de maliciel dans un bac à sable isolé | Mener une action offensive (« hack-back ») contre un attaquant |

Deux règles du même esprit viennent de notre politique. La CTI ne scanne jamais activement l'OT (politique, section 5.5) : la surveillance de notre exposition se fait par des sources externes. Et elle ne bloque jamais automatiquement en OT : un indicateur crée une alerte, une personne décide.

### 2.1 Données personnelles (RGPD)

- Inscrire le traitement « CTI » au registre, avec sa finalité : protéger les systèmes et les sites.
- Réaliser une **analyse d'impact (AIPD)** avant la phase 3 : collecte large, données sensibles possibles, personnes non informées.
- Minimiser : on suit une **menace** (un appel à action, une revendication, un acteur malveillant), pas des individus pour ce qu'ils pensent.
- Durées de conservation définies (par exemple 12 mois pour les données brutes, plus longtemps pour les rapports anonymisés).

### 2.2 Menace physique et militantisme

Manifester ou militer contre l'hydrogène ou la chimie est légal. La CTI ne s'intéresse qu'aux **appels à commettre une atteinte** contre un site (intrusion, sabotage, dégradation) et aux informations utiles à la sûreté (date, lieu, ampleur). Toute information sur une menace physique crédible est transmise à la sûreté du site, qui fait le lien avec la gendarmerie ou la police et la préfecture.

Le suivi de la menace physique est décrit dans [menace physique et partage](plan-action-menace-physique-partage.md).

### 2.3 Règles d'OPSEC de base

- Ne jamais consulter une source hostile depuis le réseau ou un compte d'HydraChems : l'adversaire verrait qui le regarde.
- Ne jamais ouvrir un fichier téléchargé hors d'un bac à sable isolé.
- Tenir un **journal d'activité** : qui a consulté quoi, quand, avec quel compte. Il protège l'analyste et l'entreprise en cas de contrôle.
- Protéger la CTI elle-même : les rapports, inventaires et PIR sont TLP:AMBER au minimum.

#### Le dépôt public et le dépôt de production

Le dépôt `sec-veille` est public parce que c'est un TP. Il montre le risque inverse de ce qu'on veut en production.

- **En production**, les PIR, les rapports de CTI et les inventaires vivent dans un **dépôt privé**, au niveau **TLP:AMBER au minimum**, avec un stockage chiffré et un accès limité aux rôles qui en ont besoin.
- **Dans le dépôt public**, aucune liste de noms de domaine internes, aucun mot-clé d'alerte propre à l'entreprise, aucune plage d'adresses IP, aucune fiche de légende remplie. Ces listes sont tenues hors du dépôt.
- Les exemples de la fiche de renseignement et de la liste de contrôle ([annexes](plan-action-annexes.md)) restent des modèles vides.

## Risques propres à ce cadre

Ces risques reprennent ceux du programme qui touchent au cadre juridique et à l'OPSEC.

| Risque | Mesure |
|---|---|
| Infraction involontaire (recel, accès frauduleux, incitation) | Cadre juridique validé, charte signée, interactions validées, fournisseur pour les espaces fermés |
| Fuite de la CTI elle-même | Classement TLP, stockage chiffré, dépôts privés |
| Atteinte à la réputation (surveillance perçue de militants) | Périmètre limité aux menaces d'atteinte, AIPD, contrôle du DPO |
