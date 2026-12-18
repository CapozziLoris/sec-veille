# Plan d'action CTI : moyens isolés, comptes de légende, Telegram et forums

Plan d'action : [vue d'ensemble](plan-action.md)

Cette page décrit les moyens de la phase 3 de la CTI : matériel et réseau isolés, comptes de légende, accès à Telegram, aux marchés et aux forums, d'après le programme de CTI proactive du groupe CTI, adapté à notre contexte. Elle prolonge la [phase 3 décrite dans les trois phases](plan-action-cti-phases.md).

Rien de ce qui suit ne commence avant la revue de fin de phase 2, l'analyse d'impact relative à la protection des données (AIPD) et la validation du cadre juridique par la direction juridique et le DPO. Les interdits et les autorisations sont dans le [cadre juridique et OPSEC](plan-action-cti-juridique-opsec.md) : ils priment sur tout ce qui est écrit ici. Le budget récapitulatif est dans la [vue d'ensemble](plan-action.md) ; les coûts de cette page sont des ordres de grandeur.

## Matériel et infrastructure isolés

| Élément | Détail | Coût indicatif |
|---|---|---|
| Postes dédiés | 1 portable par analyste, hors domaine, chiffré, **jamais connecté au réseau de l'entreprise** | 4 × 1,5 à 2 k€ |
| Machines virtuelles jetables | une VM par activité ou par identité (Whonix, Tails, Linux durci), restaurée depuis un instantané propre après chaque session | inclus |
| Ligne Internet séparée | box 4G/5G ou fibre au nom d'une structure neutre, sans lien avec les adresses de l'entreprise | 50 à 100 € par mois |
| Anonymisation réseau | VPN commerciaux, proxys résidentiels, Tor ; une sortie différente par identité | 1 à 3 k€ par an |
| Téléphones dédiés | un smartphone durci par identité de légende (applications de messagerie), plus un pour le compte technique | 5 à 6 × 300 à 500 € |
| Numéros de téléphone | cartes SIM acquises légalement par l'entreprise (identité vérifiée en France) ou numéros virtuels ; chaque numéro reste attaché à une seule identité | 20 à 40 € par mois chacun |
| Bac à sable de maliciels | serveur isolé (CAPE ou équivalent) pour ouvrir fichiers et échantillons | 3 à 5 k€ |
| Stockage des preuves | archivage chiffré et horodaté (captures, messages, empreintes) | 1 à 2 k€ |
| Coffre-fort de mots de passe | séparé de celui de l'entreprise, une entrée par identité | moins de 1 k€ par an |
| Local | pièce fermée ou zone dédiée, écrans non visibles depuis l'extérieur | existant |

Cette infrastructure est séparée de celle de `sec-veille` et du SIEM. Les rapports qui en sortent rejoignent la CTI de l'entreprise après relecture par le responsable CTI, avec un niveau TLP (voir le [cadrage](plan-action-cti-cadrage.md)).

## Comptes de légende

Un compte de légende (« sock puppet ») est une identité fictive qui permet de lire des espaces fermés sans révéler l'intérêt de l'entreprise. Il est **crédible** seulement s'il a de l'ancienneté et une vie cohérente.

### Règles de création

- Identité **inventée** : jamais celle d'une personne réelle, jamais une photo volée. Une image générée est acceptable si elle n'imite personne.
- Une **fiche de légende** par identité (voir les [annexes](plan-action-annexes.md)) : histoire, centres d'intérêt, langue, fuseau horaire, style d'écriture.
- **Cloisonnement strict :** une identité = un téléphone, une VM, une adresse e-mail, une sortie réseau, un horaire. Aucun croisement entre identités, ni avec la vie personnelle de l'analyste.
- Création et fermeture **validées** par le responsable CTI et tracées.

### Entretien permanent

- Activité régulière et anodine (lectures, abonnements, quelques publications neutres sur des centres d'intérêt cohérents) selon un calendrier tenu dans la fiche.
- Commencer l'incubation **6 à 12 mois** avant d'en avoir besoin, donc dès la phase 2 (voir [les trois phases](plan-action-cti-phases.md)).
- Prévoir 2 à 3 identités par plateforme importante : une identité peut être « grillée » à tout moment.
- Temps à prévoir : 2 à 4 heures par semaine pour l'ensemble des identités.

### Limites d'usage

- **Lecture passive par défaut.** Toute interaction (message privé, réponse, demande d'entrée dans un groupe fermé) est validée au cas par cas et tracée.
- Aucune contribution illégale, aucun achat, aucune incitation : voir le [cadre juridique et OPSEC](plan-action-cti-juridique-opsec.md).
- Une identité compromise est fermée, ses équipements réinitialisés, et l'incident analysé.

## Telegram, marchés et forums

**Ce qui est réaliste pour une entreprise :**

| Espace | Accès | Qui s'en charge |
|---|---|---|
| Canaux Telegram publics (hacktivistes, revendications, fuites) | lecture directe avec un compte de légende sur téléphone dédié, archivage automatique | équipe interne |
| Groupes Telegram semi-fermés (lien d'invitation) | entrée possible avec un compte de légende ancien, après validation, en lecture seule | équipe interne |
| Sites de fuite de rançongiciels (réseau Tor) | consultation depuis une VM jetable, sans rien télécharger d'autre que des captures | équipe interne |
| Forums cybercriminels fermés et marchés | entrée sur cooptation, dépôt d'argent ou réputation : **impossible sans enfreindre le cadre juridique** | **fournisseur de CTI** spécialisé (Flare, KELA, Intel 471, Recorded Future, Sekoia...), qui a déjà ces accès et fournit des alertes sur nos mots-clés |
| Marchés de journaux d'infostealers | recherche de nos domaines dans les journaux revendus | fournisseur de CTI |

Les mots-clés fournis au prestataire (noms de domaine, noms de machines, noms de l'entreprise et des sites) sont tenus hors du dépôt, qui est public.

> Le modèle **hybride** (équipe interne pour l'ouvert et le semi-ouvert, fournisseur pour le fermé) est le plus courant et le plus sûr juridiquement. Pour un budget moyen, un fournisseur de surveillance du dark web coûte entre 25 et 80 k€ par an selon le périmètre.

### En cas de découverte

Accès à l'entreprise en vente, données en fuite, revendication :

1. alerte immédiate à la direction et à l'exploitation, avec le DPO si des données personnelles sont en cause ;
2. ouverture d'un incident par la supervision (SOC interne ou prestataire, selon la décision de la direction) ;
3. conservation des preuves ;
4. information du DPO (fuite de données personnelles : notification à la CNIL sous 72 h si nécessaire) et des autorités.

L'équipe CTI ne contacte jamais le vendeur. Toute négociation relève de la cellule de crise, avec avocat et assureur.
