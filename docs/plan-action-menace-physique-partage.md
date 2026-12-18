# Plan d'action CTI : menace physique, partage et coopération

Plan d'action : [vue d'ensemble](plan-action.md)

Cette page décrit deux volets de la phase 3 de la CTI : le suivi de la menace physique contre les sites, et le partage avec les pairs et les autorités, d'après le programme de CTI proactive du groupe CTI, adapté à notre contexte. Les notes mensuelles de menace physique existent déjà dès la phase 1 (voir [les trois phases](plan-action-cti-phases.md)) ; la phase 3 leur donne un analyste et des sources plus larges.

## Menace physique

- Veille sur les appels publics à action contre les sites hydrogène et chimiques, en France et chez les voisins européens (les modes d'action se diffusent).
- Calendrier des événements sensibles : débats publics, enquêtes publiques, inaugurations, transports de matières dangereuses.
- Signalements de survols de drones et de repérages autour des sites, croisés avec les retours des gardiens.
- Diffusion aux directeurs de site et à la sûreté des sites ; relais vers la gendarmerie (référents sûreté) et la préfecture.
- Rappel : aucune surveillance d'individus pour leurs opinions ; seules les menaces d'atteinte sont suivies. Le cadre est dans le [cadre juridique et OPSEC](plan-action-cti-juridique-opsec.md) (menace physique et militantisme, données personnelles) et les sources utiles sont listées dans le [cadrage](plan-action-cti-cadrage.md).

Les résultats alimentent les acteurs de `cti/actors.yml` qui relèvent de la menace physique (par exemple l'activiste idéologique et le terroriste, dans la typologie EBIOS RM de la GRC décrite dans [cti-methode.md](cti-methode.md)) et la matrice des risques.

Une information crédible sur une menace physique ne passe pas par le circuit des vulnérabilités : elle va aux directeurs de site et à la sûreté des sites, puis à la direction. Elle ne déclenche pas de délai de correctif, mais, quand elle vise un équipement OT, elle peut conduire à renforcer les mesures compensatoires de la [politique](politique-gestion-vulnerabilites.md) (section 5.2).

## Partage et coopération

- Membre actif d'un ISAC du secteur énergie, avec échange d'indicateurs par MISP.
- Relation suivie avec le CERT-FR et l'ANSSI (secteur énergie, entité concernée par NIS2).
- Échanges avec les CERT des fournisseurs et intégrateurs OT.

Les échanges se font avec un niveau de partage TLP (CLEAR, GREEN, AMBER, RED), défini dans le [cadrage](plan-action-cti-cadrage.md). Ce qui sort de l'entreprise est relu par le responsable CTI en phase 3, et par la GRC avant cela. Rien de ce qui est interne (inventaire détaillé, noms de machines, listes de mots-clés) ne part vers l'extérieur sans accord de la direction.
