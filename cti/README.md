# CTI : alimenter les acteurs de menace

Ce dossier est fait pour être complété par l'équipe CTI, sans toucher au code.

- `actors.yml` : un acteur par entrée (groupe, famille de ransomware, vecteur comme le prestataire de maintenance).
- Les entrées `status: draft` sont des amorces à valider. Passer à `status: validated` après relecture, avec au moins une source dans `sources`.
- `likelihood` (1 à 5) pilote une partie du score des détections : à ajuster à chaque revue de risque.
- Le format exact de chaque champ est dans [docs/CONTRAT.md](../docs/CONTRAT.md), section « Acteurs ».
- `risques.yml` (facultatif) : la matrice des risques, un scénario par entrée (probabilité x impact), rédigée avec le service risque. La probabilité d'un scénario est déduite de la `likelihood` maximale de ses acteurs liés (`actors`), sauf valeur imposée : réviser une `likelihood` ici déplace donc les scénarios concernés dans la grille. Guide : [docs/editer-matrice-risques.md](../docs/editer-matrice-risques.md) ; format : [docs/CONTRAT.md](../docs/CONTRAT.md), section 14.

Modifier par une pull request, ou directement sur GitHub (bouton crayon). Un contrôle automatique vérifie le format avant fusion.
