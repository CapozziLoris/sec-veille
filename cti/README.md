# CTI : alimenter les acteurs de menace

Ce dossier est fait pour être complété par l'équipe CTI, sans toucher au code.

- `actors.yml` : un acteur par entrée, classé par `type` selon la typologie des sources de risque d'EBIOS RM (8 valeurs : `etatique` Étatique, `crime-organise` Crime organisé, `terroriste` Terroriste (cybermilices), `activiste` Activiste idéologique, `officine` Officine spécialisée, `amateur` Amateur, `vengeur` Vengeur, `malveillant-pathologique` Malveillant pathologique). Le champ facultatif `examples` liste des noms de groupes réels qui illustrent le type (pas de doublon). La page Acteurs n'affiche que les types rattachés à un scénario de la matrice ou à une détection. Les définitions de la GRC sont dans [docs/editer-acteurs.md](../docs/editer-acteurs.md) et affichées sur la page Acteurs du site.
- Les entrées `status: draft` sont des amorces à valider. Passer à `status: validated` après relecture, avec au moins une source dans `sources`.
- `likelihood` (1 à 4, comme la GRC) pilote une partie du score des détections : à ajuster à chaque revue de risque.
- Le format exact de chaque champ est dans [docs/CONTRAT.md](../docs/CONTRAT.md), section « Acteurs ».
- `risques.yml` (facultatif) : la matrice des risques, un scénario par entrée (probabilité x impact), rédigée avec le service risque. La probabilité d'un scénario est déduite de la `likelihood` maximale de ses acteurs liés (`actors`), sauf valeur imposée : réviser une `likelihood` ici déplace donc les scénarios concernés dans la grille. Guide : [docs/editer-matrice-risques.md](../docs/editer-matrice-risques.md) ; format : [docs/CONTRAT.md](../docs/CONTRAT.md), section 14.

- `techniques.yml` (facultatif) : le catalogue des techniques MITRE ATT&CK (identifiant, nom, tactique, note). Les acteurs et les scénarios ne citent que l'identifiant (`T0855`) ; le catalogue donne le nom affiché sur le site, qui renvoie à la fiche sur attack.mitre.org. Une technique citée mais absente du catalogue donne un avertissement, pas une erreur. Guide : [docs/editer-acteurs.md](../docs/editer-acteurs.md), section « Techniques MITRE ATT&CK et catalogue » ; format : [docs/CONTRAT.md](../docs/CONTRAT.md), section 15.
- Sur le site, la page Acteurs explique comment la vraisemblance est évaluée (démarche : [docs/cti-methode.md](../docs/cti-methode.md)) et offre un export `acteurs.csv`.

Modifier par une pull request, ou directement sur GitHub (bouton crayon). Un contrôle automatique vérifie le format avant fusion.
