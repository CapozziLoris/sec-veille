# Lire les pages

Les pages sont générées par l'outil dans `site/` et servies en HTTPS sur la VM (adresse et mot de passe donnés par l'équipe qui l'installe). Elles se lisent dans un navigateur, sans JavaScript pour l'essentiel, et ne chargent rien depuis Internet.

Ce document décrit les pages prévues par le contrat de l'outil (`docs/CONTRAT.md`, section 10). Les intitulés exacts peuvent différer légèrement : en cas de doute, la page d'aide du site fait foi.

## Ce que nous allons faire

Lire l'accueil, ouvrir une détection, comprendre son score et savoir si les données sont fraîches.

## 1. Le bandeau de fraîcheur

En tête de chaque page, un bandeau signale toute source de veille en retard ou en échec. Une source est « en retard » quand sa dernière récupération réussie date de plus de `stale_after_hours` (voir `config/sources.yml`). Tant que ce bandeau est rouge, les détections peuvent être incomplètes : on le lit avant de conclure qu'il n'y a rien. Le détail est dans la page d'état des sources.

## 2. L'accueil : « à regarder maintenant »

Les détections ouvertes les plus prioritaires, les compteurs par priorité (`critique`, `elevee`, `moyenne`, `faible`) et le nombre d'angles morts.

## 3. Une détection

Une détection est un couple (vulnérabilité, composant d'un équipement). Sa fiche indique :

- **Pertinence** : **A, touché** : la version du composant est dans une plage affectée ; **B, à vérifier** : le produit correspond mais la version est inconnue ou non comparable ; **C, mention** : le produit est seulement cité (avis sans CVE). Une version connue hors des plages affectées ne produit aucune détection.
- **Score et priorité** : de 0 à 100. Le détail (exploitation, sévérité, criticité de l'équipement, exposition, acteurs, multiplicateur de pertinence) est affiché pour que le score soit vérifiable. Les poids se règlent dans `config/risk.yml` ([editer-parametres-risque.md](editer-parametres-risque.md)).
- **Exploitation** : présence dans les catalogues KEV de la CISA et de l'ENISA, probabilité EPSS, usage par des ransomwares (voir [sources.md](sources.md) pour la différence entre ces sources).
- **Acteurs** : acteurs de menace rattachés et pourquoi ; ceux en brouillon sont marqués « à valider » (voir [editer-acteurs.md](editer-acteurs.md)).
- **Action** : `patch` (IT patchable), `maintenance_window` (OT patchable ou inconnu : fenêtre de maintenance planifiée), `compensate` (équipement non patchable : segmentation, filtrage, correctif virtuel, supervision), `investigate` (pertinence B ou C : vérifier d'abord). Avec un délai cible quand la politique en prévoit un.
- **Statut de remédiation** : celui de `remediation/status.yml` ([remediation.md](remediation.md)).
- **Première apparition** : date à laquelle l'outil a vu le couple pour la première fois.

## 4. Les autres pages

| Page | Contenu |
|---|---|
| Détections | tableau filtrable par priorité, site, zone, statut, acteur, paginé (50 lignes par page) ; export `findings.csv` |
| Équipements | liste paginée (50 par page), avec recherche, filtre IT/OT et filtre par site |
| Équipement | composants, détections, angles morts d'un équipement |
| Sites et zones | l'inventaire vu par site et par zone |
| Acteurs | les acteurs, leur statut (brouillon ou validé), leur vraisemblance, leurs techniques MITRE ATT&CK, leurs sources citées (liens cliquables), leur dernière revue et les détections qu'ils visent ; un bloc rappelle comment la vraisemblance est évaluée ; un encadré repliable « Typologie des sources de risque (EBIOS RM) » donne les huit types d'acteur avec leur définition, et la fiche d'un acteur rappelle la définition de son type ; export `acteurs.csv`. Voir ci-dessous |
| Techniques | une ligne par technique MITRE ATT&CK : identifiant (lien vers attack.mitre.org), nom, tactique, mesures MITRE, acteurs qui l'utilisent, scénarios de la matrice des risques concernés ; en tête, la version d'ATT&CK et la date d'import. Voir ci-dessous |
| Actions CTI | les mesures MITRE regroupées par acteur et par scénario de risque, avec la date d'analyse de chacun ; export `actions-cti.csv`. Voir ci-dessous |
| Matrice des risques | grille 4 x 4 probabilité x impact des scénarios de `cti/risques.yml`, tableau des scénarios (acteurs liés, équipements, détections ouvertes et exploitées, angles morts du périmètre), détail de chaque scénario, export `matrice-risques.csv` pour la GRC. Absente tant que le fichier n'existe pas : la page le dit. Voir ci-dessous |
| Angles morts | composants sans éditeur ni produit, relevés anciens, équipements sans composant, **versions inconnues** (nombre de vulnérabilités potentielles non listées, hors exploitées) : c'est la qualité de l'inventaire |
| Sources | état de chaque source : dernier succès, âge, nombre d'enregistrements, erreur éventuelle |
| Paramètres de risque | les poids et seuils en vigueur |
| Aide | liens vers cette documentation |

### La pagination des tableaux

Les tableaux de détections (page Détections, fiches équipement, site et acteur, accueil) et la liste des équipements affichent **50 lignes par page**. Sous le tableau, une barre donne :

- le sélecteur « Éléments par page » (25, 50, 100, 200 ou Tout) ;
- les boutons Première, Précédente, Suivante, Dernière ;
- la position, par exemple « Page 2 sur 14, 51 à 100 sur 690 ».

Sur la page Détections et la liste des équipements, la pagination ne compte que les lignes qui correspondent aux filtres, et le compteur au-dessus dit « N détection(s) correspondent aux filtres, sur M ». Changer un filtre, la recherche, le tri ou la taille de page ramène à la page 1 ; le tri porte sur toutes les lignes, pas seulement la page affichée. Un tableau de 25 lignes ou moins n'a pas de barre.

Le choix du nombre d'éléments par page est mémorisé dans le navigateur (clé `secveille.pageSize` du stockage local) et vaut pour tous les tableaux. On peut aussi le forcer dans l'adresse : `detections.html?per=100` (valeurs 25, 50, 100, 200 ou `all`) et `detections.html?page=3`, en combinaison avec les filtres (`?priority=critique&per=25&page=2`). Sans JavaScript, **toutes les lignes restent affichées** (sans filtre, tri ni pagination), et les exports CSV sont toujours complets.

## 5. La matrice des risques

Chaque scénario est placé dans une grille : la probabilité en ligne (4 en haut), l'impact en colonne (1 à 4). Le risque est probabilité x impact, et le niveau (critique, élevé, moyen, faible) suit les seuils du fichier. Chaque case porte son niveau écrit, pas seulement une couleur. Cliquer sur l'identifiant d'un scénario mène à son détail : acteurs liés (avec leur statut), origine de la probabilité (dérivée de la vraisemblance des acteurs, ou imposée par le service risque), mesures existantes, traitement, et les détections ouvertes du périmètre.

Ce n'est **pas** le score des détections : la matrice juge des scénarios, le score juge des vulnérabilités. Comment l'éditer : [editer-matrice-risques.md](editer-matrice-risques.md).

## 6. Les acteurs, leurs sources et les techniques MITRE ATT&CK

La page Acteurs liste les types d'acteurs de `cti/actors.yml` (une ligne par type, avec sa définition et des exemples de groupes), leur vraisemblance de 1 à 4, leurs techniques, leurs sources et les détections visées ; le statut (« brouillon (à valider) ») n'apparaît dans la liste que pour un type non validé. Seuls les types concernés sont dans le tableau : rattachés à au moins un scénario de la matrice des risques ou à au moins une détection. Les autres sont dans un bloc replié « Types non concernés pour l'instant » (nom, définition, exemples). Tant que les détections ne sont pas disponibles et qu'aucun scénario n'existe, tous les types sont affichés. Les vecteurs et la dernière revue sont sur la fiche de chaque acteur. Un acteur sans source affiche « aucune source citée » : c'est le signe d'une fiche à documenter. Chaque source est un lien : le texte est le domaine suivi du début du chemin (`attack.mitre.org/groups/G0034`), l'adresse complète est dans le lien (et en infobulle). La vraisemblance est un jugement du service risque, appuyé sur ces sources ; le bloc en haut de la page le rappelle et, quand `docs/cti-methode.md` existe, renvoie vers la page qui détaille la démarche ([cti-methode.md](cti-methode.md)).

Une technique s'affiche `T0855 · Unauthorized Command Message`. Le lien, marqué d'une flèche et d'un texte masqué « lien externe » pour les lecteurs d'écran, ouvre la fiche MITRE ATT&CK **dans le même onglet** : revenir avec le bouton Précédent du navigateur. Sans entrée dans le catalogue `cti/techniques.yml`, seul l'identifiant s'affiche, avec le même lien.

La page **Techniques** (à côté d'Acteurs dans la navigation) regroupe les techniques citées par au moins un acteur ou un scénario, plus celles du catalogue : tableau trié par identifiant, avec les acteurs qui l'utilisent (lien vers leur page ; « à valider » pour un brouillon) et les scénarios concernés (lien vers leur détail dans la matrice des risques). « non catalogué » signale une technique absente de `cti/techniques.yml` ; le fichier se complète selon [editer-acteurs.md](editer-acteurs.md). La fiche détaillée d'un scénario de la matrice affiche ses techniques de la même façon.

La colonne **Mesures MITRE** de la page Techniques liste les mesures de mitigation de chaque technique (liens vers attack.mitre.org). « Analyse du JJ/MM/AAAA » à côté de la note est la date à laquelle nous avons relu ou commenté la technique ; « remplacée par T... » signale une technique que MITRE a remplacée. La ligne en tête donne la version d'ATT&CK et la date du dernier import : c'est l'âge de l'information.

La page **Actions CTI** répond à « que fait-on contre ces techniques ? » sans rien ajouter à MITRE. Pour chaque acteur et chaque scénario de risque qui cite au moins une technique, elle regroupe et dédoublonne les mesures MITRE de ses techniques. « Techniques couvertes : 2 sur 3 » veut dire que la mesure figure dans deux des trois techniques de l'acteur. Les mesures qui couvrent le plus de techniques sont en premier. « n techniques sans mesure préventive relevée » signale celles pour lesquelles le catalogue n'a pas (encore) de mesure : ce n'est pas la preuve qu'il n'y en a pas. La date « Analyse du ... » est la dernière revue de l'acteur ou du scénario. Dans le détail d'un scénario de la matrice, les cinq premières mesures sont rappelées avec un lien vers cette page. `actions-cti.csv` en donne une ligne par acteur ou scénario et par mesure : `kind` (`actor` ou `scenario`), `id`, `name`, `analysis_date`, `mitigation_id`, `mitigation_name`, `techniques_covered`, `techniques_total`, `techniques`. La page Actions CTI s'affiche sans JavaScript.

`acteurs.csv` (lien sur la page Acteurs) contient une ligne par acteur, dans l'ordre de la page : `id`, `name`, `aliases`, `type` (valeur du fichier, par exemple `etatique`), `type_label` (libellé affiché sur le site, par exemple « Étatique »), `status` (`draft` ou `validated`), `motivation`, `sectors`, `products`, `asset_kinds`, `vectors`, `techniques` (identifiants), `exploited_cves`, `likelihood`, `sources` (séparées par un espace), `last_review`, `note`, `examples` (noms de groupes séparés par `, `). Le fichier est complet : il contient aussi les types rangés dans « Types non concernés ». Même format que `findings.csv` : UTF-8 avec BOM, séparateur point-virgule, cellules protégées contre l'injection de formules.

## 7. Ce que les pages ne disent pas

- Une page vide ne prouve pas l'absence de vulnérabilité : il faut regarder les angles morts. Un composant à identifier n'est comparé à rien.
- Les pages se mettent à jour toutes les 2 heures environ (l'âge de chaque source se lit dans le bandeau et dans la page des sources) : un changement du dépôt n'y apparaît pas immédiatement.
- L'outil ne scanne rien : il compare ce que l'inventaire déclare. Voir [releve-inventaire.md](releve-inventaire.md).
