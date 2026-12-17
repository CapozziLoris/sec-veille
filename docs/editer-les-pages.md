# Éditer l'apparence des pages

Les pages sont produites par `python -m secveille build` à partir de gabarits Jinja2 et d'une feuille de style. On les modifie sans toucher à la logique de détection.

Où se trouvent les fichiers :

- `src/secveille/templates/` : les gabarits HTML (Jinja2), un par page ou par bloc commun ;
- `src/secveille/static/` : la feuille de style CSS et, s'il y en a, le JavaScript, copiés tels quels dans `site/`.

Les noms exacts des gabarits se lisent dans ces deux dossiers : ouvrir celui de la page à changer (la page « détections » a le sien, l'accueil aussi, et un gabarit de base commun porte l'en-tête et le bandeau de fraîcheur).

## Ce que nous allons faire

Changer un texte, une couleur, puis régénérer les pages pour voir le résultat en local.

## 1. Préparer un poste de travail

```
python -m venv .venv
.venv\Scripts\activate          (Linux : source .venv/bin/activate)
pip install -e ".[dev]"
```

## 2. Changer un texte ou une mise en page

Les gabarits sont du HTML avec trois éléments Jinja2 :

- `{{ valeur }}` affiche une valeur (échappée automatiquement) ;
- `{% for x in liste %} ... {% endfor %}` répète un bloc ;
- `{% if condition %} ... {% endif %}` affiche un bloc sous condition.

Les gabarits reçoivent les données calculées par l'outil. Leur structure est celle de `data/findings.json` décrite dans le contrat (section 10) : en cas de doute sur le nom d'une variable, ouvrir le gabarit existant qui l'utilise et s'en inspirer. Un gabarit se modifie comme un texte ; ne pas renommer les variables.

## 3. Changer les couleurs

Ouvrir la feuille de style dans `src/secveille/static/`, chercher la couleur (par exemple celle d'une priorité) et la remplacer. Garder un contraste suffisant : les pages doivent rester lisibles sur un écran de supervision.

## 4. Régénérer et voir le résultat

```
python -m secveille all --offline     # avec les données déjà en cache : aucun accès réseau
```

ou, si `data/findings.json` existe déjà et que seul l'affichage a changé :

```
python -m secveille build
```

Le résultat est dans `site/` : ouvrir `site/index.html` dans un navigateur. `site/` et `data/` sont recréés à chaque exécution : ne rien y modifier à la main.

## 5. Règles à respecter

- **Aucune ressource externe** : pas de CDN, pas de police distante, pas d'image hébergée ailleurs. Tout est local, dans `static/`. Le serveur web refuse d'ailleurs de charger autre chose que ses propres fichiers.
- **Français** pour tous les textes affichés. Apostrophe droite, pas de tiret long, pas d'emoji.
- **Lisible sans JavaScript** pour l'essentiel : le JavaScript, s'il y en a, ne fait que filtrer ou trier.
- Pas de script en ligne dans le HTML (`<script>` avec du code) : il serait bloqué par la politique de sécurité du serveur. Mettre le code dans un fichier de `static/`.

## 6. Publier

Les gabarits et la feuille de style sont dans le dépôt. Après commit et fusion, la VM les récupère par `git pull` et régénère les pages à sa prochaine exécution : pas de reconstruction d'image Docker à prévoir. Lancer `python -m pytest` avant de proposer la modification.
