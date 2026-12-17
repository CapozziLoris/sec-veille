# Installer sec-veille sur la VM Debian

La VM héberge l'outil et les pages. Elle est dans la Security Zone de Paris-1, sans interface graphique, et s'administre par SSH depuis la console Guacamole. Tout vit dans `/opt/sec-veille`.

Ce document donne la liste exacte de ce qu'on installe, ce qu'on demande à l'équipe réseau, les points de sécurité, puis la procédure pas à pas.

## 1. Ce que nous installons

### Sur la VM (l'hôte) : peu de choses

| Composant | Rôle | Remarque |
|---|---|---|
| Debian 12 (bookworm) ou 13 (trixie), sans interface graphique | système | version stable, mises à jour de sécurité activées |
| Docker Engine | exécute les conteneurs | dépôt officiel Docker si joignable, sinon paquet `docker.io` de Debian |
| Plugin Docker Compose (v2) | pilote `docker compose` | `docker-compose-plugin` (dépôt Docker) ; avec les paquets Debian, selon la version de Debian |
| git | récupère le dépôt (`git pull`) | |
| ca-certificates | validation des certificats HTTPS | |
| curl | téléchargements de l'installation | |
| systemd | timer de mise à jour | déjà présent |

Rien d'autre : ni Python, ni serveur web sur l'hôte. Les dépendances Python vivent dans l'image du conteneur.

### Dans les conteneurs

| Image | Rôle | Contenu |
|---|---|---|
| `python:3.13-slim` (base de l'image construite `sec-veille-builder:local`) | `builder` : génère les pages, à la demande | l'outil et ses trois dépendances Python, utilisateur non root (uid 10001) |
| `caddy:2-alpine` | `web` : sert les pages | HTTPS avec certificat de l'autorité interne de Caddy, mot de passe, dossier `site/` en lecture seule |

### Paquets Python (dans l'image du builder uniquement)

| Paquet | Version minimale | Usage |
|---|---|---|
| PyYAML | 6 | lecture des fichiers YAML |
| jsonschema | 4 | contrôle du format des fichiers |
| Jinja2 | 3 | gabarits des pages |

Le reste de l'outil utilise la bibliothèque standard de Python. À la construction, `pip` prend la dernière version disponible respectant ces minimums (accès à `pypi.org` nécessaire à ce moment seulement).

### Dimensionnement

2 vCPU, 4 Go de RAM, 40 Go de disque. L'outil est léger (une génération par tranche de 2 heures) ; l'essentiel du disque sert aux images Docker, au cache des sources (`data/`) et aux journaux.

## 2. Flux réseau à demander à l'équipe réseau

L'équipe réseau doit ouvrir ces flux **et ne pas les casser** lors des changements de règles : sans eux, les pages cessent de se mettre à jour (le bandeau de fraîcheur le signale).

### Entrant (vers la VM)

| Source | Port | Usage |
|---|---|---|
| bastions de la zone Administration (`p1-ter-admin` : `ter-ba01`, `ter-ba02`) | 443/TCP | lecture des pages (HTTPS) |
| bastions de la zone Administration uniquement | 22/TCP | administration SSH par clé |

Aucun autre flux entrant. En particulier **aucun flux depuis les zones industrielles** (`p1-ind-z1`, `p1-ind-z2`, `p1-remote-ind`) ni depuis le site de Normandy-4.

### Tunnel Cloudflare (fourni par l'équipe réseau)

L'équipe réseau a mis en place un tunnel Cloudflare qui rend le site joignable en HTTPS pour l'équipe. Deux cas selon l'endroit où tourne `cloudflared` (à confirmer avec eux) :

- **`cloudflared` sur la VM** : le tunnel pointe vers `http://localhost:8080` (accès HTTP local du serveur web, prévu pour ça). Seul flux nécessaire : `cloudflared` vers Cloudflare, en sortie.
- **`cloudflared` sur une autre machine** : il doit atteindre la VM en HTTPS sur le port 443 (certificat interne : désactiver la vérification du certificat sur cette liaison, ou installer l'autorité), et ce flux entrant est à ajouter dans la table ci-dessus.

Dans les deux cas, le mot de passe du site reste exigé. `cloudflared` est un composant de plus pour la GRC (licence Apache-2.0) : à ajouter à [dependances.md](dependances.md) avec sa version et l'endroit où il tourne.

### Sortant (depuis la VM, uniquement par le proxy de la zone Exchange, `dns01-p1`)

Régime permanent :

| Destination | Port | Usage |
|---|---|---|
| `github.com` | 443 | `git pull` du dépôt (si accès SSH par clé : voir plus bas) |
| `services.nvd.nist.gov` | 443 | NVD (CVE, CVSS, CPE) |
| `www.cisa.gov` | 443 | catalogue KEV de la CISA |
| `github.com`, `raw.githubusercontent.com` | 443 | avis ICS de la CISA (dépôt CSAF) |
| `euvdservices.enisa.europa.eu` | 443 | EUVD de l'ENISA (KEV européen) |
| `cert.cyber.gouv.fr` | 443 | alertes et avis du CERT-FR |
| `api.first.org` | 443 | EPSS |

Les noms exacts sont ceux de `config/sources.yml` ; si on ajoute une source, on ajoute sa destination à cette liste ([sources.md](sources.md)).

À l'installation, et à chaque reconstruction de l'image :

| Destination | Port | Usage |
|---|---|---|
| `deb.debian.org`, `security.debian.org` | 80 et 443 | paquets Debian |
| `download.docker.com` | 443 | paquets Docker Engine (si dépôt officiel) |
| `registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com` | 443 | images `python:3.13-slim` et `caddy:2-alpine` |
| `pypi.org`, `files.pythonhosted.org` | 443 | paquets Python du builder |

Si ces ouvertures ne sont pas acceptées, le repli hors ligne existe : `git bundle` et `docker save` transférés par Guacamole ([deploy/bundle/README.md](../deploy/bundle/README.md)).

Accès Git : le plus simple derrière un proxy HTTPS est un jeton en lecture seule (étape 3, option B). La clé de déploiement SSH demande d'atteindre `github.com:22` ou `ssh.github.com:443` directement ou par un proxy qui accepte `CONNECT` sur ces ports ; à faire confirmer par l'équipe réseau.

### À ne pas couper

- **Les journaux de la VM vers le SIEM** (`sec-se01`, même zone Security) : le flux existe ou doit être créé selon la politique de la zone ; protocole et port à confirmer avec l'équipe du SIEM.
- DNS et synchronisation d'heure : par les services existants de la zone Exchange (une heure fausse casse les certificats et le planning du timer). À confirmer.

## 3. Points de sécurité

- **Clé de déploiement en lecture seule** (ou jeton limité à la lecture d'un seul dépôt) : la VM ne peut pas écrire dans GitHub. Stockée dans `/etc/sec-veille/`, hors du dépôt, droits 600.
- **SSH par clé via le bastion** : pas de mot de passe SSH, accès depuis les bastions seulement.
- **Aucun secret dans le dépôt** : proxy, clé NVD, empreinte du mot de passe web sont dans `/opt/sec-veille/.env` (droits 600, ignoré par git). Le fichier `deploy/.env.example` ne contient que des modèles vides.
- **Authentification et TLS sur les pages** : HTTPS sur le port 443 (certificat de l'autorité interne de Caddy), mot de passe stocké sous forme d'empreinte (bcrypt) sur les deux accès. Le port 80 n'est pas ouvert. Pour le tunnel Cloudflare, le serveur web écoute aussi en HTTP sur `127.0.0.1:8080`, **joignable seulement depuis la VM** (le tunnel chiffre le trajet public). Le mot de passe reste exigé, puisque le site devient joignable depuis Internet par le tunnel.
- **Conteneurs durcis** : utilisateur non root pour le builder, systèmes de fichiers en lecture seule, toutes les capacités Linux retirées (sauf le port 443 pour le web), dépôt monté en lecture seule dans le builder.
- **Aucun accès entrant depuis les zones industrielles, aucun chemin d'écriture vers l'OT** : la VM ne se connecte à aucun équipement industriel et ne scanne rien. Elle lit des fichiers YAML et des sources publiques.
- Le groupe `docker` équivaut à root sur la VM : n'y mettre personne en dehors des administrateurs.

## 4. Procédure pas à pas

### Étape 1. Obtenir la VM et les flux

Faire la demande de VM (dimensionnement ci-dessus, Debian 12 ou 13, Security Zone de Paris-1) et les flux de la section 2. Demander aussi le nom d'hôte du site (du type `sec-veille...`), qui servira dans le certificat et dans l'URL.

### Étape 2. Se connecter

Ouvrir la session SSH de la VM depuis la console Guacamole, puis passer en root : `sudo -i`.

### Étape 3. Préparer l'accès au dépôt (lecture seule)

**Le dépôt est public : cette étape est inutile.** Le clone se fait en HTTPS sans clé ni jeton (`https://github.com/CapozziLoris/sec-veille.git`) : passer directement à l'étape 4. Les options ci-dessous ne servent que si le dépôt devient privé.

Créer le dossier : `install -d -m 700 /etc/sec-veille`.

**Option A, clé de déploiement SSH**

```
ssh-keygen -t ed25519 -N '' -C sec-veille-deploy -f /etc/sec-veille/deploy.key
cat /etc/sec-veille/deploy.key.pub
```

Sur GitHub : dépôt, Settings, Deploy keys, Add deploy key, coller la clé publique, **ne pas cocher « Allow write access »**. Puis enregistrer la clé de GitHub et **vérifier son empreinte** avec celles que GitHub publie (page « GitHub's SSH key fingerprints » de sa documentation) :

```
ssh-keyscan -t ed25519 github.com > /etc/sec-veille/known_hosts
ssh-keygen -lf /etc/sec-veille/known_hosts
```

L'adresse du dépôt est alors de la forme `git@github.com:COMPTE/sec-veille.git`.

**Option B, jeton HTTPS en lecture seule**

Sur GitHub, créer un jeton à portée limitée à ce seul dépôt, droit « Contents : Read-only », avec une date d'expiration. Puis, sur la VM :

```
umask 077
printf 'https://UTILISATEUR:JETON@github.com\n' > /etc/sec-veille/git-credentials
```

L'adresse du dépôt est alors de la forme `https://github.com/COMPTE/sec-veille.git`. Le jeton n'apparaît ni dans le dépôt ni dans `.env`.

### Étape 4. Lancer l'installation

Récupérer le script. Le dépôt étant public, le plus simple est de le télécharger puis de le relire avant de le lancer :

```
curl -fsSL https://raw.githubusercontent.com/CapozziLoris/sec-veille/main/deploy/install-debian.sh -o install-debian.sh
less install-debian.sh
```

Si la VM n'atteint pas `raw.githubusercontent.com` (proxy ou règle réseau), copier le contenu de `deploy/install-debian.sh` dans la console Guacamole à la place (copier-coller de texte vers un fichier, par exemple `cat > install-debian.sh` puis coller et terminer par Ctrl+D). Puis :

```
export REPO_URL=https://github.com/CapozziLoris/sec-veille.git   # dépôt public
export HTTPS_PROXY=http://NOM-DU-PROXY:PORT                 # si la VM sort par un proxy
export NO_PROXY=localhost,127.0.0.1
bash install-debian.sh
```

Le script affiche chaque étape, avec l'heure, les commandes lancées et leur sortie, et écrit tout dans `/var/log/sec-veille-install.log`. En cas d'erreur, il affiche la ligne et la commande en cause puis lance le diagnostic complet ([exploitation.md](exploitation.md), section 3) : **copier tout l'affichage et le transmettre** suffit pour déboguer sans se connecter. Il peut être relancé sans risque. Il installe les paquets et Docker, configure le proxy pour apt et pour Docker, clone le dépôt dans `/opt/sec-veille`, crée `.env` depuis le modèle, puis **s'arrête** parce que `SITE_HOST` et `WEB_PASSWORD_HASH` ne sont pas encore renseignés.

### Étape 5. Compléter `.env`

```
docker run --rm -it caddy:2-alpine caddy hash-password     # saisir le mot de passe, copier l'empreinte
nano /opt/sec-veille/.env
```

Renseigner :

- `SITE_HOST` : le nom d'hôte du site ;
- `WEB_USER` et `WEB_PASSWORD_HASH` : l'utilisateur et l'**empreinte** (entre apostrophes simples, elle contient des `$`) ;
- `NVD_API_KEY` : facultatif.

Puis relancer : `bash /opt/sec-veille/deploy/install-debian.sh`. Cette fois le script construit l'image, génère le site une première fois, démarre le serveur web et installe le timer.

### Étape 6. Faire confiance au certificat et ouvrir le site

Le certificat vient de l'autorité interne de Caddy : le navigateur la refusera tant qu'on ne l'a pas installée. La récupérer :

```
docker compose -f /opt/sec-veille/deploy/docker-compose.yml --env-file /opt/sec-veille/.env cp web:/data/caddy/pki/authorities/local/root.crt /root/sec-veille-root.crt
```

La transférer par Guacamole vers le poste Windows qui lit les pages (bastion `ter-ba02`) et l'installer dans les autorités de certification racines de confiance. Ouvrir ensuite `https://SITE_HOST/` : le navigateur demande l'utilisateur et le mot de passe. Conserver le volume Docker `caddy_data` : s'il est supprimé, l'autorité change et il faut réinstaller le certificat.

Vérification rapide depuis la VM :

```
curl -ks -o /dev/null -w '%{http_code}\n' --resolve SITE_HOST:443:127.0.0.1 https://SITE_HOST/
```

doit afficher `401` (mot de passe demandé) ; avec `-u UTILISATEUR` et le bon mot de passe, `200`.

### Étape 7. Contrôler le timer

```
systemctl list-timers sec-veille-update.timer
journalctl -u sec-veille-update.service -n 50 --no-pager
```

Le timer lance `deploy/update.sh` toutes les 2 heures : `git pull --ff-only` puis `docker compose run --rm builder`. Suite de l'exploitation : [exploitation.md](exploitation.md).

### Étape 8. Repli hors ligne

Si GitHub ou le registre d'images ne sont pas joignables : [deploy/bundle/README.md](../deploy/bundle/README.md).
