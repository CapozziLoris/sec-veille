# Repli hors ligne : git bundle et docker save

À utiliser quand la VM ne peut pas joindre GitHub ni le registre d'images (proxy en panne, règle pas encore ouverte). On fabrique un bundle sur une machine qui a Internet, on le transfère par Guacamole, on le charge sur la VM.

## Sur une machine avec Internet et Docker

```
git clone <adresse du dépôt> && cd sec-veille
bash deploy/bundle/make-bundle.sh
```

Le script crée `bundle-AAAAMMJJ/` avec :

| Fichier | Contenu |
|---|---|
| `sec-veille.bundle` | tout l'historique du dépôt (`git bundle`) |
| `images.tar.gz` | image `sec-veille-builder:local` et `caddy:2-alpine` (`docker save`) |
| `load-bundle.sh` | script de chargement pour la VM |
| `SHA256SUMS` | empreintes, pour vérifier qu'aucun fichier n'a été abîmé en route |

## Transfert vers la VM

Dans Guacamole, ouvrir la session SSH de la VM, puis le menu latéral (Ctrl+Alt+Maj). Si le transfert de fichiers (SFTP) est activé sur la connexion, il y apparaît un explorateur de fichiers : on y envoie les fichiers du dossier, dans `/tmp/bundle-AAAAMMJJ/` par exemple. Sans SFTP sur la connexion, demander à l'équipe qui administre Guacamole de l'activer pour ce compte ; sinon l'envoi par un autre canal autorisé reste à définir.

## Sur la VM

```
cd /tmp/bundle-AAAAMMJJ
sudo bash load-bundle.sh
```

Le script vérifie les empreintes, charge les deux images, puis clone `/opt/sec-veille` depuis le bundle (ou le met à jour s'il existe déjà). On continue ensuite l'installation à l'étape 5 de [docs/installation.md](../../docs/installation.md) (fichier `.env`), puis on lance `docker compose ... up -d web` : les images étant déjà chargées, rien n'est téléchargé.

## Limites

- Docker Engine et le plugin Compose doivent déjà être installés sur la VM. Le bundle ne les contient pas ; leurs paquets `.deb` se téléchargent et se transfèrent de la même façon si besoin.
- Les sources de veille (NVD, CISA, ENISA...) ne sont pas dans le bundle : sans accès sortant, le site se génère avec le cache de `data/feeds/` et signale les sources en retard (`python -m secveille all --offline`).
- Après un repli, un `git pull` normal reprend dès que l'accès à GitHub est rétabli : le dépôt cloné depuis le bundle a pour origine le fichier ; remettre l'adresse GitHub avec `git -C /opt/sec-veille remote set-url origin <adresse>`.
