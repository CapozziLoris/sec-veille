#!/usr/bin/env bash
# À lancer sur la VM Debian, en root, depuis le dossier du bundle transféré :
#   cd /tmp/bundle-AAAAMMJJ && sudo bash load-bundle.sh
# Vérifie les empreintes, charge les images Docker, puis clone ou met à jour /opt/sec-veille depuis le bundle Git.
set -euo pipefail

APP=/opt/sec-veille
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"
say() { printf '==> %s\n' "$*"; }
[ "$(id -u)" -eq 0 ] || { echo "À lancer en root" >&2; exit 1; }

say "vérification des empreintes"
sha256sum -c SHA256SUMS

say "chargement des images Docker"
gunzip -c images.tar.gz | docker load

say "dépôt Git dans $APP"
if [ -d "$APP/.git" ]; then
  git -C "$APP" pull --ff-only "$here/sec-veille.bundle" "$(git -C "$APP" rev-parse --abbrev-ref HEAD)"
else
  git clone "$here/sec-veille.bundle" "$APP"
fi
say "terminé : reprendre l'installation à partir du fichier .env (docs/installation.md, étape 5)"
