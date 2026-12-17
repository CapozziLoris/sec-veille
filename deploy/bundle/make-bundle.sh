#!/usr/bin/env bash
# À lancer sur une machine AVEC accès Internet et Docker (pas sur la VM de Paris-1).
# Produit un dossier "bundle-AAAAMMJJ" à transférer par Guacamole : dépôt Git + images Docker.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
out="bundle-$(date +%Y%m%d)"
mkdir -p "$out"
say() { printf '==> %s\n' "$*"; }

say "dépôt Git -> $out/sec-veille.bundle"
git bundle create "$out/sec-veille.bundle" --all

say "image builder (construite ici) et caddy:2-alpine"
docker compose -f deploy/docker-compose.yml build builder
docker pull caddy:2-alpine
say "images -> $out/images.tar.gz"
docker save sec-veille-builder:local caddy:2-alpine | gzip > "$out/images.tar.gz"

cp deploy/bundle/load-bundle.sh "$out/"
( cd "$out" && sha256sum sec-veille.bundle images.tar.gz load-bundle.sh > SHA256SUMS )
say "prêt : $out ($(du -sh "$out" | cut -f1)). Transférer tout le dossier vers la VM (voir deploy/bundle/README.md)."
