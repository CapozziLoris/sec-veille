#!/usr/bin/env bash
# Mise à jour : git pull (fast-forward seulement), puis régénération du site par le conteneur builder.
# Lancé toutes les 2 h par sec-veille-update.timer ; peut aussi être lancé à la main : sudo /opt/sec-veille/deploy/update.sh
# Tout est journalisé : écran / journald (journalctl -u sec-veille-update) et /var/log/sec-veille-update.log.
set -Eeuo pipefail

APP="${SEC_VEILLE_DIR:-/opt/sec-veille}"
LOG=/var/log/sec-veille-update.log
cd "$APP"

redact() { sed -E -e 's#(://)[^/@[:space:]]+:[^/@[:space:]]+@#\1***:***@#g' -e 's/^((export )?[A-Za-z_]*(PASS|HASH|TOKEN|KEY|SECRET)[A-Za-z_]*=).*/\1***masqué***/I'; }
exec > >(redact | tee -a "$LOG") 2>&1

say() { printf '[%s] ==> %s\n' "$(date +%H:%M:%S)" "$*"; }
trap 'rc=$?; echo "!!! ERREUR (code $rc) ligne $LINENO : $BASH_COMMAND"; echo "!!! Diagnostic complet : sudo bash $APP/deploy/diagnostic.sh"; exit $rc' ERR

echo "=== Mise à jour sec-veille : $(date -Is) ==="
if [ -f .env ]; then set -a; . ./.env; set +a; fi   # proxy pour git
dc() { docker compose -f deploy/docker-compose.yml --env-file .env "$@"; }

rc=0
old="$(git rev-parse HEAD)"
say "git pull --ff-only (version actuelle : $(git log -1 --format='%h %s' | cut -c1-80))"
if ! git pull --ff-only; then
  echo "AVERTISSEMENT : git pull a échoué, le site est régénéré avec le dépôt actuel." >&2
  rc=1
fi
new="$(git rev-parse HEAD)"
if [ "$old" != "$new" ]; then
  echo "dépôt mis à jour : $(git log -1 --format='%h %s' | cut -c1-80)"
  git diff --stat "$old" "$new" | tail -n 15
else
  echo "dépôt inchangé"
fi

# L'image ne se reconstruit que si ses dépendances ou son Dockerfile ont changé (ou si elle n'existe pas).
if ! docker image inspect sec-veille-builder:local >/dev/null 2>&1 \
   || { [ "$old" != "$new" ] && git diff --name-only "$old" "$new" | grep -qE '^(pyproject\.toml|requirements\.lock|deploy/Dockerfile)$'; }; then
  say "construction de l'image builder"
  dc build builder
fi

say "régénération du site (validate, fetch, analyze, build)"
dc run --rm -T builder
say "terminé (code $rc)"
exit "$rc"
