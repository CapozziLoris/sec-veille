#!/usr/bin/env bash
# Installation de sec-veille sur Debian (sans interface graphique). À lancer en root.
# Idempotent : on peut le relancer sans risque. S'arrête à la première erreur et affiche alors un diagnostic.
#
# Tout ce qui s'affiche est aussi écrit dans /var/log/sec-veille-install.log (identifiants de proxy masqués).
# En cas de problème : copier l'écran, ou ce fichier, ou lancer  sudo bash /opt/sec-veille/deploy/diagnostic.sh
#
# Usage :
#   export HTTPS_PROXY=http://proxy:port NO_PROXY=localhost,127.0.0.1   (si la VM sort par un proxy)
#   export REPO_URL=https://github.com/CapozziLoris/sec-veille.git        (dépôt public : aucun jeton ni clé nécessaire)
#   sudo -E bash install-debian.sh
set -Eeuo pipefail

APP=/opt/sec-veille
LOG=/var/log/sec-veille-install.log
[ "$(id -u)" -eq 0 ] || { echo "À lancer en root (sudo -E bash install-debian.sh)" >&2; exit 1; }

# Tout l'affichage va à l'écran ET dans le journal, sans identifiants de proxy ni secrets.
redact() { sed -E -e 's#(://)[^/@[:space:]]+:[^/@[:space:]]+@#\1***:***@#g' -e 's/^((export )?[A-Za-z_]*(PASS|HASH|TOKEN|KEY|SECRET)[A-Za-z_]*=).*/\1***masqué***/I'; }
exec > >(redact | tee -a "$LOG") 2>&1

say() { printf '\n[%s] ==> %s\n' "$(date +%H:%M:%S)" "$*"; }
run() { printf '+ %s\n' "$*"; "$@"; }
trap 'rc=$?; echo; echo "!!! ERREUR (code $rc) ligne $LINENO : $BASH_COMMAND"; echo "!!! Journal complet : $LOG"; [ -x "$APP/deploy/diagnostic.sh" ] && { echo "!!! Diagnostic automatique :"; bash "$APP/deploy/diagnostic.sh" || true; }; echo "!!! Copier tout ce qui précède pour obtenir de l aide."; exit $rc' ERR

echo "=== Installation sec-veille : $(date -Is) sur $(hostname) ==="
[ -f "$APP/.env" ] && { set -a; . "$APP/.env"; set +a; }   # relance : reprend REPO_URL et le proxy
: "${REPO_URL:?exporter REPO_URL (adresse du dépôt Git) avant de lancer}"
export DEBIAN_FRONTEND=noninteractive
codename="$(. /etc/os-release && echo "${VERSION_CODENAME:-}")"
echo "système : $(. /etc/os-release && echo "$PRETTY_NAME") ($codename), $(nproc) vCPU, $(free -m | awk '/Mem:/{print $2}') Mo de RAM, $(df -h / | awk 'NR==2{print $4}') libres"
echo "dépôt : $REPO_URL ; proxy : ${HTTPS_PROXY:-aucun}"

say "1/9 Proxy pour apt et Docker"
if [ -n "${HTTPS_PROXY:-}" ]; then
  printf 'Acquire::http::Proxy "%s";\nAcquire::https::Proxy "%s";\n' "${HTTP_PROXY:-$HTTPS_PROXY}" "$HTTPS_PROXY" > /etc/apt/apt.conf.d/95sec-veille-proxy
  echo "proxy apt écrit dans /etc/apt/apt.conf.d/95sec-veille-proxy"
else
  echo "pas de proxy (HTTPS_PROXY vide)"
fi

say "2/9 Paquets de base : ca-certificates, curl, git"
run apt-get update
run apt-get install -y ca-certificates curl git

say "3/9 Docker Engine et plugin Compose"
if docker compose version >/dev/null 2>&1; then
  echo "déjà présents : $(docker --version), $(docker compose version)"
else
  if curl -fsSI --max-time 15 https://download.docker.com/linux/debian/gpg >/dev/null 2>&1; then
    echo "dépôt Docker officiel joignable : utilisé"
    run install -m 0755 -d /etc/apt/keyrings
    run curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
    run chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $codename stable" > /etc/apt/sources.list.d/docker.list
    run apt-get update
    run apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
  else
    echo "dépôt Docker officiel injoignable : paquets Debian"
    run apt-get install -y docker.io
    apt-get install -y docker-compose-plugin || apt-get install -y docker-compose-v2 || apt-get install -y docker-compose || true
  fi
  docker compose version >/dev/null 2>&1 || { echo "Plugin Compose introuvable : voir docs/installation.md (repli hors ligne)." >&2; exit 1; }
fi
if [ -n "${HTTPS_PROXY:-}" ]; then   # le démon Docker télécharge les images : il lui faut le proxy
  mkdir -p /etc/systemd/system/docker.service.d
  printf '[Service]\nEnvironment="HTTPS_PROXY=%s" "HTTP_PROXY=%s" "NO_PROXY=%s"\n' "$HTTPS_PROXY" "${HTTP_PROXY:-$HTTPS_PROXY}" "${NO_PROXY:-localhost,127.0.0.1}" > /etc/systemd/system/docker.service.d/10-proxy.conf
  run systemctl daemon-reload
  run systemctl restart docker
fi
run systemctl enable --now docker
echo "versions : $(docker --version) ; $(docker compose version)"

say "4/9 Dépôt dans $APP"
# Dépôt public : clone HTTPS sans authentification. Dépôt privé : clé de déploiement SSH
# (/etc/sec-veille/deploy.key + known_hosts) ou jeton HTTPS (/etc/sec-veille/git-credentials).
SSH_CMD="ssh -i /etc/sec-veille/deploy.key -o IdentitiesOnly=yes -o UserKnownHostsFile=/etc/sec-veille/known_hosts -o StrictHostKeyChecking=yes"
CRED_HELPER="store --file=/etc/sec-veille/git-credentials"
GIT_OPTS=()
if [ -f /etc/sec-veille/deploy.key ]; then GIT_OPTS+=(-c "core.sshCommand=$SSH_CMD"); fi
if [ -f /etc/sec-veille/git-credentials ]; then GIT_OPTS+=(-c "credential.helper=$CRED_HELPER"); fi
if [ -d "$APP/.git" ]; then
  run git -C "$APP" "${GIT_OPTS[@]}" pull --ff-only
elif [ -e "$APP" ] && [ -n "$(ls -A "$APP" 2>/dev/null)" ]; then
  echo "$APP existe, n'est pas vide et n'est pas un clone Git : le vider ou le déplacer, puis relancer." >&2; exit 1
else
  run git "${GIT_OPTS[@]}" clone "$REPO_URL" "$APP"
fi
# Réglages gardés dans le dépôt local pour les git pull du timer
[ -f /etc/sec-veille/deploy.key ] && git -C "$APP" config core.sshCommand "$SSH_CMD"
[ -f /etc/sec-veille/git-credentials ] && git -C "$APP" config credential.helper "$CRED_HELPER"
echo "version du dépôt : $(git -C "$APP" log -1 --format='%h %ad %s' --date=short)"

say "5/9 Fichier .env (droits 600)"
if [ ! -f "$APP/.env" ]; then
  cp "$APP/deploy/.env.example" "$APP/.env"
  for k in HTTPS_PROXY HTTP_PROXY NO_PROXY; do
    v="${!k:-}"; [ -n "$v" ] && sed -i "s|^$k=.*|$k=$v|" "$APP/.env"
  done
  sed -i "s|^REPO_URL=.*|REPO_URL=$REPO_URL|" "$APP/.env"
  echo ".env créé"
fi
chmod 600 "$APP/.env"
set -a; . "$APP/.env"; set +a
if [ -z "${SITE_HOST:-}" ] || [ -z "${WEB_PASSWORD_HASH:-}" ]; then
  echo "À compléter dans $APP/.env : SITE_HOST et WEB_PASSWORD_HASH" >&2
  echo "Empreinte : docker run --rm -it caddy:2-alpine caddy hash-password" >&2
  echo "Puis relancer : sudo bash $APP/deploy/install-debian.sh" >&2
  exit 1
fi
echo "SITE_HOST=$SITE_HOST ; WEB_USER=$WEB_USER ; niveau de journal : SECVEILLE_LOG_LEVEL=${SECVEILLE_LOG_LEVEL:-DEBUG}, CADDY_LOG_LEVEL=${CADDY_LOG_LEVEL:-DEBUG}"

say "6/9 Dossiers data/ et site/ (propriété de l'utilisateur du conteneur, uid 10001)"
run install -d -o 10001 -g 10001 -m 0755 "$APP/data" "$APP/site"

DC="docker compose -f $APP/deploy/docker-compose.yml --env-file $APP/.env"
say "7/9 Image builder, contrôle de la configuration du serveur web"
run $DC build builder
run $DC pull web
run $DC run --rm --no-deps -T web caddy validate --config /etc/caddy/Caddyfile

say "8/9 Première génération du site (journal détaillé), démarrage du serveur web"
if ! $DC run --rm -T builder; then
  echo "AVERTISSEMENT : première génération en échec (réseau ?). Le détail est au-dessus. Le timer réessaiera, voir docs/exploitation.md"
fi
run $DC up -d web
sleep 3
run $DC ps
echo "--- journal du serveur web (30 dernières lignes)"
$DC logs --no-color --tail 30 web || true
echo "--- test local : 401 attendu sans mot de passe (serveur et authentification actifs)"
code="$(curl -s -o /dev/null -m 10 -w '%{http_code}' http://127.0.0.1:8080/ || true)"
echo "HTTP 127.0.0.1:8080 -> $code"
[ "$code" = "401" ] || echo "AVERTISSEMENT : réponse inattendue ($code), voir le journal du serveur web ci-dessus."

say "9/9 Timer systemd (toutes les 2 h) et rotation des journaux"
run chmod +x "$APP/deploy/update.sh" "$APP/deploy/diagnostic.sh"
run install -m 0644 "$APP/deploy/systemd/sec-veille-update.service" "$APP/deploy/systemd/sec-veille-update.timer" /etc/systemd/system/
cat > /etc/logrotate.d/sec-veille <<'EOF'
/var/log/sec-veille-*.log {
    weekly
    rotate 8
    compress
    missingok
    notifempty
}
EOF
run systemctl daemon-reload
run systemctl enable --now sec-veille-update.timer
systemctl list-timers sec-veille-update.timer --no-pager || true

say "Terminé : https://$SITE_HOST/ (utilisateur $WEB_USER). Accès local pour le tunnel Cloudflare : http://localhost:8080"
echo "Journal : $LOG. En cas de souci : sudo bash $APP/deploy/diagnostic.sh"
