#!/usr/bin/env bash
# Diagnostic complet de la VM, en lecture seule, pour déboguer sans accès direct.
# Usage : sudo bash /opt/sec-veille/deploy/diagnostic.sh
# Tout est aussi écrit dans /var/log/sec-veille-diagnostic.txt : copier le contenu de l'écran (ou ce fichier) et le transmettre.
# Les mots de passe, empreintes, jetons, clés et identifiants de proxy sont masqués avant affichage.
set -uo pipefail

APP="${SEC_VEILLE_DIR:-/opt/sec-veille}"
OUT=/var/log/sec-veille-diagnostic.txt

redact() {
  sed -E \
    -e 's#(://)[^/@[:space:]]+:[^/@[:space:]]+@#\1***:***@#g' \
    -e 's/^((export )?[A-Za-z_]*(PASS|HASH|TOKEN|KEY|SECRET)[A-Za-z_]*=).*/\1***masqué***/I'
}
exec > >(redact | tee "$OUT") 2>&1

h() { printf '\n==== %s ====\n' "$*"; }
run() { printf '$ %s\n' "$*"; "$@" 2>&1 || printf '(code retour %s)\n' "$?"; }

h "Diagnostic sec-veille : $(date -Is) sur $(hostname)"
[ "$(id -u)" -eq 0 ] || echo "AVERTISSEMENT : lancé sans root, certaines commandes seront incomplètes."

h "Système"
run sed -n '1,3p' /etc/os-release
run uname -srm
run nproc
run free -h
run df -h / "$APP"
run uptime

h "Réseau de la VM"
run ip -4 -br addr
run ip route
run sh -c 'cat /etc/resolv.conf'
run sh -c 'env | grep -i proxy | sed -E "s#(://)[^/@]+@#\1***@#" || echo "aucun proxy dans l environnement"'
run ss -ltnp

h "Versions installées"
run docker --version
run docker compose version
run git --version
run curl --version
run sh -c 'systemctl is-active docker'

h "Dépôt $APP"
if [ -d "$APP/.git" ]; then
  run git -C "$APP" log -3 --format='%h %ad %s' --date=iso
  run git -C "$APP" status --short
  run git -C "$APP" remote -v
else
  echo "$APP n'est pas un clone Git (installation non faite ?)"
fi

h "Fichier .env (valeurs sensibles masquées)"
if [ -f "$APP/.env" ]; then
  run stat -c '%A %U:%G %n' "$APP/.env"
  grep -vE '^\s*(#|$)' "$APP/.env"
else
  echo "$APP/.env absent"
fi

DC="docker compose -f $APP/deploy/docker-compose.yml --env-file $APP/.env"

h "Conteneurs"
run $DC ps -a
run docker images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.CreatedSince}} {{.Size}}'

h "Journal du serveur web (80 dernières lignes)"
run $DC logs --no-color --tail 80 web

h "Validation de la configuration Caddy"
run $DC run --rm --no-deps -T web caddy validate --config /etc/caddy/Caddyfile

h "Tests du site en local"
echo "HTTP local (127.0.0.1:8080) : attendu 401 sans mot de passe"
run curl -s -o /dev/null -m 10 -w '%{http_code}\n' http://127.0.0.1:8080/
echo "HTTPS local (443) : attendu 401 sans mot de passe"
SITE_HOST_VALUE="$(sed -n 's/^SITE_HOST=//p' "$APP/.env" 2>/dev/null | tr -d "'\"")"
run curl -sk -o /dev/null -m 10 -w '%{http_code}\n' --resolve "${SITE_HOST_VALUE:-localhost}:443:127.0.0.1" "https://${SITE_HOST_VALUE:-localhost}/"

h "Dernières exécutions de la mise à jour"
run systemctl status sec-veille-update.timer sec-veille-update.service --no-pager
run journalctl -u sec-veille-update.service -n 120 --no-pager
if [ -f /var/log/sec-veille-update.log ]; then run tail -n 120 /var/log/sec-veille-update.log; fi

h "Données générées"
run ls -la "$APP/data" "$APP/data/feeds" "$APP/site"
if [ -f "$APP/data/feeds/status.json" ]; then run head -c 2500 "$APP/data/feeds/status.json"; echo; fi
if [ -f "$APP/data/findings.json" ]; then
  run sh -c "head -c 900 '$APP/data/findings.json'"; echo
fi

h "Journal d'installation (60 dernières lignes)"
if [ -f /var/log/sec-veille-install.log ]; then tail -n 60 /var/log/sec-veille-install.log; else echo "pas de journal d'installation"; fi

h "Accès sortant depuis la VM (000 = bloqué, 2xx/3xx/401/403 = joignable)"
for u in https://github.com https://raw.githubusercontent.com https://registry-1.docker.io/v2/ https://deb.debian.org https://download.docker.com \
         https://pypi.org https://services.nvd.nist.gov https://www.cisa.gov https://euvdservices.enisa.europa.eu https://cert.cyber.gouv.fr https://api.first.org; do
  printf '%-48s ' "$u"; curl -s -o /dev/null -m 10 -w '%{http_code} (%{time_total}s)\n' "$u" || true
done

h "Fin du diagnostic (copié dans $OUT)"
