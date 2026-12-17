#!/usr/bin/env bash
# Relevé d'inventaire en LECTURE SEULE pour Linux (dpkg ou rpm).
# N'écrit rien sur le système, n'ouvre aucune connexion réseau : tout part sur la sortie standard.
#
# Usage :
#   bash releve-linux.sh                 # OS + noyau + paquets de sécurité courants
#   bash releve-linux.sh nginx tomcat    # OS + noyau + paquets dont le nom contient ces motifs
#   bash releve-linux.sh --tout          # OS + noyau + tous les paquets (long)
# La sortie est du YAML à coller dans la liste "components" de l'équipement (inventory/assets/*.yml).
set -euo pipefail

COURANTS='openssl openssh-server sudo nginx apache2 httpd tomcat postgresql mariadb mysql-server redis docker-ce docker.io containerd elasticsearch kibana logstash guacamole guacd webmin netbox python3 samba bind9 squid openvpn wireguard'

quote() { printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g')"; }
slug() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9._-]/-/g'; }

patterns=()
tout=0
for a in "$@"; do
  case "$a" in --tout) tout=1 ;; *) patterns+=("$a") ;; esac
done
[ "$tout" -eq 0 ] && [ "${#patterns[@]}" -eq 0 ] && read -r -a patterns <<< "$COURANTS"

host="$(hostname)"
today="$(date +%F)"
. /etc/os-release 2>/dev/null || true
os_id="${ID:-linux}"
os_ver="${VERSION_ID:-}"

echo "# Relevé de $host le $today par releve-linux.sh (lecture seule)."
echo "# Compléter vendor (éditeur) pour les paquets : il est à null tant qu'il n'est pas confirmé."
echo "# Coller sous 'components:' de l'équipement concerné."
echo "components:"
case "$os_id" in
  debian) product=debian_linux; vendor=debian ;;
  ubuntu) product=ubuntu_linux; vendor=canonical ;;
  rhel) product=enterprise_linux; vendor=redhat ;;
  centos) product=centos; vendor=centos ;;
  rocky) product=rocky_linux; vendor=rockylinux ;;
  almalinux) product=almalinux; vendor=almalinux ;;
  *) product="$(slug "$os_id")"; vendor=null ;;
esac
if [ -n "$os_ver" ]; then ver="$(quote "$os_ver")"; else ver=null; fi
echo "  - { id: os, type: os, vendor: $vendor, product: $product, version: $ver, source: script, confidence: confirmed, observed: $today, note: $(quote "noyau $(uname -r)") }"

if command -v dpkg-query >/dev/null 2>&1; then
  list="$(dpkg-query -W -f='${Package}\t${Version}\t${db:Status-Abbrev}\n' 2>/dev/null | awk -F'\t' '$3 ~ /^ii/ {print $1"\t"$2}')"
elif command -v rpm >/dev/null 2>&1; then
  list="$(rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' 2>/dev/null)"
else
  echo "# Aucun gestionnaire de paquets reconnu (dpkg, rpm) : seul l'OS est relevé." >&2
  exit 0
fi

printf '%s\n' "$list" | sort | while IFS=$'\t' read -r name version; do
  [ -n "$name" ] || continue
  if [ "$tout" -eq 0 ]; then
    keep=0
    for p in "${patterns[@]}"; do case "$name" in *"$p"*) keep=1; break ;; esac; done
    [ "$keep" -eq 1 ] || continue
  fi
  s="$(slug "$name")"
  echo "  - { id: $s, type: application, vendor: null, product: $s, version: $(quote "$version"), source: script, confidence: confirmed, observed: $today }"
done
