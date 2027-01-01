#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
# Installe ou met à jour le dashboard sans Docker, sur une Debian avec systemd.
# Les données restent dans /var/lib/infra-dash. Rien n'est téléchargé.
set -eu
umask 022
update=''
[ "${1:-}" != --update ] || { update=1; want=${2:-}; set -- 0.0.0.0; }
[ "$(id -u)" = 0 ] || { echo "à lancer en root" >&2; exit 1; }
vault=/etc/infra-dash-ca name='' from=$PWD
cd "$(dirname "$0")"
# Un compte existe déjà : il est lié à son adresse, on ne repose pas la question.
# Regardé sur une copie : la base ne s'ouvre jamais avec le compte root.
had=''
if [ -z "$update" ] && [ -f /var/lib/infra-dash/db.sqlite ]; then
  t=$(mktemp -d); cp /var/lib/infra-dash/db.sqlite* "$t/"
  [ "$(INFRA_DASH_DATA=$t ./infra-dash admin has-account 2>/dev/null || true)" = non ] || had=1
  rm -rf "$t"
fi
if [ $# = 0 ] && [ -t 0 ]; then
  ip=$(hostname -I 2>/dev/null | cut -d' ' -f1)
  printf 'Adresse IP de ce serveur [%s] : ' "$ip"; read -r a; ip=${a:-$ip}
  if [ -z "$had" ]; then
    echo
    echo "Comment veux-tu ouvrir le dashboard ?"
    echo "  1) Par un nom, avec des passkeys (recommandé)"
    echo "     Un certificat est créé ici, à ajouter une fois sur chaque appareil."
    echo "  2) Par son adresse IP, avec un code et une phrase secrète"
    echo "     Possible, mais pas recommandé : pas de passkey, et le navigateur affiche un avertissement."
    printf 'Ton choix [1] : '; read -r a
    case ${a:-1} in
      1) printf 'Nom [infraligator.internal] : '; read -r a; name=${a:-infraligator.internal} ;;
      2) ;;
      *) echo "1 ou 2 attendu" >&2; exit 2 ;;
    esac
  fi
  if [ -n "$name" ]; then set -- "$ip" --name "$name"; else set -- "$ip"; fi
fi
if [ $# = 3 ] && [ "$2" = --name ]; then name=$3; set -- "$1"; fi
[ $# = 1 ] || [ $# = 3 ] || [ $# = 4 ] || { echo "arguments inattendus : lance ./install.sh seul, puis réponds aux questions" >&2; exit 2; }
ip=$1 crt='' key=''
[ $# = 1 ] || { crt=$(cd "$from" && realpath "$2"); key=$(cd "$from" && realpath "$3"); }
case $ip in *[!0-9.]*|'') echo "adresse IPv4 attendue : $ip" >&2; exit 2 ;; esac
[ ! -f SHA256SUMS ] || sha256sum --quiet -c SHA256SUMS
if [ -z "$update" ] && [ -n "$had" ]; then
  if grep -q '^INFRA_DASH_ROOT_CERT=' /etc/infra-dash.env; then was=$(cat $vault/name); else was=''; fi
  # Rien de demandé : on garde le nom. Un autre : refusé, les passkeys seraient perdues.
  [ -n "$name" ] || [ -n "$crt" ] || name=$was
  if [ "$name" != "$was" ]; then
    echo "Ce dashboard a déjà un compte, lié à ${was:-son adresse actuelle} : ça ne se change pas après coup." >&2
    echo "Pour repartir de zéro : arrête infra-dash, mets de côté /var/lib/infra-dash et /etc/infra-dash.env, puis relance." >&2
    exit 1
  fi
fi

units='infra-dash.service infra-dash-update.path infra-dash-update.service infra-dash-cert.service infra-dash-cert.timer'
files() {
  install -o root -g root -m 755 infra-dash /usr/local/bin/infra-dash.new
  mv /usr/local/bin/infra-dash.new /usr/local/bin/infra-dash
  rm -rf /usr/share/infra-dash/ui.new; mkdir -p /usr/share/infra-dash
  cp -R ui /usr/share/infra-dash/ui.new
  chown -R root:root /usr/share/infra-dash/ui.new; chmod -R u=rwX,go=rX /usr/share/infra-dash/ui.new
  rm -rf /usr/share/infra-dash/ui; mv /usr/share/infra-dash/ui.new /usr/share/infra-dash/ui
  for a in infra-agent infra-agent-aarch64; do
    rm -f "/usr/share/infra-dash/$a" "/usr/share/infra-dash/$a.minisig"
    for x in "$a" "$a.minisig"; do [ ! -f "$x" ] || install -o root -g root -m 644 "$x" "/usr/share/infra-dash/$x"; done
  done
  for u in $units; do
    install -o root -g root -m 644 "$u" "/etc/systemd/system/$u"
  done
  systemctl daemon-reload
}

if [ -n "$update" ]; then
  [ -f /etc/infra-dash.env ] || { echo "le dashboard n'est pas installé ici" >&2; exit 1; }
  want=${want:-$(./infra-dash version)}
  data=/var/lib/infra-dash prev=/var/lib/infra-dash-update/prev
  # Tout ce qui touche au dossier du dashboard se fait avec son compte, pas en root.
  as() { (cd / && runuser -u infra-dash -- "$@"); }
  rm -rf "$prev"; mkdir -p "$prev"; chmod 700 "$prev"
  cp -a /usr/local/bin/infra-dash "$prev/"; cp -a /usr/share/infra-dash "$prev/share"
  for u in $units; do
    [ ! -f "/etc/systemd/system/$u" ] || cp -a "/etc/systemd/system/$u" "$prev/"
  done
  # La moindre erreur à partir d'ici remet tout comme avant.
  back() {
    set +e; trap - EXIT
    echo "la nouvelle version n'a pas démarré : ancienne version remise" >&2
    systemctl stop infra-dash || true
    cp -a "$prev/infra-dash" /usr/local/bin/infra-dash.new; mv /usr/local/bin/infra-dash.new /usr/local/bin/infra-dash
    rm -rf /usr/share/infra-dash; cp -a "$prev/share" /usr/share/infra-dash
    for u in $units; do
      [ ! -f "$prev/$u" ] || cp -a "$prev/$u" "/etc/systemd/system/$u"
    done
    as sh -c "rm -f $data/db.sqlite*; cp -a $data/update/db/. $data/"
    systemctl daemon-reload; systemctl start infra-dash
    exit 1
  }
  trap 'systemctl start infra-dash' EXIT
  systemctl stop infra-dash
  as sh -c "umask 077; mkdir -p $data/update; rm -rf $data/update/db $data/ready; mkdir $data/update/db; cp -a $data/db.sqlite* $data/update/db/"
  trap back EXIT
  files
  systemctl enable -q --now infra-dash-update.path
  systemctl start infra-dash
  i=0
  while [ "$(as cat $data/ready 2>/dev/null || true)" != "$want" ]; do
    i=$((i + 1)); [ $i -lt 45 ] || exit 1
    sleep 1
  done
  # Prêt, et toujours là quelques secondes plus tard.
  sleep 3; systemctl is-active -q infra-dash
  trap - EXIT
  as rm -rf "$data/update/db"; rm -rf "$prev"
  echo "Dashboard $(/usr/local/bin/infra-dash version name) en marche."
  exit 0
fi

id infra-dash >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin infra-dash
install -d -o root -g infra-dash -m 750 /etc/infra-dash
# Une mise à jour garde ces réglages, ajoutés à la main.
kept=$(sed -n '/^HTTPS_PROXY=/p;/^INFRA_DASH_BACKUP_COPY=/p;/^INFRA_DASH_RELEASES=/p' /etc/infra-dash.env 2>/dev/null || true)
cat > /etc/infra-dash.env <<X
INFRA_DASH_LISTEN=$ip:443
INFRA_DASH_DATA=/var/lib/infra-dash
INFRA_DASH_UI=/usr/share/infra-dash/ui
X
if [ -n "$crt" ]; then
  install -o root -g infra-dash -m 640 "$crt" /etc/infra-dash/tls.crt
  install -o root -g infra-dash -m 640 "$key" /etc/infra-dash/tls.key
  printf 'INFRA_DASH_TLS_CERT=/etc/infra-dash/tls.crt\nINFRA_DASH_TLS_KEY=/etc/infra-dash/tls.key\n' >> /etc/infra-dash.env
fi
if [ -n "$name" ]; then
  ./infra-dash site-cert "$name" >/dev/null
  printf 'INFRA_DASH_TLS_CERT=/etc/infra-dash/tls.crt\nINFRA_DASH_TLS_KEY=/etc/infra-dash/tls.key\nINFRA_DASH_ROOT_CERT=/etc/infra-dash/root.crt\nINFRA_DASH_ORIGIN=https://%s\n' "$name" >> /etc/infra-dash.env
fi
[ -z "${4:-}" ] || printf 'INFRA_DASH_ORIGIN=%s\n' "$4" >> /etc/infra-dash.env
[ -z "$kept" ] || printf '%s\n' "$kept" >> /etc/infra-dash.env
files
systemctl enable infra-dash
systemctl enable --now infra-dash-update.path
[ -z "$name" ] || systemctl enable --now infra-dash-cert.timer
systemctl restart infra-dash
sleep 2
systemctl is-active infra-dash >/dev/null || { journalctl -u infra-dash -n 20 --no-pager -o cat; exit 1; }
echo "Dashboard en marche : https://${name:-$ip}"
if [ -n "$name" ]; then
  echo
  echo "1. $name doit mener à $ip : ajoute-le dans ton DNS (ou dans le fichier hosts de l'appareil)."
  echo "2. Sur chaque appareil, ouvre https://$name/device : le navigateur avertira la première fois."
  echo "   Windows : tape « infra-dash device windows » ici, et colle la ligne affichée dans PowerShell."
  /usr/local/bin/infra-dash device
  echo
elif [ -z "$crt" ]; then
  echo "Le navigateur avertira que le certificat n'est pas reconnu. C'est normal s'il montre cette empreinte SHA-256 :"
  journalctl -u infra-dash --no-pager -o cat | sed -n 's/.*"sha256":"\([0-9A-F:]*\)".*/\1/p' | tail -n 1
fi
# Le VPN suit l'adresse et le nom du dashboard.
if [ -f /etc/systemd/system/infra-dash-vpn.service ]; then
  systemctl try-restart infra-dash-vpn || echo "Le VPN n'a pas redémarré : journalctl -u infra-dash-vpn" >&2
elif [ -n "$name" ] && [ -t 0 ]; then
  printf "Installer aussi un VPN, pour ouvrir le dashboard de l'extérieur ? (o/N) : "; read -r a
  case $a in
    [oOyY]*) /usr/local/bin/infra-dash vpn || echo "Le VPN n'est pas installé. Pour réessayer : /usr/local/bin/infra-dash vpn" >&2 ;;
  esac
  echo
fi
echo "Code d'installation (première fois seulement) :"
journalctl -u infra-dash --no-pager -o cat | sed -n 's/.*"code":"\([0-9A-F-]*\)".*/\1/p' | tail -n 1
