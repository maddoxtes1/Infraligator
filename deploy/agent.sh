#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
# Installe l'agent d'Infraligator et relie la machine au dashboard.
# Usage (root) : sh agent.sh CODE      (le code est affiché par « + Ajouter »)
# ou INFRA_CODE=CODE sh agent.sh, pour que le code ne se voie pas dans « ps ».
# Les empreintes viennent de la version publiée : le programme n'est lancé que
# s'il est exactement celui-là.
set -eu
base='@BASE@'
case $(uname -m) in
  x86_64) arch=x86_64 sum='@X86_64@' ;;
  aarch64) arch=aarch64 sum='@AARCH64@' ;;
  *) echo "Processeur non pris en charge : $(uname -m)" >&2; exit 1 ;;
esac
if [ -z "${INFRA_CODE:-}" ] && [ $# -ge 1 ]; then INFRA_CODE=$1; shift; fi
export INFRA_CODE
[ -n "${INFRA_CODE:-}" ] || { echo "Il manque le code affiché par le dashboard." >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "À lancer en root." >&2; exit 1; }
[ -n "$sum" ] || { echo "Cette version n'existe pas pour ce processeur." >&2; exit 1; }
f=$(mktemp /root/infra-agent.XXXXXX)
trap 'rm -f "$f"' EXIT
echo "Téléchargement de l'agent…"
curl -fsSL -o "$f" "$base/infra-agent-$arch"
echo "$sum  $f" | sha256sum -c - >/dev/null || { echo "Le fichier reçu n'est pas le bon : rien n'est installé." >&2; exit 1; }
chmod 700 "$f"
"$f" join "$@"
