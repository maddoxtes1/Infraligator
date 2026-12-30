#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
# Écrit par infra-agent. Lance l'agent sur Unraid et le relance s'il s'arrête.
# Sans danger à relancer : un seul exemplaire tourne à la fois.
bin=/usr/local/bin/infra-agent
exec 9>/var/run/infra-agent.lock
flock -n 9 || exit 0
# Avant la 0.7.1, une autre boucle lançait l'agent (depuis le fichier « go »). On
# l'arrête, elle seulement : c'est le parent de l'agent, et son parent à elle est init.
for p in $(pgrep -f "^$bin run "); do
  q=$(ps -o ppid= -p "$p" | tr -d ' ')
  if [ "${q:-1}" -gt 1 ] && [ "$(ps -o ppid= -p "$q" | tr -d ' ')" = 1 ]; then kill "$q"; fi
  kill "$p"
done
mkdir -p -m 700 /var/lib/infra-agent /var/log/infra-agent
# « stopped » : arrêté depuis la page du plugin, il le reste au prochain démarrage.
while [ -x "$bin" ] && [ ! -e /boot/config/infra-agent/stopped ]; do
  "$bin" run --config /boot/config/infra-agent/config.json >>/var/log/infra-agent/agent.log 2>&1 9>&-
  sleep 5 9>&-
done
