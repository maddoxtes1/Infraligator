#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
# Liste fermée des dépendances directes, et budget. Une crate de plus fait
# échouer la CI tant qu'elle n'est pas ajoutée ici et dans DEPENDENCIES.md.
set -eu
cd "$(dirname "$0")/.."
allowed="base64 futures-util hyper hyper-util leptos ring libc rusqlite russh rustls serde serde_json tokio tokio-rustls tokio-tungstenite wasm-bindgen wasm-bindgen-futures"
used=$(cargo metadata --locked --no-deps --format-version 1 | python3 -c 'import json,sys; print("\n".join(sorted({d["name"] for p in json.load(sys.stdin)["packages"] for d in p["dependencies"] if not d.get("path")})))')
for c in $used; do
  case " $allowed " in *" $c "*) ;; *) echo "dépendance hors liste : $c" >&2; exit 1 ;; esac
done
# L'aperçu ne doit jamais entrer dans un vrai programme.
for c in infra-agent infra-dash infra-sign infra-ui; do
  if cargo tree --locked -p "$c" --target all --prefix none | grep -q '^infra-demo '; then echo "$c dépend de infra-demo" >&2; exit 1; fi
done
count() { cargo tree --locked -e normal --prefix none "$@" | cut -d' ' -f1,2 | sort -u | wc -l; }
printf 'agent %s\ndashboard sans terminal %s\ndashboard %s\ninfra-sign %s\ninterface (navigateur) %s\n' \
  "$(count -p infra-agent)" "$(count -p infra-dash --no-default-features)" "$(count -p infra-dash)" "$(count -p infra-sign)" "$(count -p infra-ui --target wasm32-unknown-unknown)"
