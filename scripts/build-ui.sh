#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
# Construit l'interface dans dist/ui. Pas de Trunk : il ajoute un script en ligne,
# interdit par notre politique CSP.
# Usage : scripts/build-ui.sh [--dev]
set -eu
cd "$(dirname "$0")/.."
want=$(sed -n '/^name = "wasm-bindgen"$/{n;s/version = "\(.*\)"/\1/p;}' Cargo.lock)
have=$(wasm-bindgen --version 2>/dev/null | cut -d' ' -f2 || true)
if [ "$want" != "$have" ]; then
  echo "wasm-bindgen $want est nécessaire (trouvé : ${have:-aucun}) : cargo install --locked wasm-bindgen-cli --version $want" >&2
  exit 1
fi
if [ "${1:-}" = --dev ]; then profile=dev; dir=debug; else profile=release-ui; dir=release-ui; fi
cargo build --locked --target wasm32-unknown-unknown -p infra-ui --profile "$profile"
rm -rf dist/ui
mkdir -p dist/ui
wasm-bindgen --target web --no-typescript --out-dir dist/ui/app "target/wasm32-unknown-unknown/$dir/infra_ui.wasm"
cp -R crates/infra-ui/static/. dist/ui/
du -sh dist/ui
