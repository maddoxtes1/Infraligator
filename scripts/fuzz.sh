#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
# Envoie des entrées tordues aux lecteurs de données, à la recherche d'une
# panique ou d'une règle cassée. Usage : scripts/fuzz.sh [SECONDES PAR CIBLE] [CIBLE...]
# Demande Rust « nightly » (rustup toolchain install nightly --profile minimal).
set -eu
cd "$(dirname "$0")/../fuzz"
t=$(rustc -vV | sed -n 's/^host: //p')
export RUSTFLAGS="--cfg fuzzing -Zsanitizer=address -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table -Cllvm-args=-sanitizer-coverage-trace-compares -Ccodegen-units=1"
CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-../target/fuzz}; export CARGO_TARGET_DIR
cargo +nightly build --locked --release --target "$t"
n=${1:-60}; [ $# -eq 0 ] || shift
[ $# -gt 0 ] || set -- signatures passkeys templates agent
for x in "$@"; do
  echo "== $x"
  mkdir -p "$CARGO_TARGET_DIR/corpus/$x" "$CARGO_TARGET_DIR/plantages"
  # Les entrées du dépôt servent de départ ; les nouvelles restent dans target/.
  "$CARGO_TARGET_DIR/$t/release/$x" "$CARGO_TARGET_DIR/corpus/$x" "corpus/$x" -max_total_time="$n" -timeout=10 -rss_limit_mb=2048 -artifact_prefix="$CARGO_TARGET_DIR/plantages/$x-" -print_final_stats=0 -verbosity=0
done
