#!/bin/sh
# Run the fixed corpus once, then repeat the local workflows with fresh keys.
set -eu
cd "$(dirname "$0")/.."
rounds=${1-1}
case "$rounds" in
    ''|0*|*[!0-9]*|????*) echo 'Use a round count from 1 to 999.' >&2; exit 2 ;;
esac

sh scripts/check-dependencies.sh
sh scripts/check-parameters.sh
cargo test --workspace --release --frozen
round=1
while [ "$round" -le "$rounds" ]; do
    printf '\nLocal workflow round %s/%s\n' "$round" "$rounds"
    cargo test --manifest-path examples/local/Cargo.toml --release --frozen
    round=$((round + 1))
done
