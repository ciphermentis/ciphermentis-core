#!/bin/sh
# Run at the repository root. Check normal, build and test dependencies
# across all target configurations, including optional features.
set -eu

tree() {
    cargo tree --manifest-path "$1" --workspace --frozen --all-features \
        --target all --edges normal,build,dev --prefix depth --format '{p}'
}

core=$(tree Cargo.toml)
while IFS= read -r node; do
    case "$node" in
        ''|0*) ;;
        *) printf 'Unexpected dependency under a core library: %s\n' "$node" >&2; exit 1 ;;
    esac
done <<ROWS
$core
ROWS

# Match names, versions and absolute source paths. Any additional package
# or transitive dependency in the example changes the result.
example=$(tree examples/local/Cargo.toml)
expected=$(printf '%s\n' "$core" | sed -n 's/^0/1/p' | sort)
actual=$(printf '%s\n' "$example" | sed '/^0/d; /^$/d' | sort)
if [ "$actual" != "$expected" ]; then
    printf 'The example must depend only on the local core libraries. Found\n%s\n' "$example" >&2
    exit 1
fi
