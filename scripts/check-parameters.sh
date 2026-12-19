#!/bin/sh
# Compare the per-set public implementations. The size tests and NIST
# vectors independently check each set's numeric lengths and parameters.
set -eu

normalize() {
    filename=${1##*/}
    module=${filename%.rs}
    parameter=$(printf '%s' "${module%_gcm}" | tr '[:lower:]' '[:upper:]')
    # SHA2-128 also documents the shorter SHA-256 input limit.
    sed -E -e '/^[[:space:]]*\/\/[!\/]/d' -e "s/$parameter/PARAMETER_SET/g" \
        -e 's/^(pub const [A-Z_]+_LEN: usize = )[0-9]+;$/\1SIZE;/' "$1"
}

compare_family() {
    reference=$1
    shift
    expected=$(normalize "$reference")
    for file do
        actual=$(normalize "$file")
        if [ "$actual" != "$expected" ]; then
            printf 'Public implementations differ in %s and %s\n' "$reference" "$file" >&2
            exit 1
        fi
    done
}

compare_family crates/cm-aesgcm/src/aes_*_gcm.rs
compare_family crates/cm-mldsa/src/ml_dsa_*.rs
compare_family crates/cm-mlkem/src/ml_kem_*.rs
compare_family crates/cm-slhdsa/src/slh_dsa_*.rs
cmp crates/cm-mldsa/src/checked.rs crates/cm-slhdsa/src/checked.rs
