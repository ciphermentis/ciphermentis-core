#!/bin/sh
# Look for secrets that decide which way the compiled crates jump, or which
# memory they use, at each optimization setting.
#
# usage: sh scripts/check-leaks.sh [computer|chips]
#
# "computer" checks the code for x86-64 or arm64, whichever this computer has.
# It needs Linux and Valgrind. "chips" checks the code for RISC-V and Cortex-M0
# in a simulator. It needs addr2line and the two Rust targets below. Without an
# argument, both run.
set -eu
cd "$(dirname "$0")/.."

part=${1-both}
riscv=riscv32im-unknown-none-elf
cortex_m0=thumbv6m-none-eabi
crate='--manifest-path scripts/leak-check/Cargo.toml --release --frozen --quiet'
built=${CARGO_TARGET_DIR:-scripts/leak-check/target}

stop() {
    echo "$1 See docs/testing.md." >&2
    exit 2
}
case "$part" in
    both|computer|chips) ;;
    *) stop 'The argument is computer, chips or nothing.' ;;
esac
if [ "$part" != chips ]; then
    command -v valgrind >/dev/null || stop 'Valgrind is missing. It runs on Linux.'
fi
if [ "$part" != computer ]; then
    command -v addr2line >/dev/null || stop 'addr2line is missing. It is part of GNU Binutils.'
    for target in $riscv $cortex_m0; do
        test -d "$(rustc --print target-libdir --target $target)" ||
            stop "Rust is missing the target $target."
    done
fi

result=0
check() {
    printf '\n%s\n' "$*"
    if [ "$part" != chips ]; then
        # Valgrind finds no function names if the linker puts two writable parts
        # right next to each other. With this flag, there is only one
        env "$@" RUSTFLAGS="${RUSTFLAGS-} -C relro-level=off" \
            cargo run $crate || result=1
    fi
    if [ "$part" != computer ]; then
        # The program for this computer simulates the ones for the chips
        env "$@" cargo build $crate --target $riscv --target $cortex_m0 &&
            cargo run $crate -- "$built/$riscv/release/cm-leak-check" \
                "$built/$cortex_m0/release/cm-leak-check" ||
            result=1
    fi
}

for level in 1 2 3 s z; do
    check "CARGO_PROFILE_RELEASE_OPT_LEVEL=$level"
done
check CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
exit "$result"
