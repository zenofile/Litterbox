#!/bin/sh
set -e

cargo_ok() {
    local crate="$1"
    shift
    echo "  [$crate] cargo $*"
    cd "$crate"
    cargo "$@"
    cd ..
}

build() { cargo_ok "$1" build; }
check() { cargo_ok "$1" fmt --check; }
lint()  { cargo_ok "$1" clippy; }
test_() { cargo_ok "$1" test; }

echo "=== Building ==="
build shared
build litterbox
cargo_ok litterbox build --no-default-features
build lbx-init

echo ""
echo "=== Testing ==="
test_ shared
test_ litterbox
cargo_ok litterbox test --no-default-features
test_ lbx-init

echo ""
echo "=== Formatting ==="
check shared
check litterbox
check lbx-init

echo ""
echo "=== Linting ==="
lint shared
lint litterbox
cargo_ok litterbox clippy --no-default-features
lint lbx-init

echo ""
echo "All checks passed."
