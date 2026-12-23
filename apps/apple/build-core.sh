#!/bin/sh
# Builds the Rust library for macOS and generates its Swift bindings.
set -eu

cd "$(dirname "$0")/../.."
out=apps/apple/Core
target=aarch64-apple-darwin

export MACOSX_DEPLOYMENT_TARGET=26.0
cargo build --release --package vault-ffi --lib --target "$target"

library="target/$target/release/libvault_ffi.a"
mkdir -p "$out/lib/macosx" "$out/include" "$out/Sources"
cp "$library" "$out/lib/macosx/"

bindgen() {
    cargo run --quiet --package vault-ffi --features bindgen \
        --bin uniffi-bindgen-swift -- "$@"
}
bindgen --swift-sources "$library" "$out/Sources"
bindgen --headers "$library" "$out/include"
bindgen --modulemap --module-name vault_ffiFFI --modulemap-filename module.modulemap \
    "$library" "$out/include"
