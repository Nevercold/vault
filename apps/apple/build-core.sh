#!/bin/sh
# Builds the Rust library and generates its Swift bindings.
#
# usage: build-core.sh [macosx] [iphonesimulator] [iphoneos]
set -eu

cd "$(dirname "$0")/../.."
out=apps/apple/Core
export MACOSX_DEPLOYMENT_TARGET=26.0 IPHONEOS_DEPLOYMENT_TARGET=26.0

[ $# -gt 0 ] || set -- macosx

mkdir -p "$out/include" "$out/Sources"
for platform; do
    case $platform in
        macosx) target=aarch64-apple-darwin ;;
        iphonesimulator) target=aarch64-apple-ios-sim ;;
        iphoneos) target=aarch64-apple-ios ;;
        *) echo "unknown platform: $platform" >&2; exit 2 ;;
    esac
    cargo build --locked --release --package vault-ffi --lib --target "$target"
    library="target/$target/release/libvault_ffi.a"
    mkdir -p "$out/lib/$platform"
    cp "$library" "$out/lib/$platform/"
done

# The bindings are the same on all platforms.
bindgen() {
    cargo run --locked --quiet --package vault-ffi --features bindgen \
        --bin uniffi-bindgen-swift -- "$@"
}
bindgen --swift-sources "$library" "$out/Sources"
bindgen --headers "$library" "$out/include"
bindgen --modulemap --module-name vault_ffiFFI --modulemap-filename module.modulemap \
    "$library" "$out/include"
