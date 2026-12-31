#!/usr/bin/env bash
# Cross-build Tunooli release binaries for all supported targets.
#
# Toolchain prerequisites (Ubuntu/Debian):
#   rustup target add x86_64-unknown-linux-gnu x86_64-unknown-linux-musl \
#     aarch64-unknown-linux-gnu aarch64-unknown-linux-musl \
#     armv7-unknown-linux-gnueabihf i686-unknown-linux-gnu \
#     x86_64-pc-windows-gnu i686-pc-windows-gnu \
#     aarch64-apple-darwin x86_64-apple-darwin
#   apt install gcc-aarch64-linux-gnu gcc-arm-linux-gnueabihf musl-tools \
#     gcc-multilib gcc-mingw-w64-i686 nasm clang lld
#   For macOS targets, set SDKROOT to a MacOSX*.sdk directory; the wrappers
#   below use clang -target <triple> -isysroot "$SDKROOT" -fuse-ld=lld.
#   For aarch64-linux-musl, a zig cc wrapper is used with link-self-contained=no.

set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
OUT="${OUT:-$ROOT/dist}"

build() {
  local target="$1"; shift
  echo "=== building $target ==="
  env "$@" cargo build --release --target "$target"
}

mkdir -p "$OUT"

build x86_64-unknown-linux-gnu
build x86_64-unknown-linux-musl \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
  CC_x86_64_unknown_linux_musl=musl-gcc
build aarch64-unknown-linux-gnu \
  CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
  CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
build armv7-unknown-linux-gnueabihf \
  CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc \
  CC_armv7_unknown_linux_gnueabihf=arm-linux-gnueabihf-gcc
build i686-unknown-linux-gnu \
  CARGO_TARGET_I686_UNKNOWN_LINUX_GNU_LINKER=gcc \
  CC_i686_unknown_linux_gnu=gcc
build x86_64-pc-windows-gnu \
  CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc
build i686-pc-windows-gnu \
  CARGO_TARGET_I686_PC_WINDOWS_GNU_LINKER=i686-w64-mingw32-gcc \
  CC_i686_pc_windows_gnu=i686-w64-mingw32-gcc

if [ -n "${SDKROOT:-}" ]; then
  for target in aarch64-apple-darwin x86_64-apple-darwin; do
    wrapper="${WRAPPER_DIR:-/tmp/opencode/zig-ld}/$target-cc"
    build "$target" \
      SDKROOT="$SDKROOT" \
      "CARGO_TARGET_${target//-/_}_LINKER=$wrapper" \
      "CC_${target//-/_}=$wrapper"
  done
fi

if command -v zig >/dev/null 2>&1; then
  wrapper="${WRAPPER_DIR:-/tmp/opencode/zig-ld}/aarch64-unknown-linux-musl-cc"
  build aarch64-unknown-linux-musl \
    RUSTFLAGS="-C link-self-contained=no" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$wrapper" \
    CC_aarch64_unknown_linux_musl="$wrapper"
fi

echo "all builds complete in $ROOT/target/<triple>/release/"
