#!/usr/bin/env bash
# Build release binaries for all supported targets.
# Requires: rustup targets aarch64-unknown-linux-musl x86_64-pc-windows-gnu
#           musl-tools and mingw-w64 (Linux host).
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p release

echo "== native =="
cargo build --release

echo "== windows (x86_64-pc-windows-gnu) =="
cargo build --release --target x86_64-pc-windows-gnu

echo "== android (aarch64-unknown-linux-musl, static) =="
CC_aarch64_unknown_linux_musl=musl-gcc \
  cargo build --release --target aarch64-unknown-linux-musl

cp target/release/dshz release/dshz-linux-$(uname -m)
cp target/x86_64-pc-windows-gnu/release/dshz.exe release/dshz-windows-x64.exe
cp target/aarch64-unknown-linux-musl/release/dshz release/dshz-android-aarch64

(cd release && sha256sum dshz-* > SHA256SUMS)
ls -la release
