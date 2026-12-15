#!/usr/bin/env bash
# lang: bash — file: tools/build_probe.sh
# Build sandbox_probe for arm64 iOS with the iphoneos SDK, ad-hoc sign it.
# Requires macOS + Xcode command line tools (xcrun, clang, codesign).
set -euo pipefail
cd "$(dirname "$0")/.."

SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
OUT="${1:-sandbox_probe}"

clang -arch arm64 -isysroot "$SDK" -miphoneos-version-min=15.0 \
      -O2 -Wall -Wextra -fno-stack-protector \
      -o "$OUT" tools/sandbox_probe.c

codesign --force --sign - --entitlements tools/entitlements.plist "$OUT"
echo "[build] $OUT  (arm64, ios sdk: $SDK)"
echo "[build] wrap it in a test app / runner so it executes inside the app sandbox"
