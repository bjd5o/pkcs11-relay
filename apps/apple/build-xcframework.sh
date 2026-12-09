#!/bin/sh
# Build RelayFFI.xcframework (iOS device, iOS simulator, macOS on Apple silicon) from relay-ffi,
# plus its Swift bindings, into apps/apple/Generated (git-ignored).
#
#   apps/apple/build-xcframework.sh                 # release
#   PROFILE=dev apps/apple/build-xcframework.sh     # debug, faster
#   FEATURES=test-card apps/apple/build-xcframework.sh   # with the simulator test card
#   TARGETS="aarch64-apple-ios-sim aarch64-apple-darwin" apps/apple/build-xcframework.sh
#                                                   # only some slices (macOS is always built:
#                                                   # the Swift bindings come from it)
set -eu
cd "$(dirname "$0")/../.."
PROFILE=${PROFILE:-release}
case $PROFILE in dev) DIR=debug ;; *) DIR=$PROFILE ;; esac
FEATURE_ARGS=""
[ -n "${FEATURES:-}" ] && FEATURE_ARGS="--features $FEATURES"
OUT=apps/apple/Generated
# Never leave an older framework (for example a test-card build) behind if this build fails.
# RelayPKCS11.xcframework (build-provider-xcframework.sh) stays.
rm -rf "$OUT/RelayFFI.xcframework" "$OUT/bindings" "$OUT/headers"

# Host-side proc macros first, without the deployment-target variables: with them set,
# release builds of proc-macro dylibs came out malformed ("mis-aligned LINKEDIT").
# shellcheck disable=SC2086
env -u IPHONEOS_DEPLOYMENT_TARGET -u MACOSX_DEPLOYMENT_TARGET \
  cargo build -p relay-ffi --lib --profile "$PROFILE" $FEATURE_ARGS

TARGETS=${TARGETS:-aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin}
case " $TARGETS " in *" aarch64-apple-darwin "*) ;; *) TARGETS="$TARGETS aarch64-apple-darwin" ;; esac
# One cargo run for every slice, so they compile side by side rather than one after another.
TARGET_ARGS=""
for t in $TARGETS; do TARGET_ARGS="$TARGET_ARGS --target $t"; done
# shellcheck disable=SC2086
IPHONEOS_DEPLOYMENT_TARGET=26.0 MACOSX_DEPLOYMENT_TARGET=26.0 \
  cargo build -p relay-ffi --lib --profile "$PROFILE" $TARGET_ARGS $FEATURE_ARGS

mkdir -p "$OUT/bindings" "$OUT/headers"
cargo run -q -p relay-ffi --features bindgen --bin uniffi-bindgen -- generate \
  --library "target/aarch64-apple-darwin/$DIR/librelay_ffi.dylib" \
  --language swift --out-dir "$OUT/bindings"
cp "$OUT/bindings/relay_ffiFFI.h" "$OUT/headers/"
cp "$OUT/bindings/relay_ffiFFI.modulemap" "$OUT/headers/module.modulemap"

ARGS=""
for t in $TARGETS; do
  ARGS="$ARGS -library target/$t/$DIR/librelay_ffi.a -headers $OUT/headers"
done
# shellcheck disable=SC2086
xcodebuild -create-xcframework $ARGS -output "$OUT/RelayFFI.xcframework" >/dev/null
echo "built $OUT/RelayFFI.xcframework and $OUT/bindings/relay_ffi.swift"
