#!/bin/sh
# The approver app's unit tests (RelayApproverTests) in the iOS simulator and on the Mac.
# Run after tests/sim-e2e.sh, which builds RelayFFI.xcframework (simulator and macOS slices)
# and generates the project. On the Mac they run unsigned: macOS won't start an app with a
# keychain group that no team signed, so the tests needing the shared group skip there.
#
#   tests/apple-unit.sh [simulator name]
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
# shellcheck source=tests/sim-lib.sh
. "$ROOT/tests/sim-lib.sh"

pick=$(pick_simulator iPhone "${1:-}")
UDID=${pick%% *}
boot_simulator "$UDID"
xcrun simctl bootstatus "$UDID" -b >/dev/null

for dest in "platform=iOS Simulator,id=$UDID" "platform=macOS,arch=arm64"; do
  step "unit tests on $dest"
  set -- -project apps/apple/RelayApprover.xcodeproj -scheme RelayApproverUnitTests \
    -destination "$dest"
  case $dest in
    platform=macOS*)
      set -- "$@" CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY=- DEVELOPMENT_TEAM= \
        CODE_SIGN_ENTITLEMENTS= ;;
  esac
  xcodebuild "$@" test -quiet
done
step "unit tests passed"
