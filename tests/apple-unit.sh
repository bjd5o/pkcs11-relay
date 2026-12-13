#!/bin/sh
# The approver app's unit tests (RelayApproverTests) in the iOS simulator and on the Mac.
# Run after tests/sim-e2e.sh, which builds RelayFFI.xcframework (simulator and macOS slices)
# and generates the project. On the Mac they are signed when apps/apple/Config/Local.xcconfig
# sets DEVELOPMENT_TEAM; otherwise (as in CI) they run unsigned: macOS won't start an app with
# a keychain group that no team signed, so the tests needing the shared group skip there.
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

# The team Local.xcconfig sets, if any (last assignment wins, as in xcconfig).
TEAM=
LOCAL=apps/apple/Config/Local.xcconfig
if [ -f "$LOCAL" ]; then
  TEAM=$(sed -n 's|//.*||; s/^[[:space:]]*DEVELOPMENT_TEAM[[:space:]]*=[[:space:]]*\([A-Z0-9]*\).*/\1/p' \
    "$LOCAL" | tail -n 1)
fi
if [ -n "$TEAM" ]; then
  step "Mac tests signed with team $TEAM"
else
  step "no DEVELOPMENT_TEAM in $LOCAL: Mac tests run unsigned, keychain-group tests skip"
fi

for dest in "platform=iOS Simulator,id=$UDID" "platform=macOS,arch=arm64"; do
  step "unit tests on $dest"
  set -- -project apps/apple/RelayApprover.xcodeproj -scheme RelayApproverUnitTests \
    -destination "$dest"
  case $dest in
    platform=macOS*)
      if [ -n "$TEAM" ]; then
        set -- "$@" -allowProvisioningUpdates
      else
        set -- "$@" CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY=- DEVELOPMENT_TEAM= \
          CODE_SIGN_ENTITLEMENTS=
      fi ;;
  esac
  xcodebuild "$@" test -quiet
done
step "unit tests passed"
