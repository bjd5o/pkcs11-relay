#!/bin/sh
# Simulator end-to-end test (milestone 5, task 5.5): a real relay on this Mac, the approver app
# in the iOS simulator with relay-ffi's software test card, and `relay-test-approver
# sim-client` as the client. The UI test enrolls, approves the pairing and approves one
# RSA-OAEP decrypt with the PIN; the client checks the plaintext as the provider would.
#
#   tests/sim-e2e.sh [simulator name]     (default: an iPhone on the newest runtime the SDK covers)
# Needs: Xcode, the iOS Rust targets (mise.toml), xcodegen (mise.toml), python3. No YubiKey.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
W=$(mktemp -d)
PORT=${RELAY_PORT:-18443}
SIM=${1:-}
RELAY_PID=""
CLIENT_PID=""
cleanup() {
  [ -n "$CLIENT_PID" ] && kill "$CLIENT_PID" 2>/dev/null || true
  [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null || true
  if [ -n "${KEEP:-}" ]; then echo "kept $W"; else rm -rf "$W"; fi
}
trap cleanup EXIT INT TERM
# shellcheck source=tests/sim-lib.sh
. "$ROOT/tests/sim-lib.sh"
# Temporary diagnostic (PR 8): why cargo rebuilds dependencies here in CI despite a warm cache.
fingerprint_build() {
  echo "restored: $(find target/debug/.fingerprint -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d ' ')" \
    "host fingerprints; $(du -sh target/* 2>/dev/null | tr '\n\t' '; ')"
  CARGO_LOG=cargo::core::compiler::fingerprint=info cargo build -q "$@" 2>"$W/fingerprint.log" ||
    { tail -50 "$W/fingerprint.log"; return 1; }
  echo "cargo: $(grep -c 'fingerprint dirty for' "$W/fingerprint.log") dirty," \
    "$(grep -c 'fingerprint error for' "$W/fingerprint.log") with no usable fingerprint; the first:"
  grep -E "fingerprint (dirty|error) for|    (dirty|err): " "$W/fingerprint.log" |
    sed -E 's/^.*(fingerprint (dirty|error) for|(dirty|err):)/\1/' | cut -c1-260 | head -30
}

pick=$(pick_simulator iPhone "$SIM")
UDID=${pick%% *}
SIM=${pick#* }
DEST="platform=iOS Simulator,id=$UDID"
boot_simulator "$UDID"

step "build the relay and test tools"
fingerprint_build -p relay-server -p relay-test-approver -p relayctl
step "build RelayFFI.xcframework (test card)"
# Only the slices this test uses: the simulator, and macOS for the Swift bindings. CI builds the
# device slice and links it into the app in its own job (apple-device).
FEATURES=test-card PROFILE=dev TARGETS="aarch64-apple-ios-sim aarch64-apple-darwin" \
  apps/apple/build-xcframework.sh
(cd apps/apple && xcodegen -q)

step "build the app and UI tests for '$SIM'"
xcodebuild -project apps/apple/RelayApprover.xcodeproj -scheme RelayApprover \
  -destination "$DEST" \
  SWIFT_ACTIVE_COMPILATION_CONDITIONS='$(inherited) DEBUG RELAY_TEST_CARD' \
  build-for-testing >"$W/xcodebuild-build.log" 2>&1 || {
    grep -E "error|failed" "$W/xcodebuild-build.log" | tail -30
    exit 1
  }

step "fixtures and relay on https://localhost:$PORT"
RELAY_PID=$(start_relay "$W" "$PORT")

# The setup link, exactly as a person would make it (checks the live relay first).
target/debug/relayctl app-link --no-input --relay-url "https://localhost:$PORT" \
  --relay-ca "$W/relay-ca.pem" --pgp-secret "$W/signer-secret.asc" --device-id sim-iphone \
  --valid-for 1h >"$W/link.txt"
LINK=$(head -1 "$W/link.txt")
python3 -I - "$W/softcard-a" "$(cat "$W/pin")" >"$W/card.json" <<'PY'
import json, os, sys
d, pin = sys.argv[1], sys.argv[2].strip()
slots = []
for f in sorted(os.listdir(d)):
    if f.startswith("slot-") and f.endswith(".key.pem"):
        s = f[5:-8]
        slots.append({"slot": s, "key_pem": open(os.path.join(d, f)).read(),
                      "cert_pem": open(os.path.join(d, "slot-%s.cert.pem" % s)).read()})
print(json.dumps({"pin": pin, "slots": slots}))
PY

step "client (pairs, then submits one decrypt)"
target/debug/relay-test-approver sim-client --config "$W/gate.toml" --timeout-secs 900 >"$W/client.log" 2>&1 &
CLIENT_PID=$!

step "wait for '$SIM' to finish booting"
xcrun simctl bootstatus "$UDID" -b >/dev/null

step "UI test on '$SIM'"
TEST_RUNNER_RELAY_TEST_LINK="$LINK" \
TEST_RUNNER_RELAY_TEST_ROOTS="$(cat "$W/attestation-root.pem")" \
TEST_RUNNER_RELAY_TEST_KEYSERVER="http://127.0.0.1:9" \
TEST_RUNNER_RELAY_TEST_CARD="$(cat "$W/card.json")" \
TEST_RUNNER_RELAY_TEST_PIN="$(tr -d '\n' <"$W/pin")" \
xcodebuild -project apps/apple/RelayApprover.xcodeproj -scheme RelayApprover \
  -destination "$DEST" \
  -only-testing:RelayApproverUITests \
  SWIFT_ACTIVE_COMPILATION_CONDITIONS='$(inherited) DEBUG RELAY_TEST_CARD' \
  test-without-building >"$W/xcodebuild.log" 2>&1 || {
    ui_timeline "$W/xcodebuild.log"
    grep -E "error|failed|XCTAssert" "$W/xcodebuild.log" | tail -30
    echo "--- client"; cat "$W/client.log"; echo "--- relay"; tail -20 "$W/relay.log"
    exit 1
  }

ui_timeline "$W/xcodebuild.log"

if wait "$CLIENT_PID"; then
  CLIENT_PID=""
  cat "$W/client.log"
  step "simulator end-to-end passed"
else
  CLIENT_PID=""
  echo "client failed:"; cat "$W/client.log"; exit 1
fi
