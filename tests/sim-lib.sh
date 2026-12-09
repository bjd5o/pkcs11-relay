# shellcheck shell=sh
# Shared by the simulator tests (tests/sim-e2e.sh, tests/sim-provider.sh). The helpers take
# what they need as arguments and hand results back on stdout, so they set nothing in the
# calling script; diagnostics go to stderr. Needs Xcode and python3. The
# relay accepts only SecP384r1MLKEM1024, which curl doesn't offer, so health polls use
# `relay-server healthcheck`.

# step NAME: start a phase, with the seconds since the script started, so CI logs show where the
# time goes.
SIM_T0=$(date +%s)
step() { echo "== $* [+$(($(date +%s) - SIM_T0))s]"; }

# pick_simulator PREFIX [NAME]: prints "<udid> <name> (iOS x.y)". Target the simulator by id: a
# name alone means "that name on the newest runtime", and fails when the device exists only on
# an older one (iPhone 17 Pro on iOS 26 next to iOS 27). Takes the device called NAME, or else
# the first whose name starts with PREFIX, on the newest iOS runtime this Xcode's SDK covers.
#   pick=$(pick_simulator iPad "$SIM"); UDID=${pick%% *}; SIM=${pick#* }
pick_simulator() {
  sdk=$(xcrun --sdk iphonesimulator --show-sdk-version) || return 1
  pick=$(xcrun simctl list devices available -j | python3 -I -c '
import json, sys
sdk = tuple(int(x) for x in sys.argv[1].split("."))
prefix, exact = sys.argv[2], sys.argv[3]
best = None
for rt, devs in json.load(sys.stdin)["devices"].items():
    name = rt.rsplit(".", 1)[-1]
    if not name.startswith("iOS-"):
        continue
    parts = name[4:].split("-")
    if not all(p.isdigit() for p in parts):
        continue  # device-specific runtimes such as iOS-27-2-iPhone19-4
    ver = tuple(int(p) for p in parts)
    found = [d for d in devs if (d["name"] == exact if exact else d["name"].startswith(prefix))]
    if found and ver <= sdk and (best is None or ver > best[0]):
        best = (ver, found[0])
if best:
    print(best[1]["udid"], best[1]["name"], "(iOS " + ".".join(map(str, best[0])) + ")")
' "$sdk" "$1" "${2:-}") || return 1
  if [ -z "$pick" ]; then
    echo "no available ${2:-$1} simulator for the iOS $sdk SDK; available devices:" >&2
    xcrun simctl list devices available | tail -30 >&2
    return 1
  fi
  echo "$pick"
}

# boot_simulator UDID: start booting it in the background, so the boot overlaps the builds.
# Wait for it later with `xcrun simctl bootstatus UDID -b`, which also boots it if this failed.
boot_simulator() {
  xcrun simctl boot "$1" >/dev/null 2>&1 </dev/null &
}

# ui_timeline LOG: the UI test's own timeline from an xcodebuild log (XCTest's top-level "t = …s"
# actions, not their sub-steps), to show where a slow run spends its time. Typed text is
# blanked: the tests type the PIN.
ui_timeline() {
  echo "-- UI test timeline"
  grep -E "^ *t = +[0-9.]+s [^ ]|Test Case .*(started|passed|failed)" "$1" |
    sed -E "s/(Typ(e|ing) )'[^']*'/\1'…'/; s/(Typ(e|ing) )\"[^\"]*\"/\1\"…\"/" || true
}

# start_relay W PORT: fixtures in W (paths inside them point at W) and a relay on
# https://localhost:PORT. Prints the relay's PID once /healthz answers; the caller stops it.
# On any failure it stops the relay itself and prints nothing, so a relay is never left behind
# without the caller knowing its PID.
#   RELAY_PID=$(start_relay "$W" "$PORT")
start_relay() {
  w=$1 port=$2
  target/debug/relay-test-approver gen-fixtures --out "$w" --root "$w" \
    --relay-url "https://localhost:$port" --pairing-cidrs 127.0.0.0/8 >"$w/gen-fixtures.log" 2>&1 \
    || { echo "gen-fixtures failed:" >&2; cat "$w/gen-fixtures.log" >&2; return 1; }
  RELAY_LISTEN=127.0.0.1:$port RELAY_DATA_DIR=$w/relay-data \
    target/debug/relay-server --config "$w/relay.toml" serve </dev/null >"$w/relay.log" 2>&1 &
  pid=$!
  # A background job in a non-interactive shell ignores SIGINT, so an interrupt here would leave
  # the relay running. This trap lives in the $(...) subshell only; the caller's own trap is
  # untouched, and takes over once it has the PID.
  trap 'kill "$pid" 2>/dev/null; exit 130' INT TERM
  # A deadline in seconds, not a count of polls: each poll can take up to healthcheck's 5 s timeout,
  # which stops a listener that accepts but never answers from hanging the poll.
  deadline=$(($(date +%s) + 10))
  until target/debug/relay-server healthcheck --url "https://localhost:$port/healthz" --ca "$w/relay-ca.pem" >/dev/null 2>&1; do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "relay exited during startup:" >&2; cat "$w/relay.log" >&2
      return 1
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then
      echo "relay did not answer /healthz within 10 s:" >&2; cat "$w/relay.log" >&2
      kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
      return 1
    fi
    sleep 0.2
  done
  trap - INT TERM
  echo "$pid"
}
