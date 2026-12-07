#!/usr/bin/env bash
# Checks P13 and P14 on the Mac: is a "Secure Enclave" P-384 key really in the Enclave, and does
# it work behind Touch ID? Builds the probe shared with the CTKProto app and runs it.
#   ./run.sh       P13
#   ./run.sh bio   P14 (one Touch ID prompt)
# Non-permanent keys only; nothing is written to the keychain.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
swiftc -O -o "$out/p384-probe" "$here/../../ctk/Shared/P384Probe.swift" "$here/main.swift"
# An ad-hoc signature, as for any locally built tool.
codesign -s - "$out/p384-probe" 2>/dev/null || true
"$out/p384-probe" "$@"
