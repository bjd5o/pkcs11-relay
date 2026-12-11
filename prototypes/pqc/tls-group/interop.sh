#!/usr/bin/env bash
# Prototype 0(c): SecP384r1MLKEM1024 between rustls (this crate) and OpenSSL 3.5+.
# Usage: OPENSSL=/path/to/openssl ./interop.sh   (needs cargo on PATH)
set -uo pipefail
OPENSSL=${OPENSSL:-openssl}
cd "$(dirname "$0")"
W=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$W"' EXIT
"$OPENSSL" version
cargo build --quiet || exit 1
BIN=target/debug/pqc-tls-group

# A P-384 CA and a localhost server certificate.
"$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 1 \
  -subj /CN=proto-ca -keyout "$W/ca.key" -out "$W/ca.pem" 2>/dev/null
"$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj /CN=localhost \
  -keyout "$W/srv.key" -out "$W/srv.csr" 2>/dev/null
printf 'subjectAltName=DNS:localhost\n' > "$W/ext"
"$OPENSSL" x509 -req -in "$W/srv.csr" -CA "$W/ca.pem" -CAkey "$W/ca.key" -days 1 \
  -extfile "$W/ext" -out "$W/srv.pem" 2>/dev/null

# macOS has no timeout(1).
to() { perl -e 'alarm shift; exec @ARGV' "$@"; }

pass=0; fail=0
check() { if [ "$1" = 0 ]; then echo "PASS: $2"; pass=$((pass+1)); else echo "FAIL: $2"; fail=$((fail+1)); fi; }

# 1. rustls client -> OpenSSL server offering only SecP384r1MLKEM1024.
"$OPENSSL" s_server -quiet -accept 18443 -cert "$W/srv.pem" -key "$W/srv.key" \
  -groups SecP384r1MLKEM1024 -tls1_3 -naccept 1 > "$W/s1.log" 2>&1 &
sleep 1
out=$(to 10 $BIN client "$W/ca.pem" localhost 18443 2>&1); echo "  $out"
echo "$out" | grep -q 'NamedGroup(0x11ed)'; check $? "rustls client -> openssl server"

# 2. OpenSSL client (only SecP384r1MLKEM1024) -> rustls server.
$BIN server "$W/srv.pem" "$W/srv.key" 18444 > "$W/s2.log" 2>&1 &
sleep 1
out=$(echo hello-from-openssl | to 10 "$OPENSSL" s_client -connect localhost:18444 \
  -CAfile "$W/ca.pem" -groups SecP384r1MLKEM1024 -tls1_3 -ign_eof 2>&1)
echo "$out" | grep -E 'Negotiated TLS1.3 group|Verify return code|echo hello' | sed 's/^/  /'
echo "$out" | grep -q 'Negotiated TLS1.3 group: SecP384r1MLKEM1024' && \
  echo "$out" | grep -q 'echo hello-from-openssl'; check $? "openssl client -> rustls server"

# 3. rustls <-> rustls.
out=$(to 10 $BIN client "$W/ca.pem" localhost 18444 2>&1); echo "  $out"
echo "$out" | grep -q 'NamedGroup(0x11ed)'; check $? "rustls client -> rustls server"

refused=0
# 4. A client offering only other groups is refused (the relay is PQ-only).
for g in X25519MLKEM768 SecP256r1MLKEM768 X25519; do
  out=$(echo x | to 10 "$OPENSSL" s_client -connect localhost:18444 -CAfile "$W/ca.pem" \
    -groups $g -tls1_3 2>&1)
  sleep 0.5
  after=$(grep -c NoKxGroupsInCommon "$W/s2.log")
  # s_client prints "group: <NULL>" and alert 40 (handshake_failure) when refused.
  echo "$out" | grep -q 'alert handshake failure' && echo "$out" | grep -q 'group: <NULL>' \
    && [ "$after" -gt "$refused" ]
  r=$?; echo "  refusals logged: $refused -> $after"; check $r "openssl client with only $g is refused (server: NoKxGroupsInCommon)"
  refused=$after
done

# 5. OpenSSL offering classical first, then the hybrid: rustls must pick the hybrid (HRR).
out=$(echo hello-hrr | to 10 "$OPENSSL" s_client -connect localhost:18444 -CAfile "$W/ca.pem" \
  -groups X25519:SecP384r1MLKEM1024 -tls1_3 -ign_eof 2>&1)
echo "$out" | grep -q 'Negotiated TLS1.3 group: SecP384r1MLKEM1024'; check $? "hello retry to the hybrid"

echo "server log:"; sed 's/^/  /' "$W/s2.log"
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
