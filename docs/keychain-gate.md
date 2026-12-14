# Keychain extension gate: runbook (plan step 8)

The device gate from `docs/keychain-extension-plan.md` ("Gate"), on Brian's iPhone, iPad and Mac, against a fresh relay. Every card operation happens in the approver app, with Brian's PIN and tap. No command here touches a YubiKey, and none needs a PIN. **[BRIAN]** marks what only Brian can do: Xcode signing, PIN entry, NFC or USB taps, and macOS or iOS permission prompts.

Result for each check: pass, fail, or a note when the plan asks only to record what happens. Results go in `docs/progress.md` under step 8.

## Setup

Run the commands from a checkout of `main` (the extension merged as #18 on 2026-12-14; the 2026-12-14 run used `claude/ctk-extension`), so `target/debug` holds a relay with the keychain changes. The gate files live in the main checkout, where `gate-m5/` is git-ignored; set `G=/Users/bjd/Projects/pkcs11-relay/gate-m5/ctk` in each shell first.

- **Relay:** `gate-m5/ctk/`, prepared 2026-12-13. It copies the PQ gate relay (`gate-m5/pq/`) with these changes:
  - the same throwaway P-384 manifest signer and relay CA;
  - a new relay certificate for 10.0.0.172, 192.168.4.72 (the Mac's address on 2026-12-14), 127.0.0.1 and localhost, valid 30 days;
  - an empty database;
  - the manifest re-signed as version 6: attest keys for both cards; `hw-auth` (auth, P-256), `hw-sign` (sign, P-256) and `hw-unseal` (encrypt, RSA-2048) on both. No certificates, no `accepts_digest`.
- **Cards:** the 5C NFC (serial 24955303) for the iPhone over NFC and the iPad over USB-C. The 5C nano (35200622) isn't needed.
- **Device ids:** `iphone-ctk`, `ipad-ctk`, `mac-ctk`. Their keychain clients are `<device id>-keychain`. The relay refuses a setup link whose device id it already has (`DeviceIdTaken`), so after deleting and reinstalling the app, or setting a device up again, make its link with a new id (`iphone-ctk2`, `mac-ctk2` in the 2026-12-14 run).

### S1. Builds [BRIAN]

From a checkout of `main`, with `apps/apple/Config/Local.xcconfig` holding the team and the `sh.bjd` prefix:

```sh
flox activate -- apps/apple/build-xcframework.sh        # all slices
(cd apps/apple && flox activate -- xcodegen -q)
```

`tests/sim-e2e.sh` rebuilds `RelayFFI.xcframework` with only the simulator and macOS slices and the `test-card` feature, so an iPhone or iPad build then fails to link. After running it, run `build-xcframework.sh` again (all slices, no test card) before building for a device. `tests/sim-provider.sh` does the same to `RelayPKCS11.xcframework`, which only SampleSigner links.

In Xcode, run **RelayApprover** (Debug; it embeds `RelayKeychain`) on the iPhone, the iPad and the Mac. Run **KeychainCaller** on the iPhone and the iPad. Automatic signing registers the new extension and caller bundle ids and the shared keychain group.

### S2. Relay [BRIAN for the firewall prompt]

```sh
cargo build -p relay-server -p relayctl
target/debug/relay-server --config $G/relay.toml 2>&1 | tee $G/relay.log
```

The relay's APNs topic must be the app's bundle id, `$(BUNDLE_ID_PREFIX).relay-approver` with the prefix from `apps/apple/Config/Local.xcconfig` (for the 2026-12-14 run, `sh.bjd.pkcs11-relay.relay-approver`). Otherwise every push fails with `DeviceTokenNotForTopic`. Local requests still work, since the extension posts their notification itself, so only relayed requests show it.

macOS asks whether `relay-server` may accept incoming connections: **Allow**, or the phone and iPad can't reach it (seen 2026-12-13; until then only localhost works).

### S3. Setup links (no card)

One per device, each valid for 15 minutes:

```sh
for d in iphone-ctk ipad-ctk; do
  target/debug/relayctl app-link --relay-url https://192.168.4.72:8443 \
    --relay-ca $G/relay-ca.pem --pgp-secret $G/secrets/signer-secret.asc \
    --device-id $d --valid-for 15m --svg $G/$d-link.svg
done
target/debug/relayctl app-link --relay-url https://localhost:8443 \
  --relay-ca $G/relay-ca.pem --pgp-secret $G/secrets/signer-secret.asc \
  --device-id mac-ctk --valid-for 15m
```

### S4. Enrol [BRIAN]

- **iPhone:** scan its link, confirm, then Status → read the YubiKey (NFC) → PIN → enrol. Attestation shows valid.
- **iPad:** the same, over USB-C.
- **Mac:** set it up from its link but **don't enrol**. It has no card, so its keychain takes the relay route.

### S5. Keychain on, and pairing [BRIAN]

- **iPhone:**
  1. Status → Keychain → purpose "keychain gate, iPhone" → **Turn on**. iOS asks for local network access on the first relay call: Allow.
  2. Requests shows a pairing marked "This device's keychain", with no code. Choose `hw-auth`, `hw-sign` and `hw-unseal`, then approve (PIN, NFC).
  3. Status shows "Keys in the keychain: 3".
- **iPad:** the same, with `hw-unseal` only.
- **Mac:**
  1. Turn the keychain on. The section shows a **pairing code**.
  2. On the iPhone, Requests shows the pairing `mac-ctk-keychain` with a code. It must match the Mac's.
  3. Choose `hw-auth` and approve (PIN, NFC).
  4. The Mac's section shows 1 key.

Record: any prompt, and whether each count is right.

## Gate checks

### 1. iPhone, NFC, local route: a sign [BRIAN]

1. In KeychainCaller, tap **Find token keys**. It should list 3.
2. Choose `hw-auth`, "ECDSA, message, SHA-256", then **Run now**.
3. The first time, iOS asks "Token Access Request … Relay Keychain": OK.
4. A notification arrives. Open it, and approve in Relay Approver (Face ID, PIN, NFC). The screen says the calling app is unknown.
5. Back in KeychainCaller, the result should read "verifies: true".

Then check the relay logged it in full:

```sh
target/debug/relay-server --config $G/relay.toml admin audit export | grep local_response | tail -1
```

Pass: one `local_response` row for `iphone-ctk-keychain` with the request and the response.

Record:
- how long the call took;
- whether iOS Mail offers anything. It won't: these keys have no certificate.

### 2. Mac, relay route: an `ssh` login, then a denial [BRIAN approves on the iPhone]

A throwaway `sshd`, run as Brian on loopback port 2222. It was tested with an ordinary key on 2026-12-13.

```sh
D=$G/ssh; mkdir -p "$D" && cd "$D"
ssh-keygen -w /usr/lib/ssh-keychain.dylib -K          # empty PIN; writes id_ecdsa_sk_rk* files
ls id_ecdsa_sk_rk*.pub                                # hw-auth, as sk-ecdsa-sha2-nistp256@openssh.com
ssh-keygen -q -t ed25519 -N '' -f host_key
printf 'no-touch-required %s\n' "$(cat id_ecdsa_sk_rk_hw-auth.pub)" > authorized_keys   # -K exports every token's EC keys
cat > sshd_config <<EOF
Port 2222
ListenAddress 127.0.0.1
HostKey $D/host_key
AuthorizedKeysFile $D/authorized_keys
PidFile $D/sshd.pid
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
EOF
/usr/sbin/sshd -D -e -f "$D/sshd_config" &
K=id_ecdsa_sk_rk_hw-auth
ssh -p 2222 -o SecurityKeyProvider=/usr/lib/ssh-keychain.dylib -o IdentitiesOnly=yes \
  -o IdentityAgent=none -i "$K" -o UserKnownHostsFile="$D/known_hosts" \
  -o StrictHostKeyChecking=accept-new 127.0.0.1 echo logged-in
```

1. The phone gets the request through the relay. Approve it (PIN, NFC), and `ssh` prints `logged-in`.
2. Run the same `ssh` again and **deny** it on the phone. `ssh` must fail with "Permission denied", not log in.
3. Stop the server with `kill $(cat sshd.pid)`.

`no-touch-required` is needed: the relay key has no touch, and `ssh` still sets the sk "touch" flag. Unplug any YubiKey from the Mac first: its own PIV token holds the same `hw-auth` key and would sign without the relay.

Record:
- the key's line in `authorized_keys` (the public key only);
- what `ssh` printed on denial;
- how long each call took.

### 3. iPad, USB-C, local route: a decrypt [BRIAN]

1. In KeychainCaller, **Find token keys**, choose `hw-unseal`, "RSA-OAEP SHA-256 decrypt", then **Run now**.
2. iOS asks for token access: OK.
3. Approve on the iPad (PIN, USB-C).
4. The result should read "plaintext matches: true".

Then check the log:

```sh
target/debug/relay-server --config $G/relay.toml admin audit export | grep local_response | tail -1
```

Pass: the row holds `request_sha256` and `response_sha256` and no request or response bytes.

### 4. Liveness: the caller dies mid-wait [BRIAN]

1. On the iPhone, KeychainCaller with `hw-auth`, ECDSA message, **Run now**.
2. Leave the notification alone. Kill KeychainCaller in the app switcher.
3. Wait 10 s, then open the request in Relay Approver and try to approve.

Expected (since 2026-12-14): the request stays listed and can be approved; its result is dropped, since nobody is waiting for it. iOS doesn't end the token session when the caller dies, and the extension can't see its caller, so this is a documented limitation, not a failure (decisions, 2026-12-14). Liveness covers the extension only. A stopped extension is tested in `crates/relay-approver/tests/local_route.rs`: the approval is refused before the card session ("the app that asked has stopped waiting; nothing was done"), and no card operation happens.

Record whether the extension kept waiting after the caller died (the request still listed) or stopped (gone within 5 s).

Since 2026-12-14 the extension withdraws a request when CryptoTokenKit ends the caller's token session. To see whether iOS did, connect the iPhone to the Mac and filter Console on subsystem `pkcs11-relay.keychain`. Look for "session N terminated; ending its wait" after the caller is killed, then "request …: its caller has gone; withdrawn". Record the time between the kill and the termination.

### 5. Locked phone; relay unreachable; off the local network [BRIAN]

- **a. Locked:**
  1. On the iPhone, KeychainCaller → **Run after the delay** (20 s), and lock the phone at once.
  2. The notification should show on the lock screen. Unlock, approve, and the caller's result should read "verifies: true".
- **b. Relay unreachable during a local operation:**
  1. Stop `relay-server` (Ctrl-C).
  2. On the iPhone, run a local sign and approve it. It should verify, since the local route doesn't need the relay.
  3. Start the relay again with the same command. Within a minute the app's next poll posts the queued entry, and the relay logs "local operation logged".
- **c. Off the local network (relay route): skipped** (Brian, 2026-12-13). A phone off the LAN can't reach a relay on the LAN, and this gate has no relay reachable from outside.

### 6. Revocation [BRIAN]

1. On the iPhone, Clients → `mac-ctk-keychain` → Revoke (PIN, NFC).
2. On the Mac, run the `ssh` command from check 2. It must fail. The relay logs 403 `ClientRevoked`.
3. Within a minute the Mac app's Keychain section should show 0 keys. The Mac isn't enrolled, so record whether it picks up the revocation from the relay, and how long that takes.
4. Revoke `iphone-ctk-keychain` the same way. A KeychainCaller call on the iPhone is refused (`client_revoked` in the app's refused list), and **Find token keys** then finds 0.

## After the gate

- Copy the relay log and the audit export to `/Users/bjd/Projects/pkcs11-relay/gate-m5/ctk/`.
- Turn the keychain off on each device.
- Results go into `docs/progress.md`, and anything surprising into `docs/decisions.md`.
