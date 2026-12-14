# Progress

Update this file as tasks finish. Each milestone's gate is defined in `docs/milestones-1-4.md`.

## Milestone 1: protocol and core

- [x] Cargo workspace and CI skeleton (fmt, clippy, test)
- [x] `docs/wire-format.md` written and reviewed by Brian (pairing endpoints finalised in milestone 2)
- [x] `relay-core::wire` (deterministic CBOR types; modules `cbor`, `attestation`, `request`, `response`)
- [x] `relay-core::keys` (fingerprints, SPKI, roles)
- [x] `relay-core::manifest` (OpenPGP verification, freshness)
- [x] `relay-core::attestation`
- [x] `relay-core::request` / `response` (five-step verification)
- [x] `relay-core::seal` (HPKE)
- [x] `relay-core::piv` and `padding` (OAEP and PKCS#1 v1.5 padding vendored from `rsa` 0.10)
- [x] `relay-core::content` (hex-and-hash view)
- [x] `relay-softcard`
- [x] Test vectors, including `gpg`-made OpenPGP signatures (a signature made on a YubiKey OpenPGP card comes in milestone 4)
- [x] Fuzz targets (`mise run fuzz <target>`; each ran 60 s on 2026-11-15 with no crashes)
- [x] Gate passed (2026-11-15): `cargo test -p relay-core`, with a named negative test for every core-detectable failure row (`tests/failure_table.rs`, `tests/manifest_pgp.rs`)

## Milestone 2: relay and test approver

- [x] `relay-server` API, auth, registries, pairing (endpoints in `docs/wire-format.md` §10)
- [x] Pending queue, long-poll, WebSocket
- [x] Audit log, rate limits, health and metrics, admin subcommands
- [x] ntfy and no-op notifiers (APNs/FCM stubs behind `Notifier`)
- [x] `relay-test-approver` (softcard; `--pcsc` in milestone 4)
- [x] Fixture generator (`relay-test-approver gen-fixtures`)
- [x] `deploy/Dockerfile.relay` (static musl, distroless, non-root; arm64 on colima; amd64 in GitHub Actions, where the integration job builds it)
- [x] Gate passed (2026-11-15): `docker compose -f deploy/compose.test.yml up --build --exit-code-from client` exits 0 on colima, and the same gate runs in-process in `cargo test`. Passes in GitHub Actions on amd64 (first run 2026-11-16).

## Milestone 3: provider on Linux

- [x] Front-end spike and decision recorded (own front end on `cryptoki-sys`)
- [x] Discovery and role enforcement
- [x] Sign and decrypt through the relay, response verification; `C_Encrypt` in software
- [x] Client pairing from the provider
- [x] glibc and musl builds; p11-kit module file (aarch64 glibc and musl built and loaded locally; all four built in GitHub Actions since 2026-11-16, x86_64 not yet loaded by a client outside the amd64 Docker gate; musl needs `libgcc` at run time)
- [x] `deploy/compose.test.yml` and `tests/` scripts
- [x] Relay terminates TLS (axum-server); test clients trust a private CA
- [x] In-process provider test through the C function table (`crates/relay-pkcs11/tests/module.rs`)
- [x] Gate passed (2026-11-15): `docker compose -f deploy/compose.test.yml up --build --exit-code-from client` exits 0 on colima (arm64), running the milestone 2 and 3 gates: `pkcs11-tool`, OpenSSL `pkcs11-provider`, `ssh -I`. Passes in GitHub Actions on amd64 (2026-11-16).

## Between milestones 3 and 4 (Brian's requests, 2026-11-15)

- [x] Confidentiality-operation content never stored outside RAM: relay audit log fixed; disk-scan test in `crates/relay-pkcs11/tests/module.rs`
- [x] ECC encryption: ECDH via `C_DeriveKey` on P-256, P-384 and X25519; `CKD_NULL` and `CKD_SHA256_KDF`; derived keys extractable or not, by template; AES-GCM with non-extractable derived keys
- [x] P-384 signing (`CKM_ECDSA_SHA384`, `CKM_ECDSA`) and Ed25519 signing (`CKM_EDDSA`) for `sign` and `auth` keys
- [x] Tests: softcard round trips against software ECDH, X9.63 and signature checks; `crates/relay-pkcs11/tests/ecc.rs`; the Docker gate adds `pkcs11-tool` ECDH (P-256, P-384), ECDSA-SHA384 and EdDSA checks. X25519 has no third-party PKCS#11 caller in Debian trixie (`pkcs11-tool` cannot parse its peer keys; `pkcs11-provider` 1.0 rejects `CKK_EC_MONTGOMERY`), so only the in-process test covers it

## Milestone 4: relayctl and real hardware

- [x] `relay-pcsc`: PC/SC `CardTransport` behind the `RELAY_TEST_YUBIKEY_SERIAL` interlock, selecting the reader by PIV serial
- [x] `relayctl key generate|list|export` (generate: RSA-2048, P-256, P-384 with yubikey 0.8 and a 3DES management key; other algorithms print ykman commands, see decisions)
- [x] `relayctl manifest init|add|remove|show|sign|verify` (sign through `gpg --detach-sign`, so an OpenPGP card works through gpg-agent, or a software rPGP key)
- [x] `relayctl attest sign`
- [x] `relayctl relay clients|devices|audit` (wraps `relay-server admin`)
- [x] `relay-test-approver run --pcsc` (`pcsc_serial` in the config)
- [x] Tests without hardware: manifest round trip, rollback and tamper checks, attestation through the softcard, one-PIN-attempt rule, gpg signing in a throwaway `GNUPGHOME` (`crates/relayctl/tests/flows.rs`); fatal startup PIN (`crates/relay-test-approver/tests/e2e.rs`)
- [x] `relay-test-approver run --pin-stdin`: the PIN is read without echo and never written to disk
- [x] Gate passed (2026-11-16) on Brian's Mac (macOS, Apple silicon) with YubiKey <serial>, slots 85–89, run by Brian per `docs/m4-gate.md`:
  - Keys: attest P-256, hw-sign P-256, hw-auth P-256, hw-unseal RSA-2048, hw-sign-ed25519 Ed25519. They were generated with ykman, because the card's management key is AES-256 (see decisions).
  - The manifest was built with `relayctl manifest add` from the PEM files, signed through gpg by Brian, and checked with `relayctl manifest verify`.
  - The local relay ran with TLS. `relay-test-approver --pcsc --pin-stdin` attested with slot 85.
  - The provider ran as a macOS `.dylib` under opensc `pkcs11-tool`, paired, and listed one token with four keys.
  - ECDSA-SHA256 (hw-sign), raw ECDSA (hw-auth), RSA-OAEP decryption (hw-unseal) and EdDSA (hw-sign-ed25519) all succeeded, and OpenSSL verified each result. The role and mechanism refusals returned the expected codes.
  - Not covered by this gate: `relayctl key generate` on hardware (needs a 3DES management key) and `relayctl attest sign` on hardware. The softcard tests cover both.

## Milestone 5: Apple approver app (plan: `docs/milestone-5.md`)

Part A:
- [x] 5.0 The relay serves the signed manifest (`/v1/manifest`, `.asc`); the provider and test approver trust the relay CA for it. The Docker gate fetches it this way.
- [x] 5.1 `relay-approver`: the engine (checks, approval view, PIN and operation in one card session, sealing, signing, renewal during approvals, pairing with locally derived codes, key map) and a blocking relay client. The test approver now runs on it.
- [x] Separate relay-auth key (wire-format §8.4): the device key, which requires a biometric per signature, signs only responses, denials and the auth-key binding.
- [x] 5.2 `relay-ffi` (UniFFI 0.32.2): `DeviceKey` and `CardChannel` foreign traits, an `Approver` object, saved state. `RelayFFI.xcframework` covers iOS, the simulator and Apple silicon macOS.
- [x] 5.3 App skeleton: SwiftUI multiplatform (XcodeGen), Setup, Enrollment, Approval, Pairing and Status screens, Secure Enclave keys, storage; `relayctl app-config` writes the setup file.
- [x] 5.4 NFC `CardChannel` (CoreNFC, ISO 7816). Builds; not yet run on a device.
- [x] 5.5 Simulator end-to-end test (`tests/sim-e2e.sh`), passing locally (2026-11-17). A relay runs on the Mac; the app in the iOS simulator uses relay-ffi's software test card; an XCUITest enrolls, approves the pairing and approves an RSA-OAEP decrypt with the PIN; `relay-test-approver sim-client` verifies the plaintext as the provider would. CI job `apple` (macos-15) passes too (first run 2026-11-17).
- [x] Gate on Brian's iPhone over NFC with YubiKey <serial> (passed 2026-11-18; the wrong-PIN check below stays optional)
  - 2026-11-18, with the setup-link flow and the new key layout (operation keys imported onto two YubiKeys, an attest key generated on each, both attestation chains in the manifest, version 2, signed with gpg):
    - [x] Setup: `relayctl app-link` QR code scanned; the relay admitted the phone by its setup link
    - [x] Enrollment over NFC; pairing of the Linux client (code compared on the phone), `hw-unseal` only
    - [x] Decrypt: `pkcs11-tool` RSA-OAEP with `hw-unseal` after Face ID, PIN and an NFC tap; the plaintext matched
    - [x] Denial: `C_Decrypt` returned `CKR_FUNCTION_REJECTED` (0x200), seen through OpenSC's PKCS#11 spy, because `pkcs11-tool` retries with `C_DecryptUpdate` and prints that code instead
    - [x] Expiry: `C_Decrypt` returned `CKR_FUNCTION_CANCELED` (0x50) after the provider's 110 s
    - [x] Renewal (16:19 UTC): an approved decrypt renewed the attestation in the same NFC tap (new window 16:19:37–17:19:37, signed during the approval); the plaintext matched, and the app re-registered with the new statement. The first attempt found the expired-attestation bug fixed in `7f68e18`
    - [ ] Wrong PIN (optional, not part of the gate): skipped unless Brian asks (it spends one of the card's PIN tries)

Hardware attestation of attest keys (design `docs/hw-attestation.md`, approved 2026-11-17):
- [x] Spec, wire-format §9.2/§9.4 and decisions updated
- [x] relay-core: `verify_piv_attestation` (rustls-webpki path validation under `Yubico Attestation Root 1`, the PIV branch, key binding, Yubico extensions, firmware 5.7.4+), unit tests and golden vectors (`tests/vectors/hw-attestation`)
- [x] Manifest field `hardware_attestation` and `HardwarePolicy` in `verify_manifest`: required on attest keys by default, touch `always`, PIN policy not `never`, the whole manifest invalid on bad evidence (`tests/manifest_hw.rs`)
- [x] relay-core PIV `GET ATTESTATION` and the `F9` certificate; the softcard attests generated keys from a synthetic hierarchy and refuses imported ones
- [x] `relayctl manifest add --serial S --slot XX --role attest` reads and verifies the chain (read-only), `--attestation-chain` for chains gathered elsewhere, `show`/`verify` print serial, firmware and policies; `app-config --no-hardware-attestation`
- [x] `[hardware_attestation]` (`require`, test-only `roots_file`) in the provider, the test approver and the relay; the app's setup file carries the same; the engine reports an attest key attested on another card
- [x] Relay: verifies the manifest it serves, advertises and routes only manifest keys from devices whose attestation a manifest attest key signed (window not checked, so expired devices can renew), rejects registrations otherwise, and advertises nothing while the manifest is invalid (`relay-server` `trust` tests)
- [x] Fixtures: the attest key carries a synthetic chain; the m3 gate checks that a manifest whose attest key shows touch `never` gives zero slots
- [x] Real cards: Brian imported the operation keys onto both YubiKeys, generated an attest key on each, and added both with `relayctl manifest add --role attest` (2026-11-18; both chains are in the `gate-m5` manifest)

Signed setup links (design `docs/setup-link.md`, approved 2026-11-17):
- [x] Spec, wire-format (§5.1 step 5, §9.2, §10, new §11) and decisions updated
- [x] Manifest device policy: `require_hardware_attestation` and `max_attestation_window_secs` (default 7 days) in the signed manifest; `AttestationWindowTooLong` on the attestation row; the engine refuses longer windows and renews early when the maximum drops; `relayctl manifest set`; config `require` removed
- [x] relay-core: setup links (`poh://setup?…`, fixed form, signature over the bytes before `&sig=`, id = SHA-256 of those bytes), `signer_status` (revocation and expiry across copies, only verifying signatures count), relay CA pin check; tests and golden vectors, gpg-made signer vectors (`tests/vectors/signer`)
- [x] Relay: `/v1/relay-ca.pem`, `/v1/manifest-signer.asc`; new device ids (also after revocation) admitted only by a setup link signed by its own manifest signer, in time, naming the device and unused (`used_setup_links` stores the signed-bytes hash); signer watch (file every minute, keys.openpgp.org every 15 minutes, fail open, revocation persisted); while unusable it lists no keys, cancels pending requests and refuses client and device calls with 503 `ManifestSignerUnusable` (`relay-test-approver` `tests/setup_and_signer.rs`)
- [x] `relayctl app-link`: prompts or flags, checks the live relay and the signer's status, signs through gpg or a software key, prints the URL and QR code (`qrcode =0.14.1`), `--svg`, `--replace`; `relayctl app-config` removed
- [x] `relay-ffi::setup_from_link` (with `relay-approver::setup`): time window, pinned CA, signer fingerprint, link signature, keyserver identity and status, manifest; the FFI flow test sets up this way
- [x] App: `poh://` URL scheme, confirm screen (fingerprint, identity or warning, link times, device, window picker), file import removed
- [x] Docker gate: a revoked signer makes the relay list no keys (checked last)
- [x] Spec wording fixed (Brian, 2026-11-18): with the signer unusable the provider keeps the manifest's slots and lists no keys in them

Part B (design `docs/milestone-5b.md`, approved 2026-11-18):
- [x] Setup picker: 15- and 30-minute attestation windows
- [x] `VERIFY` P1=`FF` security-status reset (relay-core, softcard), `relayctl key check-security-reset`
- [x] USB YubiKey transport through CryptoTokenKit (`USBCard.swift`, Mac, iPad, USB-C iPhone); relay-ffi ends sessions that can't reset the card with `VERIFY` P1=`FF` (`CardChannel::resets_on_end`); USB is preferred over NFC; "Touch your YubiKey if it blinks"
- [x] Mac: menu-bar extra with the count of what's waiting; keeps running with the window closed; Touch ID through the same biometric prompt
- [x] Relay APNs notifier (`notify.kind = "apns"`): ES256 provider tokens, HTTP/2 (reqwest `http2`), content-free alert, dead tokens forgotten; tested against an HTTP/2 stub
- [x] App: notification permission, APNs token sent with registrations (`Approver::set_push_token`), tap opens Requests; `aps-environment` entitlements
- [x] Hardware: `relayctl key check-security-reset` on a real YubiKey 5, slot 9a, run by Brian (2026-11-18): after `VERIFY` P1=`FF` the card refused to sign without the PIN
- [x] APNs on hardware (2026-11-18): the gate relay with Brian's `.p8` key (kept in git-ignored `gate-m5/secrets/`; `*.p8` is ignored repo-wide), sandbox environment. With the app in the background a client request produced the "1 pending request" notification within seconds; tapping it opened the request, and Brian denied it (signed denial accepted 12 s after queueing)
- [x] Fix found by the iPhone gate: an expired attestation was dropped on load, so the app said "not enrolled" and could never renew; it is now kept and renewed at the next approval (spec: an expired device keeps fetching requests)
- [x] iPhone gate renewal step: done (see the iPhone gate above)
- [x] Part B gate, Mac over USB (2026-11-18): the macOS app built and signed from Xcode with the smart-card and push entitlements; set up from a `relayctl app-link` link at `https://localhost:8443`; enrolled over USB (`hw-auth`, `hw-sign`); `linux-client` re-paired from the Mac (`hw-unseal`, `hw-sign`); an ECDSA-SHA256 `pkcs11-tool --sign` with `hw-sign` approved with Touch ID and PIN on the Mac, and the signature verified with OpenSSL against the manifest's key
  - Found: the relay can't add a key to a paired client; the client has to be revoked (`relay-server admin clients revoke`) and paired again
- [x] Part B gate, USB-C iPad over USB (2026-11-18): set up from a `relayctl app-link` QR code at the Mac's LAN address; enrolled over USB (`hw-unseal`) once Face ID was set up; `linux-client` re-paired from the iPad; an RSA-OAEP `pkcs11-tool --decrypt` with `hw-unseal` approved on the iPad, and the plaintext matched


## Post-MVP follow-ups

Found during the gates; out of scope for the MVP.

- **App without biometrics set up** (iPad, 2026-11-18): enrollment failed with the system's "authentication failure" because Face ID wasn't set up, and the device key needs a fresh biometric. Check `LAContext.canEvaluatePolicy` before setup and enrollment, and say plainly that Face ID or Touch ID has to be set up first.
- **Log APNs results at the relay** (client-grant gate, 2026-11-20): the relay logs nothing when it sends a push, so an expired request can't be told apart from a push that never arrived. Log each send's outcome (status, APNs reason) at info, without the device token.
- **System PIN prompt on iOS for the CryptoTokenKit extension** (design discussion, 2026-11-20): the planned extension starts with the approver app taking the PIN on iOS, as today. Investigate whether iOS shows the system PIN dialog for `TKTokenSmartCardPINAuthOperation` from a persistent-token extension (over USB-C and NFC), and switch to it if so, so the PIN never enters our process.
- **Resolved by client grants (2026-11-20):** Changing a paired client's keys (Mac, 2026-11-18): the relay can't add a key to a client that is already paired; it has to be revoked and paired again. Add a re-pairing flow or an approver-side "change keys" action.
- **Resolved by client grants (2026-11-20):** Adding a device after clients are paired (iPad, 2026-11-18): each approver only answers clients it approved itself (the relay isn't trusted to say which clients exist), so a new device rejects every request from existing clients as "unpaired client" until the client is revoked and paired again with the new device approving. Needs a way to bring a paired client to a new device without trusting the relay, for example a pairing approval signed by an existing device, or re-pairing that doesn't need a revoke; the app should also say why a request failed its checks.
- **Client grants, Clients and Approvers screens:** built and gated (`docs/client-grants.md`; see "Client grants" below), covering the two items above and the rejection reasons.

## CryptoTokenKit extension (design `docs/cryptotokenkit.md`; a phase after milestone 7)

- [x] Design and Brian's decisions (2026-11-20, 2026-11-23)
- [x] Prototype (`prototypes/ctk`, results in its README), stopped by Brian on 2026-11-23. On the iPhone the hand-off, a locked phone, a held relay connection, the Secure Enclave client key and keys without certificates work; on the Mac the hand-off, `ssh-keygen` signing and Mail work. Not tested: the iPad, an `ssh` login, key exchange, the Mac's locked-screen, network and biometric checks. iOS Mail offered no certificate and iOS 26 NFC never reached a card, both for unknown reasons
- [x] Spec and wire-format text, approved by Brian (2026-11-23)
- [ ] Implementation (plan: `docs/keychain-extension-plan.md`, defaults accepted 2026-11-23)
  - [x] Step 1, `relay-client` (2026-12-12): the relay link (ureq on `relay_core::tls`), discovery (manifest and key-list caches, pairing, the slot view) and the request flow (`operation::{build, submit, wait, open, run}`) moved out of `relay-pkcs11` with no change in behavior; `forbid(unsafe_code)`, no threads, signing through `DeviceSigner`, time and logging passed in (decisions, 2026-12-12). The provider keeps its C ABI, config, client key (file and Enclave), sessions, slots and object handles. On Brian's Mac, unchanged tests and scripts: `cargo test --workspace` and clippy pass; the Docker gate passes (milestone 2 and 3 gates); `tests/macos-gate.sh` 23 of 23; `tests/sim-e2e.sh` and `tests/sim-provider.sh` pass
  - [x] Step 2, approver rate limit (2026-12-12): per client, 10 shown a minute and 4 waiting, checked last in `check_request`; past either, a signed `policy` denial, with repeats within a minute marked `quiet` so only one is logged (decisions, 2026-12-12). relay-ffi always enforces it; the test approver only with `rate_limit = true`. Unit tests for the counter, engine tests for the signed denial, quiet repeats, the spent request id, waits ended by deny, approve and expiry, and other refusals not counting. On Brian's Mac: `cargo test --workspace` and clippy pass; the Docker gate passes (milestone 2 and 3 gates); `tests/macos-gate.sh` 23 of 23; `tests/sim-e2e.sh` and `tests/sim-provider.sh` pass with the app's engine enforcing the limit
  - [x] Step 3, manifest fields (2026-12-12): `keys[].certificates` and `keys[].accepts_digest` in `ManifestKey` and `DraftKey`, checked structurally at every load (`relay_core::certificates::check_listed`). `relay_core::certificates::verify_key_certificates` runs the full chain check for `relayctl manifest add-certificate`: rustls-webpki path validation anchored at the given root, plus checks for what webpki skips (decisions, 2026-12-12). New relayctl commands: `add-certificate`, `remove-certificate`, `set --accepts-digest --key`. `show` lists certificates and accepts_digest; `sign` warns about certificates that expire before `valid_until`. Unit tests cover each refusal in cryptotokenkit.md's list. Golden vectors in `tests/vectors/manifest`: 4 valid, 14 refused. The manifest fuzz target checks the draft round trip; it ran 60 s with no finding. Nothing enforces `accepts_digest` yet; that is step 4. On Brian's Mac: `cargo test --workspace` and clippy pass; the Docker gate passes (milestone 2 and 3 gates); `tests/macos-gate.sh` 23 of 23; `tests/sim-e2e.sh` and `tests/sim-provider.sh` pass
  - [x] Step 4, `accepts_digest` (2026-12-12): `relay_core::mechanism::KeyUse` (role, algorithm, `accepts_digest`) is the one input to `check_key_mechanism`, `check_operation` and `Mechanism::allowed_for`. The provider (`C_SignInit`, the mechanism list), the approver (`verify_request`) and the relay all read it; the relay checks only when it has a valid manifest. A `sign` key takes `CKM_ECDSA` and `CKM_RSA_PKCS` only with the flag. `CKM_RSA_PKCS` there needs an exact SHA-256, SHA-384 or SHA-512 DigestInfo; anything else is `DataInvalid` (`CKR_DATA_INVALID`). `ApprovalView.digest` holds the full digest, its algorithm (from the DigestInfo, or guessed from its length) and where the algorithm came from. The Apple approval screen shows it and says the content can't be shown (decisions, 2026-12-12). Tests:
    - the failure-table row: `CKR_MECHANISM_INVALID` locally, the relay's refusal with and without a manifest;
    - the provider module test: `sign-ec-digest` and `sign-rsa-digest` (new fixture keys) sign digests through the relay; bad DigestInfos are refused locally; a forged digest request for a plain `sign` key posted straight to the relay gets 400 `MechanismInvalid`, with nothing queued;
    - the engine: a signed `policy` denial without the flag, approval with it, and the digest in the view;
    - 18 golden vectors in `tests/vectors/mechanism`.

    On Brian's Mac: `cargo test --workspace` and clippy pass; the Docker gate passes (milestone 2 and 3 gates); `tests/macos-gate.sh` 23 of 23; `tests/sim-e2e.sh` and `tests/sim-provider.sh` pass. The Swift digest section compiles in the simulator build, but no UI test reaches a digest request yet
  - [x] Step 5, shared store and the extension's flow in Rust (2026-12-12). The store is the shared keychain access group, not App Group files (Brian, 2026-12-12), behind `relay_core::store::Backend`, which Swift implements in step 7.
    - `relay_core::store`: item names, the liveness rule, the operation key, size caps, cleanup and an in-memory backend. Liveness isn't a keychain item. It is Darwin notification state under HMAC-derived names (`Liveness`, `Waiters`, `liveness_name`), which Swift implements in step 7 (Brian, 2026-12-12).
    - `relay_client::local::LocalClient`: the extension's request, liveness mark, polling and repeats. `relay_client::keychain`: keychain algorithms mapped to requests, `supports`, and DER output.
    - `relay_approver::local`, with `Engine::approve_while`: listing, liveness checked before the card session and again after `VERIFY`, and answers written once (decisions, 2026-12-12).
    - Tests: 11 end-to-end tests in `relay-approver/tests/local_route.rs`; unit tests for names, marks, keys, the algorithm map and DER; a `store_items` fuzz target, run 60 s with no finding.

    On Brian's Mac: `cargo test --workspace` and clippy pass; the Docker gate passes (milestone 2 and 3 gates); `tests/macos-gate.sh` 23 of 23; `tests/sim-e2e.sh` and `tests/sim-provider.sh` pass. Not yet exercised: a real keychain backend, real notification state, the relay-ffi bindings and the Swift side (step 7)
  - [x] Step 6, local audit (2026-12-13).
    - `relay_core::response::verify_local_audit`: the relay's checks of a locally answered pair, with the request accepted up to 7 days past `expires_at`.
    - `relay-server`: `POST /v1/audit/local`; a `logged_requests` table (request id as primary key, backfilled from an existing log) so each request id is logged once, whether it was relayed or answered locally; the relayed route also refuses an id already logged; the `local_audits_total` metric.
    - `relay_approver::audit_queue`: the app's queue on disk, posted oldest first and dropped after 7 days with a report for the local history. `relay_approver::local::approve` and `deny` queue each answer.
    - Tests: relay-core rules (`tests/local_audit.rs`); the queue (`relay-approver/tests/audit_queue.rs`, including a restart); against a real relay (`relay-test-approver/tests/local_audit.rs`): valid sign and denial pairs logged in full, a key exchange logged as hashes, replayed, mismatched, unsigned and foreign-device pairs, a relayed id, a 32 KiB message, the queue's posts, and a revoked client and device.

    On Brian's Mac: `cargo test --workspace` and clippy pass; the Docker gate passes; `tests/macos-gate.sh` 23 of 23; `tests/sim-e2e.sh` and `tests/sim-provider.sh` pass. Not yet exercised: the queue through relay-ffi and the app (step 7)
  - [x] The relay keeps every removed client in `former_clients` (Brian, 2026-12-13), with `relay-server admin former-clients`. Tested for each way a client is removed, and for a revoked client refused after its revocation is pruned. The same gates pass.
  - [x] Step 7, extension and app, built and tested in the simulator (2026-12-13); the device gate is open.
    - `relay-core`: `PublicKey::sec_key_data` (the keychain's public key formats), `certificates::presentable` (no chain once the leaf has expired), `store::new_liveness_secret`.
    - `relay_client::token`: the published settings items and `SharedConfig`; `token_keys` (empty when the manifest revokes the client); `KeychainToken`, which verifies the published manifest itself with the pinned signer, keeps its own rollback floor, and routes each operation to the local or relay route.
    - `relay-ffi`: `KeychainExtension` for the extension (`keys`, `supports`, `run`), and on `Approver` the calls `attach_keychain`, `publish_keychain`, `detach_keychain`, `keychain_keys`, `pair_keychain`, `poll_keychain` and `flush_audit`. Local requests go to the same `approve` and `deny`. Pairings carry `own_keychain`: a pairing under this device's keychain id with another key can't be approved. Foreign traits for the shared items, liveness state, events and logging.
    - Swift: the `RelayKeychain` extension target (iOS and macOS), with the token driver, session and error mapping; shared sources (keychain items, Darwin liveness, the extension's dual Enclave key); and the app's `KeychainFeature`: on and off, the token configuration with a lookup after each write, the store watched by Darwin notification plus a 10 s poll, macOS notifications, audit flushes, hiding after an answer on the Mac. Views: the Status section (switch, purpose, key count, turn-off with the revoke reminder), local requests in the inbox, "calling app unknown" on the approval screen, the own-keychain pairing.
    - No App Group: everything shared is keychain items (decisions, 2026-12-13).
    - Persistent tokens do work in the simulator. iOS shows its own "Token Access Request" the first time an app uses the token (decisions, 2026-12-13).
    - Tests:
      - `relay-ffi/tests/keychain_flow.rs` against a real relay: keys and formats, the own and an impostor pairing, the rollback floor, the local sign, deny, ECDH, a rejected request, timeouts, audit rows, the Mac relay route, revocation emptying the token, and detaching.
      - `KeychainTests` (simulator): store semantics, liveness state, the driver registered.
      - `tests/sim-e2e.sh` now also turns the keychain on, approves its pairing, and approves a `SecKeyCreateSignature` through the system keychain on the local route (from a test-card-only button in the app, since a UI-test runner can't hold the `com.apple.token` group); the signature verifies and the relay logs it.

    On Brian's Mac: `cargo test --workspace` and clippy pass; the Docker gate passes; `tests/macos-gate.sh` 23 of 23; `tests/sim-e2e.sh` (with the keychain part) and `tests/sim-provider.sh` pass; the app and extension build for the iOS simulator, iOS devices and macOS.

    Not done or not exercised: the device gate (plan, "Gate"); the relay route and notifications from the extension outside the Rust test; liveness and memory limits in a real extension on a device; the Enclave P-384 client key on a device; starting the Mac app at login
  - [x] Follow-ups from Brian (2026-12-13):
    - the extension's key is P-384 plus ML-DSA-87;
    - a revoked client's requests are denied `client_revoked`;
    - the local audit route needs no own-client check (decisions, 2026-12-13);
    - the app's unit tests run on the Mac: `TEST_HOST` set for macOS, a `RelayApproverUnitTests` scheme without the iOS-only UI tests, and `tests/apple-unit.sh` (simulator and unsigned Mac) in CI's `apple-e2e` job.

    The same gates pass.
  - [ ] Step 8, the device gate: run 2026-12-14 on the iPhone and the Mac (the iPad wasn't available). Checks 1, 2, 3 (on the iPhone), 5a, 5b and 6 pass; **check 4 fails**; 5c is skipped.
    - Setup: the relay restarted once, to fix its push topic (below). The Mac was set up again as `mac-ctk2`, not enrolled, after its first setup used a card over USB to approve its own keychain pairing. That made its keys local, and check 2 tests the relay route.
    - 1, iPhone, NFC, local sign: pass on the second try. The first try's approval ended in `card_absent` (the NFC session dropped), which the caller got as `TKError` -2 (`communicationError`) after 27 s, as designed.
    - 2, Mac, relay route, `ssh`: pass. Approved on the iPhone: logged in, about 71 s from request to response. Denied: "Permission denied (publickey)". The key line in `authorized_keys` needed `no-touch-required`. `ssh-keygen -K` exported 13 keys (every token's EC keys, an attached YubiKey's own PIV token included), so the runbook's `head -1` chose the wrong one; use `id_ecdsa_sk_rk_hw-auth`.
    - 3, decrypt: pass on the **iPhone** over NFC ("plaintext matches"). USB-C on the iPad is not run.
    - 4, liveness when the caller dies: **fail.** KeychainCaller was killed mid-wait; the request stayed listed, the NFC prompt came, and the operation ran (logged approved, 19:05:41). Liveness tracks the extension, and the extension stays alive, blocked in its sign call, after its caller dies. Change made 2026-12-14, needs a device rerun: when CryptoTokenKit ends a token session, the extension withdraws the local request that session was waiting on (decisions, 2026-12-14). Whether iOS ends the session when the caller dies is what the rerun shows. Rerun 2026-12-14 (`iphone-ctk2`, new build): **fail again.** Session 1 created 19:55:51, operation started 19:55:55, caller killed from the app switcher 19:56:01; no "terminated" line was logged, and the request was approved at 19:56:30 (`local operation logged`, `bef2a89d…`). iOS doesn't call `terminateSession` when the caller dies with an operation in flight, so the extension gets no signal. Needs Brian's decision on the liveness rule.
    - 5a, locked phone: pass. 5b, relay down during a local operation: pass. The queued entry was logged 6 s after the relay came back.
    - 6, revocation: pass. After `mac-ctk2-keychain` was revoked, `ssh` failed. After `iphone-ctk-keychain` was revoked, the caller was refused and found 0 keys.
    - Found:
      - Push to the iPhone failed with `DeviceTokenNotForTopic`. The worktree's `Local.xcconfig` prefix is `sh.bjd.pkcs11-relay`, and the gate relay's topic was `sh.bjd.relay-approver`. Fixed in the gate config. On the local route the extension posts the notification, so only relayed requests were affected.
      - After one wrong PIN, every card operation is refused, as intended, until "allow one more try" on Status or a relaunch. But the refusal says "0 tries left" (the card had 2), and the revoke screen doesn't point to the Status button.
      - Earlier, before enrolment, a "corrupted objectID detected" error showed once while setting up from a link; not seen again, cause unknown.
      - With `keychain-access-groups` set, the app's own device-key items (`EnclaveKey`'s `Keychain`, no access group named) are added to the **first** listed group, the shared one, so the extension can read them. Fixed 2026-12-14: every call names the app's own group (decisions, 2026-12-14). No migration: the devices start again from a new install (Brian).
    - Prepared 2026-12-13:
      - `docs/keychain-gate.md`: the runbook, with setup, the six checks, and what to record. Check 5c (phone off the local network) is skipped (Brian, 2026-12-13): it needs a relay reachable from outside the LAN.
      - `KeychainCaller` (iOS, iPadOS, macOS; not shipped): a stand-in app that finds the token's keys through the keychain, runs ECDSA (message or digest), RSA PKCS#1 v1.5, RSA-OAEP decrypt or ECDH, now or after a delay, and checks each result itself.
      - Found while preparing: another device approving the Mac's keychain pairing had no code to compare. `pair_keychain` now returns it, and the app's Keychain section shows it until the pairing is approved; the Rust test checks it matches the phone's.
      - The gate relay in git-ignored `gate-m5/ctk/`: a copy of the PQ gate relay, with an empty database, the manifest re-signed as version 6 with the throwaway signer, and a new certificate for the Mac's current address. It ran over localhost; reaching it over the LAN waits on macOS's firewall prompt for `relay-server`.
      - The `ssh` harness (a user-run `sshd` on loopback) was tested with an ordinary key.
      - The simulator test now names this app's token in its lookup. A stale build with another bundle prefix had published the same labels, and the test signed with its key. The test also leaves the system's token access prompt to XCUITest's interruption handler.
      - Signed with Brian's team, the Mac unit tests pass 6 of 7: the keychain-group tests run, and the token extension is registered on the Mac.

    On Brian's Mac: clippy and `cargo test --workspace` pass; `tests/sim-e2e.sh` passes twice in a row; `tests/apple-unit.sh` passes. The Docker and macOS gates aren't affected by these changes and passed earlier today.

## Client grants (design `docs/client-grants.md`, approved 2026-11-18)

- [x] Manifest: required `max_client_grant_window_secs` (60–31 536 000, default 30 days in new drafts), optional sorted `revoked_clients` and `revoked_devices` (at most 1 024 each); fixtures re-signed. Existing manifests without the new field no longer verify and must be re-signed (the `gate-m5` manifest included)
- [x] relay-core: client grants and revocations (`relay_core::grant`: `verify_client_grant`, `verify_client_grant_signer`, `verify_client_revocation`), golden vectors in `tests/vectors/client-grant` and `client-revocation`; CBOR text arrays (decision 2026-11-19)
- [x] relay-core: `revoked_devices` in `verify_response` check 1 (`DeviceRevoked`, its own Failure handling row, logged loudly), `relay_auth::verify_admin_key_binding`, reason codes `client_not_granted`, `client_revoked`, `key_not_granted`
- [x] Relay: grant and revocation storage (`client_revocations` table; grant, `grant_seq` and `last_seen` on clients; admin key on devices), approval with a grant, `GET /v1/clients`, `GET /v1/devices`, `POST /v1/clients/{id}/grant` (admin key, or the relay-auth key for a plain renewal), `POST /v1/clients/{id}/revocation`, grants and live revocations in `/pending`, manifest `revoked_clients` and `revoked_devices` enforced and dropped from routing. Endpoint tests come with the engine step
- [x] Engine and FFI: grant store (`relay_approver::grants`; newest `seq` wins, revocations kept for good), grants signed on the card at pairing and from the Clients actions (change keys, renew, revoke; `piv::sign_grant`, `piv::sign_revocation`), acceptance per device with the first-request notice, renewal at 75% and after a lapse in the approval's card session, rejection reasons in the inbox, admin-auth key (`Approver::new` takes it; `sync_clients`, `clients`, `approvers`). The relay no longer accepts approvals without a grant
  - Tests: engine (pairing signs a grant, renewal at 75%, lapse notice and renewal, a new device accepting on first approval, sequence numbers, every rejection reason) and the FFI flow against a real relay (pairing signs a grant; an iPad answers the existing client after accepting it; Clients and Approvers screens with the admin key, refused with the relay-auth key; forged and stale grants refused; a key change followed by the phone; a revocation refused at the relay and dropped by the phone)
- [x] App: admin-auth key (a third Secure Enclave key, biometric; one unlock per screen session, at most an hour, ended when the app goes to the background; bound at enrollment), pairing with a grant window and the PIN (the card signs the grant), the first-request and lapse notices on the approval screen, rejection reasons in the inbox, and a Clients tab with Clients (change keys, renew, revoke, each with the card) and Approvers. Builds for macOS, the iOS simulator and iOS; the simulator end-to-end test passes with the PIN at pairing
- [x] Test approver signs grants at pairing and posts renewals; docker integration gate passes (2026-11-19); a test per new Failure handling row (`row_response_from_revoked_device`, `grant_reasons_are_denials`, `a_client_revoked_in_the_manifest_sees_slots_without_keys`, the engine's rejection reasons) and `relayctl manifest revoke-client` / `revoke-device`
- [x] Hardware gate (docs/client-grants.md, Tests), 2026-11-20, on the `gate-m5` relay with a fresh database and the manifest re-signed (version 4, 30-day client grant window):
  - The phone paired `linux-client` with the YubiKey; the relay stored grant seq 1 signed by the phone.
  - The iPad, enrolled afterwards, showed the first-request notice and approved a decrypt from the grant alone; the plaintext matched.
  - The iPad changed the client's keys (dropped hw-auth; seq 2). The provider stopped offering hw-auth, and the phone, after answering its next request, listed only hw-sign and hw-unseal.
  - The Mac revoked the client (up to seq 2). The relay refuses it with 403 `ClientRevoked`, so the provider lists no keys and no request reaches a device. Device-side denial of a revoked client is covered by the engine and FFI tests; the gate couldn't reach it past the relay.
  - One request to the phone expired: the push arrived but wasn't answered in time (Brian). The resent one was approved.

## Milestone 7: provider on macOS and iPadOS (plan: `docs/milestone-7.md`)

- [x] Part 0, host name: `discovery::host_name` asks the system first through the `gethostname` crate, then `/proc`, `/etc/hostname` and `$HOSTNAME`; the config's `host` still wins
- [x] Part 0, config lookup: `config::locate` reads `$RELAY_PKCS11_CONFIG`, else the first of `$XDG_CONFIG_HOME/relay-pkcs11/provider.toml` (`~/.config` when unset, empty or relative) and, on Apple platforms, `~/Library/Application Support/relay-pkcs11/provider.toml`; no merging. A variable naming a missing file is an error; no file found lists every path tried; a hidden file is logged as a warning after the logger starts
- [x] Part A, macOS build: `deploy/macos/build-provider.sh` (Apple silicon only, macOS 13, `@rpath` install name, ad hoc or Developer ID signature). Intel Macs dropped (Brian, 2026-11-20)
- [x] Part A, Nix flake: `packages.<system>.relay-pkcs11` from source on `nixos-26.05`; `nix build` and `nix flake check` pass on aarch64-darwin (the dylib has an `@rpath` install name and a valid ad hoc signature). Not built here for the two Linux systems
- [x] Part A, Rust sync: `mise run sync-rust` with `enter` and `flake.lock` hooks, and the flake's version check. First sync: Rust 1.93.0 → 1.95.0 in `mise.toml`, the Dockerfiles, `deploy/build-provider.sh` and `rust-version`; CI reads the version from `mise.toml`. Clippy clean, 197 tests pass on 1.95.0
- [x] Part A, native gate: `tests/macos-gate.sh` with the project Flox environment (OpenSC 0.26, OpenSSL 3.3.2, pkcs11-provider 0.5, OpenSSH 9.9p1); all 23 checks pass against the release dylib (2026-11-20). `ssh -I` skipped: no test sshd
- [x] Part A, CI: `provider-macos` and `flake-linux` jobs; green on GitHub for PR 1 (`052a2f7`, 2026-11-23)
- [x] Part A, release: `deploy/release/package.sh` and `deploy/macos/notarize.sh`; both refuse unsigned macOS dylibs. Notarization accepted by Apple with the `Relay Notary` profile (2026-11-23); the signed dylib passes `spctl` as Notarized Developer ID. `package.sh` packs it (2026-12-04), after a fix: its signature check failed under `pipefail` when `grep -q` closed the pipe on `codesign`. A local mise install of that archive keeps `lib/` because `LICENSE` sits beside it (mise strips an archive's only top-level directory). mise's choice among the GitHub release's archives not yet checked
- [x] Part A, docs: `docs/provider-macos.md` (install, config, callers, library validation, release steps)
- [x] Release prep: workspace version 0.7.0, which `C_GetInfo` now reports (library, slot and token versions come from the crate version); Apache-2.0 `LICENSE` in the repo, each release archive and the flake package (`share/licenses/relay-pkcs11`). Licence notices for statically linked dependencies not yet collected
- [x] Flaky gate fixed: `tests/m3-gate.sh` waits until approvers B's and C's keys are listed, not only A's. An approver that registered after the provider fetched the relay's key list stayed hidden until that list went stale (30 s), so the unattested-device check got "key not found" (CI `provider-macos`, 2026-12-04). Reproduced locally by starting approver C 20 s late; with the fix all 23 macOS checks pass
- [x] Release v0.7.0 (2026-12-04), by hand. Published with two of six files after an upload timeout and a duplicate draft; the four missing archives were uploaded afterwards and the release's files match `SHA256SUMS`. mise installs it with `MISE_USE_VERSIONS_HOST=false` (checked: notarized dylib, `ver 0.7`); its version proxy had cached the incomplete release. Two leftover drafts to delete
- [x] CI speed-ups (2026-12-05), no test dropped: one run per commit (PRs and pushes to `main`, not both); `apple` split into `apple-e2e` and `apple-provider`, and the macOS flake check moved out of `provider-macos` into `flake-macos`, all in parallel; compiled Rust dependencies cached in the three compiling macOS jobs (`Swatinem/rust-cache`, pinned, saved from `main` only); each slow macOS job skipped when every changed file is on its ignore list (`.github/ci-changes.sh`, Brian's choice of ignore lists over include lists, so new paths always run); the simulator scripts print a timestamp per phase and build the app before starting the relay. Timings to compare once it has run on `main`
- [x] CI job graph (2026-12-05): every job starts at once except the slow macOS jobs and `flake-linux`, which wait only for `changes` (seconds); `rust` split into `lint`, `test` and `fuzz`, none of which any job waits on, and any of them failing cancels the rest of the run; `flake-linux` now skipped by the flake ignore list too (`flake-macos` output renamed `flake`)
- [x] CI apple jobs, part 2 (2026-12-05): device builds moved out of the simulator jobs into `apple-device` (RelayApprover and SampleSigner for `generic/platform=iOS`, each linking its framework's device slice; RelayApprover's device build is new); the simulator jobs build only the simulator slices (`TARGETS` in both xcframework scripts, macOS always kept for the Swift bindings), and each script builds all its slices in one cargo run; the simulator boots in the background during the builds, with a timed wait before the UI test; the UI test's top-level XCTest timeline is printed (typed text blanked) to find why the e2e UI test takes about 5 min on CI and about 45 s locally. Local: sim-e2e 74 s, sim-provider 36 s, device builds pass. First CI run: the UI test itself takes 47 s on CI too; the missing 4 min was the simulator's first boot, now overlapped (UI phase 321 s -> 78 s). The UI tests now tap a text field until it has keyboard focus before typing (a CI flake on `main`: "Neither element nor any descendant has keyboard focus")
- [x] CI build caches (2026-12-05, decision 2026-12-05): the flake builds with crane (dependencies, then the provider; same files, install name, deployment target and exports; passes `tests/macos-gate.sh`; a source change rebuilds in 12 s, compiling only `relay-core` and `relay-pkcs11`), and the flake jobs keep crane's dependency build and the vendored sources between runs (`nix-store --export`/`--import`, about 400 MB); `integration` keeps the image builds' cache mounts between runs (`.github/ci-cache-mounts.sh`). Both saved from `main` only. The host build in the simulator jobs (about 200-250 s on CI, 3.5 s locally) is not a cache miss: rust-cache restores every dependency and cargo rebuilds only the 10 workspace units; it is starved by the simulator's first boot running beside it (load average up to 500 on 3 cores, all iOS-runtime daemons). The boot (about 5 min) is the critical path either way, so the build order stays
- [x] Release workflow (`.github/workflows/release.yml`, decision 2026-12-04): Linux build shared with CI (`provider-linux.yml`), optional CI signing and notarization, one draft per tag, publish only when complete, install checks with mise and the flake; `deploy/release/gh-release.sh` and `deploy/release/macos.sh`. actionlint and shellcheck clean; `gh-release.sh` passes 12 cases against a stand-in `gh` with the real v0.7.0 archives. Not yet run on GitHub: needs a test tag (e.g. `v0.7.0-rc.1`, a prerelease) and, for CI signing, the secrets
- [x] Docker integration gate rerun after Parts A and B were merged (parameterized `tests/m3-gate.sh`, Rust 1.95.0 images): milestone 2 (15 checks) and milestone 3 (24 checks, with `ssh -I`) pass on colima, aarch64 (2026-11-23)
- [ ] Part A, manual gate on Brian's Mac (`docs/milestone-7.md`, Gate 1 and 2)
- [x] Part B, XCFramework (task 10): `apps/apple/build-provider-xcframework.sh` builds `librelay_pkcs11.a` for `aarch64-apple-ios` and `aarch64-apple-ios-sim` into `apps/apple/Generated/RelayPKCS11.xcframework`, with the OASIS PKCS#11 3.2 headers vendored in `apps/apple/Provider/include` (source, commit and hashes in its README), an umbrella header that sets the platform macros, and a module map (the OASIS headers are textual: `pkcs11.h` re-includes `pkcs11f.h` inside structs). `build-xcframework.sh` no longer wipes the whole `Generated` directory
- [x] Part B, sample app (task 11): `SampleSigner` target (iPadOS 17, links only `RelayPKCS11`): imports a config folder from Files into `Library/Application Support/relay-pkcs11` (paths rewritten to the container, `log_path` and `log_level = "info"` set, complete file protection, no environment variable; a client key in the folder is copied, otherwise the provider creates one), lists signing keys, signs on a background queue (hash-and-sign mechanism, or the raw one over a digest when the key allows only that), verifies with CryptoKit or `SecKey` from `CKA_EC_POINT` / `CKA_MODULUS`, shows the pairing code and the log. All PKCS#11 calls are in `SampleSigner/PKCS11.swift`. Builds for the simulator and for iOS (unsigned)
- [x] Part B, simulator test (task 12): `tests/sim-provider.sh` (relay and an auto-approving test approver on the Mac, XCUITest `SimProvider` on an iPad simulator, freshly installed: import a config without a client key, so the provider creates one in the container; read the pairing code the app shows and hand it to the test approver, which approves the pending pairing with that code (`pairing_code_file` in `trusted_clients`, the stand-in for a person comparing codes); sign with `sign-ec`; verify) passes locally (2026-11-20); shared simulator and relay helpers moved to `tests/sim-lib.sh`; added to the `apple` CI job with an unsigned device build
- [ ] Part B, iPad gate (task 13, Brian)

## Post-quantum cryptography (plan: `docs/pqc-plan.md`)

- [x] Plan and decisions (Brian, 2026-12-06)
- [x] Prototype 0(c): SecP384r1MLKEM1024 rustls group over aws-lc-rs; 7 of 7 interop checks with OpenSSL 3.6.0 (`prototypes/pqc/README.md`)
- [x] Prototype 0(d): Swift CryptoKit shim in a Rust PKCS#11 dylib makes and uses Secure Enclave P-256 and ML-DSA-87 keys in `pkcs11-tool`, Apple's `ssh-keygen` and Python, with no entitlements; RustCrypto verifies CryptoKit's pure ML-DSA-87 signatures. A tampered blob is refused by the Enclave (its plain public key can still be read, which changes nothing: any damage ends in an error and a re-pair)
- [x] Prototype 0(a): dual Enclave device keys behind one Face ID pass on the iPhone (`prototypes/ctk` P11, Brian, 2026-12-07): one evaluated `LAContext` signs with both keys twice, and an unevaluated one is refused. Mac not run
- [x] Prototype 0(b): dual Enclave client keys from the keychain extension pass on the iPhone, in front and locked (`prototypes/ctk` P12, Brian, 2026-12-07). Mac not run
- [x] Step 1, relay-core: dual P-256 + ML-DSA-87 keys and signatures, a `Signature` type, software dual keys, dual-key policy for device, client, relay-auth and admin-auth keys, HPKE MLKEM1024-P384 sealing (`relay-pkcs11/result/v2`), regenerated golden vectors; dependent crates updated, the provider's file key is dual and an old one asks for a re-pair
- [x] Manifest signer key floor (RSA ≥ 3072, ECDSA P-384/P-521, Ed448) and SHA-384/SHA-512 only, for manifests, setup links and signer status; gpg vectors regenerated with refusal cases (decisions, 2026-12-06)
- [x] Step 2: rustls, webpki, reqwest, ureq and axum-server on aws-lc-rs (ring is gone); `relay_core::tls` with the SecP384r1MLKEM1024 group and a TLS 1.3, hybrid-only provider, used by the relay listener, the provider, the approver and the test approver; third-party calls keep the aws-lc-rs defaults; a test that the relay refuses classical, X25519MLKEM768, pure ML-KEM and TLS 1.2 clients
- [x] Step 2, Docker gate (2026-12-07): milestone 2 and 3 gates pass with every link on SecP384r1MLKEM1024; the static musl relay builds aws-lc-sys with no Dockerfile change. `tests/macos-gate.sh` and `tests/sim-lib.sh` poll health with `relay-server healthcheck`, since curl can't offer the group (scripts not rerun)
- [ ] Step 1, RFC 9980 verification: blocked on an rPGP release that builds with `ml-kem` 0.3 (decisions, 2026-12-06)
- [x] Spike P13/P14: Secure Enclave P-384 keys work on the Mac and the iPhone, also behind one Face ID with ML-DSA-87 (unsupported by Apple; `prototypes/ctk`)
- [x] `p384+mldsa87` dual keys in relay-core, preferred for new keys; `p256+mldsa87` still accepted (decisions, 2026-12-07)
- [x] Step 3: the provider's client key in the Secure Enclave on macOS and iPadOS: a Swift shim (`crates/relay-pkcs11/swift`) built by `build.rs`, P-384 preferred with a P-256 fallback, tagged JSON key file; strict modes for every client key file, Enclave or PEM (owner, 0600, directory not writable by others), checked before parsing, PEM file keys still load; deployment target 26; macOS dylib and iOS XCFramework (device, simulator) build and SampleSigner links (decisions, 2026-12-07). Enclave test (`RELAY_TEST_ENCLAVE=1`) passes on Brian's Mac (2026-12-07): a P-384 key created, signed, reloaded, and refused with another key's genuine ML-DSA blob. Milestone 3 gate with the Enclave key on Brian's Mac (2026-12-09): 23 of 23 pass through `pkcs11-tool`, OpenSSL's pkcs11-provider and `ssh-keygen`; the provider made a P-384 + ML-DSA-87 key (file mode 0600) and paired and signed 14 requests with it. Run from a scratch copy of `tests/macos-gate.sh` that lets the provider create its key and has the approvers trust it, since the fixtures' PEM key is otherwise used
- [x] Nix flake and `mise.toml` removed: mise release assets are the only distribution, and every dev tool (Rust through rustup, pinned by `RUSTUP_TOOLCHAIN`) is in the project Flox environment; macOS CI on `macos-26` (decisions, 2026-12-07). Locally the Flox environment gives every tool and the Docker gate passes in it; CI passes on it (below)
- [x] Step 4: the approver app's device, relay-auth and admin keys are dual Enclave keys, P-384 (P-256 fallback) + ML-DSA-87, both blobs in one keychain item; iOS and macOS 26 (decisions, 2026-12-07). The app builds for iOS, the simulator and macOS; unit tests, `tests/sim-e2e.sh` and `tests/sim-provider.sh` pass in the simulator. On Brian's iPhone 15 Pro (2026-12-11, Debug build from Xcode, a fresh relay in git-ignored `gate-m5/pq/` with a throwaway P-384 manifest signer, since Brian's Ed25519 signer is below the key floor, and the gate manifest re-signed as version 5): the app enrolled with an NFC tap of the attest key and registered its dual keys; the macOS provider made an Enclave P-384 + ML-DSA-87 client key and the phone approved its pairing (codes matched); an `hw-unseal` RSA-OAEP decrypt was approved (Face ID, PIN, NFC) and the plaintext matched; a denied decrypt gave a signed denial that the relay and provider accepted. pkcs11-tool then reports `CKR_FUNCTION_NOT_SUPPORTED` from its `C_DecryptUpdate` retry, as in milestone 5's trace (`C_Decrypt` returns `CKR_FUNCTION_REJECTED` first). Not run: request expiry, a wrong PIN, attestation renewal, and the Mac app (Touch ID)
- [ ] Step 5, card-side PQ signing (PIV ML-DSA slots, an OpenPGP v6 card signer): waits for production hardware and final specs. As of 2026-12-07 Yubico's PQ YubiKey is a public beta, NIST's PIV PQC documents are working drafts, and no OpenPGP card does RFC 9980
- [x] Step 6, docs (2026-12-07): `wire-format.md` §1.4, §2, §4–§8 and §12 for dual keys, MLKEM1024-P384 sealing and hybrid TLS, with the P-256 warning (departure 6); superseded notes on the defaults table in `milestones-1-4.md`. `docs/spec.md` updated with Brian's approval: dual keys, the suite and the P-256 warning, client key storage, crates, macOS distribution (Apple silicon, macOS 26, mise), hybrid-only TLS
- [x] Main merged in (2026-12-09, decisions 2026-12-09): its parallel CI jobs, change filter, caches and release workflow, without the flake jobs or the release's flake install; Rust from the Flox manifest in every workflow and `deploy/release/macos.sh`; the macOS jobs that build or load the apps or provider on `macos-26`; `tests/sim-lib.sh`'s health poll through `relay-server healthcheck`
- [x] CI green on `macos-26` (PR 10, `4101611`, 2026-12-09), after three test fixes: `tests/m3-gate.sh` matches object IDs as both OpenSC 0.26 (`02`) and 0.27 (`2 (0x02)`) print them, in the listing check and the wait for approvers B and C; the simulator test closes the software keyboard after each PIN, since its Done bar covered the Enroll button on CI's simulators; and `apple-e2e` uploads the test, relay and client logs when it fails. `apple-e2e` takes about 21 min on the PR (about 8 on `main`) until `main` saves a Rust cache with the new dependencies
