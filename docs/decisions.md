# Decisions

Decisions taken where `docs/spec.md` was silent or had to change. Newest last; never rewrite an entry, supersede it.

Format: `## YYYY-MM-DD: title`, then context, decision and consequences in a few lines.

## 2026-11-15: Defaults for unspecified wire details

Context: the spec fixes message fields and verification order but not encodings.
Decision: adopt the defaults table in `docs/milestones-1-4.md` (fingerprints, CBOR, signed bytes, HPKE suite, relay auth, pairing code) unless milestone 1 finds a reason to change one.
Consequences: `docs/wire-format.md` is written from that table and reviewed before the core is built.

## 2026-11-15: No real consumer service in CI or the proof of concept

Context: the original plan used an OpenBao container as the end-to-end check.
Decision: gates use third-party PKCS#11 callers instead: `pkcs11-tool`, OpenSSL 3 with `pkcs11-provider`, and `ssh -I`.
Consequences: OpenBao stays the motivating consumer in the spec, but nothing in CI depends on it.

## 2026-11-15: Manifest keys carry their public key

Context: the spec's manifest lists only a fingerprint per key and the attestation statement only `attest_key_fingerprint`, so `verify_attestation` had no public key to check the statement's signature with.
Decision (approved by Brian): every manifest entry carries `public_key` (base64 DER SPKI); `verify_manifest` checks `fingerprint` and `algorithm` against it. The provider uses the manifest's copy of each key; the relay's advertisement only says which manifest keys are reachable.
Consequences: the attestation verifier needs nothing beyond the manifest. `docs/spec.md` is unchanged; `docs/wire-format.md` §9.2 has the field.

## 2026-11-15: Responses carry an optional reason code

Context: the Failure handling table says the provider logs the reason for a signed error, but the response had no field for one.
Decision (approved by Brian): optional `reason` text code, only with `denied` or `error`, covered by `device_sig`; codes in `docs/wire-format.md` §6.1. Return codes stay as the table says.
Consequences: the reason is logged, never trusted beyond "an attested device said so".

## 2026-11-15: Relay auth carries a nonce

Context: Ed25519 is deterministic, so identical calls in the same second would carry identical signatures and be rejected as replays.
Decision (approved by Brian): `X-Relay-Nonce` (16 random bytes) is part of the relay-auth signed bytes; the relay rejects a (key, nonce) pair seen in the last 120 s.
Consequences: `docs/wire-format.md` §8. The defaults table's signed-bytes line is superseded by that section.

## 2026-11-15: Strict encodings and narrow algorithm choices

Context: the spec leaves encoding details open.
Decision: as listed at the end of `docs/wire-format.md`: RSA exponent 65537 only, uncompressed P-256 points only, OAEP SHA-256/MGF1-SHA256 only, request `input` capped at 32 KiB, one OpenPGP signature packet of type `0x00` with SHA-256 or stronger, signer-key expiry ignored, `responded_at` informational, attestation embedded as a byte string, integer manifest timestamps, strict decoding everywhere.
Consequences: anything outside these is rejected; loosening one is a new decision.

## 2026-11-15: Tooling through flox and mise

Context: the machine's tools come from the default flox environment (`~/.dotfiles/zdotdir/zsh/flox`), and its current Docker context is a remote host.
Decision: `mise.toml` pins Rust 1.93.0 with rustfmt and clippy, and sets `DOCKER_CONTEXT=colima`; gpg and the docker CLIs come from the flox environment (mise has no gpg package).
Consequences: every docker command in this project runs on the local colima VM, never on the remote context.

## 2026-11-15: Response check 5 runs after opening the result

Context: the spec's check 5 (a signature result verifies against the hardware key) needs the sealed result opened, but the spec says to open after all five checks.
Decision (approved by Brian): checks 1–4, then open and zero the reply key, then check 5; a failure there zeroes the plaintext and returns `CKR_DEVICE_ERROR`.
Consequences: nothing is decrypted before the attestation and device signature have been verified. `docs/wire-format.md` §6.2.

## 2026-11-15: Pairing code is a diceware phrase of at least 50 bits

Context: the defaults table's 40-bit base32 code is hard to compare and somewhat weak against an attacker who sees the code and grinds keys within the pending window.
Decision (Brian): four words from the EFF large wordlist (7 776 words, about 51.7 bits), derived from the first 8 bytes of SHA-256 over the client SPKI. The minimum is 50 bits.
Consequences: supersedes the "Pairing code" row of the defaults table. The wordlist is vendored into `relay-core` (to be downloaded with Brian's OK). `docs/wire-format.md` §10.1.

## 2026-11-15: OAEP decoding and PKCS#1 v1.5 signature padding vendored from rsa 0.10

Context: the spec puts OAEP decoding and DigestInfo padding around the card's raw RSA in `relay-core`, but `rsa` 0.10 keeps both `pub(crate)` and no other audited crate exposes them. CLAUDE.md forbids custom cryptography.
Decision (Brian): copy `rsa` 0.10's OAEP decoding (`decrypt_inner`, MGF1) and `pkcs1v15_sign_pad` into `relay_core::padding`, with attribution (MIT OR Apache-2.0). Adapt it to `subtle` for constant-time operations (`subtle` added as a direct dependency) and restore the RFC 8017 leading-zero-byte check, also in constant time. Cross-test against `rsa`'s own OAEP encryption and PKCS#1 v1.5 verification. Ask upstream to expose these under `hazmat`.
Consequences: an OAEP decoding failure is reported exactly like any other card failure (`status = error`, `reason = card_error`), so the relay never sees a distinguishable padding oracle. Human approval already makes each oracle query cost an approval.

## 2026-11-15: Milestone 1 implementation choices

Context: details the spec, the milestone doc and the wire format left to implementation.
Decision:
- `relay-core` has a `test-util` feature exposing `Manifest::from_json_unverified` and reply-key import/export, for tests, vectors and fuzzing only. No production crate enables it.
- `ManifestDraft` (an editable manifest that serialises to validated JSON) lives in the core, so `relayctl manifest add|remove` and the fixture generator share the manifest validation.
- The golden-vector fixture's private keys are committed under `crates/relay-core/tests/vectors/fixture/`. They are throwaway test keys and protect nothing.
- OpenPGP vectors are made by `tests/vectors/pgp/make.sh` with gpg 2.4 in a temporary `GNUPGHOME`, with `--faked-system-time` set to the fixture's `issued_at`. A YubiKey OpenPGP card signature is added in milestone 4.
- PIV ECDSA takes a 32-byte digest: a longer input is truncated to its leftmost 32 bytes (FIPS 186-4) and a shorter one is left-padded with zeros (the same integer).
- `Manifest::tokens()` (one slot per token) ignores tokens that contain only `attest` keys, since those are never exposed.
- `fuzz/` sits outside the workspace with `libfuzzer-sys` 0.4.13. CI only compile-checks it on stable.
Consequences: none on the wire format.

## 2026-11-15: ECC `encrypt` keys deferred

Context: Brian asked whether `encrypt` keys could be EC as well as RSA.
Decision (Brian): defer until after the MVP. PKCS#11 has no `C_Decrypt` for EC keys. The equivalent is ECDH through `C_DeriveKey` (`CKM_ECDH1_DERIVE`), which needs a `derive` operation, secret-key session objects and KDF parameters, and the motivating consumer (OpenBao's seal) supports only RSA-OAEP and AES-GCM.
Consequences: `encrypt` stays RSA-only with `CKM_RSA_PKCS_OAEP`. Adding ECDH later means a spec change, a new wire `op`, the card's ECDH command and `C_DeriveKey` in the provider. The role and mechanism checks all live in `relay_core::mechanism`.

## 2026-11-15: Milestone 2 implementation choices

Context: details the spec and milestone doc left open for the relay and the test approver.
Decision:
- **Pairing endpoints:** `POST /v1/clients/{id}/approval` (device-authenticated, naming the pending key's fingerprint and the approved keys) and `GET /v1/clients/self` (the client polls its status). The approved keys come from the manifest and need not be on the approving device, so one approval can cover keys on several devices. Bodies are in `docs/wire-format.md` §10.
- **Device registration is open** (no admin step), as the spec's enrollment flow implies. It is bounded by `max_devices`, rate limits, and a device id staying bound to its first key until `admin devices revoke`. A rogue device gains nothing: clients reject unattested responses.
- **The relay serves plain HTTP.** TLS is terminated by a reverse proxy, one of the two options the spec allows. Whether the relay should terminate TLS itself is decided in milestone 3, when the provider's TLS trust settings are built.
- **Relay hygiene checks are in the core:** `request::verify_for_relay` and `response::verify_for_relay`, called by the server.
- **Software OpenPGP signing is in the core** (`PgpSecretKey`): the fixture generator uses it, and `relayctl` will use it when no card is involved. rPGP 0.21 needs a `rand_core` 0.6 RNG, so the core names `rand_core` 0.6.4 directly (already in the tree through `pgp`).
- **The fixture generator is `relay-test-approver gen-fixtures`,** not `relayctl dev`, so the shipped admin CLI does not depend on the test-only softcard.
- **Fixtures model three devices:** A approves and pairs the client, B denies after a delay, C has an expired attestation. All share one attest key, and each operates its own keys. That gives every negative path a distinct key.
- **The test approver enters the PIN before every operation, and stops after one wrong PIN** (CLAUDE.md hardware safety). Requests that fail checks get a signed denial with reason `policy` (`expired` for expired requests).
- **`sqlx` 0.8.6, not 0.9:** 0.9 needs rustc 1.94 and `mise.toml` pins 1.93.
- **TLS clients (`reqwest`) use rustls with `ring`,** not aws-lc-rs, so static musl builds need only `cc`.
- **`tower-http` was approved but is not used:** axum's own body limit covers the need.
Consequences: wire-format §10 is final for the MVP relay API.

## 2026-11-15: PKCS#11 front end written on cryptoki-sys, not forked from native-pkcs11

Context: milestone 3's first task is a spike: fork google/native-pkcs11's front end, or write one on `cryptoki-sys` types.
Findings: native-pkcs11 0.2.27 has no `catch_unwind` at any export (CLAUDE.md requires it everywhere). It exposes a single slot, and its `Backend` trait is shaped around keychain search. `C_Decrypt*` are stubbed. It uses the `pkcs11-sys` bindings and pulls in `cached`, `tracing-journald` and a keychain backend. Forking would mean rewriting most of its session and object logic anyway.
Decision: a small front end of our own in `relay-pkcs11`, on `cryptoki-sys` 0.5.0. That crate has committed bindings keyed by OS and architecture, so it covers Linux glibc and musl on x86_64 and aarch64, and macOS.
Consequences: we own the C ABI module (the only `unsafe` in the workspace). native-pkcs11 informs the structure but no code is copied.

## 2026-11-15: Relay TLS trust is a CA file only, for the MVP

Context: the spec offers "CA file, or a pinned SPKI hash". `ureq` 3 supports trust anchors in its stable API, but an SPKI pin needs a custom rustls verifier, which `ureq` only allows through its unstable `unversioned` connector API.
Decision (Brian): the provider ships `relay_ca_file` (PEM trust anchors) only. SPKI-hash pinning is a later addition. The relay terminates TLS itself (`axum-server`, rustls with `ring`), when given `tls_cert` and `tls_key`.
Consequences: a client trusts exactly the CAs in its file. The test fixtures make a private CA and a relay certificate for `relay`, `localhost` and `127.0.0.1`.

## 2026-11-15: The provider implements C_Encrypt in software; spec updated

Context: the spec's role table exposes `encrypt` public keys with `CKA_ENCRYPT`, saying encryption runs in software, but its function table did not list `C_Encrypt`. OpenBao's seal may call it.
Decision (Brian): `C_EncryptInit` / `C_Encrypt` with `CKM_RSA_PKCS_OAEP` (SHA-256) on the public object of an `encrypt` key, using the `rsa` crate's OAEP encryption through `relay_core::padding::encrypt_oaep_sha256`. No request and no approval are involved. Brian also approved updating `docs/spec.md` with every departure approved so far: manifest public keys, reason codes, the relay-auth nonce, check-5 order, the diceware pairing code, the pairing endpoints, relay trust as a CA file for the MVP, C_Encrypt, and ECC `encrypt` deferred.
Consequences: `docs/spec.md` now matches `docs/wire-format.md` on these points.

## 2026-11-15: Milestone 3 implementation choices

Context: details that came up while building the provider and running third-party callers.
Decision:
- **Two client rate limits at the relay.** `client_requests_per_minute` (default 30) counts only submitted requests, which is what bounds approval prompts. `client_calls_per_minute` (default 600) covers discovery and long-polls. A single limit counting every call starved ordinary `pkcs11-tool` runs.
- **`C_SignUpdate` accepts raw mechanisms too** (`CKM_ECDSA`, `CKM_RSA_PKCS`). They are single-part in PKCS#11, but `pkcs11-tool` retries a failed `C_Sign` as Update/Final. Refusing that retry hid the real error (for example `CKR_FUNCTION_REJECTED`) behind `CKR_FUNCTION_NOT_SUPPORTED`. Length limits still apply when the request is built, and each retry is a new request, as the spec allows.
- **Slots are the manifest's tokens.** A slot shows only the keys the relay also lists. Slot ids are stable, ordered by token name.
- **One exported symbol.** The module exports only `C_GetFunctionList`, and the other 67 entries are reachable through the table. The 41 unsupported entries are stubs generated from cryptoki-sys's `CK_C_*` types.
- **Linux builds.** glibc builds come from Debian bookworm (glibc 2.36 baseline). musl builds come from Alpine, linked dynamically against musl (`-C target-feature=-crt-static`), because a statically linked musl target cannot produce a `cdylib`. The musl module therefore needs Alpine's `libgcc` package at run time (`libgcc_s.so.1`, the unwinder behind `catch_unwind`). `-static-libgcc` does not help, because Rust's unwind crate links `gcc_s` explicitly. Dropping the dependency would mean `panic=abort` with `-Zbuild-std`, which loses the panic guard CLAUDE.md requires. Both are built natively for x86_64 and aarch64 in CI, and locally with `deploy/build-provider.sh`.
- **p11-kit registration** is `deploy/relay-pkcs11.module`, installed to `/usr/share/p11-kit/modules/`, with `trust-policy: no`.
Consequences: none on the wire format.

## 2026-11-15: Confidentiality-operation content never leaves RAM

Context: Brian asked to make sure the content of encryption and decryption requests is never stored outside RAM, audit logs included. An audit found that the relay's SQLite audit log stored full decrypt requests (the ciphertext), the device-signed responses (the sealed plaintext), and the raw bodies of rejected requests. No other component writes content: the provider caches only the manifest, the key list and its client key, and the logs carry only metadata.
Decision (Brian): for every operation other than `sign`, the audit log keeps metadata plus SHA-256 hashes of the input, request and response, never their bytes. Rejected request bodies are never stored, only their hash. Sign requests and responses are still kept in full, as the spec's audit design intends. `docs/spec.md` is updated.
Consequences: `crates/relay-pkcs11/tests/module.rs` scans every file the relay (including SQLite's WAL), the approvers and the provider write, and fails if any plaintext or ciphertext window appears. It catches the old behaviour. Residual risk, not addressed: process memory can reach swap or a core dump on any host. Mitigating that needs `mlock` and core-dump limits, which require `unsafe` outside the provider, or host configuration such as encrypted swap.

## 2026-11-15: ECC encryption and P-384 signing (supersedes "ECC encrypt keys deferred")

Context: Brian asked for ECC encryption before milestone 4.
Decision (Brian):
- **Curves.** `encrypt` keys may be RSA, P-256, P-384 or X25519, reusing the `encrypt` role. EC `encrypt` keys work through ECDH: `CKM_ECDH1_DERIVE` in `C_DeriveKey`, a new wire `op = "derive"`, and PIV `GENERAL AUTHENTICATE` with tag `85` on the card. P-384 is also allowed for `sign` (`CKM_ECDSA_SHA384`) and `auth` (`CKM_ECDSA`).
- **KDFs.** `CKD_NULL` (the raw shared secret, truncated to the requested length) and `CKD_SHA256_KDF` (ANSI X9.63 with SHA-256 and optional shared data) both run on the approver after the card operation.
- **The derived key is chosen by template.** The derived value comes back sealed to the reply key, like an RSA decrypt result, and becomes a session-only secret-key object in the provider's RAM.
  - With `CKA_EXTRACTABLE` true and `CKA_SENSITIVE` false, the consumer can read `CKA_VALUE`.
  - Otherwise the value stays inside the provider. For `CKK_AES` keys, the consumer uses it only through `CKM_AES_GCM` in the provider's `C_Encrypt` / `C_Decrypt`.
  - `CKA_TOKEN = TRUE` is refused. Objects are zeroized when destroyed or when their session closes.
- **Dependencies (approved):** `p384` 0.14.0, `x25519-dalek` 3.0.0, `aes-gcm` 0.11.1 and `ansi-x963-kdf` 0.1.0.
Consequences: `docs/spec.md` and `docs/wire-format.md` gain the new algorithms, mechanisms and the `derive` operation. Device and attest keys stay P-256.

## 2026-11-15: Ed25519 sign and auth keys

Context: Brian asked for Ed25519 signing and authentication.
Decision: Ed25519 hardware keys may hold `sign` or `auth`, with `CKM_EDDSA` as pure Ed25519 over the whole message. `CK_EDDSA_PARAMS` asking for Ed25519ph or a context is refused with `CKR_MECHANISM_PARAM_INVALID`. On the card it is PIV algorithm `0xE0` (YubiKey firmware 5.7+). Check 5 verifies with `verify_strict`. Key objects use `CKK_EC_EDWARDS`, and X25519 keys `CKK_EC_MONTGOMERY`; `CKA_EC_PARAMS` holds the RFC 8410 OID and `CKA_EC_POINT` a DER OCTET STRING of the 32-byte key. No new dependency: `ed25519-dalek` was already used for client keys.
Consequences: because EdDSA signs the whole message, `auth` Ed25519 keys receive full messages, not digests, and so do `sign` keys.

## 2026-11-15: ECDH errors and KDF truncation

Context: details of the ECDH implementation.
Decision: an ECDH peer key that is malformed, the wrong length or off the curve is a mechanism-parameter error (`CKR_MECHANISM_PARAM_INVALID`), since PKCS#11 passes it in `CK_ECDH1_DERIVE_PARAMS`. `CKD_NULL` with a shorter requested length keeps the leading bytes of the shared secret. A derived generic secret defaults to extractable and not sensitive. A derived AES key defaults to non-extractable and sensitive, with `CKA_ENCRYPT` / `CKA_DECRYPT` true, and requires `CKA_VALUE_LEN` of 16, 24 or 32.
Consequences: `crates/relay-pkcs11/tests/ecc.rs` covers each rule.

## 2026-11-15: Milestone 4 card access (yubikey 0.8, relay-pcsc)

Context: the spec names the `yubikey` crate for enrollment. Its 0.9 release candidate needs an `rsa` feature that rsa 0.10.0 removed, so it cannot share the workspace's rsa. Brian chose 0.8.0 stable.
Decision: relayctl uses `yubikey` 0.8.0 only for administrative operations: management-key authentication, key generation and writing a self-signed certificate. 0.8 generates RSA-2048, P-256 and P-384 keys only, and authenticates only with 3DES management keys. For RSA-4096, Ed25519 and X25519 keys, or a card whose management key is AES (the default on firmware 5.7 and later), relayctl prints the `ykman piv keys generate` / `certificates generate` commands instead and imports the result with `relayctl manifest add --serial --slot`. Its certificate API uses the older RustCrypto generation (p256 0.13, p384 0.13, x509-cert 0.2.5), already in the tree through pgp, pulled in as renamed workspace dependencies `p256-013`, `p384-013` and `x509-cert-02`. No types cross into relay-core: after generation, relayctl reopens the card and reads the public key through relay-core's PIV layer. Every other card operation (listing, export, attestation signing, approver operations) goes through relay-core's PIV layer over a new `relay-pcsc` crate (`pcsc` 2.9), which implements `CardTransport`. `relay_pcsc::open` refuses unless `RELAY_TEST_YUBIKEY_SERIAL` is set and equals the requested serial, and then connects only to the reader whose PIV `GET SERIAL` returns that serial.
Consequences: in milestone 4, keys of the other algorithms are generated with ykman. A later `yubikey` release that builds with rsa 0.10 can replace this (relayctl's `keygen.rs` is the only user). A rejected PIN stops relayctl and the test approver after one attempt: the approver treats a rejected startup PIN as fatal rather than retrying startup, and refuses all further operations after a rejected PIN during operation.

## 2026-11-17: Milestone 5 plan

Context: open points in the Apple approver app, settled in `docs/milestone-5.md`.
Decision (Brian):
- The Secure Enclave device key carries `.biometryCurrentSet`, with one Face ID per approval reused for the signature. Requests that fail checks are denied with a signature when the user next opens the app, or they expire.
- The Xcode project is generated by XcodeGen; the team ID lives in a git-ignored `Local.xcconfig`.
- The relay serves the signed manifest at `GET /v1/manifest` and `/v1/manifest.asc` (spec updated).
- Part A and the iPhone gate come first, then iPad and Mac card access and APNs.

Decision (proposed by Claude, accepted with the plan):
- The approver flow moves from `relay-test-approver` into a shared `relay-approver` crate wrapped by `relay-ffi`.
- Networking and TLS trust stay in Rust (`ureq`).
- PIN, card operation and sealing run in one Rust call, so plaintext never crosses the FFI.

## 2026-11-17: Card sessions: exclusive access, then no PIN left verified

Context: on macOS every smart-card client goes through CryptoTokenKit. `relay-pcsc` connected in shared mode without transactions, and the test approver kept its connection open. Another program could interleave commands between our `VERIFY` and the operation, and could use a PIN-policy-`once` key afterwards without the PIN, because PIV keeps the PIN verified until the card is reset.
Decision (Brian approved the fix): `CardTransport` gains `session(f)` and relay-core has `piv::in_session`. Every PIN verification and the operations that follow it run inside one session.
- **PC/SC:** the session reconnects, begins a transaction, rechecks the card's serial, runs `f` and ends with `SCARD_RESET_CARD`.
- **Softcard:** a session ends with a reset, and the card counts sessions so tests can check them.
- **gpg conflict:** a sharing violation is reported as "card busy" with the gpg fix (`pcsc-shared` or `gpgconf --kill scdaemon`), because gpg's scdaemon holds the card exclusively by default.

Consequences: relayctl (list, export, attest) and the test approver (key discovery, attestation, every operation) use sessions. Not yet verified on hardware: whether macOS's PC/SC layer honors `SCARD_RESET_CARD` at the end of a transaction. A one-command check against slots 85–89 needs Brian's approval.

## 2026-11-17: Separate relay-auth key for devices (spec updated)

Context: the device key signs every relay HTTP call as well as responses. With `.biometryCurrentSet` on the Secure Enclave key, every long-poll would need Face ID.
Decision (Brian): devices may register a separate P-256 relay-auth key.
- The device key signs `relay-pkcs11/auth-key/v1 || 0 || device_id || 0 || fingerprint(auth_key)` once at enrollment. Registrations carry `auth_key` and `auth_key_sig`, and are signed by the auth key.
- The relay verifies the binding (`relay_core::relay_auth::verify_auth_key_binding`) and from then on authenticates the device's calls by the auth key.
- Without an auth key, the device key authenticates as before; the test approver works this way.

Consequences:
- Relay `devices` table: new `auth_key` and `auth_fingerprint` columns, with a migration that fills them from the device key for existing rows.
- wire-format §8.4 and §10 and spec updated.
- Clients are unaffected: responses still carry the device-key signature and its attestation.
- `relay-test-approver/tests/app_flow.rs` runs the app path against a real relay: blocking client, separate auth key, pairing and one request.

## 2026-11-17: Hardware attestation of attest keys (spec updated)

Context: clients trusted an `attest` key only because the PGP-signed manifest listed it. Nothing showed it was generated on a YubiKey or that touch is enforced on it. Brian plans to generate the operation keys offline, import them onto two interchangeable YubiKeys, and generate one attest key on each card. The design is in `docs/hw-attestation.md`.
Decision (Brian approved the design):
- **Manifest:** keys may carry `hardware_attestation`, a YubiKey PIV attestation chain. It is required on `attest` keys by default; `require = false` turns that off explicitly.
- **Accepted chains:** only firmware 5.7.4 and later, under `Yubico Attestation Root 1`. Minimum firmware is 5.7.4.
- **Policy:** the attest key must have touch `always` and a PIN policy other than `never`. Any bad evidence invalidates the whole manifest.
- **Verifier:** path validation uses `rustls-webpki` (=0.103.17, already in the provider and iOS trees through rustls). `x509-cert` reads the Yubico extensions. Both live in relay-core.
- **No serial pinning,** on clients or on the relay. Pushing serials to every client costs more than the protection against a stolen PGP key is worth. On the relay, pinning adds nothing while the relay also serves the manifest.
- **Relay:** it verifies the manifest it serves, filters `GET /v1/keys` through it, and rejects device registrations whose attestation does not verify. If the manifest is invalid it advertises nothing and logs why. Providers still verify everything.

Consequences:
- The serial is inside the leaf certificate, so the published manifest names the card serials. Real chains are never committed; tests use a synthetic hierarchy in relay-softcard.
- Existing fixtures and gate manifests need chains, or `require = false`.
- The relay checks only who signed a device's attestation, not its window (`relay_core::attestation::verify_attestation_signer`). Renewal happens during an approval, so a relay that dropped expired devices would never let them renew. Clients still reject expired attestations (Failure handling row unchanged).

## 2026-11-17: Signed setup links, manifest device policy, relay watches the signer (spec updated)

Context: the app was configured by copying a `setup.json`. Brian wants a QR code from `relayctl` instead. The design is in `docs/setup-link.md`, which Brian approved and edited.
Decision (Brian):
- **Setup link:** `relayctl app-link` prints a `poh://setup?…` link and its QR code. The link pins the relay CA (SPKI hash) and the manifest signer (fingerprint), names the device, carries `iat`/`exp` (default 15 minutes, at most 7 days) and is signed by the manifest signer over everything before `&sig=`. `qrcode =0.14.1` (relayctl only, no default features, `svg`) renders it.
- **App:** it rejects a link outside its time window, checks both pins and the signature, and refuses a signer key that is revoked or expired, from the relay's copy or keys.openpgp.org's. It shows the signer identity keys.openpgp.org verified, or explains why it could not. No privacy note on that screen. The file import and `relayctl app-config` go away.
- **Manifest:** `require_hardware_attestation` moves from client and app configs into the manifest. A new `max_attestation_window_secs` (default 7 days) caps every attestation window; each device chooses its own at setup.
- **One link, one device:** the link fixes the device id. A device id the relay does not hold, including a revoked one, registers only with a setup link, which the relay checks (signed by its own manifest signer, signer usable, in time, same device id, unused).
- **Single-use links (Brian's edits to the design):** `used_setup_links` stores the SHA-256 of the link's signed bytes only, never the signature, so a second valid signature over the same bytes cannot make a used link new. The device record and the audit log store the same hash.
- **Relay watches the signer key:** from its file (every minute) and keys.openpgp.org (every 15 minutes). While the key is revoked or expired, it advertises no keys, cancels pending requests and refuses client and device calls. It fails open when the keyserver is unreachable. A seen revocation persists until the signer key changes.

Consequences: new Failure handling row (signer revoked or expired, seen by the relay); `AttestationWindowTooLong` joins the attestation row; wire-format §5.1 step 5, §9.2 fields, §10 and a new §11.
- Correction (Brian, 2026-11-18): the new Failure handling row first said "Zero slots". The provider builds slots from the manifest's tokens and fills them from the relay's key list, so with the signer unusable it keeps the slots and lists no keys in them. The row now says "Slots without keys"; the provider is unchanged.

## 2026-11-18: Milestone 5 Part B design (USB card access and APNs)

Context: plan items 5.6 and 5.7. The design is in `docs/milestone-5b.md`.
Decision (Brian):
- **USB card access:** one Swift `TKSmartCard` (CryptoTokenKit) transport for Mac, iPad and USB-C iPhone. It replaces the plan's `relay-pcsc` on the Mac.
- **PIN state:** CryptoTokenKit has no card reset, so every session ends with `VERIFY` P1=`FF` (NIST SP 800-73-4, reset security status). It is confirmed on the YubiKey 5C Nano before it is relied on, each command approved by Brian.
- **APNs:** reqwest's `http2` feature is enabled (h2 was already in the tree). The relay signs ES256 tokens with relay-core's P-256 signing.
- **Gate:** the USB-C iPad is part of the Part B gate.
- **Setup picker:** 15- and 30-minute attestation windows are added.


## 2026-11-18: Client grants, Clients and Approvers screens (post-MVP)

Context: the Part B gate found that a new approver can't answer clients paired before it, that a client's keys can't change without a revoke, and that the app can't list clients or approvers. The design is in `docs/client-grants.md`.
Decision (Brian):
- **Grants:** at pairing, the approver's `attest` key signs a client grant (client key, keys, sequence, per-client window). Pairing therefore needs the YubiKey. Devices verify grants against the manifest's `attest` keys, so a new device needs no re-pairing and no tap.
- **Windows:** grants expire and renew during approvals at 75%. Each client's window is chosen at pairing, up to a new manifest maximum, `max_client_grant_window_secs`. An unused client lapses; its next request is shown with a notice and renews the last known grant when approved.
- **Revocation:** an `attest`-key-signed revocation. The relay sends every live revocation, with no acknowledgement; against a compromised relay, revocation is bounded by grant expiry and the person approving.
- **Manifest lists:** optional `revoked_clients` (client-key fingerprints) and `revoked_devices` (device-key fingerprints). The relay refuses listed clients and devices; providers also reject responses from a listed device key, which extends check 1 of wire-format §6.2 without changing the order of the five checks.
- **Screens and endpoints:** Clients and Approvers screens backed by `GET /v1/clients` and `GET /v1/devices`, and grant and revocation posts. They are signed by a new biometric-gated admin-auth key, bound by the device key, with one cached `LAContext` per screen session that ends after 1 hour or when the app goes to the background. Polling stays on the relay-auth key; each request carries its client's grant and all live revocations.
- **Rejections:** the inbox shows why each request failed its checks.
- **Migration:** local pairing records stay until each client has a grant, then are deleted.

## 2026-11-18: Accepting existing clients on a new device

Context: with client grants (`docs/client-grants.md`), a device enrolled after a client was paired verifies that client's grant without re-pairing. The draft had the device show a one-time, information-only summary of the clients that came with the setup.
Decision (Brian): the person accepts each client on each device. The client's first request on a device carries a notice naming the client, the device that paired it, the date and its keys; approving the request also accepts the client, with no separate prompt. Denying leaves the client unaccepted, and the notice returns with its next request. Acceptance is per client key and stays local. Pairing, changing or renewing a client on the device also accepts it, and so do pre-grant local pairing records. Later grants for an accepted client are followed without a new notice; a revocation clears acceptance.

## 2026-11-19: Text arrays in signed CBOR

Context: the client grant (wire-format §12.1) lists its keys as an array of text strings, but §1.2 allowed no arrays in signed messages, and the decoder rejected them.
Decision (Brian): allow definite-length arrays whose items are all text strings, at most 64 items, anywhere a field table says so. Other arrays stay rejected. Deterministic encoding is unchanged: items keep their order, and the grant requires `keys` sorted. The alternative, one comma-joined text field, was rejected because it needs its own list syntax checked by hand.

## 2026-11-19: Client grants, details settled while building

Context: implementing `docs/client-grants.md`. These details were left open by the design; none changes its trust model.
Decision (Claude, for Brian's review):
- **Renewal posts:** a grant renewed during an approval is posted with the relay-auth key; the relay accepts that key only when the new grant keeps the stored grant's keys and window. Any change needs the admin-auth key.
- **Admin binding on older installs:** a registration made without a biometric (a push token in the background) goes without the admin-key binding; the Clients screen binds it once, under Face ID, with `enable_admin`.
- **Pairing window:** the app offers 1 hour up to the manifest's maximum and defaults to 7 days (or the maximum, if shorter).
- **Revocation scope:** the app's Revoke cancels every grant up to the newest this device holds (at least seq 1, so a client paired before grants is covered too). The relay refuses a revocation below its stored grant's sequence (409 `RevocationStale`) and serves one until that grant's `not_after`, or for the manifest's maximum window when it holds no grant.
- **Relay without a manifest:** a relay with no `manifest_file` checks only a grant's format; with an invalid manifest it refuses grant and revocation posts (503 `ManifestInvalid`). Devices verify everything themselves either way.
- **The old pairing body:** the relay no longer accepts `{"fingerprint", "keys"}`; every approval carries a grant.

## 2026-11-19: No backwards compatibility for client grants

Context: the client-grant build carried paths for installs from before it: local pairing records honoured until a grant replaced them, a late admin-key binding (`enable_admin`), and the relay's column-by-column database migration.
Decision (Brian): this is a demo app; drop databases and start clean rather than keep compatibility branches. This supersedes "Migration" in the 2026-11-18 entry and "Admin binding on older installs" and the pre-grant part of "Revocation scope" in the entry above.
- The engine keeps no local pairing records: a client is known only through a verified grant, and every client on the Clients screen has one (no `no_grant` state).
- The admin-key binding is made at enrollment, like the relay-auth binding, and saved; `register` fails if it can't be signed. `enable_admin` and `admin_enabled` are gone.
- The relay creates its tables with every column and runs no migration; a stored client always has a grant. An older `relay.db` must be deleted.
- The app's saved state has no `clients` list and requires `grants` and `revocations`; an older state file fails to load and the app starts unenrolled.
- Revoke cancels up to the newest grant this device holds (no `max(1)`).

## 2026-11-19: Default provider config paths

Context: GUI apps on macOS don't inherit shell environment variables, so a config named only by `RELAY_PKCS11_CONFIG` is awkward there. The spec named no default path.
Decision (Brian): when `RELAY_PKCS11_CONFIG` is unset, the provider reads `$XDG_CONFIG_HOME/relay-pkcs11/provider.toml` (`~/.config` when the variable is unset, empty or relative), then, on Apple platforms, `~/Library/Application Support/relay-pkcs11/provider.toml`. The paths follow Ghostty's. Unlike Ghostty, which loads every file it finds and merges them, the first file found is the whole config: the file names the manifest signer and the trust anchors, and a merge could combine them from different files. A `RELAY_PKCS11_CONFIG` that names a missing file is an error, not a fall-through. Shadowed files are logged as a warning. The spec's Configuration paragraph and milestone 2 item were updated with Brian's approval; details are in `docs/milestone-7.md`, "Config file lookup".

## 2026-11-20: No Intel Macs

Context: the milestone 7 plan built a universal (arm64 + x86_64) macOS dylib and an `x86_64-darwin` flake package, with the Intel slice tested only under Rosetta.
Decision (Brian): Intel Macs aren't supported. The provider ships for Apple silicon only: `deploy/macos/build-provider.sh` builds `aarch64-apple-darwin`, the flake and the Flox environment drop `x86_64-darwin`, and the release has no Intel archive.

## 2026-11-20: PKCS#11 3.2 headers for the iPadOS XCFramework

Context: the milestone 7 plan vendored the OASIS PKCS#11 3.1 headers. OASIS has since published 3.2 headers in the same repository.
Decision (Brian): vendor 3.2, pinned to a commit (`1d5e40e`, 2025-10-22), because the published 3.2 headers changed after their release. The provider still fills the 2.40 `CK_FUNCTION_LIST`, which 3.2 keeps unchanged, so callers see the same ABI; 3.2's additions (`CK_FUNCTION_LIST_3_2`, key encapsulation, post-quantum mechanisms) are declared but not implemented. Source and hashes are in `apps/apple/Provider/include/README.md`.

## 2026-11-23: Keychain extension, spec and wire format

Context: `docs/cryptotokenkit.md` and its prototype. The spec and wire-format text adds the extension, `keys[].certificates`, `keys[].accepts_digest`, `POST /v1/audit/local`, its failure table and a phase after milestone 7.
Decision (Brian): approved as drafted. Details settled in the draft:
- Certificates are at most 4 per key and 2 KiB each, which keeps a full manifest under its 1 MiB limit.
- The client id is `<device-id>-keychain`, so a device id over 55 characters can't turn the extension on.
- An RSA `sign` key with `accepts_digest` takes only a SHA-256, SHA-384 or SHA-512 DigestInfo.
- A local audit post is accepted up to 7 days after its request expired. It isn't accepted for a client with no grant for the key, so those denials aren't logged at the relay.
- Verifiers from before the new manifest fields reject a manifest that uses them, so everything is updated first.

## 2026-12-04: Release workflow, with signing in CI only when its secrets are set

Context: the v0.7.0 release was done by hand from `docs/provider-macos.md`. An upload timed out, a retry left a second draft, and the release was published from the draft with two of six files; mise's version proxy then cached that incomplete release. Milestone 7 had kept notarization out of CI so the Developer ID key stays off GitHub.
Decision (Brian): automate the release in `.github/workflows/release.yml`. It signs and notarizes the macOS dylib only when all five signing secrets are set (`MACOS_CERTIFICATE_P12`, `MACOS_CERTIFICATE_PASSWORD`, `APPLE_API_KEY_P8`, `APPLE_API_KEY_ID`, `APPLE_API_ISSUER_ID`); otherwise that step is skipped and done on the Mac with `deploy/release/macos.sh`.
- One draft release per tag; the release scripts refuse a second draft or a change to a published release.
- Publishing waits until the draft holds exactly the five archives, each holding only `lib/` and `LICENSE`, and the macOS dylib passes `codesign` (Developer ID, hardened runtime) and `spctl` (notarized). `SHA256SUMS` is written at publish time from the files on the draft.
- The job that holds the signing secrets has a read-only token and runs in the `release` environment; jobs that write releases see no signing secrets. Actions in the release workflow are pinned by commit.
- In CI, notarization uses an App Store Connect API key rather than an app-specific password: it is scoped to the team and revocable on its own.
- After publishing, the workflow installs the release with mise (macOS and Linux, bypassing mise's version proxy) and the flake.
- A tag `vX.Y.Z-pre` (e.g. `v0.7.1-rc.1`) is published as a prerelease, for trying the workflow without a real release.

## 2026-12-05: Build caches in CI: crane for the flake, kept Docker cache mounts

Context: with the macOS jobs warm, `integration` (about 10 min) and the flake checks (4 to 5.5 min) set CI's length, almost all of it compiling the same dependencies on every run. The goal is a full run in under 5 minutes without dropping tests.
Decision (Brian approved both): 
- The flake builds with crane instead of `rustPlatform.buildRustPackage`: `buildDepsOnly` compiles the dependencies in a derivation that changes only with `Cargo.lock`, the `Cargo.toml` files or the toolchain, and `buildPackage` builds the provider on top. The package's files, install name, deployment target, linked libraries and exported symbols are unchanged; it passes `tests/macos-gate.sh`.
- CI keeps crane's dependency build and the vendored crate sources between runs: `main` exports them with `nix-store --export` (about 400 MB uncompressed) into `actions/cache`, and later runs import them as root. We didn't use `nix-community/cache-nix-action`, which caches all of `/nix` (several GB per OS against the repository's 10 GB cache limit) and doesn't list Flox's installer as compatible.
- `integration` keeps the image builds' BuildKit cache mounts (cargo's registry and target directories) between runs with `.github/ci-cache-mounts.sh`, two throwaway `docker buildx build` runs that copy them in and out of an `actions/cache` directory. We didn't use `reproducible-containers/buildkit-cache-dance`, which does the same in a post step that only the combined `actions/cache` can follow. The Dockerfiles change only in naming the registry mount (`id=cargo-registry`).
- Both caches are saved from `main` only, like rust-cache. Neither changes what is built or tested: a cache miss only makes the run slower.

## 2026-12-06: End-to-end post-quantum cryptography

Context: Brian asked to move the Secure Enclave keys to post-quantum algorithms, then to cover the whole chain. ML-KEM can't sign, so the Enclave keys use ML-DSA. The plan is `docs/pqc-plan.md`.
Decision (Brian):
- Result sealing uses the HPKE MLKEM1024-P384 hybrid (`0x0051`), not pure ML-KEM-1024.
- TLS between clients, apps and the relay uses SecP384r1MLKEM1024 (RFC 10024), with rustls on `aws-lc-rs` instead of `ring`. This reverses the earlier choice of `ring` for static musl builds.
- Current PIV and OpenPGP card algorithms stay supported. Post-quantum hybrids (ML-DSA-87+Ed448 for OpenPGP; an ML-DSA-87 co-signature for PIV) are implemented and preferred when a card supports them. No signing key material outside a card: no software or second manifest signer.
- Cut over: keys and messages made by the apps and provider are post-quantum only. Existing devices re-enroll and clients re-pair, as for client grants (2026-11-19).
- Approved: the `ml-dsa` =0.1.2 dependency, the `hpke/mlkem` and `pgp/pqc` features, `aws-lc-rs`, the spec and wire-format changes in the plan, and an iOS/macOS 26 deployment target.
Open: which hybrid signatures the client and Secure Enclave keys use, our own SecP384r1MLKEM1024 group (rustls has none yet), and the keychain extension key's storage (plan Q1–Q3).

## 2026-12-06: Dual signatures with a P-256 half; Enclave client key

Context: plan Q1 asked which hybrid signature the client and Secure Enclave keys use. The Enclave's only curve is P-256, and no composite ML-DSA standard pairs ML-DSA-87 with P-256. The provider's client key was a file on every platform.
Decision (Brian):
- Every non-OpenPGP signing key is a dual key: ECDSA P-256 plus ML-DSA-87. Both sign the same bytes, both must verify, and no combiner is built. This covers device, relay-auth, admin-auth and client keys, and the PIV attest key once a card supports ML-DSA.
- The classical half is P-256 everywhere (Enclave, card, TPM or file), for simplicity. Its fallback strength is about 128-bit, so the spec and wire format carry a warning to move to a stronger curve as soon as the Secure Enclave supports one.
- The provider keeps its client key in the Secure Enclave whenever one that supports ML-DSA-87 is available, and in a file otherwise. Not configurable. Once an Enclave key exists, the provider never replaces it silently. It reaches CryptoKit through a small Swift shim (Security.framework has no ML-DSA key type).
- If the provider's Swift shim can't use the Enclave from inside other processes (prototype 0(d)), the design is revisited. Macs don't fall back to the file key automatically.

## 2026-12-06: Our own SecP384r1MLKEM1024 group; keychain extension key storage

Context: plan Q2 and Q3. No rustls release implements SecP384r1MLKEM1024. Security.framework has no ML-DSA key type, so the keychain extension's `SecKey` client key can't become a dual key.
Decision (Brian), as recommended:
- Until rustls ships the group, we implement SecP384r1MLKEM1024 as a rustls `SupportedKxGroup` over `aws-lc-rs`. aws-lc does every cryptographic operation and rustls runs the key schedule; our code only lays out shares and secrets per RFC 10024 (classical first) and checks lengths. This is integration, not custom cryptography under the project rule. It is tested against OpenSSL 3.5 and offered upstream.
- The keychain extension's client key becomes two CryptoKit Enclave keys, whose wrapped blobs sit in generic-password items in the shared access group (`AfterFirstUnlockThisDeviceOnly`, no biometric). This is built in the extension's own work. Prototype P10 (the key used from the extension while locked) reruns now for the new form.

## 2026-12-06: Dual key and signature encoding; RFC 9980 deferred

Context: step 1 of `docs/pqc-plan.md`. The plan encoded dual keys and signatures as CBOR arrays, but the project's deterministic CBOR subset allows arrays only of text strings. rPGP's `pqc` feature turned out not to build alongside `hpke`'s `mlkem`.
Decision (taken in step 1; Brian confirmed the concatenation encoding):
- A dual key is the P-256 SPKI (91 bytes) followed by the ML-DSA-87 SPKI (2 614 bytes); a dual signature is the 64-byte `r ‖ s` followed by the 4 627-byte ML-DSA-87 signature. Both parts have fixed lengths, so the split is unambiguous, and each SPKI must be canonical. This keeps the CBOR parser unchanged, which is the smaller change to security-relevant code. Fields that held a 64-byte signature now take 64 or 4 691 bytes; the signer's key decides which is valid.
- The platform `DeviceKey` (relay-ffi) hands over the P-256 point and the raw ML-DSA-87 public key, and `sign` returns both signatures back to back from one authentication.
- RFC 9980 verification is deferred: `pgp` 0.21.1 with `pqc` depends on `ml-kem` 0.2.1 and `kem` 0.3.0-pre, which conflict with `hpke` 0.15.1's `ml-kem` 0.3. The `pqc` feature stays off until rPGP moves to `ml-kem` 0.3. v4 manifest signers work as before.
- Attest keys stay P-256 only until softcard ML-DSA slots (step 2) and card support (step 5).

## 2026-12-06: A key floor for the manifest signer; SHA-384 or SHA-512 only

Context: while RFC 9980 waits on rPGP, the manifest signer stays classical OpenPGP. Its verifier checked the hash but accepted any key algorithm rPGP could verify.
Decision (Brian):
- The signer's primary key and any subkey that signs must be RSA of at least 3072 bits, ECDSA P-384 or P-521, or Ed448. Curves of 256 bits or fewer (Ed25519, P-256, secp256k1, brainpoolP256r1) and DSA are refused. ML-DSA-87+Ed448 joins the list when rPGP's `pqc` builds here; ML-DSA-65+Ed25519 stays out under the same curve rule.
- A primary key below the floor is refused when the signer is configured (`ManifestSigner::from_bytes`, `PgpSecretKey::from_bytes`) and by `signer_status`, because it could certify any subkey. A signing subkey below the floor never counts.
- Manifest and setup-link signatures must use SHA-384 or SHA-512; SHA-256 is now rejected. `relayctl` asks gpg for SHA-512, and the software signer makes ECDSA P-384 keys and signs with SHA-512.
- Brainpool P-384/P-512 ECDSA would pass the curve rule, but rPGP 0.21.1 can't verify it, so it is left out.
- Breaking: an existing Ed25519, P-256 or RSA-2048 signer key must be replaced, which means reconfiguring every client and app (spec: rotating the PGP key).

## 2026-12-06: The relay link's TLS is hybrid-only; third-party calls keep defaults

Context: step 2 of `docs/pqc-plan.md`. The earlier decisions to use `ring` (2026-11-15) are reversed by the PQ plan.
Decision (taken in step 2, following the plan):
- `relay_core::tls` holds the SecP384r1MLKEM1024 group and the relay link's provider: aws-lc-rs with that group only and TLS 1.3 cipher suites only. The relay's listener, the provider's and the approver's `ureq` agents, and the test approver's `reqwest` and WebSocket clients use it explicitly; none relies on the process default for the relay link.
- The approver's unverified fetch of `relay-ca.pem` during setup also uses the hybrid provider, since it talks to the relay.
- Third-party calls (APNs, ntfy, keyservers, `relay-server healthcheck` without `--ca`) use the aws-lc-rs defaults, installed as the process default in the relay.
- `ureq` gains its `rustls-webpki-roots` feature (in its old default set), because without it a provider with no `relay_ca_file` would panic on the public roots.

## 2026-12-07: Two dual shapes; P-384 preferred

Context: the classical half of dual keys was P-256 because Apple documents only P-256 for the Secure Enclave (`docs/pqc-plan.md`, "Warning: the P-256 fallback"). Prototypes P13 and P14 (`prototypes/ctk`) showed that Enclave P-384 keys work on the Mac (macOS 27.0.1) and the iPhone (iOS 27.2.1): they refuse export, sign and do ECDH correctly, reload from their wrapped `toid` blob, and sit behind one Face ID with an ML-DSA-87 key. Apple DTS calls anything but P-256 unsupported.
Decision (Brian: "Accept both, prefer P-384"):
- A second dual algorithm, `p384+mldsa87`: the P-384 SPKI (120 bytes) followed by the ML-DSA-87 SPKI, 2 734 bytes; signatures are P-384 `r ‖ s` over SHA-384 (96 bytes) followed by ML-DSA-87, 4 723 bytes. `p256+mldsa87` stays.
- Wherever a dual key is required (client, device, relay-auth, admin-auth), both shapes are accepted. The encoding's length picks the shape, and the classical half must match it.
- New keys prefer P-384: `SoftwareKey::generate_dual` makes `p384+mldsa87`, and `generate_dual_p256` the fallback. The provider's new file keys are P-384; existing P-256 dual keys keep working. The platform key interface (`DeviceKey`) hands over the classical point (65 or 97 bytes); Enclave code prefers P-384 and falls back to P-256 if the platform refuses (steps 3 and 4).
- Not changed: the attest key (PIV) and attestation formats, which wait for card support.
- Risk: an OS release could stop accepting P-384 in the Enclave, or change the `toid` blob. New keys would then fall back to P-256; keys that no longer load mean re-enrolling devices or re-pairing clients.

## 2026-12-07: The provider's Enclave key file, SHA-384 blob checksums, macOS 26

Context: step 3 of `docs/pqc-plan.md`. While testing the Enclave client key, a test handed the Enclave a P-384 `toid` blob with one byte flipped. The first load wrongly succeeded; on a rerun the Secure Enclave Processor panicked ("SEP Panic: sks") and took the Mac down with a kernel panic. CryptoKit P-256 and ML-DSA-87 blobs had been refused cleanly in prototype 0(d).
Decision (Brian):
- The key file the provider's `client_key` names is either PEM (the file key) or tagged JSON for the Enclave key (format in the plan, "The provider's client key"). Unknown fields are refused.
- P-384 stays the preferred classical half in the Enclave ("Keep P-384 with checksum, but use SHA-384"). Each blob carries its SHA-384, and the provider checks both before any Enclave call; a mismatch fails with "the file is damaged … delete it and pair again". This catches accidental damage. It can't stop a process running as the user that rewrites the file on purpose, but such a process could also call the Enclave directly.
- No test, in Rust or Swift, ever hands the Enclave an altered blob. Tests that need the Enclave run only with `RELAY_TEST_ENCLAVE=1`.
- The macOS dylib, the iPadOS XCFramework and the SampleSigner app target macOS and iPadOS 26 (was 13 and 17). Older macOS can't load the provider anymore. The approver app's target is unchanged here (step 4).
- To consider: reporting the SEP panic to Apple Product Security.

## 2026-12-07: mise is the only distribution; Flox holds the dev tools; the Nix flake is gone

Context: step 3 links a Swift shim into the provider on macOS, built with Xcode's `swiftc`. The Nix build has no Xcode in its sandbox and failed (`tool 'swiftc' not found`). A provider without the Enclave on Macs was ruled out.
Decision (Brian):
- `flake.nix` and `flake.lock` are removed, with the `nix flake check` steps in CI. The provider ships only as release assets, installed with `mise use github:bjd5o/pkcs11-relay@<version>` on macOS and Linux. This reverses the flake as "the main path" in `docs/milestone-7.md`.
- Development tools live in the project Flox environment (`.flox/env`), as many as possible, so tools aren't split between mise and Flox: rustup, cargo-fuzz, xcodegen, GnuPG, docker, docker-compose, colima, yubikey-manager, OpenSC, OpenSSL, `pkcs11-provider` and OpenSSH. `mise.toml` and `mise.lock` are removed; mise is only how users install the provider. Xcode comes from Apple.
- Rust is pinned once, as `RUSTUP_TOOLCHAIN` in the Flox manifest; its hook installs that toolchain with rustfmt, clippy and (on macOS) the iOS targets. CI reads the version from there. The Docker images' `rust:<version>-` tags must match it by hand, as the `sync-rust` task that synced them is gone.
- The macOS CI jobs move to `macos-26`, since the dylib and SampleSigner target 26.

## 2026-12-07: Strict modes instead of blob checksums

Context: the Enclave key file carried a SHA-384 per blob (decision above). Anyone who can rewrite the blobs can rewrite their digests, so they guarded only against corruption. A signature over the blobs from a key the provider trusts would need a trust anchor the writer can't change; the only one is the manifest chain, through pairing. Either way, the writer runs as the user and can hand the Enclave a bad blob without the provider.
Decision (Brian: "Drop hash, strict perms"):
- The SHA-384 fields are gone; the file is `v`, `kind`, `classical`, `classical_blob`, `mldsa87_blob`, `public_key`.
- Before a client key file is parsed, the provider checks the open file and its directory, OpenSSH-style. The file must be a regular file owned by the effective user, with no group or other access. Its directory (after resolving symlinks) must be owned by that user or root, with no group or other write. Anything else fails with the fix ("it must be yours, mode 0600, in a directory only you can write"). The effective uid comes from `geteuid` in the C ABI module, with no new dependency.
- Directories the provider creates for a key file are 0700.
- PEM file keys get the same rule (Brian: no existing installs to protect). A loose PEM key, which used to only warn, is now refused; `gen-fixtures` fails if it can't make `client.pem` 0600.
- The checksum bullets of the decision above are superseded.

## 2026-12-07: The approver app's dual Enclave keys

Context: step 4 of `docs/pqc-plan.md`. The app's device, relay-auth and admin keys were single CryptoKit Enclave P-256 keys, each blob in its own keychain item.
Decision (taken in step 4, following the plan and "Accept both, prefer P-384"):
- Each key is a dual key: P-384 through Security.framework (`SecKeyCreateRandomKey` with the Enclave token; the wrapped blob is the `toid` attribute, reloaded with `SecKeyCreateWithData` and `kSecUseAuthenticationContext`), or P-256 through CryptoKit if the Enclave refuses P-384, plus CryptoKit ML-DSA-87. Both halves get the same access control: `.privateKeyUsage`, plus `.biometryCurrentSet` for the device and admin keys, `WhenUnlockedThisDeviceOnly`.
- One keychain item per key holds both blobs as JSON, so the halves are written and deleted together. The account names are unchanged.
- An item from before dual keys is not migrated: loading fails with "reset the app and enroll again" (Brian: no existing installs to protect).
- The app targets iOS and macOS 26 (was 17 and 14), and `build-xcframework.sh` builds RelayFFI for 26.

## 2026-12-09: Main's CI and release workflow without the flake, on macOS 26

Context: merging `main` into the post-quantum branch brought the faster CI (parallel jobs, the `changes` filter, rust-cache) and the release workflow (2026-12-04, 2026-12-05), which read Rust from `mise.toml` and build and install the flake. Both are gone here (2026-12-07).
Decision (Brian: "Merge main"):
- Every workflow and `deploy/release/macos.sh` read Rust from `RUSTUP_TOOLCHAIN` in the Flox manifest.
- The `flake-macos` and `flake-linux` jobs, the `flake` output of `.github/ci-changes.sh` and the release's `install-flake` job are removed, with crane's cache. The Docker cache mounts stay.
- The macOS jobs that build or load the provider or the apps run on `macos-26`: `apple-e2e`, `apple-provider`, `apple-device`, `provider-macos`, the release's macOS build and its mise install check. Publishing only checks signatures and stays on `macos-15`.
- Changes under `.flox/` now run the apple jobs, since their Rust version comes from there.


## 2026-12-12: rPGP main unblocks RFC 9980 verification; waiting for a release

Context: rpgp/rpgp#573 ("Adopt RustCrypto new releases", merged 2026-12-12) moves rPGP to the RustCrypto generation we use and puts its `pqc` feature on `ml-kem` 0.3, `ml-dsa` 0.1 and `slh-dsa` 0.2. That's the conflict that deferred RFC 9980 verification (2026-12-06). It isn't released: the latest `pgp` is 0.22.1 (2026-12-11), still on `ml-kem` 0.2.1, and in the PR thread the maintainer said no release is coming soon. A throwaway spike tested rPGP main at `4113869` (#573's last commit) against a copy of this repository, using a path dependency with `pqc` on.
Findings:
- With `pqc` on, the tree resolves to one `ml-kem` (0.3.4) and one `kem` (0.3.0 final), shared with `hpke`. The lock drops from 515 to 500 packages. relay-core and the provider no longer pull in `rsa` 0.9, `p256` 0.13 or `sha2` 0.10; only `yubikey` 0.8 in `relayctl` still does. The `rand_core_06` workspace dependency could go.
- Moving from 0.21.1 to rPGP main took two changes in relay-core; then the whole workspace compiled:
  - `manifest.rs`: key generation and signing take `&mut` a `rand_core` 0.10 RNG, so `rand_core_06::OsRng` became `&mut rand_core::UnwrapErr(getrandom::SysRng)`, the RNG used elsewhere in the core.
  - `signer.rs`: `key_expiration_time()` returns an `ExpirationDuration` (0.22), whose `as_secs()` is `None` for no expiry. That replaces the `> 0` filter, and behavior is unchanged.
- relay-core's tests pass, including the gpg manifest vectors. The other crates' tests and the Docker gate were not run.
- The RFC 9980 A.4 sample (rPGP's copy in `tests/pqc/`, not compared with the RFC text) verifies through this tree. The v6 ML-DSA-87+Ed448 key (fingerprint `0d7a8be1…ee20`) passes its binding checks, and its detached signature over `Testing\n` verifies. A changed message and a flipped signature byte are both refused.
Open questions for Brian, before algorithm 31 joins the signer key floor:
- **Hash rule.** The A.4 signature uses SHA3-512, and RFC 9980 has ML-DSA composites sign with SHA3. The rule of 2026-12-06 allows only SHA-384 and SHA-512, so it needs SHA3-512 for algorithm 31. The likely change is SHA3-512 for algorithm 31 only, with classical signers keeping SHA-2.
- **Pre-release Ed448.** rPGP main uses `ed448-goldilocks` 0.14.0-pre.15 (with `x448` 0.14.0-pre.12 and `sha1-checked` 0.11.0-rc.0). Ed448 signers and the Ed448 half of algorithm 31 would verify on a pre-release crate.
Not done: `pgp` stays at `=0.21.1` with `pqc` off. A path or git dependency fits neither the pinning rule nor Dependabot review. When a release includes #573, the upgrade is the two fixes above, `pqc` on, algorithm 31 on the key floor under whatever hash rule Brian chooses, the A.4 sample checked in as a vector with refusal cases, and updated `pqc` comments in the root `Cargo.toml`.

## 2026-12-12: pgp 0.22.0 merged; the RFC 9980 entry's 0.21.1 is out of date

Context: Dependabot's cargo-major PR #11 (merged 2026-12-12) moved `pgp` from `=0.21.1` to `=0.22.0`, with qrcode 0.15, sqlx 0.9 and uniffi 0.33. The entry above says `pgp` stays at `=0.21.1`.
Update (not a new decision):
- `pgp` is now `=0.22.0`, `pqc` still off. 0.22.0 is still on `ml-kem` 0.2.1, so the conflict with `hpke` that deferred RFC 9980 (2026-12-06) remains, and RFC 9980 still waits for a release with rpgp/rpgp#573.
- Of the two fixes the entry lists for that upgrade, `signer.rs` (`ExpirationDuration::as_secs` is `None` for no expiry) is done in #11, with unchanged behavior. The `manifest.rs` RNG change is not: 0.22.0 still uses `rand` 0.8, so `rand_core_06::OsRng` and the `rand_core_06` workspace dependency stay until a release with #573.
- Two 0.22.0 changes touch our checks: when a signature has more than one key expiration subpacket the last one now counts (it was the first), and `verify_bindings` (used by `verify_manifest`) now requires a primary-key self-signature. The current vectors pass; Brian decided no new vector is needed for duplicate expiration subpackets.
- sqlx 0.9 takes only SQL it can see is static (`SqlSafeStr`); the relay's queries are all `&'static str`, so no `AssertSqlSafe` is used.

## 2026-12-12: relay-client's shape (keychain extension, step 1)

Context: the keychain plan (2026-11-23) predates the post-quantum work. Step 1 moves the provider's client side into `relay-client` with no change in behavior. Brian approved the handling below on 2026-12-12.
Decision:
- **Signing trait:** the existing `relay_core::signing::DeviceSigner` (`public_key`, `sign_message`), not a new one-method trait. Pairing and the auth headers need the public key, the provider's file and Enclave keys already implement it, and so does relay-ffi's foreign `Signer`, which the extension will use. Requests are signed through `sign_checked`, as before. The name stays; renaming it would touch the approver and relay-ffi.
- **The client key stays in `relay-pkcs11`:** the key file, strict modes, the Enclave shim and its `unsafe` calls. relay-client is `forbid(unsafe_code)` and takes an `Arc<dyn DeviceSigner>`; the extension will keep its key in keychain items instead of a file.
- **Time and logging:** a `Clock` and a `Log` trait. The provider passes its system clock and its existing logger, so every log line keeps its wording and tag (the gate scripts read the pairing code from the log). Discovery takes the time as a parameter.
- **Config:** relay-client's `ClientConfig` holds what discovery needs; the provider builds it from its `Config` at `C_Initialize`, resolving the host name then rather than at each pairing registration. Object handles, the host name and the request context (purpose, consumer) stay in the provider.
- **Request flow:** `operation::{build, submit, wait, open}`, with `run` calling them in turn, so the extension's store-based flow (step 5) can reuse the pieces. `RunError::ckr` gives the provider's previous return codes, so relay-client needs no `cryptoki-sys`.
- **Later steps, recorded now:** the extension's identity (step 7) is a dual Enclave key, P-384 (P-256 fallback) + ML-DSA-87, both blobs in one generic-password item in the shared access group, after first unlock, no biometry, as in prototype P12; `docs/cryptotokenkit.md` and the plan still say P-256 and get updated in that step. The shared store's size caps (step 5) come from the post-quantum sizes. Memory measured early in step 7 includes aws-lc-rs.

## 2026-12-12: The approver rate limit's details (keychain extension, step 2)

Context: the spec has each approver enforce a per-client rate limit, and Decision 1 of the keychain plan (2026-11-23) sets 10 requests a minute and 4 waiting, with a signed `policy` denial past either, logged once a minute. The plan leaves open what counts and how the test approver behaves.
Decision:
- **Order:** the last check in `check_request`, after every other check passes, as the spec lists it. A request refused for another reason doesn't count, and neither does one the limit refuses, so a client over its limit gets back in as soon as older requests age out. Only requests that would reach the screen count, which is what the limit protects.
- **Counts:** per client id from the verified grant. "A minute" is a sliding 60 s window of shown requests. "Waiting" is a shown request not yet passed to `approve` or `deny` and not past `expires_at`; `approve` ends the wait whatever the card does. In memory, so a restarted app starts at zero.
- **A refused request's id is spent:** `verify_request` has already put it in the replay cache, so sending the same request again is a replay.
- **Logging:** the engine does no I/O, so each `Rejection` carries `quiet`, set on a rate-limit refusal for a client already refused within the last minute. The test approver doesn't log quiet ones. relay-ffi answers them with the rest in `answer_rejections`, counts them in `rejected`, and leaves them out of the inbox's `rejections` list.
- **Where it applies:** `EngineConfig::rate_limit`, an `Option<RateLimit>`. relay-ffi (both apps) always uses the default. The headless test approver has it off unless its config sets `rate_limit = true`, because the Docker and macOS gates send 14 or more requests a minute from one client through one approver.

## 2026-12-12: How add-certificate validates a chain (keychain extension, step 3)

Context: the spec has `relayctl manifest add-certificate --ca root.pem` validate a whole chain (signatures, CA constraints, name constraints, validity, key match, key usage for the role) and refuse what it can't check. cryptotokenkit.md lists the tests. Neither says which library checks what, or what "can't check" covers. I read rustls-webpki 0.103.17's source to see what it enforces on a general chain.
Decision:
- **webpki does path validation**, with the given root as the only trust anchor and any EKU (or none) accepted. It checks every signature, the validity of every certificate except the anchor, `cA` and path length on issuers, that the leaf is not a CA, unknown critical extensions, and the name constraints of the anchor and every intermediate. relay-core checks the rest itself, in `relay_core::certificates`. relayctl only reads the PEM files.
- **Name constraints:** an issuer's constraints, root included, may hold only dNSName and iPAddress subtrees with minimum 0 and no maximum; webpki checks those against the subjectAltName. Any other type is refused as one that can't be checked, even when the leaf has no name of that type. Reason: webpki refuses every directoryName constraint, and checks rfc822Name, URI and the other types only against SAN entries of the same type, never against an email address in the subject DN. Constraints that can't be decoded are refused too.
- **Key usage**, which webpki ignores entirely: an issuer, root included, that has key usage must allow keyCertSign. The leaf's key usage must fit the role: digitalSignature for sign and auth, keyEncipherment or keyAgreement for encrypt. A leaf with no key usage counts as fitting, since RFC 5280 treats an absent extension as no restriction.
- **The root:** its own dates are checked by relay-core. It must not also appear in the chain, and it is not stored in the manifest. Every given intermediate must be on the path webpki builds, so a stray certificate is refused rather than stored.
- **Algorithms:** ECDSA P-256, P-384 and P-521 with SHA-256, -384 and -512; RSA PKCS#1 v1.5 and PSS of 2048–8192 bits with SHA-256, -384 and -512; Ed25519; ML-DSA-65 and -87. That is wider than the hardware-attestation list because the CA is the key owner's choice. SHA-1 and RSA under 2048 bits are left out.
- **At load,** only the wire format's structural rules apply, failing with `ManifestMalformed`: dates, issuers and signatures are not checked, so one expired certificate can't invalidate a manifest. `add-certificate` failures are `CertificateChainInvalid`, which only relayctl sees; its Failure handling row is `Internal`.
- **relayctl:** `add-certificate` finds the key by the leaf's SubjectPublicKeyInfo and replaces any chain the key already has. It warns when a certificate in the chain, or the root, expires before the draft's `valid_until`. `sign` repeats the warning for every stored certificate (expired, or expiring before the new `valid_until`), but it doesn't refuse. `set --accepts-digest` takes `--key` as a fingerprint or a label, with `--token` when a label repeats.

## 2026-12-12: How accepts_digest is enforced and shown (keychain extension, step 4)

Context: wire-format §3 says `CKM_RSA_PKCS` on a `sign` key "must be a SHA-256, SHA-384 or SHA-512 DigestInfo". Neither it nor the spec names the return code when it isn't, says how strictly a DigestInfo is matched, or says what the relay can check without a manifest.
Decision:
- **One input:** `KeyUse { role, algorithm, accepts_digest }`, taken from `ManifestKey::key_use()`. The mechanism functions take it instead of a role and an algorithm, so no caller can forget the flag. The flag adds `CKM_RSA_PKCS` and `CKM_ECDSA` alongside the key's message mechanism. It adds nothing to Ed25519, which the manifest already refuses.
- **DigestInfo:** matched exactly against the RFC 8017 §9.2 note 1 encodings (fixed prefix with NULL parameters, then a digest of that hash's length). The form without NULL is refused, as are a bare digest and SHA-1 or SHA-224. A failure is a new error, `DataInvalid` (`CKR_DATA_INVALID`), on the "Mechanism not allowed for the key" row. It is caught in `C_Sign`, before any request is sent, since the input isn't known at `C_SignInit`. An approver that receives one anyway denies it with `policy`, like every other `check_operation` failure. `auth` keys keep taking any input of the right length.
- **The relay** runs `check_operation` in its early check when its own manifest copy is valid and lists the key. Without a manifest (unconfigured or invalid) it can't tell and lets the request through; the approver still refuses it. A refusal is 400 with the error kind (e.g. `MechanismInvalid`), logged as `request_rejected` like the other early refusals.
- **The digest on screen:** `ApprovalView.digest` is set for every `CKM_ECDSA` and `CKM_RSA_PKCS` request, on `auth` keys too, as spec "Show an approval screen" asks. It holds the digest itself in hex, for a DigestInfo the bytes inside it, so it can be compared with `shasum` output. The algorithm comes from the DigestInfo, or is guessed from the length (20, 28, 32, 48, 64 bytes), and the screen says when it's a guess. An RSA input that isn't a known DigestInfo (an `auth` key) is shown whole with no algorithm.
- **Fixture:** the shared test fixture gains `sign-ec-digest` (P-256) and `sign-rsa-digest` (RSA-2048) on card a, slots 0x8e and 0x8f, both granted to the gate client. The gate scripts don't count keys, so they run unchanged.

## 2026-12-12: The shared store in the keychain, named by request id (keychain extension, step 5)

Context: the design puts the shared store in App Group files. Brian asked whether anything avoids files readable outside the App Group, and chose the shared keychain access group (2026-12-12). On macOS, other processes running as the user can probably read a group container; App Group files are also in device backups. The plan names records by a hash of key, algorithm and input, and leaves the rest open.
Decision:
- **Storage:** generic-password items in the keychain access group the app and the extension share. Swift implements `relay_core::store::Backend` (create exclusively, read, write, delete, list) with `SecItem` calls in step 7, accessible after first unlock and this device only, so the items never leave the device or go into backups. `create` reports "exists" only for `errSecDuplicateItem`; every other failure is an error. The record logic stays in Rust. The plan's "Swift only passes the container path" becomes "Swift only makes the keychain calls". The rate of liveness writes (one a second) is untested on devices; check it early in step 7.
- **Items:** `<req_id>.request` and `<req_id>.waiting`, written by the extension; `<req_id>.response`, written by the app. One writer each, so the two processes never write the same item. There is no `state` item: pending, answered and expired follow from which items exist and from `expires_at`.
- **Names come from the request's random `req_id`, not from the operation hash.** A keychain has no atomic rename or compare-and-swap. With hash names, two restarted processes replacing one stale record could each delete the other's new one. With per-request names there's nothing to contend for. A restarted extension simply makes a new request, as the design already asks, and its predecessor's goes stale and is never run. The operation hash (SHA-256 over a context string, then the fingerprint, mechanism and input, each with a 4-byte length) still recognises repeats, within one process, which is where the design applies them. The cost: two extension processes asking for the same operation at the same moment get two approvals, never a wrong result.
- **Liveness:** the extension writes its mark before creating the request, and refreshes it every second while it polls (every 250 ms) for the response. A mark more than 5 s old, or more than 5 s in the future, is dead. The app lists only requests with a live mark and no response. `Engine::approve_while` asks the store again just before the card session, and again after `VERIFY` before the operation, since an NFC tap can take a while. If the extension has stopped waiting, nothing more runs on the card, no response is written, and the result is the new `ApproverError::Abandoned`. The request still stops counting against the rate limit.
- **Repeats, in one process:** a repeat while pending waits for the same result; an approved signature answers repeats for 10 s; a denial answers them until the request's `expires_at`; a decrypt or key exchange asks again. Concurrent waiters share the result in memory, which is dropped when the last one is done.
- **Answers and cleanup:** the app writes a response with an exclusive create, so a request gets one answer. It answers a request that fails `check_request` with the signed denial, as on the relay route, so the extension stops waiting. The extension deletes its record once it has the response, or at its deadline. Whichever process lists next deletes records past `expires_at` plus 30 s, records whose request can't be read, and leftover marks or responses with no request (unless the mark is fresh). Items with other names are left alone.
- **Keychain algorithms:** `relay_client::keychain` maps the design's nine algorithms to an operation and mechanism. `supports` is the core's `check_key_mechanism`, plus "no X25519", since the keychain has no such curve. `rsaSignatureDigestPKCS1v15SHA256` wraps the digest in its DigestInfo. The X9.62 ECDSA algorithms get DER from `r ‖ s` through `p256`/`p384`; `ecdsaSignatureRFC4754` keeps `r ‖ s`. ECDH uses `CKD_NULL` with the whole field length.

## 2026-12-12: Liveness as Darwin notification state under HMAC-derived names (keychain extension, step 5)

Context: step 5 first kept the extension's liveness in a `<req_id>.waiting` keychain item, rewritten every second (entry above). Brian chose to move it to Darwin notification state instead (2026-12-12), and approved pinning `hmac` (`=0.13.0`, the version hpke already pulls in) for the names. This entry supersedes the liveness part of the entry above. Everything else in it still holds.
Decision:
- **The store holds only `<req_id>.request` and `<req_id>.response`.** The extension sets its liveness as the Unix time in a notification name's state, before creating the request and again every second while it waits, and releases the name when it is done. The 5 s rule (`is_live`) is unchanged. A state of 0, or one that can't be read, means not waiting.
- **Names:** `pkcs11-relay.keychain.alive.` followed by the hex HMAC-SHA256 of `pkcs11-relay/v1/keychain-liveness` ‖ `req_id`, keyed with a 32-byte secret (`relay_core::store::liveness_name`). The notification namespace is global. Sandboxed processes have no public way to list names, but they can register on a name they guess, and `req_id` travels through the relay. The keyed name keeps them from finding it. The app creates the secret with a CSPRNG at setup and keeps it in the shared keychain group (after first unlock, this device only); the extension reads it. `Waiters` holds the secret in memory that is zeroed on drop.
- **Interface:** `relay_core::store::Liveness`, with `set(name, u64)`, `get(name) -> Option<u64>` (holding no registration afterwards) and `release(name)`. Swift implements it in step 7 with `notify_register_check`, `notify_set_state`, `notify_get_state` and `notify_cancel`. `MemoryLiveness` is for tests. `Waiters` combines a `Liveness` with the secret, and is what `LocalClient`, `relay_approver::local` and `store::sweep` take.
- **Engine:** unchanged. `approve_while` asks before the card session and again after `VERIFY`. The approver's check is "the request item is present and `Waiters::alive`".
- **Cleanup:** a response with no request is kept while `Waiters::alive` says its extension is still waiting, and is removed otherwise. Requests still go only at `expires_at` plus 30 s, or when unreadable.
- **Residual risk:** a process that learns a name, from the secret or a leak, can keep its state fresh and fake liveness. The impact matches a planted keychain mark: after the user approves, the card runs for a requester that's gone, and the result is sealed to that requester's reply key. Nothing reaches the faker.
- **Check early in step 7, on devices:** whether `notify_set_state` and `notify_get_state` work from an iOS app extension, and what notifyd does with a name's state when the process that set it dies. If either fails, a keychain-backed `Liveness` (the earlier `.waiting` item) goes behind the same trait. If the sandbox needs notification names under the app group's prefix, `LIVENESS_PREFIX` becomes a parameter.

## 2026-12-13: The Mac app learns of new local requests from a Darwin notification (keychain extension, step 7)

Context: on macOS the approver app, not the extension, posts the notification for a local request (design, "Notifications on the Mac"), so the app has to learn that a request was created. The keychain has no change notification, so as planned the app would poll the store by listing items. Brian chose a Darwin notification as the wake-up signal (2026-12-13).
Decision:
- Right after creating `<req_id>.request`, the extension posts the fixed Darwin notification `pkcs11-relay.keychain.new` (`notify_post`). It carries no data. Posting it on iOS and iPadOS too costs nothing and keeps one code path.
- The app registers for it (`notify_register_dispatch`) while it runs. Each post makes the app call `relay_approver::local::pending` and notify for the requests it hasn't shown yet. It is only a hint to look: what the app shows still comes from the store and `check_request`.
- The app also lists the store when it starts, and on a slow timer (every 10 s) while it runs, so a missed or coalesced post only delays a request. It never loses one.
- Anyone can post or observe the name. A spoofed post costs one empty listing, and its rate needs no limit beyond the listing's own cost. An observer learns when local requests happen, but not what they ask for, the same as the liveness names already show.
- Check in step 7 that a sandboxed extension can post and a sandboxed app can receive a name without the app group prefix. If not, the name goes under the group's prefix, as with `LIVENESS_PREFIX`.

## 2026-12-13: Local audit details (keychain extension, step 6)

Context: wire-format §10 defines `POST /v1/audit/local` and its errors. The plan asks for a unique index so a `req_id` is logged once, and for the app's queue. Both leave the details below open.
Decision:
- **Checks in relay-core:** `response::verify_local_audit` applies the relayed request's checks (client signature, client id, grant, operation fits the key), except that `expires_at` may be up to 7 days past (`LOCAL_AUDIT_MAX_LATE_SECS`), and the relayed response's checks against the posting device's key. The relay maps `KeyNotApproved` to 403 and every other failure to 400 `LocalAuditInvalid`, with the core's error kind in the detail.
- **Beyond §10:** the relay also refuses (400) a request whose TTL exceeds its `max_ttl_secs`, as on the relayed route, and a pair from a device that doesn't advertise the key. It doesn't require that device's attestation to be current: a queued post may arrive days later.
- **Revoked clients:** a client revoked through a grant revocation has been deleted, so its id is no longer known. The relay checks whether a live revocation's client key signed the request (`request::signed_by`); if one did, the answer is 403 `ClientRevoked`, otherwise 400. A client revoked in the manifest gets 403 as well.
- **Logged once:** a new `logged_requests` table, with the request id as its primary key, gets a row in the same transaction as an operation's first audit row (`request` for relayed, `local_response` for local). On first start it is backfilled from the existing log. Both routes refuse an id already there with 409 `DuplicateRequestId`, so a request can't be logged as both relayed and local. A replay to the relayed route after a relay restart is now refused too, where before only the in-memory `seen` map caught replays.
- **One row per local operation:** event `local_response`. For `sign` it carries the full request and response. For `decrypt` and `derive` it carries no bytes, and `detail` holds `request_sha256` and `response_sha256`.
- **Body limit:** this route allows three times `max_body_bytes` (192 KiB by default), since a pair carrying a 32 KiB message in base64 JSON exceeds 64 KiB.
- **App queue:** one file per request id in the app's own container (not shared): magic, queue time, then the request and response, each with a 4-byte length. Each file is written to a temporary name and renamed into place. Approvals and denials are queued after the answer is written to the store; a queuing failure is `ApproverError::AuditNotQueued`, which says the extension has its answer. Rejections and abandoned requests aren't queued; the relay logs its own refusals only on the relayed route. A flush posts oldest first: 204 or 409 removes the entry; 400 or 403 keeps it and reports it, since the relay may yet learn a grant it lacks; anything else stops the flush. Entries older than 7 days are dropped, as are unreadable ones, and each is reported for a line in the local history.
- **Open:** whether the relay should require the client id to be the posting device's own keychain client (`<device-id>-keychain`). The spec says "its own device's keychain client", but nothing ties a client to a device.

## 2026-12-13: The relay keeps every removed client for good

Context: the relay deleted a client's row when it was revoked by an attest key, revoked in the manifest, or removed with `relay-server admin clients revoke`. Only a grant revocation left a trace, and that is pruned once the grants it cancels have expired. Brian asked for a permanent record (2026-12-13).
Decision:
- A new `former_clients` table receives the client's row as it was (id, key, fingerprint, host, approved keys, approver, grant and timestamps), plus `removed_at` and `removed_by`: `grant_revocation`, `manifest_revocation` or `admin`. Each removal copies the row and deletes it in one transaction. Nothing deletes from `former_clients`. A client paired again and removed again gets a second row. Clients removed before this change have no row.
- `relay-server admin former-clients` lists the table as JSON lines.
- A call signed by a removed client's key gets 403 `ClientRevoked`, not `UnpairedClient`, even after its revocation is pruned. Pairing again is unchanged: allowed once no live revocation names the key, and approved by a person as before. `GET /v1/clients/self` still answers 404 for an unknown key.
- `POST /v1/audit/local` recognises a removed client's request from `former_clients` by the request's client id; for clients revoked before this change it still checks live revocations.

## 2026-12-13: The extension and the app share keychain items, not an App Group (keychain extension, step 7)

Context: the plan puts the extension's manifest in an App Group container. Since step 5 the store is the shared keychain access group (Brian, 2026-12-12), and nothing else needs a shared container.
Decision:
- **No App Group.** Everything the two processes share is a generic-password item in the shared access group `<team id>.<prefix>.relay-approver.shared` (data-protection keychain, after first unlock, this device only), under three services:
  - `…keychain.store`, the request and response items (step 5);
  - `…keychain.settings`, what the app publishes: `config` (client id, relay URL and CA, pinned manifest signer, attestation roots, host, purpose, timeout, skew; JSON with unknown fields refused), `manifest` and `manifest.asc` as the app last verified them, `local-keys` (the fingerprints this device's card holds, for the local route) and `liveness-secret`;
  - `…keychain.client-key`, the extension's client key blobs.
- **The extension publishes nothing.** Its only other writes are its rollback floor, `seen-manifest` and `seen-manifest.asc` under the settings service. It verifies the published manifest with the pinned signer from `config` against that floor, and writes the floor only after a manifest verifies. If the published one is refused, it falls back to the floor and logs "published manifest rejected". The floor is not authoritative: it only keeps a lower version from being used. The app can't verify the extension's choice, and needs to.
- **The audit queue** stays in the app's own Application Support (`audit-queue/`), since only the app posts it.

## 2026-12-13: The extension's client key is a dual key (keychain extension, step 7)

Context: the plan says "a Secure Enclave P-256 key". Since the PQC work every device and client key is dual (decisions, 2026-12-06), and relay-client signs through `DeviceKey`.
Decision: the extension's client key is P-256 plus ML-DSA-87, two CryptoKit Secure Enclave keys whose blobs are stored as one JSON item under the client-key service (after first unlock, this device only). P-256 rather than P-384 for the classical half, since that is what the Enclave offers; the warning for P-256 (departure 6) holds. Without an Enclave the feature can't be turned on; the simulator uses software keys, in the test-card build only. Turning the feature off deletes the item.

## 2026-12-13: Pairing the extension, and what empties the token (keychain extension, step 7)

Decision:
- **Pairing:** turning the feature on registers the pending client `<device-id>-keychain` with the extension's key and the purpose text; this is the app's relay call that makes iOS ask for local network access. The inbox shows the pairing as "This device's keychain" when its key is the one this app holds, with no code to compare (`PairingInfo.own_keychain = true`). A pairing under that client id with any other key shows a warning and can't be approved (`false`, refused in relay-ffi too). A later pairing under the same id doesn't replace this device's own pending one.
- **Token contents:** `keychain_keys` lists the manifest's sign, auth and encrypt keys that the extension's grant covers. It is empty, and the app removes the token configuration, when the manifest doesn't verify, when it revokes this client, or when the engine has a grant revocation for it (`Engine::client_revoked`). The app rewrites the configuration only when the key list or certificates changed, then looks the keys up and shows the count; fewer found than written is reported on the Status tab.
- **Items:** a key with certificates gets a certificate item (and one per intermediate) and a key item made from the leaf; a key without one gets a bare key item with `publicKeyData` (the X9.63 point, or PKCS#1 for RSA), key type and size. `constraints` are always set, one per operation the role allows: sign for sign and auth, decrypt for RSA encrypt keys, key exchange for EC encrypt keys.
- **Algorithms:** the extension maps only exact `SecKeyAlgorithm` matches to the relay's algorithms; anything else is unsupported, so the system tries no fallback.
- **Errors to the caller:** unsupported and cancelled → `canceledByUser`, bad input → `badParameter`, corrupted → `corruptedData`, communication and not available → `communicationError`. A denial, a check's rejection and a timeout all look like a cancel to the caller.

## 2026-12-13: iOS asks before an app uses the token (keychain extension, step 7)

Context: found in the simulator test. The first time an app uses a token from another vendor's extension, iOS shows "Token Access Request: "<app>" would like to access a token provided by: "Relay Keychain"", with Don't Allow and OK. The app's `SecItemCopyMatching` waits on it.
Decision: nothing to build; it is a second, system-owned check before ours, per calling app. Recorded so the device gate expects it, and because it partly answers "the calling app is unknown": iOS names the app in its own prompt, once. The approval screen still says the caller is unknown, since that prompt isn't repeated and the extension never learns its answer. Whether macOS shows the same prompt is a device check.

## 2026-12-13: The extension's client key is P-384 plus ML-DSA-87 (replaces the P-256 half above)

Context: Brian asked for P-384 as the classical half of the extension's dual key (2026-12-13), as for every other dual key.
Decision: the extension's client key is an Enclave P-384 key (Security.framework, its "toid" blob stored; `Shared/EnclaveP384.swift`, now shared with the app's device keys) plus ML-DSA-87. Unlike the device keys there is no P-256 fallback: without an Enclave that makes P-384 keys the feature can't be turned on. The stored item is version 2; a version 1 (P-256) item is refused, and the app says to turn the keychain off and on.

## 2026-12-13: A revoked client's requests are denied as `client_revoked`

Context: after a signed grant revocation the approver deletes the client's grant, so its next request found no grant and was denied `client_not_granted`. Wire-format §6.2 already says `client_revoked` covers "a revocation". Brian agreed it should change (2026-12-13).
Decision: when no grant is held for the request's client id, the engine checks whether a held revocation's client key signed the request (`request::signed_by`, as the relay does) with no newer grant for that key; if so the denial is `client_revoked`, otherwise `client_not_granted`. A request from an unknown key, or under a known id signed by another key, is still `client_not_granted`.

## 2026-12-13: The local audit route doesn't check the device's own keychain client

Context: an open item from step 6 asked whether `POST /v1/audit/local` should accept a pair only for the posting device's own keychain client. Brian asked how a device could come to post another client's request at all.
Decision: no such check. A device answers locally only what its own extension writes to its own shared store. Any other client's request reaches a device only through the relay, which logs it when it is queued (`logged_requests`), so posting it as local gets 409 `DuplicateRequestId`. The remaining case is a client handing a signed request to a device out of band, which needs a compromised app or client. The relay already verifies both signatures, the grant and the key, so such a pair is a correctly logged operation. The check would also need the relay to tie a client to a device, which nothing in the protocol does. Closed.

## 2026-12-13: The extension's pairing code is shown in its own app

Context: found while preparing the device gate. When an approver on another device approves a device's keychain pairing, it shows the pairing code, as for any client. But nothing showed the code on the device whose keychain asked (the plan's gate 2: the Mac's keychain, approved on the phone).
Decision: `pair_keychain` returns the code (`relay_core::pairing::pairing_code` of the extension's key, which is what the relay and every approver compute). The app keeps it with the keychain settings and shows it in the Keychain section until the pairing is approved. An approver on the same device still shows no code; the key match settles it there (decisions, "Pairing the extension").

## 2026-12-14: The app's own key items name the app's own access group

Context: found in the device gate. Since step 7 the app holds `keychain-access-groups` (the group it shares with its keychain extension, then `com.apple.token`). The keychain adds an item that names no group to the first listed group, so the items holding the app's device, auth and admin key blobs went into the shared group, where the extension can read them. The blobs only work in this device's Secure Enclave, but the auth key needs no biometric, so a compromised extension could have used it to sign relay calls as the device.
Decision: `EnclaveKey`'s `Keychain` names `$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)` (Info.plist `RelayAppKeychainGroup`, the app's application identifier, which needs no entitlement) on every read, write and delete, and refuses to work without it rather than fall back to the default group. A unit test checks where the item lands; it fails without the fix. No migration for items already in the shared group: the gate devices start again from a new install (Brian, 2026-12-14).

## 2026-12-14: A local request is withdrawn when its caller's token session ends

Context: device gate check 4 failed. Liveness is the extension's (docs/cryptotokenkit.md, "Liveness"), and the extension outlives a killed caller: it stays blocked in the sign call and keeps its mark fresh, so the app approved and ran the operation for nobody.
Decision: each token session carries a cancel flag (`relay_client::local::Cancel`, `KeychainCancel` in relay-ffi). The extension's `token(_:terminateSession:)` sets it. A call whose flag is set stops waiting and returns `canceledByUser`. Once every call waiting on the request is cancelled (a repeat from another session shares the request), the request is withdrawn: removed from the shared store and its liveness released. The app then stops listing it, or refuses it before the card if it's on screen, as for a dead extension. The relay route is unchanged: a request already at the relay can still be approved there, and the result is thrown away.
Open: whether iOS calls `terminateSession` when the calling process dies. The extension logs each session's creation, its operations and its termination (subsystem `pkcs11-relay.keychain`) so the check 4 rerun shows it. If iOS never calls it, check 4 can't pass with the current design; that would need Brian's decision on the liveness rule.

## 2026-12-14: Liveness covers the extension only; a dead caller isn't detected on iOS

Context: the check 4 rerun (docs/progress.md, step 8) showed that iOS doesn't call `terminateSession` when the calling process dies with an operation in flight. CryptoTokenKit doesn't tell the token who its caller is, and the sandbox can't watch other processes, so the extension has no signal that its caller has gone. A Darwin notification can't help either: real callers (Safari, `ssh` through `ssh-keychain.dylib`, other apps) don't run our code and don't post one.
Decision (Brian): accept this and document it. A request whose caller has died stays listed until its deadline, and approving it signs or decrypts a result that ctkd drops. This isn't a trust problem: the user still sees what is signed and approves it with PIN and card, and a dead caller gains nothing. It costs a needless card operation. Liveness stays as built. It catches an extension that has stopped waiting (killed, crashed, or past its deadline), before the card session and again after `VERIFY`. The `terminateSession` withdrawal also stays, for sessions the system does end (the keychain turned off, the token removed, possibly the Mac). Check 4 is reworded to match (docs/keychain-gate.md).
Open: Brian doubts liveness is worth its complexity. Keep it until production data shows how often it actually catches a stopped extension, then decide whether to remove it (follow-up in docs/progress.md, "Post-MVP follow-ups"). If it goes, drop the liveness mark and the after-`VERIFY` check together and rely on a shorter request deadline.

## 2026-12-14: The app stops card operations only when a wrong PIN leaves the last try

Context: device gate check 6. After one wrong PIN (the card had 2 tries left), the app refused every card operation until a relaunch or "allow one more try" on Status. The refusal reused `PinRejected { retries: 0 }`, so it read "0 tries left", and the app didn't refresh its status after the failure, so the revoke screen gave no hint. docs/milestone-5.md applied "stop after one wrong PIN" to the app.
Decision (Brian): a wrong PIN stops card operations only when it leaves the card 1 try or none. With 2 or more left, the next approval tries the PIN typed for it. The app still never retries on its own: each attempt is a PIN the person typed for that operation. The last try always needs the explicit "allow the last try" on Status. This supersedes the app part of milestone 5's rule. The threshold is `EngineConfig::pin_latch_at`: the apps use `PIN_LATCH_LAST_TRY` (1); the headless test approver uses `PIN_LATCH_ANY` and still stops after one wrong PIN (CLAUDE.md hardware safety). A refusal while stopped is `PinLatched { retries }` with the real count, or `PinBlocked` when none are left (the signed error carries `wrong_pin` or `pin_blocked` to match). Status gets `pin_tries_left`. The app shows the reason next to every PIN field (approval, pairing, client changes and revoke), refreshes its status after any failed action, and says plainly when the PIN is blocked: unblock it with the PUK elsewhere, since the app never does.
