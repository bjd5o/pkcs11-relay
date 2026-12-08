# End-to-end post-quantum cryptography (plan)

Status: every point decided by Brian on 2026-12-06 (`docs/decisions.md`). Nothing in `docs/spec.md`, `docs/wire-format.md` or the code has changed yet. Work starts with the prototypes (step 0).

## Goal

An attacker who records all traffic, controls the relay and later has a quantum computer can neither forge a response a client accepts nor read a sealed result. Every mechanism is a post-quantum/classical hybrid, so a break of the new lattice schemes alone breaks nothing. The post-quantum halves are category 5 (ML-KEM-1024, ML-DSA-87).

## Decided (2026-12-06)

| | Decision |
|---|---|
| Signatures | **Dual signatures**: every non-OpenPGP signing key is a pair, ECDSA P-256 plus ML-DSA-87. Both sign the same bytes and both must verify. Covers device, relay-auth, admin-auth and client keys, and the PIV attest key once a card supports ML-DSA |
| Classical half | P-256 everywhere, whether the key is in a Secure Enclave, a card, a TPM or a file. See "Warning: the P-256 fallback". **Superseded 2026-12-07:** P-384 preferred, P-256 accepted (see "Two dual shapes") |
| Provider client key | In the Secure Enclave whenever one is available, otherwise in a file. Not configurable |
| Result sealing | HPKE MLKEM1024-P384 hybrid (D3) |
| TLS | SecP384r1MLKEM1024 (RFC 10024) on `aws-lc-rs` (D4), through our own rustls key-exchange group until rustls ships one (Q2) |
| Keychain extension key | Two CryptoKit Enclave keys in the shared keychain group, built in the extension's own work; prototype P10 reruns now (Q3) |
| Cards | Current PIV and OpenPGP card algorithms stay supported. PQ hybrids are implemented and preferred when the card supports them. No signing key material outside a card for the manifest signer or attest key (D1, D2) |
| Cutover | Post-quantum only for keys and messages the apps and provider make. Devices re-enroll and clients re-pair (D5). Card keys stay classical until a card can do better |
| Approvals | `ml-dsa` =0.1.2; `hpke/mlkem`, `pgp/pqc`; `aws-lc-rs`; the spec and wire-format changes; iOS/macOS 26 (D6) |

## Warning: the P-256 fallback

The classical half of every dual signature is P-256, chosen because it is the only curve the Secure Enclave and the YubiKey PIV attest slot share. It protects only in one case: ML-DSA-87 is broken by a flaw in the scheme or an implementation, while no quantum computer exists. Then a forgery needs a classical break of P-256, which has about 128-bit security, below the 192 bits of the P-384 used in sealing and TLS.

**Move the classical half to P-384 or stronger as soon as the Secure Enclave supports such a curve.** (2026-12-07: the Enclave makes working P-384 keys, unofficially; keys now prefer P-384 and P-256 stays as the fallback. See "Two dual shapes".) The algorithm is named in each key's type, so the move adds a key type and re-enrolls devices; nothing else in the format changes. This warning goes into `docs/spec.md` (Keys and messages) and `docs/wire-format.md` §1.4, and `docs/progress.md` carries the upgrade as an open item.

## Inventory

| # | Primitive | Today | Held in | Becomes |
|---|---|---|---|---|
| 1 | Manifest signer | OpenPGP v4 via `gpg` (card through gpg-agent) | OpenPGP card | Unchanged, plus RFC 9980 ML-DSA-87+Ed448 (v6) accepted and preferred when a card holds one. This is OpenPGP's own composite, implemented by rPGP. See "Cards" |
| 2 | Attest key | ECDSA P-256 | YubiKey PIV | Unchanged, plus an ML-DSA-87 slot on the same card when the card supports it, forming a dual key |
| 3 | Device, relay-auth, admin-auth keys | ECDSA P-256 | Secure Enclave | Dual P-384 (P-256 fallback) + ML-DSA-87, both halves in the Enclave |
| 4 | Client identity key (provider) | Ed25519 | key file | Dual P-384 (P-256 fallback) + ML-DSA-87: in the Enclave on Macs and iPads that have one, otherwise a file. See "The provider's client key" |
| 5 | Client identity key (keychain extension, not built) | ECDSA P-256 `SecKey` | Secure Enclave | Dual P-384 (P-256 fallback) + ML-DSA-87 in the Enclave (Q3) |
| 6 | Result sealing | HPKE DHKEM(P-256) `0x0010` | one-time reply key | HPKE MLKEM1024-P384 `0x0051` |
| 7 | TLS to the relay | rustls + `ring` | relay, provider, app (all Rust `ureq`/`axum-server`) | SecP384r1MLKEM1024 only (Q2) |
| 8 | YubiKey attestation chain | Yubico's CAs | Yubico | Out of our control; only matters at enrollment |
| 9 | `encrypt`, `sign`, `auth` keys | RSA, EC | YubiKey PIV | Out of scope: consumers' own keys. PKCS#11 3.2 ML-KEM/ML-DSA mechanisms once PIV has them |

Symmetric parts stay: AES-256-GCM, HKDF-SHA256 and SHA-256 fingerprints.

## Dual signatures

### Two dual shapes (2026-12-07)

Prototypes P13 and P14 (`prototypes/ctk`) showed that the Secure Enclave on the Mac and the iPhone makes, signs with, reloads and biometrically gates P-384 keys, although Apple documents P-256 only. So there are two dual algorithms:

| Algorithm | Key | Signature | When |
|---|---|---|---|
| `p384+mldsa87` | P-384 SPKI (120 B) ‖ ML-DSA-87 SPKI (2 614 B) = 2 734 B | P-384 `r ‖ s` over SHA-384 (96 B) ‖ ML-DSA-87 (4 627 B) = 4 723 B | **Preferred.** Every new key where the platform can make one: software keys, and Enclave keys where creating and reloading a P-384 key works |
| `p256+mldsa87` | P-256 SPKI (91 B) ‖ ML-DSA-87 SPKI = 2 705 B | P-256 `r ‖ s` over SHA-256 (64 B) ‖ ML-DSA-87 = 4 691 B | Fallback: a platform that can't make P-384 keys, or one where Apple removes it. Existing keys keep working |

- Verifiers accept both wherever a dual key is required. The length of the key's encoding picks the shape, and the parsed classical half must match it. A signature must have the length its signer's shape gives; a P-256 dual signature never verifies under a P-384 dual key, or the reverse.
- In the Enclave the P-384 half is a `SecKey` (CryptoKit has no `SecureEnclave.P384`), stored as its wrapped blob from the undocumented `toid` attribute and reloaded with `SecKeyCreateWithData`. If that ever stops working, new keys fall back to P-256; keys that can no longer load mean re-enrolling or re-pairing.
- The rest of this section describes the P-256 shape, as first decided; the P-384 shape differs only in the lengths above.

### The first shape

- **Key:** the P-256 SPKI (91 bytes) followed by the ML-DSA-87 SPKI (2 614 bytes, absent parameters), 2 705 bytes in all. Both parts have fixed lengths and each must be in its canonical DER. Its fingerprint is SHA-256 over that encoding, so it can't collide with a single-SPKI fingerprint. Algorithm name `p256+mldsa87`. (The first draft said a CBOR array; the CBOR subset has arrays only of text strings, so step 1 uses plain concatenation. See decisions, 2026-12-06.)
- **Signature:** the 64-byte `r ‖ s` per §1.4 followed by the 4 627-byte ML-DSA-87 signature (pure, empty FIPS 204 context, hedged), 4 691 bytes in all. Both are over the same `signed_bytes`, which already start with the message's context string.
- **Verification:** both halves must verify, each with its standard algorithm. No combiner and no new construction, only the two existing checks. A verifier never accepts one half alone for a dual key. The key type is fixed by role (devices and clients must be dual), or by the manifest (attest), so a stripped signature has nowhere to go.
- **Signing:** platform code signs the same bytes twice. In the apps one `LAContext` covers both Enclave keys, so one Face ID per approval (prototype 0(a) confirms). `sign_checked` verifies both halves before anything uses them.

## The provider's client key

- **Secure Enclave when there is one.** At first run the provider makes the dual key in the Enclave if the platform has one that supports ML-DSA-87 (Apple silicon Macs on macOS 26 or later, the iPad). Otherwise it writes a file, 0600, as today. There is no setting.
- **What is stored:** the Enclave-wrapped blobs (CryptoKit `dataRepresentation`) of both halves, in the file `client_key` names, tagged so the provider knows which kind it holds. The blobs are useless on another device. Anything running as the same user on that Mac can still have the Enclave sign with them, as it could use the file today: approval on the phone stays the gate. No user presence or biometry, because headless clients can't answer a prompt.
- **No silent fallback.** Once an Enclave key exists, the provider never replaces it. If the Enclave refuses the blob (a restored Mac, a new Enclave), the provider fails with a clear error naming the fix: delete the key and pair again.
- **How the provider reaches the Enclave:** Security.framework has no ML-DSA key type (macOS 27.2 SDK), so the provider calls CryptoKit through a small Swift static library with C-callable functions (`create`, `public_key`, `sign`), linked into the macOS dylib and the iPadOS XCFramework. It sits behind the signing trait the keychain extension plan already introduces. The unsafe calls stay in the provider's C ABI module, with `SAFETY:` comments. `deploy/macos/build-provider.sh` gains a `swiftc` step; Swift's runtime ships with macOS.
- **The file (step 3, 2026-12-07):** JSON, `{"v":1,"kind":"secure-enclave","classical":"p384"|"p256","classical_blob","mldsa87_blob","public_key"}`, blobs and key in base64, unknown fields refused. A PEM file is the file key. The classical half is P-384 (SecKey with the Enclave token; its blob is the `toid` attribute) and P-256 (CryptoKit) only if the Enclave refuses P-384. At load, the file must pass strict modes (below) before it is parsed, and the public keys the Enclave derives from the blobs must give the stored dual key.
- **Never hand the Enclave an altered blob.** A P-384 `toid` blob with one byte flipped panicked the Secure Enclave Processor and the whole Mac (2026-12-07). Tests never alter a blob. Nothing stored in the file can stop someone who can write it, and that someone runs as the user and could call the Enclave directly. So the provider refuses only what another user could have written: **strict modes**, as OpenSSH does. Every client key file, Enclave or PEM, must be a regular file owned by the process's effective user with no group or other access, and its directory must be owned by that user or root and not writable by group or others. The directories the provider makes are 0700.
- **Deployment target 26** for the macOS dylib and the iPadOS XCFramework (and the SampleSigner app that links it), since Enclave ML-DSA-87 needs it.
- **Linux** keeps the file (P-384 dual). A TPM could hold the classical half later; no TPM does ML-DSA yet.

## Libraries

| Need | Crate | Notes |
|---|---|---|
| ML-DSA-87 | `ml-dsa` =0.1.2, `default-features = false`, features `alloc`, `pkcs8`, `zeroize` | Same `pkcs8` 0.11 / `signature` 3.0 generation as `p256`/`p384` 0.14 |
| P-256 half | `p256` =0.14.0 (pinned) | Unchanged |
| HPKE hybrid | `hpke` =0.15.1, add `mlkem` (keep `nistp`) | `MlKem1024P384`, `0x0051` from draft-ietf-hpke-pq, tested in the crate |
| OpenPGP PQC | `pgp` =0.21.1, add `pqc` | Verifies `MlDsa87Ed448` (algorithm 31). **Blocked:** `pgp` 0.21.1's `pqc` needs `ml-kem` 0.2 on `kem` 0.3.0-pre, which can't build next to `hpke`'s `ml-kem` 0.3 on `kem` 0.3.0. Waits for an rPGP release on `ml-kem` 0.3 |
| TLS | `rustls` =0.23.46 with `aws-lc-rs` instead of `ring` (relay, provider, app, test approver) | No release implements SecP384r1MLKEM1024 yet (Q2) |
| Enclave from the provider | CryptoKit, through a Swift shim | No new Rust crate |

`0x0051` comes from a draft. If its final number differs, `info` moves to the next version.

## Cards

**The manifest signer (OpenPGP).**
- Verifiers accept v4 signers as today, and v6 signers with ML-DSA-87+Ed448 (RFC 9980). The setup link's `signer` already allows 64-character v6 fingerprints.
- "Prefer" means:
  - `relayctl manifest sign` and `app-link` warn when the signer is classical;
  - `relayctl status` and the app's Status screen show whether the root is post-quantum;
  - once a v6 PQ signer is configured, nothing accepts v4 signatures in its place.
- **Signing tool:** GnuPG doesn't produce RFC 9580 v6 keys, which RFC 9980 requires, so a PQ card will need Sequoia (`sq`) or rPGP with `openpgp-card`. No card supports algorithm 31 yet, so the signing path waits for one. For now the work covers verification, tested with RFC 9980's sample signature. Software PQ signers appear only in tests, like today's `--pgp-secret`.

**The attest key (PIV).**
- PIV has no composite algorithms; NIST's PIV PQC working drafts describe a dual stack, which matches dual signatures.
- A manifest `attest` entry may pair its P-256 slot with an ML-DSA-87 slot on the same card (same serial, both with Yubico attestation).
- Attestations, grants and revocations from a paired attest key carry a dual signature.
- Until a card supports ML-DSA, entries stay P-256 only. The PIV ML-DSA algorithm id and APDUs aren't final, so card-side code waits. Verifiers are ready now and tested with softcard ML-DSA slots.

## Wire format changes

- **§1.4 Signature algorithms:**
  - ML-DSA-87 (as a half only) and the dual-signature rules above, with the P-256 warning.
  - Every "64 bytes" signature field becomes "per §1.4".
- **§2 Keys:**
  - `p256+mldsa87` and its fingerprint rule.
  - Client, device, relay-auth and admin-auth keys must be `p256+mldsa87` (D5).
  - `attest` keys may be `p256` or `p256+mldsa87`.
- **§4 Request:** `reply_pub` is the MLKEM1024-P384 public key, 1 665 bytes.
- **§5, §12 Attestation, grants, revocations:** `sig` is a dual signature when the attest key is dual.
- **§7 Sealing:**
  - KEM `0x0051`; KDF and AEAD unchanged.
  - `info` = `relay-pkcs11/result/v2` ‖ `req_id`.
  - `enc` is 1 665 bytes.
- **§8 TLS:**
  - Relay, provider and app offer and accept only SecP384r1MLKEM1024.
  - The relay's outbound calls (APNs, ntfy, keys.openpgp.org) keep `aws-lc-rs` defaults, which prefer X25519MLKEM768.
- **§8 headers:** `X-Relay-Key` is the dual key's fingerprint, and `X-Relay-Signature` is base64 of the 4 691-byte dual signature.
- **§9 Manifest:** v6 RFC 9980 signers allowed.

## Sizes

| | Today | PQ |
|---|---|---|
| Public key | 91 B | about 2.7 KB (dual) |
| Signature | 64 B | about 4.7 KB (dual) |
| Request | about 0.3 KB + input | +1.6 KB `reply_pub`, +4.7 KB `client_sig` |
| Response | about 0.6 KB + result | +1.6 KB `enc`, +4.7 KB `device_sig`, +2.7 KB in the attestation |
| `X-Relay-Signature` | 88 chars | about 6.3 K chars |
| Device registration | about 1 KB | about 25 KB |

## Order of work

0. Prototypes:
   - (a) Dual Enclave keys on Brian's iPhone and Mac: biometry, one `LAContext` signs both, and Rust verifies both halves.
   - (b) The same keys from the keychain extension while the device is locked (P10 again, Q3).
   - (c) SecP384r1MLKEM1024 between rustls and OpenSSL 3.5 (Q2).
   - (d) The provider's Swift shim inside other processes (`pkcs11-tool`, `ssh-keygen`, a test host): an ad-hoc-signed dylib, no entitlements, creating and using Enclave ML-DSA-87 and P-256 keys, and a blob made in one host used from another. If this fails, stop and revisit the design with Brian. Don't fall back to the file key on Macs.
1. relay-core:
   - dual keys and signatures, and a `Signature` type replacing `[u8; 64]` (about 20 sites);
   - software dual keys;
   - HPKE `0x0051`;
   - RFC 9980 verification;
   - golden vectors.
2. Provider (file key), relay, test approver, relayctl, softcard ML-DSA slots; TLS on `aws-lc-rs`; Docker gate.
3. Provider Enclave key on macOS and iPadOS (Swift shim, build script).
4. Apple app: `EnclaveKey`, deployment target 26.
   - Done 2026-12-07: each of the device, relay-auth and admin keys is an Enclave P-384 `SecKey` (its `toid` blob; P-256 through CryptoKit if the Enclave refuses P-384) plus a CryptoKit ML-DSA-87 key, with the same access control on both halves. One evaluated `LAContext` signs with both (P14).
   - Both blobs sit in one data-protection keychain item per key, as JSON (`v`, `classical`, `classical_blob`, `mldsa87_blob`). A pre-dual item is refused with "reset the app and enroll again".
   - The simulator uses software P-384 and ML-DSA-87 keys, as before for P-256.
5. Card-side PQ signing (PIV ML-DSA slots, an OpenPGP v6 card signer) once hardware or final specs exist.
6. Docs: spec, wire format, defaults table, the P-256 warning, `progress.md`.

## Tests

- Every failure-handling row rerun with dual keys.
- Rejected:
  - wrong lengths;
  - one half valid and the other invalid, either way round;
  - a single P-256 signature for a dual key;
  - a classical-only attest signature when the manifest pairs the key;
  - a v4 signature under a PQ signer.
- Known-answer vectors:
  - ACVP vectors for ML-DSA-87 and ML-KEM-1024;
  - RFC 9980's ML-DSA-87+Ed448 sample;
  - hpke's own `0x0051` tests.
- Cross-implementation:
  - CryptoKit signs and Rust verifies, for the app and the provider shim;
  - rustls against `openssl s_client -groups SecP384r1MLKEM1024`.
- Provider:
  - a first run with an Enclave writes blobs, not a PEM;
  - a refused blob fails and is never replaced.
  
  These run on Brian's Mac; CI and the Docker gate test the file key.
- Fuzz seeds for every new encoding.

## Settled questions

Both were decided by Brian on 2026-12-06, as recommended.

**Q2. SecP384r1MLKEM1024 isn't in rustls yet.** `aws-lc-rs` has both halves (ECDH P-384 and ML-KEM-1024), and rustls's `SupportedKxGroup` trait is public. Options:
- (a) Our own group in a small module, with RFC 10024's layout (classical share first), mirroring rustls's internal `Hybrid`. Tested against OpenSSL 3.5 and offered upstream, so we can drop it later.
- (b) Pure MLKEM1024 until upstream has the hybrid.
- (c) X25519MLKEM768 until then.

Recommendation: (a). This is within "No custom cryptography": aws-lc does every cryptographic operation (P-384 key generation, ECDH with point validation, ML-KEM-1024 encapsulation and decapsulation), and rustls runs the key schedule. Our code only lays out the bytes as RFC 10024 specifies: it concatenates the two key shares and the two shared secrets, classical first, and checks their lengths. A mistake there breaks interoperability rather than security, and the OpenSSL test catches it.

**Q3. The keychain extension's key storage.** Today it is a Security.framework `SecKey` with `kSecAttrTokenIDSecureEnclave`: a permanent item in the shared access group, `AfterFirstUnlockThisDeviceOnly`, `.privateKeyUsage`, no biometric (prototype P10). Security.framework has no ML-DSA key type, so both halves would become CryptoKit Enclave keys whose blobs sit in generic-password items in the same group, with the same accessibility, as `EnclaveKey.swift` does for the approver's keys. P10 only proved the `SecKey` form works while locked, so prototype 0(b) reruns it. Recommendation: build it in the keychain extension's own work, and run 0(b) now.
