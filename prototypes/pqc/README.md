# Post-quantum prototypes

Step 0 of `docs/pqc-plan.md`. Throwaway code, not in the Cargo workspace and not built by CI. Each crate is its own workspace and pins its versions.

| Prototype | Where | Run by | Result |
|---|---|---|---|
| 0(a) dual Enclave device keys, one Face ID | `prototypes/ctk`, check P11 | Brian, iPhone, 2026-12-07 | **Pass** on the iPhone; Mac not run |
| 0(b) dual Enclave client keys from the keychain extension, locked | `prototypes/ctk`, check P12 | Brian, iPhone, 2026-12-07 | **Pass** on the iPhone, in front and locked; Mac not run |
| 0(c) SecP384r1MLKEM1024 in rustls | `tls-group/` | Claude, 2026-12-06 | **Pass**, 7 of 7 interop checks with OpenSSL 3.6.0 |
| 0(d) the provider's Swift Enclave shim in other processes | `enclave-shim/` | Claude, 2026-12-06 | **Pass** in 4 hosts |
| Spike: Secure Enclave P-384 | `prototypes/ctk`, check P13; `se-p384/run.sh` on the Mac | Claude (Mac), Brian (iPhone), 2026-12-07 | **Pass** on the Mac and the iPhone. P14 (with ML-DSA-87 behind one Face ID): **pass** on the iPhone. Unsupported by Apple |

## 0(c): `tls-group`

`src/group.rs` is a rustls `SupportedKxGroup` for SecP384r1MLKEM1024 (RFC 10024, codepoint `0x11ED`). It is built from rustls's own public `aws_lc_rs::kx_group::SECP384R1` and `MLKEM1024` groups, so it calls no aws-lc function itself. It only concatenates shares and secrets, classical first, and checks lengths: client share 97 + 1 568 bytes, server share 97 + 1 568, secret 48 + 32.

```bash
OPENSSL=/path/to/openssl-3.5-or-later ./prototypes/pqc/tls-group/interop.sh
```

Results (macOS 27.0.1, Apple silicon, OpenSSL 3.6.0 from the Flox environment, rustls 0.23.46 on aws-lc-rs):

- unit tests: round trip, exact lengths, wrong lengths and a post-quantum-first share all rejected;
- rustls client → `openssl s_server -groups SecP384r1MLKEM1024`: pass;
- `openssl s_client -groups SecP384r1MLKEM1024` → rustls server: pass ("Negotiated TLS1.3 group: SecP384r1MLKEM1024");
- rustls ↔ rustls: pass;
- an OpenSSL client offering only X25519MLKEM768, SecP256r1MLKEM768 or X25519 is refused (alert 40; the server logs `NoKxGroupsInCommon`);
- an OpenSSL client offering X25519 first and the hybrid second gets a HelloRetryRequest and negotiates the hybrid.

Not covered: the musl cross builds with aws-lc-rs (plan, D4). They're checked when the provider switches.

## 0(d): `enclave-shim`

`swift/EnclaveShim.swift` exposes CryptoKit through C functions: `pqc_se_available`, `pqc_se_create`, `pqc_se_public_key` and `pqc_se_sign`, for Secure Enclave P-256 and ML-DSA-87 keys held as wrapped blobs. The keys use `.privateKeyUsage` and `AfterFirstUnlockThisDeviceOnly`. `build.rs` compiles it with `swiftc` into a static library, and the Rust `cdylib` links it. The Swift runtime and frameworks come in through autolinking, from `/usr/lib/swift` and the system frameworks; nothing is bundled.

The dylib exports `C_GetFunctionList`, so PKCS#11 hosts load it. The call runs the probe and then returns `CKR_GENERAL_ERROR`. The probe makes the two keys if `$PQC_PROBE_DIR` has no blobs, writing them with mode 0600. It then signs with both keys, verifies both signatures in Rust (`p256` 0.14, `ml-dsa` 0.1.2 pure with an empty context) and appends a line to `probe.log`.

```bash
cd prototypes/pqc/enclave-shim && cargo build
```

```bash
PQC_PROBE_DIR=/tmp/se-probe ./target/debug/probe
```

```bash
PQC_PROBE_DIR=/tmp/se-probe pkcs11-tool --module target/debug/libpqc_se_probe.dylib -L
```

```bash
PQC_PROBE_DIR=/tmp/se-probe /usr/bin/ssh-keygen -D target/debug/libpqc_se_probe.dylib
```

Results (macOS 27.0.1, Apple silicon; ad hoc signed dylib, no entitlements):

| Host | Signature of the host | Result |
|---|---|---|
| `probe` (this crate) | ad hoc | made both keys; signed; both verify |
| `pkcs11-tool` (OpenSC 0.26.1, Nix) | ad hoc | reused the keys; both verify |
| `/usr/bin/ssh-keygen -D` | Apple, hardened runtime | reused the keys; both verify |
| Xcode's Python 3.9 through `ctypes` | Apple | reused the keys; both verify |

- **Across hosts:** keys made in `ssh-keygen` worked from `pkcs11-tool` and `probe`, and the other way round.
- **Sizes:** blobs 324 B (P-256) and 2 857 B (ML-DSA-87); public keys 65 and 2 592 B; signatures 64 and 4 627 B.
- **Signing time:** P-256 4–13 ms, ML-DSA-87 16–28 ms.
- **CryptoKit's ML-DSA:** `SecureEnclave.MLDSA87.PrivateKey.signature(for:)` produces pure ML-DSA with an empty context. RustCrypto `verify_with_context(msg, &[], sig)` accepts it.
- **A tampered blob:** one byte changed in the ML-DSA-87 blob. The Enclave refused to sign (`CryptoTokenKit -3`, "unable to sign digest"), but the public key could still be read from the blob. The Enclave protects the private part of the blob, not the plain public key stored with it. This needs no design change. Any damage or edit ends in an error and a re-pair: the Enclave refuses to sign, or the provider's check after signing fails, or the relay and approvers reject signatures that don't match the key registered at pairing. A second stored copy of the public key would add nothing, since whoever can edit the blob can edit the copy.

Not covered: a host started before the first unlock after a reboot. The keys are `AfterFirstUnlock` and are expected to be unavailable then, as for the app's keys. Also not covered: a host running as another user.
