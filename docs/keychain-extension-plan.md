# Keychain extension: implementation plan

Status: **draft for Brian's review (2026-11-23).** No code yet.

This is the work breakdown for the phase after milestone 7. `docs/spec.md` and `docs/wire-format.md` are the source of truth. `docs/cryptotokenkit.md` holds the design's reasons and decisions, and `prototypes/ctk/README.md` what was tried on devices. This file sets the order, defaults for what they leave open, the tests and the gate.

**Spec gate:** an app signs on an iPhone over NFC through the local route; an `ssh` login on a Mac succeeds with an `auth` key through the relay route, and a denied one fails; an iPad decrypts over USB-C through the local route; the relay's log holds the local operations, with only hashes for the decrypt.

## What exists and what is missing

- **Client code** lives in `relay-pkcs11`: `client.rs` (relay calls), `discovery.rs` (manifest and key list), `provider.rs` (building, waiting, verifying, opening), tied to the provider's `Config`, its logger and `SoftwareKey`. `relay-approver/src/relay.rs` has a second blocking client. Nothing can be used from an extension yet.
- **Approver engine:** `check_request` takes bytes and doesn't care where they came from, so a local request needs no new check. The per-client **rate limit the spec requires doesn't exist** in the approver; `verify_request` leaves it to the caller.
- **Manifest:** strict parsing, so new fields break older verifiers. No certificates or `accepts_digest`.
- **App:** no extension, no app group, no second client identity.
- **Prototype:** proves the platform behavior with software keys. None of its code is reused as is: its store holds plain results.

## Order

Each step is its own set of small commits. Steps 1–6 need no device and no YubiKey.

| # | Step | Needs |
| --- | --- | --- |
| 1 | `relay-client` crate | – |
| 2 | Approver rate limit | – |
| 3 | Manifest fields, `add-certificate` | – |
| 4 | `accepts_digest` enforcement and the digest on screen | 3 |
| 5 | Shared store and the extension's client flow, in Rust | 1 |
| 6 | `POST /v1/audit/local` and the app's posting queue | 5 |
| 7 | Extension and app, relay route first, then local | 3–6 |
| 8 | Gate | 7 |

### 1. `relay-client`

Move the client side out of `relay-pkcs11` with **no change in behavior**: relay calls, manifest loading and cache, key list, request building, the one-time reply key, waiting, `verify_response`, opening. The provider keeps its C ABI, config file, sessions and slots.

- `#![forbid(unsafe_code)]`; blocking `ureq`; no threads; nothing happens before a call is made (the provider's rule about `C_Initialize`).
- Signs through a trait with one method over the message, so a Secure Enclave key works as a client identity. Today's `SoftwareKey` implements it.
- Time and logging are passed in. No `SystemTime::now()` in anything that checks.
- `relay-approver` keeps its own relay client for now: merging the two is a separate cleanup.
- **Done when** every existing test, the Docker gate, the macOS gate and both simulator tests pass unchanged.

### 2. Approver rate limit

In `relay-approver`, per client, before a request is shown, for relayed and local requests alike. Over the limit: a signed denial with reason `policy`, logged once per minute. Default: 10 requests a minute and 4 waiting (Decision 1). Counts live in memory.

### 3. Manifest fields and `add-certificate`

- `relay-core`: `certificates` and `accepts_digest` as in wire-format §9.2, golden vectors (valid, and one per rule broken), the manifest fuzz target extended.
- `relayctl manifest add-certificate --ca root.pem`, `remove-certificate`, `set --accepts-digest` per key; `show` prints both, with certificate expiry.
- Path validation through `rustls-webpki` with the given root as the only anchor. `rustls-webpki` is used for the hardware attestation chains today with its own rules, so **first check** which name constraints and key usages it enforces for a general chain, and refuse any constraint type it doesn't. Tests: each refusal in the spec's `add-certificate` row.

### 4. `accepts_digest`

- `relay-core` `mechanism`: one function decides whether a mechanism fits a manifest key, used by the provider, the approver and the relay. RSA on a `sign` key takes only a SHA-256, SHA-384 or SHA-512 DigestInfo.
- Approval view: the full digest as hex, its algorithm when the DigestInfo or length gives it, and "the content can't be shown".
- Tests: refused without the flag by the provider (`CKR_MECHANISM_INVALID`), the approver (`policy`) and the relay; accepted with it; a malformed or wrong-hash DigestInfo refused.

### 5. Shared store and extension flow

In `relay-client` (extension side) and `relay-approver` (app side), over a directory path:

- Record name: SHA-256 over a length-prefixed encoding of key fingerprint, algorithm and input (plain concatenation would let two different triples share a name).
- Exclusive create; a write error is never "exists"; a stale record is replaced atomically, so two restarted processes can't both own one.
- `waiting_at` refreshed every second, stale after 5 s (Decision 2). Checked when listing and again immediately before the card operation, inside the engine, not in Swift.
- Files are read with a size cap and treated as untrusted input: a request is checked by `check_request`, a response by `verify_response`. Fuzz the record parser.
- Result formats: `r ‖ s` to X9.62 DER where the keychain algorithm wants it, through the `p256` and `p384` crates.
- Repeats as the design says: wait on a pending record in the same process; hand back a signature for a few seconds; never keep a plaintext.
- Tests: two processes racing to create; a killed extension's request never run; a request going stale while on screen; planted requests and responses; repeats after approval, denial and decrypt.

### 6. Local audit

- `relay-server`: `POST /v1/audit/local` as in wire-format §10, with a unique index so a `req_id` is logged once, including one the relay carried itself.
- App: a queue on disk of posts not yet accepted, retried when the relay answers, dropped after 7 days with a line in the local history. Entries are the same sealed bytes; nothing is logged in the clear.
- Tests: valid pair; mismatched, unsigned, replayed and foreign-device pairs; revoked client and device; hashes only for `decrypt` and `derive`; queue survives a restart.

### 7. Extension and app

- **Targets:** `RelayKeychain` (app extension, iOS and macOS) in `project.yml`, linking `RelayFFI`. App group `group.<prefix>.relay-approver` on iOS and iPadOS, `<team id>.<prefix>.relay-approver` on macOS.
- **`relay-ffi`:** a `KeychainClient` object for the extension and the store and liveness calls for the app. Swift passes paths, keys and bytes only.
- **Identity:** a Secure Enclave P-256 key in the shared keychain group, accessible after first unlock. No software fallback: without an Enclave the feature is off.
- **Manifest in the extension:** the app writes its verified manifest and signature to the app group; the extension verifies them itself before using them, with the pinned signer, and refuses a lower version than it has seen.
- **Token:** one configuration; keys with `constraints` always set; a lookup after each write; emptied when the manifest is invalid or the client revoked. The app lists only the mechanisms the key allows in `supports`.
- **Notifications:** the extension on iOS and iPadOS; on macOS the app, which watches the store and can be started at login.
- **Local network:** the app makes one relay call, so iOS asks, before the extension is turned on.
- **Expiry:** 90 s, from the prototype (callers waited past 98 s).
- **Settings:** off by default; purpose text; turning it off removes the token and deletes the client key. Revoking the client is offered, since it needs the YubiKey.
- **Order inside this step:** pairing and the token; the relay route on iPhone and Mac; the local route on iPhone, Mac, iPad.
- **Simulator test** if persistent tokens work there (check first); otherwise the Rust tests cover the flow and devices the rest.

## Failure rows

Every row of the spec's keychain-extension table gets a test. Those only the system can produce (token not found after a restart, keys not found) are device checks, listed in the gate.

## Gate (manual, plus CI)

CI: all of the above except step 8; the app and extension build for iOS and macOS.

On Brian's hardware, against the `gate-m5` relay with a fresh database and a re-signed manifest. **Every step that touches the YubiKey is Brian's to run or to approve; commands needing the PIN are his.**

1. iPhone, NFC, local: an app signs with `hw-auth` (or Mail, if iOS offers a certificate from Brian's CA); the signature verifies; the relay logs it in full.
2. Mac, relay: an `ssh` login with `hw-auth` through `ssh-keychain`'s Secure Key route, approved on the phone; then a denied one, which must fail.
3. iPad, USB-C, local: a test app decrypts with `hw-unseal`; the plaintext matches; the relay logs hashes only.
4. Liveness: kill the calling app mid-wait, then try to approve: refused before any card operation.
5. Phone locked; phone off the local network (relay route); relay unreachable during a local operation, then the queued post arrives.
6. Revoke the keychain client: its requests are refused on every device and the token empties.

**Deploy order:** update the relay, every provider and every app before signing a manifest that uses the new fields; older verifiers reject it and list no keys.

## Dependencies

None new. `x509-cert`, `rustls-webpki`, `p256`, `p384` and `ureq` are pinned already; `relay-client` gets a subset of `relay-pkcs11`'s.

## Decisions for Brian

1. **Rate limit:** 10 requests a minute and 4 waiting per client, denied with `policy`? Mail's draft saves are about 2 a minute.
2. **Liveness:** a mark older than 5 s is dead? Shorter refuses a slow phone's request; longer lets a gone caller's request live.
3. **Pairing away from home:** the extension can pair only from the relay's allowed networks. Accept that for now (default), or let an enrolled device's admin key vouch for its own extension's pairing from anywhere, which changes the wire format?
4. **Where it runs:** iPhone, iPad and Mac together, or iPhone and Mac first (default: together; the iPad is the least tested)?

## Risks

| Risk | Handling |
| --- | --- |
| The extraction in step 1 changes provider behavior | Nothing else in those commits; every gate rerun |
| The real networking (rustls) behaves differently in an extension from the prototype's connection | The relay route is built first in step 7 |
| The iPad, key exchange and an `ssh` login were never tried | Each is tried as soon as step 7 reaches it, before the gate |
| Memory limits on extensions | Measured early in step 7; one request at a time |
| A person approves requests from an app they can't identify | The screen says so; off by default; the rate limit |
