//! The keychain extension (docs/cryptotokenkit.md) across the boundary, for both binaries.
//!
//! - The **extension** creates a [`KeychainExtension`] and calls `supports` and `run` from its
//!   token session. Everything it needs comes from what the app published
//!   (`relay_client::token`) and from its own client key.
//! - The **app** attaches the shared items to its [`Approver`] (`attach_keychain`), publishes
//!   the manifest and its key map for the extension, lists the token's keys for the token
//!   configuration, pairs the extension's client key, and answers local requests through the
//!   same `approve` and `deny` calls as relayed ones.
//!
//! Swift implements the platform parts as plain byte stores: [`SharedItems`] (generic-password
//! items in the shared keychain access group, one service for the store and one for the
//! settings), [`LivenessState`] (Darwin notification state) and the client key ([`DeviceKey`],
//! two CryptoKit Enclave keys). Every rule and check is Rust.

use std::path::Path;
use std::sync::Arc;

use relay_approver::audit_queue::AuditQueue;
use relay_approver::local;
use relay_approver::relay::RelayClient as ApproverRelay;
use relay_approver::Checked;
use relay_client::keychain::KeychainAlgorithm;
use relay_client::token::{self, KeychainToken, SharedConfig, TokenError};
use relay_core::store::{Backend, Liveness, StoreError, Waiters};
use relay_core::{Fingerprint, PublicKey};

use crate::{
    invalid, now, request_view, Approver, DeviceKey, PlatformError, RelayError, RequestView, Signer,
};

// ---------- foreign traits ----------

/// Named items in the shared keychain access group (`kSecClassGenericPassword`,
/// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, one `kSecAttrService` per instance).
#[uniffi::export(with_foreign)]
pub trait SharedItems: Send + Sync {
    /// Add an item; `false` if one with this name exists (`errSecDuplicateItem`). Any other
    /// failure is an error, never `false`.
    fn create(&self, name: String, value: Vec<u8>) -> Result<bool, PlatformError>;
    fn read(&self, name: String) -> Result<Option<Vec<u8>>, PlatformError>;
    /// Replace or add.
    fn write(&self, name: String, value: Vec<u8>) -> Result<(), PlatformError>;
    /// `false` if there was none.
    fn delete(&self, name: String) -> Result<bool, PlatformError>;
    /// Every item's name under this service.
    fn list(&self) -> Result<Vec<String>, PlatformError>;
}

/// Darwin notification state under global names (`notify_register_check`,
/// `notify_set_state`, `notify_get_state`, `notify_cancel`).
#[uniffi::export(with_foreign)]
pub trait LivenessState: Send + Sync {
    fn set(&self, name: String, value: u64) -> Result<(), PlatformError>;
    /// `None` when unset or unreadable; keeps no registration afterwards.
    fn get(&self, name: String) -> Option<u64>;
    fn release(&self, name: String);
}

/// Told when the extension has put a request in the store: on iOS and iPadOS it posts the
/// notification that opens the approval screen; on macOS it posts the Darwin notification
/// `pkcs11-relay.keychain.new`, which the app watches.
#[uniffi::export(with_foreign)]
pub trait KeychainEvents: Send + Sync {
    fn request_created(&self, request_id: String, key_label: String);
}

/// The extension's log (`os_log`). Never receives results, PINs or keys.
#[uniffi::export(with_foreign)]
pub trait KeychainLog: Send + Sync {
    /// `level`: `error`, `warn`, `info` or `debug`.
    fn log(&self, level: String, message: String);
}

struct Items(Arc<dyn SharedItems>);

fn store_err(e: PlatformError) -> StoreError {
    StoreError(e.to_string())
}

impl Backend for Items {
    fn create(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        self.0
            .create(name.into(), value.to_vec())
            .map_err(store_err)
    }
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.0.read(name.into()).map_err(store_err)
    }
    fn write(&self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        self.0.write(name.into(), value.to_vec()).map_err(store_err)
    }
    fn delete(&self, name: &str) -> Result<bool, StoreError> {
        self.0.delete(name.into()).map_err(store_err)
    }
    fn list(&self) -> Result<Vec<String>, StoreError> {
        self.0.list().map_err(store_err)
    }
}

struct State(Arc<dyn LivenessState>);

impl Liveness for State {
    fn set(&self, name: &str, value: u64) -> Result<(), StoreError> {
        self.0.set(name.into(), value).map_err(store_err)
    }
    fn get(&self, name: &str) -> Option<u64> {
        self.0.get(name.into())
    }
    fn release(&self, name: &str) {
        self.0.release(name.into())
    }
}

struct Events(Arc<dyn KeychainEvents>);

impl relay_client::local::Events for Events {
    fn request_created(&self, req_id: &str, key_label: &str) {
        self.0.request_created(req_id.into(), key_label.into())
    }
}

struct Log(Arc<dyn KeychainLog>);

impl relay_client::Log for Log {
    fn log(&self, level: relay_client::Level, msg: &str) {
        use relay_client::Level::*;
        let l = match level {
            Error => "error",
            Warn => "warn",
            Info => "info",
            Debug => "debug",
        };
        self.0.log(l.into(), msg.into())
    }
}

struct SystemClock;

impl relay_client::Clock for SystemClock {
    fn now(&self) -> u64 {
        now()
    }
}

// ---------- records ----------

/// The keychain algorithms the token can be asked about. Swift maps each `SecKeyAlgorithm` it
/// knows to one of these; anything else is unsupported without asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum KeychainAlg {
    EcdsaSignatureMessageX962Sha256,
    EcdsaSignatureMessageX962Sha384,
    EcdsaSignatureDigestX962,
    EcdsaSignatureRfc4754,
    RsaSignatureMessagePkcs1v15Sha256,
    RsaSignatureDigestPkcs1v15Sha256,
    RsaSignatureDigestPkcs1v15Raw,
    RsaEncryptionOaepSha256,
    EcdhKeyExchangeStandard,
}

impl From<KeychainAlg> for KeychainAlgorithm {
    fn from(a: KeychainAlg) -> Self {
        use KeychainAlg as F;
        use KeychainAlgorithm as A;
        match a {
            F::EcdsaSignatureMessageX962Sha256 => A::EcdsaMessageX962Sha256,
            F::EcdsaSignatureMessageX962Sha384 => A::EcdsaMessageX962Sha384,
            F::EcdsaSignatureDigestX962 => A::EcdsaDigestX962,
            F::EcdsaSignatureRfc4754 => A::EcdsaRfc4754,
            F::RsaSignatureMessagePkcs1v15Sha256 => A::RsaMessagePkcs1v15Sha256,
            F::RsaSignatureDigestPkcs1v15Sha256 => A::RsaDigestPkcs1v15Sha256,
            F::RsaSignatureDigestPkcs1v15Raw => A::RsaDigestPkcs1v15Raw,
            F::RsaEncryptionOaepSha256 => A::RsaEncryptionOaepSha256,
            F::EcdhKeyExchangeStandard => A::EcdhKeyExchangeStandard,
        }
    }
}

impl From<KeychainAlgorithm> for KeychainAlg {
    fn from(a: KeychainAlgorithm) -> Self {
        use KeychainAlg as F;
        use KeychainAlgorithm as A;
        match a {
            A::EcdsaMessageX962Sha256 => F::EcdsaSignatureMessageX962Sha256,
            A::EcdsaMessageX962Sha384 => F::EcdsaSignatureMessageX962Sha384,
            A::EcdsaDigestX962 => F::EcdsaSignatureDigestX962,
            A::EcdsaRfc4754 => F::EcdsaSignatureRfc4754,
            A::RsaMessagePkcs1v15Sha256 => F::RsaSignatureMessagePkcs1v15Sha256,
            A::RsaDigestPkcs1v15Sha256 => F::RsaSignatureDigestPkcs1v15Sha256,
            A::RsaDigestPkcs1v15Raw => F::RsaSignatureDigestPkcs1v15Raw,
            A::RsaEncryptionOaepSha256 => F::RsaEncryptionOaepSha256,
            A::EcdhKeyExchangeStandard => F::EcdhKeyExchangeStandard,
        }
    }
}

/// One key item of the token configuration.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TokenKeyInfo {
    /// The manifest fingerprint: the item's object id (UTF-8).
    pub object_id: String,
    pub label: String,
    /// `sign`, `auth` or `encrypt`: sets the item's operations and constraints.
    pub role: String,
    /// `p256`, `p384`, `rsa2048`, ...
    pub algorithm: String,
    /// `ec` or `rsa` (`kSecAttrKeyTypeECSECPrimeRandom`, `kSecAttrKeyTypeRSA`).
    pub key_type: String,
    pub key_size_bits: u32,
    /// For `SecKeyCreateWithData`: X9.63 point or PKCS#1 DER.
    pub public_key: Vec<u8>,
    /// DER, leaf first; empty for a bare key item.
    pub certificates: Vec<Vec<u8>>,
    pub algorithms: Vec<KeychainAlg>,
}

fn token_key_info(k: token::TokenKey) -> TokenKeyInfo {
    TokenKeyInfo {
        key_type: if k.algorithm.is_rsa() { "rsa" } else { "ec" }.into(),
        object_id: k.fingerprint,
        label: k.label,
        role: k.role.as_str().into(),
        algorithm: k.algorithm.as_str().into(),
        key_size_bits: k.key_size_bits,
        public_key: k.public_key,
        certificates: k.certificates,
        algorithms: k.algorithms.into_iter().map(Into::into).collect(),
    }
}

/// What a keychain operation returns instead of a result; each maps to a `TKError`
/// (docs/cryptotokenkit.md, "Errors").
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KeychainError {
    /// `supports` would have said no.
    #[error("the key doesn't do this algorithm")]
    Unsupported,
    /// The input doesn't fit the algorithm: `TKError.badParameter`.
    #[error("the input doesn't fit the algorithm")]
    BadInput,
    /// Denied, or not answered in time: `TKError.canceledByUser`.
    #[error("denied or not answered")]
    Canceled,
    /// `TKError.communicationError`.
    #[error("the relay, the shared store or the approver failed")]
    Communication,
    /// The response failed verification: `TKError.corruptedData`.
    #[error("the response failed verification")]
    Corrupted,
    /// The app hasn't published what the extension needs: the feature is off.
    #[error("{message}")]
    NotAvailable { message: String },
}

impl From<TokenError> for KeychainError {
    fn from(e: TokenError) -> Self {
        match e {
            TokenError::Unsupported => KeychainError::Unsupported,
            TokenError::BadInput => KeychainError::BadInput,
            TokenError::Canceled => KeychainError::Canceled,
            TokenError::Communication => KeychainError::Communication,
            TokenError::Corrupted => KeychainError::Corrupted,
        }
    }
}

/// What one `flush_audit` did.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AuditFlush {
    pub logged: u32,
    /// `<request id>: <relay's answer>`; kept for the next flush.
    pub refused: Vec<String>,
    /// `<request id>: <why>`; dropped for good. Each belongs in the local history.
    pub dropped: Vec<String>,
    /// Set when the relay couldn't be reached.
    pub unavailable: Option<String>,
    pub remaining: u32,
}

// ---------- the extension ----------

/// The extension's token. Every call may block (the relay, the approval): call them from the
/// token session's own thread, never the main one.
#[derive(uniffi::Object)]
pub struct KeychainExtension {
    token: KeychainToken,
}

#[uniffi::export]
impl KeychainExtension {
    /// Read what the app published; makes no connection.
    #[uniffi::constructor]
    pub fn new(
        settings: Arc<dyn SharedItems>,
        store: Arc<dyn SharedItems>,
        liveness: Arc<dyn LivenessState>,
        client_key: Arc<dyn DeviceKey>,
        events: Option<Arc<dyn KeychainEvents>>,
        log: Arc<dyn KeychainLog>,
    ) -> Result<Arc<Self>, KeychainError> {
        let not_available = |e: String| KeychainError::NotAvailable { message: e };
        let key = Signer::new(client_key).map_err(|e| not_available(e.to_string()))?;
        let token = KeychainToken::open(
            Arc::new(Items(settings)),
            Arc::new(Items(store)),
            Arc::new(State(liveness)),
            key,
            Arc::new(SystemClock),
            Arc::new(Log(log)),
            events.map(|e| Arc::new(Events(e)) as Arc<dyn relay_client::local::Events>),
        )
        .map_err(not_available)?;
        Ok(Arc::new(KeychainExtension { token }))
    }

    /// The token's keys, from the manifest this extension verified.
    pub fn keys(&self) -> Vec<TokenKeyInfo> {
        self.token.keys().into_iter().map(token_key_info).collect()
    }

    /// `TKTokenSession.supports`: whether the key `object_id` takes `alg`.
    pub fn supports(&self, object_id: String, alg: KeychainAlg) -> bool {
        self.token.supports(&object_id, alg.into())
    }

    /// Sign, decrypt or exchange a key: blocks until the approval, a denial, the request's
    /// expiry, or (on the local route) `cancel`. The result is in `alg`'s format and goes
    /// straight back to CryptoTokenKit.
    pub fn run(
        &self,
        object_id: String,
        alg: KeychainAlg,
        data: Vec<u8>,
        cancel: Arc<KeychainCancel>,
    ) -> Result<Vec<u8>, KeychainError> {
        let r = self
            .token
            .run_until(&object_id, alg.into(), &data, &cancel.0)?;
        Ok(r.to_vec())
    }
}

/// One per token session: set when CryptoTokenKit ends the session, so a local request its
/// caller no longer waits for is withdrawn before the card is used.
#[derive(uniffi::Object, Default)]
pub struct KeychainCancel(relay_client::local::Cancel);

#[uniffi::export]
impl KeychainCancel {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn cancel(&self) {
        self.0.cancel();
    }
}

// ---------- the app ----------

/// The app's handles on the shared items, once the extension is turned on.
pub(crate) struct KeychainSide {
    settings: Arc<dyn Backend>,
    store: Arc<dyn Backend>,
    waiters: Arc<Waiters>,
    audit: AuditQueue,
    client_key: PublicKey,
    /// Signs the extension's pairing registration with its own key.
    client_relay: ApproverRelay,
    host: String,
    purpose: String,
}

/// `<device-id>-keychain`, refused for a device id over 55 characters (spec: Keychain
/// extension).
fn keychain_client_id(device_id: &str) -> Result<String, RelayError> {
    let id = format!("{device_id}-keychain");
    relay_core::attestation::check_id(&id).map_err(|_| {
        invalid("this device id is too long for the keychain's client id (at most 55 characters)")
    })?;
    Ok(id)
}

#[uniffi::export]
impl Approver {
    /// Turn the keychain extension's side on (and at each launch while it is on): attach the
    /// shared items, the queue directory for local audit posts, and the extension's client
    /// key, then publish for the extension. `host` and `purpose` go into each request.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_keychain(
        &self,
        settings: Arc<dyn SharedItems>,
        store: Arc<dyn SharedItems>,
        liveness: Arc<dyn LivenessState>,
        audit_dir: String,
        client_key: Arc<dyn DeviceKey>,
        host: String,
        purpose: String,
    ) -> Result<(), RelayError> {
        keychain_client_id(&self.cfg.device_id)?;
        let settings: Arc<dyn Backend> = Arc::new(Items(settings));
        let key = Signer::new(client_key)?;
        let client_key = key.public_key.clone();
        let client_relay = ApproverRelay::new(
            &self.cfg.relay_url,
            self.cfg.relay_ca_pem.as_deref().map(str::as_bytes),
            key,
        )?;
        let audit = AuditQueue::open(Path::new(&audit_dir))?;
        self.publish_to(&*settings, &host, &purpose)?;
        let secret = settings
            .read(token::item::LIVENESS_SECRET)
            .map_err(invalid)?
            .ok_or_else(|| invalid("the liveness secret wasn't kept"))?;
        let secret: [u8; 32] = secret[..]
            .try_into()
            .map_err(|_| invalid("the liveness secret isn't 32 bytes"))?;
        let waiters = Arc::new(Waiters::new(Arc::new(State(liveness)), &secret));
        *self.keychain.lock().expect("lock") = Some(Arc::new(KeychainSide {
            settings,
            store: Arc::new(Items(store)),
            waiters,
            audit,
            client_key,
            client_relay,
            host,
            purpose,
        }));
        Ok(())
    }

    /// Publish the current manifest and key map for the extension again: call after
    /// `refresh_manifest`, `discover` and `enroll`. Does nothing while the keychain is off.
    pub fn publish_keychain(&self) -> Result<(), RelayError> {
        match self.keychain_side() {
            Some(k) => self.publish_to(&*k.settings, &k.host, &k.purpose),
            None => Ok(()),
        }
    }

    /// Turn the extension's side off: remove what was published and every request in the
    /// store. Swift then removes the token configuration and deletes the client key.
    pub fn detach_keychain(&self) -> Result<(), RelayError> {
        let Some(k) = self.keychain.lock().expect("lock").take() else {
            return Ok(());
        };
        token::withdraw(&*k.settings).map_err(invalid)?;
        for req_id in relay_core::store::records(&*k.store)
            .map_err(invalid)?
            .keys()
        {
            relay_core::store::delete_record(&*k.store, *req_id).map_err(invalid)?;
        }
        self.inflight.lock().expect("lock").local.clear();
        Ok(())
    }

    /// The token configuration's keys: empty while the keychain is off, and when the
    /// extension's client is revoked, in the manifest or by a revocation this device holds
    /// (the token is emptied).
    pub fn keychain_keys(&self) -> Vec<TokenKeyInfo> {
        let Some(k) = self.keychain_side() else {
            return Vec::new();
        };
        if self.engine.client_revoked(k.client_key.fingerprint()) {
            return Vec::new();
        }
        token::token_keys(&self.engine.manifest(), k.client_key.fingerprint(), now())
            .into_iter()
            .map(token_key_info)
            .collect()
    }

    /// Register the extension's client key for pairing (`POST /v1/clients/pending`, from the
    /// relay's allowed networks only). It then shows up in `poll` as this device's own
    /// keychain pairing, which `approve_pairing` grants without a code comparison: the key
    /// must equal the one the app created.
    pub fn pair_keychain(&self) -> Result<PairingInfoOwn, RelayError> {
        let k = self
            .keychain_side()
            .ok_or_else(|| invalid("the keychain is off"))?;
        let client_id = keychain_client_id(&self.cfg.device_id)?;
        use base64::Engine as _;
        let body = serde_json::json!({
            "client_id": client_id,
            "public_key": base64::engine::general_purpose::STANDARD.encode(k.client_key.spki()),
            "host": k.host,
        });
        k.client_relay.post_json(
            "/v1/clients/pending",
            &body,
            "registering the keychain client",
        )?;
        Ok(PairingInfoOwn {
            client_id,
            fingerprint: k.client_key.fingerprint().as_str().to_string(),
            code: relay_core::pairing::pairing_code(k.client_key.spki()),
        })
    }

    /// Requests the extension left in the store: each checked exactly as a relayed one. The
    /// ones that fail are answered with the signed denial at once, so the extension stops
    /// waiting, and listed in `rejections`. Signs nothing else.
    pub fn poll_keychain(&self) -> Result<KeychainInbox, RelayError> {
        let Some(k) = self.keychain_side() else {
            return Ok(KeychainInbox::default());
        };
        let t = now();
        let waiting = local::pending(&*k.store, &k.waiters, t)?;
        let manifest = self.engine.manifest();
        let mut inflight = self.inflight.lock().expect("lock");
        let mut rejections = Vec::new();
        for w in waiting {
            let id = hex::encode(w.req_id);
            if !inflight.seen.insert(id.clone()) {
                continue;
            }
            match self.engine.check_request(&w.request, t)? {
                Checked::Show(p) => {
                    inflight.local.insert(id, *p);
                }
                Checked::Rejected(r) => {
                    local::reject(&self.engine, &*k.store, &r, t)?;
                    if !r.quiet {
                        rejections.push(crate::RejectionInfo {
                            request_id: id,
                            client_id: r.client_id().to_string(),
                            reason: r.reason().as_str().to_string(),
                            why: r.why.clone(),
                        });
                    }
                }
            }
        }
        // Gone from the list: answered elsewhere, expired, or the extension stopped waiting.
        inflight
            .local
            .retain(|_, p| local::still_waiting(&*k.store, &k.waiters, p.req_id(), t));
        let mut requests: Vec<RequestView> = inflight
            .local
            .values()
            .map(|p| {
                let mut v = request_view(p, &manifest);
                v.seconds_left = p.request.fields.expires_at.saturating_sub(t);
                v.local = true;
                v
            })
            .collect();
        requests.sort_by_key(|r| r.seconds_left);
        Ok(KeychainInbox {
            requests,
            rejections,
        })
    }

    /// Post queued local answers to the relay's log, oldest first.
    pub fn flush_audit(&self) -> Result<AuditFlush, RelayError> {
        let Some(k) = self.keychain_side() else {
            return Ok(AuditFlush {
                logged: 0,
                refused: vec![],
                dropped: vec![],
                unavailable: None,
                remaining: 0,
            });
        };
        let r = k.audit.flush(&self.relay, now())?;
        Ok(AuditFlush {
            logged: r.logged as u32,
            refused: r
                .refused
                .into_iter()
                .map(|(id, why)| format!("{id}: {why}"))
                .collect(),
            dropped: r
                .dropped
                .into_iter()
                .map(|d| {
                    format!(
                        "{}: {}",
                        d.req_id.as_deref().unwrap_or("unreadable entry"),
                        d.why
                    )
                })
                .collect(),
            unavailable: r.unavailable,
            remaining: r.remaining as u32,
        })
    }
}

/// The extension's pairing registration.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PairingInfoOwn {
    pub client_id: String,
    pub fingerprint: String,
    /// The code an approver on another device compares (its own device needs none).
    pub code: String,
}

/// Local requests waiting for the person, and the ones refused this time.
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct KeychainInbox {
    pub requests: Vec<RequestView>,
    pub rejections: Vec<crate::RejectionInfo>,
}

impl Approver {
    /// The keychain's handles, without holding the lock: no call below may run while it is
    /// held, since `poll` takes it inside the `inflight` lock.
    fn keychain_side(&self) -> Option<Arc<KeychainSide>> {
        self.keychain.lock().expect("lock").clone()
    }

    fn publish_to(
        &self,
        settings: &dyn Backend,
        host: &str,
        purpose: &str,
    ) -> Result<(), RelayError> {
        let cfg = SharedConfig {
            client_id: keychain_client_id(&self.cfg.device_id)?,
            relay_url: self.cfg.relay_url.clone(),
            relay_ca_pem: self.cfg.relay_ca_pem.clone(),
            manifest_signer: self.cfg.manifest_signer.clone(),
            attestation_roots_pem: self.cfg.attestation_roots_pem.clone(),
            host: host.into(),
            purpose: purpose.into(),
            timeout_secs: token::DEFAULT_TIMEOUT_SECS,
            skew_secs: self.cfg.skew_secs,
        };
        let m = self.engine.manifest();
        let sig = self.manifest_sig.lock().expect("lock").clone();
        let local: Vec<Fingerprint> = self
            .engine
            .key_map()
            .into_iter()
            .map(|(fp, _)| fp)
            .collect();
        token::publish(settings, &cfg, m.bytes(), &sig, &local).map_err(invalid)
    }

    /// Whether `client_id` is this device's keychain client, and if so whether `key` is the
    /// key the app created for it. `None` for any other client.
    pub(crate) fn own_keychain_pairing(&self, client_id: &str, key: &PublicKey) -> Option<bool> {
        let own = keychain_client_id(&self.cfg.device_id).ok()?;
        if client_id != own {
            return None;
        }
        Some(self.keychain_side().is_some_and(|k| &k.client_key == key))
    }

    /// Approve or deny a local request; `None` when `id` isn't one.
    pub(crate) fn answer_local(
        &self,
        id: &str,
        answer: LocalAnswer,
    ) -> Option<Result<crate::ApprovalOutcome, RelayError>> {
        let p = self.inflight.lock().expect("lock").local.remove(id)?;
        // Not held through the card operation: listing goes on meanwhile.
        let Some(k) = self.keychain_side() else {
            return Some(Err(invalid("the keychain is off")));
        };
        let (store, waiters, audit) = (&k.store, &k.waiters, &k.audit);
        Some(match answer {
            LocalAnswer::Deny => local::deny(&self.engine, &**store, audit, &p, now())
                .map(|_| crate::ApprovalOutcome {
                    approved: false,
                    card_error: None,
                    renewed: false,
                    renewal_error: None,
                    grant_renewed: false,
                    grant_renewal_error: None,
                })
                .map_err(Into::into),
            LocalAnswer::Approve { card, pin } => local::approve(
                &self.engine,
                &**store,
                waiters,
                audit,
                &p,
                &mut crate::Card(card),
                &pin,
                &now,
            )
            .map_err(Into::into)
            .and_then(|a| self.after_approval(&p, a)),
        })
    }
}

pub(crate) enum LocalAnswer {
    Approve {
        card: Arc<dyn crate::CardChannel>,
        pin: zeroize::Zeroizing<Vec<u8>>,
    },
    Deny,
}
