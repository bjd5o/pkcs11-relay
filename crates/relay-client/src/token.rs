//! The keychain extension's token (docs/cryptotokenkit.md, "The token", "Which route"): what
//! the approver app publishes for the extension, the keys the token exposes, and one keychain
//! operation end to end on the route its key calls for.
//!
//! The app publishes into a second set of items in the shared keychain access group (a
//! [`Backend`] like the store, under another service name), so Swift only moves bytes:
//!
//! | Item | Writer | Content |
//! | --- | --- | --- |
//! | [`item::CONFIG`] | app | [`SharedConfig`]: relay, pinned manifest signer, client id, context |
//! | [`item::MANIFEST`], [`item::MANIFEST_SIG`] | app | The app's last verified manifest |
//! | [`item::LOCAL_KEYS`] | app | Fingerprints this device's YubiKey operates: the local route |
//! | [`item::LIVENESS_SECRET`] | app | The key of the liveness names (`relay_core::store`) |
//! | [`item::SEEN_MANIFEST`], [`item::SEEN_MANIFEST_SIG`] | extension | Its rollback floor |
//!
//! The extension trusts none of it beyond the pinned signer: it verifies the manifest itself
//! (and refuses one older than it has seen), and every response is verified against that
//! manifest as on the relay route.

use std::sync::{Arc, Mutex};

use relay_core::keys::Role;
use relay_core::mechanism::check_operation;
use relay_core::request::{RequestContext, MAX_TTL};
use relay_core::store::{Backend, Liveness, StoreError, Waiters};
use relay_core::{
    verify_manifest, Algorithm, Fingerprint, HardwarePolicy, Manifest, ManifestSigner, Outcome,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::keychain::KeychainAlgorithm;
use crate::local::{Cancel, Events, LocalClient, LocalConfig};
use crate::operation::{self, RunError};
use crate::relay::RelayClient;
use crate::{Clock, Log};

/// The items the app publishes for the extension.
pub mod item {
    pub const CONFIG: &str = "config";
    pub const MANIFEST: &str = "manifest";
    pub const MANIFEST_SIG: &str = "manifest.asc";
    pub const LOCAL_KEYS: &str = "local-keys";
    pub const LIVENESS_SECRET: &str = "liveness-secret";
    pub const SEEN_MANIFEST: &str = "seen-manifest";
    pub const SEEN_MANIFEST_SIG: &str = "seen-manifest.asc";

    /// Every item, for turning the extension off.
    pub const ALL: [&str; 7] = [
        CONFIG,
        MANIFEST,
        MANIFEST_SIG,
        LOCAL_KEYS,
        LIVENESS_SECRET,
        SEEN_MANIFEST,
        SEEN_MANIFEST_SIG,
    ];
}

/// How long a keychain request waits for its answer (keychain plan, step 7: callers waited
/// past 98 s in the prototype).
pub const DEFAULT_TIMEOUT_SECS: u64 = 90;
/// The `consumer` every keychain request carries: CryptoTokenKit doesn't name the caller.
pub const CONSUMER: &str = "keychain";
/// Largest settings item read back: a manifest at its limit plus its signature.
const MAX_SETTING_LEN: usize = relay_core::manifest::MAX_MANIFEST_LEN + 64 * 1024;
/// How long a verified manifest is reused before it is read and verified again.
const RECHECK_SECS: u64 = 30;

/// What the app tells the extension. Public data only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedConfig {
    /// `<device-id>-keychain`.
    pub client_id: String,
    pub relay_url: String,
    pub relay_ca_pem: Option<String>,
    /// The manifest signer's OpenPGP public key, armored: the extension's trust root.
    pub manifest_signer: String,
    /// Testing only: roots that replace Yubico's attestation root.
    pub attestation_roots_pem: Option<String>,
    /// The request's `host`: this device's name.
    pub host: String,
    /// The request's `purpose`.
    pub purpose: String,
    pub timeout_secs: u64,
    pub skew_secs: u64,
}

impl SharedConfig {
    /// The checks the request envelope would make later, so a bad setting fails at open.
    fn check(&self) -> Result<(), String> {
        if self.host.is_empty() || self.host.len() > 255 || self.purpose.len() > 255 {
            return Err("host must be 1 to 255 bytes and purpose at most 255".into());
        }
        if self.timeout_secs == 0 || self.timeout_secs > MAX_TTL {
            return Err(format!("timeout must be 1 to {MAX_TTL} s"));
        }
        Ok(())
    }

    fn policy(&self) -> Result<HardwarePolicy, String> {
        match &self.attestation_roots_pem {
            None => Ok(HardwarePolicy::yubico()),
            Some(pem) => {
                let roots = relay_core::hw_attestation::certificates_from_pem(pem.as_bytes())
                    .map_err(|e| e.to_string())?;
                HardwarePolicy::with_roots(roots).map_err(|e| e.to_string())
            }
        }
    }
}

/// One key item of the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenKey {
    /// The manifest fingerprint: the item's object id.
    pub fingerprint: String,
    pub label: String,
    pub role: Role,
    pub algorithm: Algorithm,
    /// The public key as `SecKeyCreateWithData` takes it (`PublicKey::sec_key_data`).
    pub public_key: Vec<u8>,
    pub key_size_bits: u32,
    /// Leaf first; empty for a bare key, or when the leaf has expired.
    pub certificates: Vec<Vec<u8>>,
    /// What `supports` answers yes to.
    pub algorithms: Vec<KeychainAlgorithm>,
}

/// The token's keys at `now` (docs/cryptotokenkit.md, "The token"): the manifest's `sign`,
/// `auth` and `encrypt` keys the keychain can hold, never `attest` keys. None at all when the
/// manifest revokes this client (Errors: "the token is emptied").
pub fn token_keys(m: &Manifest, own: &Fingerprint, now: u64) -> Vec<TokenKey> {
    if m.client_revoked(own) {
        return Vec::new();
    }
    m.keys
        .iter()
        .filter(|k| matches!(k.role, Role::Sign | Role::Auth | Role::Encrypt))
        .filter_map(|k| {
            let public_key = k.public_key.sec_key_data()?;
            let key_size_bits = match k.algorithm {
                Algorithm::P256 => 256,
                Algorithm::P384 => 384,
                a => a.rsa_modulus_len()? as u32 * 8,
            };
            let algorithms: Vec<_> = KeychainAlgorithm::ALL
                .into_iter()
                .filter(|a| a.supports(k.key_use()))
                .collect();
            if algorithms.is_empty() {
                return None;
            }
            Some(TokenKey {
                fingerprint: k.fingerprint.as_str().to_string(),
                label: k.label.clone(),
                role: k.role,
                algorithm: k.algorithm,
                public_key,
                key_size_bits,
                certificates: relay_core::certificates::presentable(&k.certificates, now).to_vec(),
                algorithms,
            })
        })
        .collect()
}

/// The app's side: write what the extension needs. The liveness secret is made on first use
/// and kept after that; every other item is replaced.
pub fn publish(
    settings: &dyn Backend,
    cfg: &SharedConfig,
    manifest: &[u8],
    signature: &[u8],
    local_keys: &[Fingerprint],
) -> Result<(), String> {
    cfg.check()?;
    let e = |e: StoreError| e.to_string();
    if settings.read(item::LIVENESS_SECRET).map_err(e)?.is_none() {
        let s = relay_core::store::new_liveness_secret();
        settings.create(item::LIVENESS_SECRET, &*s).map_err(e)?;
    }
    let local: Vec<&str> = local_keys.iter().map(|f| f.as_str()).collect();
    settings
        .write(item::CONFIG, &to_json(cfg))
        .and_then(|_| settings.write(item::MANIFEST, manifest))
        .and_then(|_| settings.write(item::MANIFEST_SIG, signature))
        .and_then(|_| settings.write(item::LOCAL_KEYS, &to_json(&local)))
        .map_err(e)
}

/// The app's side, when the extension is turned off: remove every item it published.
pub fn withdraw(settings: &dyn Backend) -> Result<(), String> {
    for name in item::ALL {
        settings.delete(name).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn to_json<T: Serialize + ?Sized>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).expect("plain data serializes")
}

/// What a keychain operation returns instead of a result (docs/cryptotokenkit.md, "Errors").
/// Swift maps each to a `TKError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    /// The key can't do this algorithm (`supports` says no): never asked.
    Unsupported,
    /// The input doesn't fit the algorithm (a digest of the wrong length): never asked.
    BadInput,
    /// A signed denial, or no answer before `expires_at`: `TKError.canceledByUser`.
    Canceled,
    /// The relay, the store or the client key failed, or the approver reported a card error:
    /// `TKError.communicationError`.
    Communication,
    /// The response failed verification: `TKError.corruptedData`.
    Corrupted,
}

impl From<RunError> for TokenError {
    fn from(e: RunError) -> Self {
        match e {
            // The request was checked before it was built, so this is the response.
            RunError::Rejected(_) => TokenError::Corrupted,
            RunError::Device => TokenError::Communication,
            RunError::Canceled | RunError::Refused(Outcome::Denied(_)) => TokenError::Canceled,
            RunError::Refused(_) => TokenError::Communication,
        }
    }
}

struct Verified {
    bytes: Vec<u8>,
    manifest: Manifest,
    checked_at: u64,
}

/// The extension's token: answers `supports` and runs operations.
pub struct KeychainToken {
    settings: Arc<dyn Backend>,
    cfg: SharedConfig,
    signer: ManifestSigner,
    policy: HardwarePolicy,
    own: Fingerprint,
    clock: Arc<dyn Clock>,
    log: Arc<dyn Log>,
    local: LocalClient,
    relay: RelayClient,
    verified: Mutex<Option<Verified>>,
}

impl KeychainToken {
    /// Read what the app published. Makes no connection.
    pub fn open(
        settings: Arc<dyn Backend>,
        store: Arc<dyn Backend>,
        liveness: Arc<dyn Liveness>,
        key: Arc<dyn relay_core::signing::DeviceSigner>,
        clock: Arc<dyn Clock>,
        log: Arc<dyn Log>,
        events: Option<Arc<dyn Events>>,
    ) -> Result<Self, String> {
        let read = |name: &str| -> Result<Vec<u8>, String> {
            read_setting(&*settings, name)?
                .ok_or_else(|| format!("the app hasn't published {name}: turn the keychain on"))
        };
        let cfg: SharedConfig =
            serde_json::from_slice(&read(item::CONFIG)?).map_err(|e| format!("config: {e}"))?;
        cfg.check()?;
        let secret: Zeroizing<Vec<u8>> = Zeroizing::new(read(item::LIVENESS_SECRET)?);
        let secret: &[u8; 32] = secret[..]
            .try_into()
            .map_err(|_| "the liveness secret isn't 32 bytes".to_string())?;
        let signer = ManifestSigner::from_bytes(cfg.manifest_signer.as_bytes())
            .map_err(|e| e.to_string())?;
        let policy = cfg.policy()?;
        let own = key.public_key().fingerprint().clone();
        let relay = RelayClient::new(
            &cfg.relay_url,
            cfg.relay_ca_pem.as_deref().map(str::as_bytes),
            key.clone(),
            clock.clone(),
            log.clone(),
        )?;
        let mut lc = LocalConfig::new(&cfg.client_id, cfg.timeout_secs);
        lc.skew_secs = cfg.skew_secs;
        let local = LocalClient::new(
            store,
            Waiters::new(liveness, secret),
            key,
            clock.clone(),
            log.clone(),
            events,
            lc,
        );
        Ok(KeychainToken {
            settings,
            cfg,
            signer,
            policy,
            own,
            clock,
            log,
            local,
            relay,
            verified: Mutex::new(None),
        })
    }

    /// The published manifest, verified here with the pinned signer, against the newest one
    /// this extension has seen. A rolled-back or invalid one falls back to that copy while it
    /// is valid.
    pub fn manifest(&self) -> Result<Manifest, String> {
        let now = self.clock.now();
        let bytes = read_setting(&*self.settings, item::MANIFEST)?.unwrap_or_default();
        {
            let v = self.verified.lock().expect("lock");
            if let Some(v) = v.as_ref() {
                if v.bytes == bytes && now.saturating_sub(v.checked_at) < RECHECK_SECS {
                    return Ok(v.manifest.clone());
                }
            }
        }
        let verify = |m: &[u8], s: &[u8], floor: Option<&Manifest>| {
            verify_manifest(
                m,
                s,
                &self.signer,
                &self.policy,
                floor,
                now,
                self.cfg.skew_secs,
            )
        };
        let seen = match (
            read_setting(&*self.settings, item::SEEN_MANIFEST)?,
            read_setting(&*self.settings, item::SEEN_MANIFEST_SIG)?,
        ) {
            (Some(m), Some(s)) => verify(&m, &s, None).ok(),
            _ => None,
        };
        let sig = read_setting(&*self.settings, item::MANIFEST_SIG)?.unwrap_or_default();
        let m = match verify(&bytes, &sig, seen.as_ref()) {
            Ok(m) => {
                if seen.as_ref().map(|s| s.bytes()) != Some(m.bytes()) {
                    let w = self
                        .settings
                        .write(item::SEEN_MANIFEST, m.bytes())
                        .and_then(|_| self.settings.write(item::SEEN_MANIFEST_SIG, &sig));
                    if let Err(e) = w {
                        self.log.warn(&format!("keeping the manifest floor: {e}"));
                    }
                }
                m
            }
            Err(e) => match seen {
                Some(s) => {
                    self.log.warn(&format!(
                        "published manifest rejected ({e}); using the last one seen"
                    ));
                    s
                }
                None => return Err(format!("published manifest rejected: {e}")),
            },
        };
        *self.verified.lock().expect("lock") = Some(Verified {
            bytes,
            manifest: m.clone(),
            checked_at: now,
        });
        Ok(m)
    }

    /// The token's keys now, from the manifest the extension verified.
    pub fn keys(&self) -> Vec<TokenKey> {
        match self.manifest() {
            Ok(m) => token_keys(&m, &self.own, self.clock.now()),
            Err(e) => {
                self.log.warn(&e);
                Vec::new()
            }
        }
    }

    /// CryptoTokenKit's `supports`: whether the key `fingerprint` takes `alg`.
    pub fn supports(&self, fingerprint: &str, alg: KeychainAlgorithm) -> bool {
        self.keys()
            .iter()
            .any(|k| k.fingerprint == fingerprint && k.algorithms.contains(&alg))
    }

    /// One keychain operation: checked here first, then asked on the local route when this
    /// device's YubiKey operates the key, otherwise through the relay. The result comes back
    /// in `alg`'s format.
    pub fn run(
        &self,
        fingerprint: &str,
        alg: KeychainAlgorithm,
        data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, TokenError> {
        self.run_until(fingerprint, alg, data, &Cancel::new())
    }

    /// [`Self::run`], given up on the local route once `cancel` is set (the caller's token
    /// session has ended): see [`LocalClient::run_until`]. On the relay route the request is
    /// already at the relay, which has no liveness, so the call waits as before.
    pub fn run_until(
        &self,
        fingerprint: &str,
        alg: KeychainAlgorithm,
        data: &[u8],
        cancel: &Cancel,
    ) -> Result<Zeroizing<Vec<u8>>, TokenError> {
        let m = self.manifest().map_err(|e| {
            self.log.error(&e);
            TokenError::Communication
        })?;
        if m.client_revoked(&self.own) {
            self.log.warn(&format!(
                "this client's key {} is in the manifest's revoked_clients",
                self.own
            ));
            return Err(TokenError::Canceled);
        }
        let fp = Fingerprint::parse(fingerprint).map_err(|_| TokenError::Unsupported)?;
        let key = m
            .key(&fp)
            .filter(|k| matches!(k.role, Role::Sign | Role::Auth | Role::Encrypt))
            .ok_or(TokenError::Unsupported)?
            .clone();
        if !alg.supports(key.key_use()) {
            return Err(TokenError::Unsupported);
        }
        let (op, mechanism) = alg
            .mechanism(key.algorithm)
            .map_err(|_| TokenError::Unsupported)?;
        let input = alg.input(data).map_err(|_| TokenError::BadInput)?;
        check_operation(key.key_use(), op, &mechanism, &input).map_err(|_| TokenError::BadInput)?;
        let ctx = RequestContext {
            host: self.cfg.host.clone(),
            purpose: self.cfg.purpose.clone(),
            consumer: CONSUMER.into(),
        };
        let result = if self.is_local(&fp) {
            self.local
                .run_until(&m, &key, op, mechanism, input, ctx, cancel)
        } else {
            operation::run(
                &self.relay,
                &m,
                &self.cfg.client_id,
                &key,
                op,
                mechanism,
                input,
                ctx,
                self.cfg.timeout_secs,
                self.cfg.skew_secs,
            )
        }?;
        alg.output(key.algorithm, result).map_err(|e| {
            self.log
                .error(&format!("result in the keychain's format: {e}"));
            TokenError::Corrupted
        })
    }

    /// Whether this device's YubiKey operates `fp`, as the app last published.
    fn is_local(&self, fp: &Fingerprint) -> bool {
        let list = match read_setting(&*self.settings, item::LOCAL_KEYS) {
            Ok(Some(b)) => serde_json::from_slice::<Vec<String>>(&b).unwrap_or_else(|e| {
                self.log.warn(&format!("local key list: {e}"));
                Vec::new()
            }),
            Ok(None) => Vec::new(),
            Err(e) => {
                self.log.warn(&e);
                Vec::new()
            }
        };
        list.iter().any(|f| f == fp.as_str())
    }
}

fn read_setting(settings: &dyn Backend, name: &str) -> Result<Option<Vec<u8>>, String> {
    match settings.read(name) {
        Ok(Some(v)) if v.len() > MAX_SETTING_LEN => Err(format!("{name}: {} bytes", v.len())),
        Ok(v) => Ok(v),
        Err(e) => Err(e.to_string()),
    }
}
