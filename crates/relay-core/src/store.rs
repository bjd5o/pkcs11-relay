//! The keychain extension's shared store (docs/cryptotokenkit.md, "The shared store"): how the
//! extension and this device's approver app hand a local operation to each other.
//!
//! The store is a set of named items in a keychain access group both binaries share; Swift
//! implements [`Backend`] with `SecItem` calls, and the tests use [`MemoryBackend`]. Items hold
//! only what the relay sees on the relay route, and each has a single writer:
//!
//! | Item | Writer | Content |
//! | --- | --- | --- |
//! | `<req_id>.request` | extension | The signed request envelope |
//! | `<req_id>.response` | app | The signed response envelope, its result sealed to the reply key |
//!
//! Whether the extension is still waiting isn't in the store: it sets a Unix time as the state
//! of a Darwin notification name ([`Liveness`], through [`Waiters`]) and refreshes it while it
//! waits. The notification namespace is global and `req_id` travels through the relay, so
//! the name is an HMAC of the `req_id` under a secret only the app and the extension hold
//! ([`liveness_name`]): another process can't find or guess it.
//!
//! Records are named by the request's random `req_id`, so two processes never contend for one
//! name and a restarted extension simply makes a new request; its predecessor's goes stale and
//! is never run. Repeats of one operation are recognised within a process by
//! [`operation_key`]. Everything read back is untrusted: requests go through the approver's
//! `check_request`, responses through `verify_response`, and this module only parses names,
//! caps sizes and reads liveness marks. No clock here: every check takes `now`.

use std::collections::BTreeMap;
use std::sync::Mutex;

use hmac::{KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::keys::Fingerprint;
use crate::mechanism::Mechanism;
use crate::request::SignedRequest;

/// A liveness time older than this, or this far in the future, is dead (keychain plan,
/// Decision 2).
pub const STALE_AFTER_SECS: u64 = 5;
/// How long a record outlives its request's `expires_at` before cleanup removes it.
pub const GRACE_SECS: u64 = 30;
/// Largest request or response item read back (the CBOR decoder's own limit).
pub const MAX_ITEM_LEN: usize = crate::cbor::MAX_MESSAGE_LEN;

/// Domain separation for [`operation_key`].
const OPERATION_CONTEXT: &[u8] = b"pkcs11-relay/v1/keychain-operation";
/// Domain separation for [`liveness_name`].
const LIVENESS_CONTEXT: &[u8] = b"pkcs11-relay/v1/keychain-liveness";
/// The start of every liveness name.
pub const LIVENESS_PREFIX: &str = "pkcs11-relay.keychain.alive.";

/// Which item of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ItemKind {
    Request,
    Response,
}

impl ItemKind {
    fn suffix(self) -> &'static str {
        match self {
            ItemKind::Request => "request",
            ItemKind::Response => "response",
        }
    }
}

/// An item's name: `<req_id as 32 lowercase hex digits>.<kind>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ItemName {
    pub req_id: [u8; 16],
    pub kind: ItemKind,
}

impl ItemName {
    pub fn new(req_id: [u8; 16], kind: ItemKind) -> Self {
        ItemName { req_id, kind }
    }

    /// `None` for anything that isn't exactly a name this module writes.
    pub fn parse(s: &str) -> Option<Self> {
        let (id, suffix) = s.split_once('.')?;
        if id.len() != 32 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let kind = [ItemKind::Request, ItemKind::Response]
            .into_iter()
            .find(|k| k.suffix() == suffix)?;
        let mut req_id = [0u8; 16];
        hex::decode_to_slice(id, &mut req_id).ok()?;
        Some(ItemName { req_id, kind })
    }
}

impl std::fmt::Display for ItemName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", hex::encode(self.req_id), self.kind.suffix())
    }
}

/// What identifies one operation for repeats within the extension (design: "Answering
/// repeats"): SHA-256 over a context string, then the key fingerprint, the mechanism with its
/// parameters, and the input, each prefixed with its length as a 4-byte big-endian number, so
/// two different triples can't share a key.
pub fn operation_key(key: &Fingerprint, mechanism: &Mechanism, input: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut part = |b: &[u8]| {
        h.update((b.len() as u32).to_be_bytes());
        h.update(b);
    };
    part(OPERATION_CONTEXT);
    part(key.as_str().as_bytes());
    part(&mechanism.to_cbor().encode());
    part(input);
    h.finalize().into()
}

/// Whether a liveness time set at `waiting_at` still shows a waiting extension at `now`.
pub fn is_live(waiting_at: u64, now: u64) -> bool {
    now.saturating_sub(waiting_at) <= STALE_AFTER_SECS
        && waiting_at <= now.saturating_add(STALE_AFTER_SECS)
}

/// A failure of the store itself: the keychain refused, or an item was unreadable. Never used
/// for "already exists", which [`Backend::create`] reports as `Ok(false)`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("shared store: {0}")]
pub struct StoreError(pub String);

/// The store's items. Implementations must make `create` atomic and exclusive, and report
/// "already exists" only for that case: any other failure is an error (design, "Created
/// atomically").
pub trait Backend: Send + Sync {
    /// Add an item. `Ok(false)` if one with this name exists already.
    fn create(&self, name: &str, value: &[u8]) -> Result<bool, StoreError>;
    /// An item's bytes, or `None` if there is none.
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError>;
    /// Replace an item's bytes, or add it.
    fn write(&self, name: &str, value: &[u8]) -> Result<(), StoreError>;
    /// Remove an item. `Ok(false)` if there was none.
    fn delete(&self, name: &str) -> Result<bool, StoreError>;
    /// Every item's name, whatever wrote it.
    fn list(&self) -> Result<Vec<String>, StoreError>;
}

/// Read an item, refusing one over `cap` bytes as unreadable.
pub fn read_capped(
    b: &dyn Backend,
    name: &ItemName,
    cap: usize,
) -> Result<Option<Vec<u8>>, StoreError> {
    match b.read(&name.to_string())? {
        Some(v) if v.len() > cap => Err(StoreError(format!("{name}: {} bytes", v.len()))),
        v => Ok(v),
    }
}

/// The name whose state shows that the extension behind `req_id` is waiting:
/// [`LIVENESS_PREFIX`] and the hex HMAC-SHA256, keyed with the app's liveness secret, of a
/// context string and `req_id`.
pub fn liveness_name(secret: &[u8; 32], req_id: [u8; 16]) -> String {
    let mut mac = hmac::Hmac::<Sha256>::new_from_slice(secret).expect("HMAC takes any key");
    mac.update(LIVENESS_CONTEXT);
    mac.update(&req_id);
    format!(
        "{LIVENESS_PREFIX}{}",
        hex::encode(mac.finalize().into_bytes())
    )
}

/// Shared state under global names: Darwin notification state in the apps
/// (`notify_register_check`, `notify_set_state`, `notify_get_state`, `notify_cancel`), and
/// [`MemoryLiveness`] in tests.
pub trait Liveness: Send + Sync {
    /// Set `name`'s state, registering it first if this process hasn't.
    fn set(&self, name: &str, value: u64) -> Result<(), StoreError>;
    /// `name`'s state: `None` (or 0) when it was never set or can't be read. Holds no
    /// registration afterwards.
    fn get(&self, name: &str) -> Option<u64>;
    /// This process is done with `name`: drop its registration.
    fn release(&self, name: &str);
}

/// A new liveness secret, made once by the app when the extension is turned on and kept in
/// the shared keychain group.
pub fn new_liveness_secret() -> Zeroizing<[u8; 32]> {
    let mut s = Zeroizing::new([0u8; 32]);
    crate::signing::random_bytes(&mut *s);
    s
}

/// A [`Liveness`] with the app's secret: what each side uses to mark and check requests.
pub struct Waiters {
    state: std::sync::Arc<dyn Liveness>,
    secret: Zeroizing<[u8; 32]>,
}

impl Waiters {
    /// `secret` is copied into memory that is zeroed on drop.
    pub fn new(state: std::sync::Arc<dyn Liveness>, secret: &[u8; 32]) -> Self {
        Waiters {
            state,
            secret: Zeroizing::new(*secret),
        }
    }

    fn name(&self, req_id: [u8; 16]) -> String {
        liveness_name(&self.secret, req_id)
    }

    /// The extension is waiting for `req_id` at `now`.
    pub fn mark(&self, req_id: [u8; 16], now: u64) -> Result<(), StoreError> {
        self.state.set(&self.name(req_id), now)
    }

    /// The extension has stopped waiting for `req_id`.
    pub fn release(&self, req_id: [u8; 16]) {
        self.state.release(&self.name(req_id))
    }

    /// Whether the extension behind `req_id` is still waiting at `now`: its state is set and
    /// fresh.
    pub fn alive(&self, req_id: [u8; 16], now: u64) -> bool {
        self.state
            .get(&self.name(req_id))
            .is_some_and(|w| w != 0 && is_live(w, now))
    }
}

/// [`Liveness`] in memory, for tests.
#[derive(Debug, Default)]
pub struct MemoryLiveness {
    state: Mutex<BTreeMap<String, u64>>,
}

impl MemoryLiveness {
    pub fn new() -> Self {
        Self::default()
    }

    /// The names set and not released.
    pub fn names(&self) -> Vec<String> {
        self.state.lock().expect("lock").keys().cloned().collect()
    }
}

impl Liveness for MemoryLiveness {
    fn set(&self, name: &str, value: u64) -> Result<(), StoreError> {
        self.state.lock().expect("lock").insert(name.into(), value);
        Ok(())
    }

    fn get(&self, name: &str) -> Option<u64> {
        self.state.lock().expect("lock").get(name).copied()
    }

    fn release(&self, name: &str) {
        self.state.lock().expect("lock").remove(name);
    }
}

/// Records grouped from a listing: which items each `req_id` has. Names this module doesn't
/// write are left out (and left alone).
pub fn records(b: &dyn Backend) -> Result<BTreeMap<[u8; 16], Vec<ItemKind>>, StoreError> {
    let mut out: BTreeMap<[u8; 16], Vec<ItemKind>> = BTreeMap::new();
    for n in b.list()? {
        if let Some(name) = ItemName::parse(&n) {
            out.entry(name.req_id).or_default().push(name.kind);
        }
    }
    Ok(out)
}

/// Delete one record's items. Missing items are fine.
pub fn delete_record(b: &dyn Backend, req_id: [u8; 16]) -> Result<(), StoreError> {
    for kind in [ItemKind::Response, ItemKind::Request] {
        b.delete(&ItemName::new(req_id, kind).to_string())?;
    }
    Ok(())
}

/// Remove what nobody will use (design, "Lifetime"): records past their request's
/// `expires_at` plus [`GRACE_SECS`]; records whose request is unreadable or too large; and
/// responses with no request whose extension isn't waiting. Returns how many records it
/// removed.
pub fn sweep(b: &dyn Backend, waiters: &Waiters, now: u64) -> Result<usize, StoreError> {
    let mut removed = 0;
    for (req_id, kinds) in records(b)? {
        let dead = if kinds.contains(&ItemKind::Request) {
            match read_capped(b, &ItemName::new(req_id, ItemKind::Request), MAX_ITEM_LEN) {
                Ok(Some(bytes)) => match SignedRequest::decode(&bytes) {
                    Ok(r) => {
                        r.fields.req_id != req_id
                            || now > r.fields.expires_at.saturating_add(GRACE_SECS)
                    }
                    Err(_) => true,
                },
                Ok(None) => false,
                Err(_) => true,
            }
        } else {
            // Its request is gone: the extension finished or gave up, unless it is still
            // waiting and is about to read the response.
            !waiters.alive(req_id, now)
        };
        if dead {
            delete_record(b, req_id)?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// A [`Backend`] in memory, for tests and for clients without a keychain.
#[derive(Debug, Default)]
pub struct MemoryBackend {
    items: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Backend for MemoryBackend {
    fn create(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        let mut m = self.items.lock().expect("lock");
        if m.contains_key(name) {
            return Ok(false);
        }
        m.insert(name.into(), value.to_vec());
        Ok(true)
    }

    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.items.lock().expect("lock").get(name).cloned())
    }

    fn write(&self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        self.items
            .lock()
            .expect("lock")
            .insert(name.into(), value.to_vec());
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<bool, StoreError> {
        Ok(self.items.lock().expect("lock").remove(name).is_some())
    }

    fn list(&self) -> Result<Vec<String>, StoreError> {
        Ok(self.items.lock().expect("lock").keys().cloned().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_nothing_else_parses() {
        let n = ItemName::new([0xab; 16], ItemKind::Response);
        assert_eq!(n.to_string(), format!("{}.response", "ab".repeat(16)));
        assert_eq!(ItemName::parse(&n.to_string()), Some(n));
        for bad in [
            "",
            "request",
            &format!("{}.request", "AB".repeat(16)),
            &format!("{}.request", "ab".repeat(15)),
            &format!("{}.requests", "ab".repeat(16)),
            &format!("{}.request.x", "ab".repeat(16)),
            &format!("{}x.request", "ab".repeat(16)),
            &format!("{}.waiting", "ab".repeat(16)),
        ] {
            assert_eq!(ItemName::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn liveness_times() {
        let now = 1_000;
        assert!(is_live(now, now));
        assert!(is_live(now - STALE_AFTER_SECS, now));
        assert!(!is_live(now - STALE_AFTER_SECS - 1, now));
        assert!(is_live(now + STALE_AFTER_SECS, now));
        assert!(
            !is_live(now + STALE_AFTER_SECS + 1, now),
            "a mark from the future"
        );
        assert!(!is_live(u64::MAX, now));
    }

    #[test]
    fn operation_keys_separate_their_parts() {
        let fp = crate::signing::SoftwareKey::generate_p256()
            .public_key()
            .fingerprint()
            .clone();
        let a = operation_key(&fp, &Mechanism::Ecdsa, b"ab");
        assert_eq!(a, operation_key(&fp, &Mechanism::Ecdsa, b"ab"));
        assert_ne!(a, operation_key(&fp, &Mechanism::Ecdsa, b"abc"));
        assert_ne!(a, operation_key(&fp, &Mechanism::EcdsaSha256, b"ab"));
        let other = crate::signing::SoftwareKey::generate_p256()
            .public_key()
            .fingerprint()
            .clone();
        assert_ne!(a, operation_key(&other, &Mechanism::Ecdsa, b"ab"));
        let oaep = |label: &[u8]| Mechanism::RsaPkcsOaep {
            label: label.to_vec(),
        };
        assert_ne!(
            operation_key(&fp, &oaep(b"x"), b"y"),
            operation_key(&fp, &oaep(b""), b"xy")
        );
    }

    #[test]
    fn create_is_exclusive() {
        let b = MemoryBackend::new();
        assert!(b.create("x", b"1").unwrap());
        assert!(!b.create("x", b"2").unwrap());
        assert_eq!(b.read("x").unwrap(), Some(b"1".to_vec()));
    }

    fn waiters(secret: u8) -> (std::sync::Arc<MemoryLiveness>, Waiters) {
        let l = std::sync::Arc::new(MemoryLiveness::new());
        (l.clone(), Waiters::new(l, &[secret; 32]))
    }

    #[test]
    fn liveness_names_are_keyed() {
        let id = [3u8; 16];
        let n = liveness_name(&[1; 32], id);
        assert!(n.starts_with(LIVENESS_PREFIX));
        assert_eq!(n.len(), LIVENESS_PREFIX.len() + 64);
        assert!(!n.contains(&hex::encode(id)), "the req_id doesn't show");
        assert_eq!(n, liveness_name(&[1; 32], id));
        assert_ne!(n, liveness_name(&[2; 32], id), "another secret");
        assert_ne!(n, liveness_name(&[1; 32], [4; 16]), "another request");
    }

    #[test]
    fn waiters_mark_check_and_release() {
        let (state, w) = waiters(1);
        let (_, other) = waiters(2);
        let id = [5u8; 16];
        assert!(!w.alive(id, 100), "never set");
        w.mark(id, 100).unwrap();
        assert!(w.alive(id, 100 + STALE_AFTER_SECS));
        assert!(!w.alive(id, 101 + STALE_AFTER_SECS), "stale");
        assert!(!other.alive(id, 100), "another secret looks elsewhere");
        state.set(&liveness_name(&[1; 32], id), 0).unwrap();
        assert!(!w.alive(id, 0), "0 is unset");
        w.mark(id, 100).unwrap();
        w.release(id);
        assert!(!w.alive(id, 100));
    }

    #[test]
    fn oversized_and_odd_items() {
        let b = MemoryBackend::new();
        let (_, w) = waiters(1);
        let big = ItemName::new([7u8; 16], ItemKind::Request);
        b.write(&big.to_string(), &vec![0; MAX_ITEM_LEN + 1])
            .unwrap();
        assert!(read_capped(&b, &big, MAX_ITEM_LEN).is_err());
        // A response with no request: kept while its extension waits, then removed.
        let orphan = [8u8; 16];
        b.write(&ItemName::new(orphan, ItemKind::Response).to_string(), b"r")
            .unwrap();
        w.mark(orphan, 100).unwrap();
        b.write("someone-else's item", b"x").unwrap();
        assert_eq!(records(&b).unwrap().len(), 2);
        assert_eq!(sweep(&b, &w, 100).unwrap(), 1, "the oversized request");
        assert_eq!(sweep(&b, &w, 100 + STALE_AFTER_SECS + 1).unwrap(), 1);
        assert_eq!(b.list().unwrap(), ["someone-else's item"], "left alone");
    }
}
