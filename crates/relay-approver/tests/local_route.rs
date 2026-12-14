//! The keychain extension's local route end to end: `relay_client::local` (the extension) and
//! `relay_approver::local` (the app) over one in-memory store, with the software card. Every
//! answer the extension accepts went through `verify_response`.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use relay_approver::{
    local, ApproverError, Checked, Engine, EngineConfig, PairingView, PendingRequest,
};
use relay_client::local::{Cancel, Events, LocalClient, LocalConfig, RunResult};
use relay_client::operation::RunError;
use relay_client::{Clock, Level, Log};
use relay_core::manifest::{DraftKey, ManifestDraft};
use relay_core::piv::Slot;
use relay_core::request::RequestContext;
use relay_core::response::{Outcome, Reason};
use relay_core::signing::SoftwareKey;
use relay_core::store::{
    Backend, ItemKind, ItemName, MemoryBackend, MemoryLiveness, StoreError, Waiters, GRACE_SECS,
    STALE_AFTER_SECS,
};
use relay_core::{Algorithm, Manifest, ManifestKey, Mechanism, Op, PublicKey, Role};
use relay_softcard::SoftCard;

const NOW: u64 = 1_800_000_000;
const PIN: &[u8] = b"123456";
const CLIENT: &str = "phone-keychain";
const TIMEOUT: u64 = 90;

struct ManualClock(AtomicU64);

impl Clock for ManualClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl ManualClock {
    fn advance(&self, secs: u64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}

struct Quiet;

impl Log for Quiet {
    fn log(&self, _: Level, _: &str) {}
}

#[derive(Default)]
struct Created(AtomicUsize);

impl Events for Created {
    fn request_created(&self, _req_id: &str, _key_label: &str) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct Fx {
    card: SoftCard,
    manifest: Manifest,
    engine: Engine,
    client: Arc<SoftwareKey>,
    store: Arc<MemoryBackend>,
    /// The Darwin notification state both sides share, and the app's liveness secret.
    liveness: Arc<MemoryLiveness>,
    secret: [u8; 32],
    /// The app's queue for the relay's log.
    audit: relay_approver::audit_queue::AuditQueue,
    clock: Arc<ManualClock>,
    created: Arc<Created>,
    sign_pk: PublicKey,
}

/// An enrolled approver that paired the keychain client for `sign` and `ecdh`.
fn fixture() -> Fx {
    let mut card = SoftCard::new(PIN);
    let slot = |s| Slot::new(s).unwrap();
    let attest = card.generate(slot(0x95), Algorithm::P256);
    let sign = card.generate(slot(0x9c), Algorithm::P256);
    let ecdh = card.generate(slot(0x9d), Algorithm::P256);
    let key =
        |role, label: &str, id: u8, pk: PublicKey| DraftKey::new(role, label, vec![id], "yk", pk);
    let draft = ManifestDraft {
        version: 1,
        issued_at: NOW - 100,
        valid_until: NOW + 86_400 * 30,
        keys: vec![
            key(Role::Attest, "attest", 0x10, attest),
            key(Role::Sign, "sign", 0x11, sign.clone()),
            key(Role::Encrypt, "ecdh", 0x12, ecdh.clone()),
        ],
        ..Default::default()
    };
    let manifest = Manifest::from_json_unverified(&draft.to_json().unwrap()).unwrap();
    let client = Arc::new(SoftwareKey::generate_dual());
    let engine = Engine::new(
        EngineConfig {
            device_id: "phone".into(),
            attestation_window_secs: 86_400,
            skew_secs: 60,
            renew_attestation: false,
            rate_limit: Some(relay_approver::RateLimit::default()),
            pin_latch_at: relay_approver::PIN_LATCH_LAST_TRY,
        },
        manifest.clone(),
        Arc::new(SoftwareKey::generate_dual()),
    );
    engine.discover(&mut card).unwrap();
    engine.attest(&mut card, PIN, NOW, NOW + 86_400).unwrap();
    let view = PairingView {
        client_id: CLIENT.into(),
        host: "phone".into(),
        public_key: client.public_key(),
        code: relay_core::pairing::pairing_code(client.public_key().spki()),
    };
    engine
        .pairing_approval(
            &view,
            &[sign.fingerprint().clone(), ecdh.fingerprint().clone()],
            7 * 86_400,
            &mut card,
            PIN,
            NOW,
        )
        .unwrap();
    Fx {
        card,
        manifest,
        engine,
        client,
        store: Arc::new(MemoryBackend::new()),
        liveness: Arc::new(MemoryLiveness::new()),
        secret: [0x5e; 32],
        audit: relay_approver::audit_queue::AuditQueue::open(&{
            let mut b = [0u8; 8];
            relay_core::signing::random_bytes(&mut b);
            std::env::temp_dir().join(format!("relay-local-route-{}", hex::encode(b)))
        })
        .unwrap(),
        clock: Arc::new(ManualClock(AtomicU64::new(NOW + 10))),
        created: Arc::new(Created::default()),
        sign_pk: sign,
    }
}

impl Fx {
    fn waiters(&self) -> Waiters {
        Waiters::new(self.liveness.clone(), &self.secret)
    }

    fn extension_with(&self, store: Arc<dyn Backend>) -> Arc<LocalClient> {
        let mut cfg = LocalConfig::new(CLIENT, TIMEOUT);
        cfg.poll = Duration::from_millis(5);
        Arc::new(LocalClient::new(
            store,
            self.waiters(),
            self.client.clone(),
            self.clock.clone(),
            Arc::new(Quiet),
            Some(self.created.clone()),
            cfg,
        ))
    }

    fn extension(&self) -> Arc<LocalClient> {
        self.extension_with(self.store.clone())
    }

    fn key(&self, label: &str) -> ManifestKey {
        self.manifest
            .keys
            .iter()
            .find(|k| k.label == label)
            .unwrap()
            .clone()
    }

    fn now(&self) -> u64 {
        self.clock.now()
    }

    /// Run one operation on the extension's own thread.
    fn call(
        &self,
        ext: &Arc<LocalClient>,
        label: &str,
        op: Op,
        mech: Mechanism,
        input: &[u8],
    ) -> JoinHandle<RunResult> {
        self.call_until(ext, label, op, mech, input, &Cancel::new())
    }

    /// [`Self::call`] from a token session that `cancel` ends.
    fn call_until(
        &self,
        ext: &Arc<LocalClient>,
        label: &str,
        op: Op,
        mech: Mechanism,
        input: &[u8],
        cancel: &Cancel,
    ) -> JoinHandle<RunResult> {
        let (ext, manifest, key, input, cancel) = (
            ext.clone(),
            self.manifest.clone(),
            self.key(label),
            input.to_vec(),
            cancel.clone(),
        );
        std::thread::spawn(move || {
            ext.run_until(
                &manifest,
                &key,
                op,
                mech,
                input,
                RequestContext {
                    host: "phone".into(),
                    purpose: "Keychain on phone".into(),
                    consumer: "keychain".into(),
                },
                &cancel,
            )
        })
    }

    fn sign_until(&self, ext: &Arc<LocalClient>, msg: &[u8], c: &Cancel) -> JoinHandle<RunResult> {
        self.call_until(ext, "sign", Op::Sign, Mechanism::EcdsaSha256, msg, c)
    }

    /// Wait until the store and the liveness names are empty.
    fn withdrawn(&self) {
        let start = Instant::now();
        while !self.store.list().unwrap().is_empty() || !self.liveness.names().is_empty() {
            assert!(start.elapsed() < Duration::from_secs(10), "never withdrawn");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn sign(&self, ext: &Arc<LocalClient>, msg: &[u8]) -> JoinHandle<RunResult> {
        self.call(ext, "sign", Op::Sign, Mechanism::EcdsaSha256, msg)
    }

    /// Wait until `n` requests are listed.
    fn listed(&self, n: usize) -> Vec<local::Waiting> {
        let start = Instant::now();
        loop {
            let w = local::pending(&*self.store, &self.waiters(), self.now()).unwrap();
            if w.len() >= n {
                return w;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "never listed");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The app's view of the first waiting request.
    fn shown(&self) -> PendingRequest {
        let w = self.listed(1).remove(0);
        match self.engine.check_request(&w.request, self.now()).unwrap() {
            Checked::Show(p) => *p,
            Checked::Rejected(r) => panic!("rejected: {}", r.why),
        }
    }

    fn approve(&mut self, p: &PendingRequest) -> Result<relay_approver::Approval, ApproverError> {
        let clock = self.clock.clone();
        local::approve(
            &self.engine,
            &*self.store,
            &self.waiters(),
            &self.audit,
            p,
            &mut self.card,
            PIN,
            &|| clock.now(),
        )
    }

    fn verify_sig(&self, msg: &[u8], sig: &[u8]) {
        use p256::ecdsa::signature::Verifier;
        let vk =
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&self.sign_pk.ec_point().unwrap()).unwrap();
        vk.verify(msg, &p256::ecdsa::Signature::from_slice(sig).unwrap())
            .unwrap();
    }

    fn store_is_empty(&self) {
        assert_eq!(self.store.list().unwrap(), Vec::<String>::new());
        assert_eq!(self.liveness.names(), Vec::<String>::new(), "released");
    }
}

fn general_authenticates(card: &SoftCard) -> usize {
    card.log.iter().filter(|a| a.get(1) == Some(&0x87)).count()
}

#[test]
fn an_approved_signature_reaches_the_extension_and_answers_repeats() {
    let mut f = fixture();
    let ext = f.extension();
    let call = f.sign(&ext, b"a commit");
    let p = f.shown();
    assert_eq!(p.view.claims.consumer, "keychain");
    let a = f.approve(&p).unwrap();
    assert!(a.approved);
    let sig = call.join().unwrap().unwrap();
    f.verify_sig(b"a commit", &sig);
    f.store_is_empty();

    // A repeat within the window: the same signature, no new request.
    let again = f.sign(&ext, b"a commit").join().unwrap().unwrap();
    assert_eq!(*again, *sig);
    assert_eq!(f.created.0.load(Ordering::SeqCst), 1);
    // After it, or with another input, it asks again.
    f.clock.advance(11);
    let later = f.sign(&ext, b"a commit");
    f.listed(1);
    assert_eq!(f.created.0.load(Ordering::SeqCst), 2);
    let p = f.shown();
    local::deny(&f.engine, &*f.store, &f.audit, &p, f.now()).unwrap();
    assert!(later.join().unwrap().is_err());
}

#[test]
fn repeats_while_pending_share_one_request() {
    let mut f = fixture();
    let ext = f.extension();
    let first = f.sign(&ext, b"tag v1");
    f.listed(1);
    let second = f.sign(&ext, b"tag v1");
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(f.listed(1).len(), 1, "one request for both calls");
    let p = f.shown();
    f.approve(&p).unwrap();
    let (a, b) = (
        first.join().unwrap().unwrap(),
        second.join().unwrap().unwrap(),
    );
    assert_eq!(*a, *b);
    assert_eq!(f.created.0.load(Ordering::SeqCst), 1);
}

#[test]
fn a_denial_answers_repeats_until_the_request_expires() {
    let f = fixture();
    let ext = f.extension();
    let call = f.sign(&ext, b"m");
    let p = f.shown();
    local::deny(&f.engine, &*f.store, &f.audit, &p, f.now()).unwrap();
    let denied = |r: RunResult| {
        matches!(
            r,
            Err(RunError::Refused(Outcome::Denied(Some(Reason::UserDenied))))
        )
    };
    assert!(denied(call.join().unwrap()));
    assert!(denied(f.sign(&ext, b"m").join().unwrap()));
    assert_eq!(f.created.0.load(Ordering::SeqCst), 1);
    f.clock.advance(TIMEOUT + 1);
    let fresh = f.sign(&ext, b"m");
    f.listed(1);
    assert_eq!(
        f.created.0.load(Ordering::SeqCst),
        2,
        "asked again after expiry"
    );
    f.clock.advance(TIMEOUT + 1);
    assert!(matches!(fresh.join().unwrap(), Err(RunError::Canceled)));
}

#[test]
fn a_key_exchange_is_asked_again_and_never_kept() {
    let mut f = fixture();
    let ext = f.extension();
    let peer = SoftwareKey::generate_p256()
        .public_key()
        .ec_point()
        .unwrap();
    let ecdh =
        || Mechanism::ecdh_from_pkcs11(relay_core::mechanism::ckm::CKD_NULL, vec![], 32).unwrap();
    for n in 1..=2 {
        let call = f.call(&ext, "ecdh", Op::Derive, ecdh(), &peer);
        let p = f.shown();
        f.approve(&p).unwrap();
        assert_eq!(call.join().unwrap().unwrap().len(), 32);
        assert_eq!(f.created.0.load(Ordering::SeqCst), n, "each derive asks");
    }
    f.store_is_empty();
}

#[test]
fn an_unanswered_request_expires_and_is_removed() {
    let f = fixture();
    let ext = f.extension();
    let call = f.sign(&ext, b"m");
    f.listed(1);
    f.clock.advance(TIMEOUT);
    assert!(matches!(call.join().unwrap(), Err(RunError::Canceled)));
    f.store_is_empty();
}

/// A killed extension leaves its request with a liveness time nobody refreshes: never listed, and
/// removed once expired.
#[test]
fn a_killed_extensions_request_is_never_run() {
    let f = fixture();
    let ext = f.extension();
    let call = f.sign(&ext, b"m");
    let w = f.listed(1).remove(0);
    // "Kill" it: put its request back after it ends, with its last liveness time.
    let request = w.request.clone();
    f.clock.advance(TIMEOUT);
    assert!(call.join().unwrap().is_err());
    let at = NOW + 10;
    f.store
        .write(
            &ItemName::new(w.req_id, ItemKind::Request).to_string(),
            &request,
        )
        .unwrap();
    let waiters = f.waiters();
    waiters.mark(w.req_id, at).unwrap();
    // Still fresh at the time it was set…
    assert_eq!(local::pending(&*f.store, &waiters, at).unwrap().len(), 1);
    // …gone from the list once it is stale, and from the store after expiry.
    assert!(
        local::pending(&*f.store, &waiters, at + STALE_AFTER_SECS + 1)
            .unwrap()
            .is_empty()
    );
    assert!(!f.store.list().unwrap().is_empty());
    local::pending(&*f.store, &waiters, at + TIMEOUT + GRACE_SECS + 1).unwrap();
    // An app with another secret looks under other names: nothing is waiting for it.
    waiters.mark(w.req_id, at).unwrap();
    f.store
        .write(
            &ItemName::new(w.req_id, ItemKind::Request).to_string(),
            &request,
        )
        .unwrap();
    let stranger = Waiters::new(f.liveness.clone(), &[1; 32]);
    assert!(local::pending(&*f.store, &stranger, at).unwrap().is_empty());
    f.store
        .delete(&ItemName::new(w.req_id, ItemKind::Request).to_string())
        .unwrap();
    waiters.release(w.req_id);
    f.store_is_empty();
}

#[test]
fn a_caller_gone_while_listed_is_withdrawn() {
    // Device gate check 4: the extension outlives its caller, so its liveness stays fresh;
    // the end of the caller's token session withdraws the request instead.
    let f = fixture();
    let ext = f.extension();
    let sessions = f.card.sessions;
    let gone = Cancel::new();
    let call = f.sign_until(&ext, b"m", &gone);
    f.listed(1);
    gone.cancel();
    assert!(matches!(call.join().unwrap(), Err(RunError::Canceled)));
    f.withdrawn();
    assert!(local::pending(&*f.store, &f.waiters(), f.now())
        .unwrap()
        .is_empty());
    assert_eq!(f.card.sessions, sessions, "the card was never used");
}

#[test]
fn a_caller_gone_while_on_screen_is_refused_before_the_card() {
    let mut f = fixture();
    let ext = f.extension();
    let gone = Cancel::new();
    let call = f.sign_until(&ext, b"m", &gone);
    let p = f.shown();
    gone.cancel();
    assert!(matches!(call.join().unwrap(), Err(RunError::Canceled)));
    let sessions = f.card.sessions;
    let e = f.approve(&p).unwrap_err();
    assert!(matches!(e, ApproverError::Abandoned), "{e}");
    assert_eq!(f.card.sessions, sessions, "the card was never used");
    f.store_is_empty();
}

#[test]
fn a_repeat_keeps_the_request_while_any_caller_waits() {
    let mut f = fixture();
    let ext = f.extension();
    let (first_gone, second_gone) = (Cancel::new(), Cancel::new());
    let first = f.sign_until(&ext, b"tag v2", &first_gone);
    f.listed(1);
    let second = f.sign_until(&ext, b"tag v2", &second_gone);
    std::thread::sleep(Duration::from_millis(50));
    // The first caller goes; the second still waits on the same request.
    first_gone.cancel();
    std::thread::sleep(Duration::from_millis(50));
    let p = f.shown();
    assert!(f.approve(&p).unwrap().approved);
    f.verify_sig(b"tag v2", &second.join().unwrap().unwrap());
    assert!(matches!(first.join().unwrap(), Err(RunError::Canceled)));
    assert_eq!(f.created.0.load(Ordering::SeqCst), 1);

    // A repeat whose caller goes stops waiting at once; the first call's request stays until
    // its own caller goes too.
    let (a_gone, b_gone) = (Cancel::new(), Cancel::new());
    let a = f.sign_until(&ext, b"tag v3", &a_gone);
    f.listed(1);
    let b = f.sign_until(&ext, b"tag v3", &b_gone);
    std::thread::sleep(Duration::from_millis(50));
    b_gone.cancel();
    assert!(matches!(b.join().unwrap(), Err(RunError::Canceled)));
    assert_eq!(f.listed(1).len(), 1, "still waiting for the first caller");
    a_gone.cancel();
    assert!(matches!(a.join().unwrap(), Err(RunError::Canceled)));
    f.withdrawn();
}

#[test]
fn a_request_going_stale_on_screen_is_refused_before_the_card() {
    let mut f = fixture();
    let ext = f.extension_with(f.store.clone());
    let call = f.sign(&ext, b"m");
    let p = f.shown();
    // The extension stalls: its liveness time goes stale (the manual clock doesn't move, so
    // its thread doesn't set it again).
    let sessions = f.card.sessions;
    f.waiters()
        .mark(p.req_id(), f.now() - STALE_AFTER_SECS - 1)
        .unwrap();
    let e = f.approve(&p).unwrap_err();
    assert!(matches!(e, ApproverError::Abandoned), "{e}");
    assert_eq!(f.card.sessions, sessions, "the card was never used");
    assert!(f
        .store
        .read(&ItemName::new(p.req_id(), ItemKind::Response).to_string())
        .unwrap()
        .is_none());
    f.clock.advance(TIMEOUT);
    let _ = call.join();
}

#[test]
fn a_request_dying_after_the_pin_is_refused_before_the_operation() {
    let mut f = fixture();
    let ext = f.extension();
    let call = f.sign(&ext, b"m");
    let p = f.shown();
    let before = general_authenticates(&f.card);
    let asks = AtomicUsize::new(0);
    // Alive for the first ask (before the session), gone at the second (after VERIFY).
    let now = f.now();
    let r = f.engine.approve_while(&p, &mut f.card, PIN, now, &|| {
        asks.fetch_add(1, Ordering::SeqCst) == 0
    });
    assert!(matches!(r, Err(ApproverError::Abandoned)));
    assert_eq!(asks.load(Ordering::SeqCst), 2);
    assert_eq!(general_authenticates(&f.card), before, "no card operation");
    f.clock.advance(TIMEOUT);
    let _ = call.join();
}

#[test]
fn planted_requests_and_responses_are_refused() {
    let f = fixture();
    // A request in the paired client's name, signed by another key, with a fresh liveness time.
    let stranger = LocalClient::new(
        f.store.clone(),
        f.waiters(),
        Arc::new(SoftwareKey::generate_dual()),
        f.clock.clone(),
        Arc::new(Quiet),
        None,
        {
            let mut c = LocalConfig::new(CLIENT, TIMEOUT);
            c.poll = Duration::from_millis(5);
            c
        },
    );
    let stranger = Arc::new(stranger);
    let call = f.sign(&stranger, b"m");
    let w = f.listed(1).remove(0);
    let Checked::Rejected(r) = f.engine.check_request(&w.request, f.now()).unwrap() else {
        panic!("a stranger's request was shown")
    };
    local::reject(&f.engine, &*f.store, &r, f.now()).unwrap();
    let got = call.join().unwrap();
    assert!(
        matches!(
            got,
            Err(RunError::Refused(Outcome::Denied(Some(Reason::Policy))))
        ) && r.why.contains("RequestSignatureInvalid"),
        "{got:?} ({}: {})",
        r.reason().as_str(),
        r.why
    );

    // A response planted for the extension's request: rejected as tampering, not opened.
    let ext = f.extension();
    let call = f.sign(&ext, b"m");
    let w = f.listed(1).remove(0);
    f.store
        .create(
            &ItemName::new(w.req_id, ItemKind::Response).to_string(),
            b"\xa0",
        )
        .unwrap();
    assert!(matches!(call.join().unwrap(), Err(RunError::Rejected(_))));

    // One answer per request: a second one, from another app instance, is refused.
    let id = [9u8; 16];
    local::answer(&*f.store, id, b"first").unwrap();
    assert!(matches!(
        local::answer(&*f.store, id, b"second"),
        Err(ApproverError::Invalid(_))
    ));
    assert_eq!(
        f.store
            .read(&ItemName::new(id, ItemKind::Response).to_string())
            .unwrap(),
        Some(b"first".to_vec())
    );
}

/// Two extension processes asking for the same operation each make their own request: no
/// shared name to race for.
#[test]
fn two_processes_make_separate_requests() {
    let mut f = fixture();
    let (a, b) = (f.extension(), f.extension());
    let (ca, cb) = (f.sign(&a, b"same"), f.sign(&b, b"same"));
    let listed = f.listed(2);
    assert_ne!(listed[0].req_id, listed[1].req_id);
    for _ in 0..2 {
        let p = f.shown();
        f.approve(&p).unwrap();
    }
    f.verify_sig(b"same", &ca.join().unwrap().unwrap());
    f.verify_sig(b"same", &cb.join().unwrap().unwrap());
}

/// A store that refuses to create fails the call at once, with no request left behind.
#[test]
fn a_store_failure_is_an_error_not_exists() {
    struct Refusing(MemoryBackend);
    impl Backend for Refusing {
        fn create(&self, _: &str, _: &[u8]) -> Result<bool, StoreError> {
            Err(StoreError("errSecInteractionNotAllowed".into()))
        }
        fn read(&self, n: &str) -> Result<Option<Vec<u8>>, StoreError> {
            self.0.read(n)
        }
        fn write(&self, n: &str, v: &[u8]) -> Result<(), StoreError> {
            self.0.write(n, v)
        }
        fn delete(&self, n: &str) -> Result<bool, StoreError> {
            self.0.delete(n)
        }
        fn list(&self) -> Result<Vec<String>, StoreError> {
            self.0.list()
        }
    }
    let f = fixture();
    let store = Arc::new(Refusing(MemoryBackend::new()));
    let ext = f.extension_with(store.clone());
    let started = Instant::now();
    assert!(matches!(
        f.sign(&ext, b"m").join().unwrap(),
        Err(RunError::Device)
    ));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "fails immediately"
    );
    assert!(store.list().unwrap().is_empty());
    assert_eq!(f.created.0.load(Ordering::SeqCst), 0);
}

/// Approvals and denials are queued for the relay's log, as the bytes handled; rejections and
/// abandoned requests aren't.
#[test]
fn answers_are_queued_for_the_relays_log() {
    use relay_approver::audit_queue::{AuditSink, Posted};
    use std::cell::RefCell;
    struct Sink(RefCell<Vec<(Vec<u8>, Vec<u8>)>>);
    impl AuditSink for Sink {
        fn post_local_audit(&self, request: &[u8], response: &[u8]) -> Posted {
            self.0
                .borrow_mut()
                .push((request.to_vec(), response.to_vec()));
            Posted::Logged
        }
    }
    let mut f = fixture();
    let ext = f.extension();
    let call = f.sign(&ext, b"approved");
    let w = f.listed(1)[0].clone();
    let p = f.shown();
    let a = f.approve(&p).unwrap();
    call.join().unwrap().unwrap();
    let call = f.sign(&ext, b"denied");
    let p = f.shown();
    local::deny(&f.engine, &*f.store, &f.audit, &p, f.now()).unwrap();
    let _ = call.join();
    // An abandoned one: nothing queued.
    let call = f.sign(&ext, b"abandoned");
    let p = f.shown();
    f.waiters()
        .mark(p.req_id(), f.now() - STALE_AFTER_SECS - 1)
        .unwrap();
    assert!(matches!(f.approve(&p), Err(ApproverError::Abandoned)));
    f.clock.advance(TIMEOUT);
    let _ = call.join();
    assert_eq!(f.audit.len().unwrap(), 2);
    let sink = Sink(RefCell::new(Vec::new()));
    let r = f.audit.flush(&sink, f.now()).unwrap();
    assert_eq!((r.logged, r.remaining), (2, 0));
    let posted = sink.0.into_inner();
    assert!(posted.contains(&(w.request.clone(), a.response.clone())));
    assert!(f.audit.is_empty().unwrap());
}
