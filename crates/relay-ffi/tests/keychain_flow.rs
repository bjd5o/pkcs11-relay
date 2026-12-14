//! The keychain extension through the UniFFI surface, driven as the Swift app and extension
//! drive it, against a real relay: the app publishes and pairs the extension's client key; the
//! extension signs, is denied, and exchanges a key on the local route (the shared items in
//! memory, the software card behind the app); a second device's extension signs on the relay
//! route; the queued local answers reach the relay's log; and revoking the client empties the
//! token.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use p256::ecdsa::signature::Verifier;
use p256::elliptic_curve::sec1::ToSec1Point;
use relay_core::piv::CardTransport;
use relay_core::signing::SoftwareKey;
use relay_core::store::{Backend, Liveness, MemoryBackend, MemoryLiveness};
use relay_ffi::{
    setup_from_link, Approver, ApproverConfig, CardChannel, DeviceKey, KeychainAlg, KeychainCancel,
    KeychainError, KeychainEvents, KeychainExtension, KeychainLog, LivenessState, PlatformError,
    RelayError, SavedState, SetupOverrides, SharedItems,
};
use relay_softcard::SoftCard;
use relay_test_approver::relay::now;

const PIN: &[u8] = b"123456";

struct EnclaveKey(SoftwareKey);
impl DeviceKey for EnclaveKey {
    fn classical_public_key(&self) -> Vec<u8> {
        self.0.public_key().dual_parts().unwrap().0
    }
    fn mldsa87_public_key(&self) -> Vec<u8> {
        self.0.public_key().dual_parts().unwrap().1
    }
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, PlatformError> {
        Ok(self.0.sign(&message).into_bytes())
    }
}

struct Nfc(Mutex<SoftCard>);
impl CardChannel for Nfc {
    fn begin_session(&self) -> Result<(), PlatformError> {
        Ok(())
    }
    fn transmit(&self, apdu: Vec<u8>) -> Result<Vec<u8>, PlatformError> {
        self.0
            .lock()
            .unwrap()
            .transmit(&apdu)
            .map_err(|e| PlatformError::Failed {
                message: e.to_string(),
            })
    }
    fn end_session(&self) {
        self.0.lock().unwrap().reset();
    }
    fn resets_on_end(&self) -> bool {
        true
    }
}

/// The shared keychain items, as Swift's `SecItem` calls give them.
#[derive(Default)]
struct Items(MemoryBackend);
fn plat(e: relay_core::store::StoreError) -> PlatformError {
    PlatformError::Failed { message: e.0 }
}
impl SharedItems for Items {
    fn create(&self, name: String, value: Vec<u8>) -> Result<bool, PlatformError> {
        self.0.create(&name, &value).map_err(plat)
    }
    fn read(&self, name: String) -> Result<Option<Vec<u8>>, PlatformError> {
        self.0.read(&name).map_err(plat)
    }
    fn write(&self, name: String, value: Vec<u8>) -> Result<(), PlatformError> {
        self.0.write(&name, &value).map_err(plat)
    }
    fn delete(&self, name: String) -> Result<bool, PlatformError> {
        self.0.delete(&name).map_err(plat)
    }
    fn list(&self) -> Result<Vec<String>, PlatformError> {
        self.0.list().map_err(plat)
    }
}

/// Darwin notification state, shared by the app and the extension of one device.
#[derive(Default)]
struct Notify(MemoryLiveness);
impl LivenessState for Notify {
    fn set(&self, name: String, value: u64) -> Result<(), PlatformError> {
        self.0.set(&name, value).map_err(plat)
    }
    fn get(&self, name: String) -> Option<u64> {
        self.0.get(&name)
    }
    fn release(&self, name: String) {
        self.0.release(&name)
    }
}

#[derive(Default)]
struct Posted(AtomicUsize);
impl KeychainEvents for Posted {
    fn request_created(&self, _: String, _: String) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// The extension's log; checked for results that must never appear.
#[derive(Default)]
struct Lines(Mutex<Vec<String>>);
impl KeychainLog for Lines {
    fn log(&self, level: String, message: String) {
        self.0.lock().unwrap().push(format!("{level}: {message}"));
    }
}

/// One device: its app's shared items and its extension's client key.
struct Device {
    settings: Arc<Items>,
    store: Arc<Items>,
    notify: Arc<Notify>,
    client_key: Arc<EnclaveKey>,
    audit_dir: PathBuf,
    posted: Arc<Posted>,
    log: Arc<Lines>,
}

impl Device {
    fn new(dir: &std::path::Path, name: &str) -> Self {
        Device {
            settings: Arc::default(),
            store: Arc::default(),
            notify: Arc::default(),
            client_key: Arc::new(EnclaveKey(SoftwareKey::generate_dual())),
            audit_dir: dir.join(format!("audit-{name}")),
            posted: Arc::default(),
            log: Arc::default(),
        }
    }

    fn attach(&self, app: &Approver, host: &str) {
        app.attach_keychain(
            self.settings.clone(),
            self.store.clone(),
            self.notify.clone(),
            self.audit_dir.to_str().unwrap().into(),
            self.client_key.clone(),
            host.into(),
            format!("Keychain on {host}"),
        )
        .unwrap();
    }

    fn extension(&self) -> Arc<KeychainExtension> {
        KeychainExtension::new(
            self.settings.clone(),
            self.store.clone(),
            self.notify.clone(),
            self.client_key.clone(),
            Some(self.posted.clone()),
            self.log.clone(),
        )
        .unwrap()
    }
}

fn temp_dir() -> PathBuf {
    let mut b = [0u8; 8];
    relay_core::signing::random_bytes(&mut b);
    let d = std::env::temp_dir().join(format!("relay-ffi-keychain-{}", hex::encode(b)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn retry<T>(what: &str, mut f: impl FnMut() -> Result<T, RelayError>) -> T {
    let start = Instant::now();
    loop {
        match f() {
            Ok(v) => return v,
            Err(_) if start.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(e) => panic!("{what}: {e}"),
        }
    }
}

/// Poll `f` until it gives something, for up to 10 s.
fn wait_for<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

type Run = std::thread::JoinHandle<Result<Vec<u8>, KeychainError>>;

fn run(ext: &Arc<KeychainExtension>, object_id: &str, alg: KeychainAlg, data: &[u8]) -> Run {
    let (ext, id, data) = (ext.clone(), object_id.to_string(), data.to_vec());
    std::thread::spawn(move || ext.run(id, alg, data, KeychainCancel::new()))
}

#[test]
fn the_keychain_extension_end_to_end() {
    let dir = temp_dir();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    relay_test_approver::fixtures::generate(
        &dir,
        dir.to_str().unwrap(),
        &url,
        &["127.0.0.0/8".into()],
        now(),
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let cfg = relay_server::config::Config {
        data_dir: dir.join("relay"),
        manifest_file: Some(dir.join("manifest.json")),
        manifest_signer: Some(dir.join("signer.asc")),
        tls_ca: Some(dir.join("relay-ca.pem")),
        signer_check: relay_server::config::SignerCheckConfig {
            keyserver: String::new(),
            ..Default::default()
        },
        hardware_attestation: relay_core::hw_attestation::PolicyConfig {
            roots_file: Some(dir.join("attestation-root.pem")),
        },
        ..Default::default()
    };
    let st = rt.block_on(relay_server::build_state(cfg)).unwrap();
    let (cert, key) = (dir.join("relay-cert.pem"), dir.join("relay-key.pem"));
    rt.spawn(async move { relay_server::serve_tls(listener, st, &cert, &key).await });

    let roots = std::fs::read_to_string(dir.join("attestation-root.pem")).unwrap();
    let link =
        relay_test_approver::fixtures::setup_link(&dir, &url, "brian-iphone", now()).unwrap();
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let preview = retry("setup", || {
        setup_from_link(
            link.clone(),
            SetupOverrides {
                keyserver_url: Some(closed.clone()),
                attestation_roots_pem: Some(roots.clone()),
            },
        )
    });
    let config = ApproverConfig {
        relay_url: preview.relay_url.clone(),
        relay_ca_pem: preview.relay_ca_pem.clone(),
        manifest_url: preview.manifest_url.clone(),
        manifest_signer: preview.manifest_signer.clone(),
        device_id: preview.device_id.clone(),
        attestation_window_secs: 86_400,
        skew_secs: 60,
        attestation_roots_pem: Some(roots),
        setup_link: Some(preview.link.clone()),
    };
    let new_app = |config: ApproverConfig| {
        let k = || Arc::new(EnclaveKey(SoftwareKey::generate_dual())) as Arc<dyn DeviceKey>;
        let (d, a, adm) = (k(), k(), k());
        retry("approver", || {
            Approver::new(
                config.clone(),
                d.clone(),
                a.clone(),
                Some(adm.clone()),
                SavedState::default(),
            )
        })
    };

    // The phone: enrolled with card a, so its own YubiKey operates card a's keys.
    let phone = new_app(config.clone());
    let nfc = Arc::new(Nfc(Mutex::new(
        SoftCard::load_dir(&dir.join("softcard-a"), PIN).unwrap(),
    )));
    phone.enroll(nfc.clone(), PIN.to_vec()).unwrap();
    // Every manifest key's fingerprint by label, attest keys included.
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    let fp = |label: &str| -> String {
        manifest["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["label"] == label)
            .unwrap_or_else(|| panic!("{label}"))["fingerprint"]
            .as_str()
            .unwrap()
            .into()
    };

    // Turning the keychain on publishes for the extension.
    let me = Device::new(&dir, "phone");
    assert!(phone.keychain_keys().is_empty(), "off: no token keys");
    me.attach(&phone, "brian-iphone");
    let keys = phone.keychain_keys();
    let labels: Vec<&str> = keys.iter().map(|k| k.label.as_str()).collect();
    for want in [
        "sign-ec",
        "sign-rsa",
        "auth-ec",
        "enc-p256",
        "enc-p384",
        "openbao-unseal",
    ] {
        assert!(labels.contains(&want), "{want} missing from {labels:?}");
    }
    for never in ["attest", "enc-x25519", "sign-ed25519", "auth-ed25519"] {
        assert!(!labels.contains(&never), "{never} must not be in the token");
    }
    let sign_ec = keys.iter().find(|k| k.label == "sign-ec").unwrap();
    assert_eq!(
        (sign_ec.key_type.as_str(), sign_ec.key_size_bits),
        ("ec", 256)
    );
    assert_eq!(sign_ec.public_key.len(), 65);
    assert_eq!(
        sign_ec.algorithms,
        [KeychainAlg::EcdsaSignatureMessageX962Sha256]
    );
    let rsa = keys.iter().find(|k| k.label == "sign-rsa").unwrap();
    assert_eq!(rsa.key_type, "rsa");
    assert!(rsa.public_key.starts_with(&[0x30]), "PKCS#1 DER");

    // Pairing the extension. First a key the relay slipped in under this device's keychain
    // client id: shown as not this app's, and refused.
    let b64 = base64::engine::general_purpose::STANDARD;
    let impostor = Arc::new(SoftwareKey::generate_dual());
    let impostor_relay = relay_approver::relay::RelayClient::new(
        &url,
        Some(&std::fs::read(dir.join("relay-ca.pem")).unwrap()),
        impostor.clone(),
    )
    .unwrap();
    impostor_relay
        .post_json(
            "/v1/clients/pending",
            &serde_json::json!({
                "client_id": "brian-iphone-keychain",
                "public_key": b64.encode(impostor.public_key().spki()),
                "host": "brian-iphone",
            }),
            "impostor",
        )
        .unwrap();
    let inbox = phone.poll(2).unwrap();
    assert_eq!(inbox.pairings.len(), 1);
    assert_eq!(inbox.pairings[0].own_keychain, Some(false));
    let refused = phone
        .approve_pairing(
            "brian-iphone-keychain".into(),
            vec![fp("sign-ec")],
            3_600,
            nfc.clone(),
            PIN.to_vec(),
        )
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("isn't the one this app created"),
        "{refused}"
    );
    // Then the app's own registration: recognised by its key, kept over the impostor's.
    let own = phone.pair_keychain().unwrap();
    assert_eq!(own.client_id, "brian-iphone-keychain");
    let inbox = phone.poll(2).unwrap();
    let p = inbox
        .pairings
        .iter()
        .find(|p| p.client_id == own.client_id)
        .unwrap();
    assert_eq!(
        (p.own_keychain, p.fingerprint.as_str()),
        (Some(true), own.fingerprint.as_str())
    );
    phone
        .approve_pairing(
            own.client_id.clone(),
            vec![fp("sign-ec"), fp("enc-p256"), fp("auth-rsa")],
            3_600,
            nfc.clone(),
            PIN.to_vec(),
        )
        .unwrap();

    // The extension sees the same keys the app configured, from the manifest it verified.
    let ext = me.extension();
    let mut ext_ids: Vec<String> = ext.keys().into_iter().map(|k| k.object_id).collect();
    let mut app_ids: Vec<String> = keys.iter().map(|k| k.object_id.clone()).collect();
    ext_ids.sort();
    app_ids.sort();
    assert_eq!(ext_ids, app_ids);
    assert!(ext.supports(fp("sign-ec"), KeychainAlg::EcdsaSignatureMessageX962Sha256));
    assert!(!ext.supports(fp("sign-ec"), KeychainAlg::EcdsaSignatureDigestX962));
    assert!(!ext.supports(fp("attest"), KeychainAlg::EcdsaSignatureDigestX962));

    // The extension keeps its own rollback floor: a newer manifest published to the shared
    // items (here without sign-rsa) is taken; an older one put back, or a forged one, isn't.
    let v1 = (
        me.settings.0.read("manifest").unwrap().unwrap(),
        me.settings.0.read("manifest.asc").unwrap().unwrap(),
    );
    let mut d = relay_core::manifest::ManifestDraft::from_json(&v1.0).unwrap();
    d.version += 1;
    d.issued_at = now() - 10;
    d.keys.retain(|k| k.label != "sign-rsa");
    let v2 = d.to_json().unwrap();
    let pgp = relay_core::manifest::PgpSecretKey::from_bytes(
        &std::fs::read(dir.join("signer-secret.asc")).unwrap(),
    )
    .unwrap();
    let put = |m: &[u8], sig: &[u8]| {
        me.settings.0.write("manifest", m).unwrap();
        me.settings.0.write("manifest.asc", sig).unwrap();
    };
    let has_rsa = || ext.keys().iter().any(|k| k.label == "sign-rsa");
    put(&v2, pgp.sign_detached(&v2).unwrap().as_bytes());
    assert!(!has_rsa(), "the newer manifest is used");
    put(&v1.0, &v1.1);
    assert!(!has_rsa(), "rolled back: the extension keeps the newer one");
    let mut forged = v1.0.clone();
    forged.extend_from_slice(b" ");
    put(&forged, &v1.1);
    assert!(!has_rsa() && !ext.keys().is_empty());
    assert!(me
        .log
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("published manifest rejected")));
    // The app publishes its own (v1) again; the extension still holds v2 as its floor.
    phone.publish_keychain().unwrap();
    assert!(!has_rsa());

    // Refused before any request exists.
    assert!(matches!(
        ext.run(
            fp("attest"),
            KeychainAlg::EcdsaSignatureDigestX962,
            vec![0; 32],
            KeychainCancel::new()
        ),
        Err(KeychainError::Unsupported)
    ));
    assert!(matches!(
        ext.run(
            fp("sign-ec"),
            KeychainAlg::EcdsaSignatureDigestX962,
            vec![0; 32],
            KeychainCancel::new()
        ),
        Err(KeychainError::Unsupported)
    ));
    assert!(matches!(
        ext.run(
            fp("auth-rsa"),
            KeychainAlg::RsaSignatureDigestPkcs1v15Sha256,
            vec![0; 20],
            KeychainCancel::new()
        ),
        Err(KeychainError::BadInput)
    ));
    assert_eq!(me.posted.0.load(Ordering::SeqCst), 0);

    // Local route, approved: the app lists it from the store, the card signs, and the
    // extension gets an X9.62 DER signature that verifies.
    let msg = b"keychain local sign".to_vec();
    let call = run(
        &ext,
        &fp("sign-ec"),
        KeychainAlg::EcdsaSignatureMessageX962Sha256,
        &msg,
    );
    let req = wait_for("the local request", || {
        phone.poll_keychain().unwrap().requests.into_iter().next()
    });
    assert!(req.local);
    assert_eq!(
        (
            req.key_label.as_str(),
            req.claimed_consumer.as_str(),
            req.claimed_host.as_str()
        ),
        ("sign-ec", "keychain", "brian-iphone")
    );
    assert_eq!(req.claimed_purpose, "Keychain on brian-iphone");
    assert!(
        req.notice.is_none(),
        "this device paired the client, which accepts it"
    );
    assert_eq!(
        me.posted.0.load(Ordering::SeqCst),
        1,
        "one notification per request"
    );
    let out = phone
        .approve(req.request_id.clone(), nfc.clone(), PIN.to_vec())
        .unwrap();
    assert!(out.approved);
    let der = call.join().unwrap().unwrap();
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sign_ec.public_key).unwrap();
    vk.verify(&msg, &p256::ecdsa::Signature::from_der(&der).unwrap())
        .unwrap();
    assert!(phone.poll_keychain().unwrap().requests.is_empty());

    // Local route, denied: the caller sees a cancellation.
    let call = run(
        &ext,
        &fp("sign-ec"),
        KeychainAlg::EcdsaSignatureMessageX962Sha256,
        b"no",
    );
    let req = wait_for("the request to deny", || {
        phone.poll_keychain().unwrap().requests.into_iter().next()
    });
    phone.deny(req.request_id).unwrap();
    assert!(matches!(call.join().unwrap(), Err(KeychainError::Canceled)));

    // Local route, a key exchange: the shared secret matches the peer's side.
    let enc = keys.iter().find(|k| k.label == "enc-p256").unwrap();
    let peer = p256::SecretKey::from_slice(&[0x42; 32]).unwrap();
    let peer_point = peer.public_key().to_sec1_point(false);
    let call = run(
        &ext,
        &enc.object_id,
        KeychainAlg::EcdhKeyExchangeStandard,
        peer_point.as_bytes(),
    );
    let req = wait_for("the key exchange", || {
        phone.poll_keychain().unwrap().requests.into_iter().next()
    });
    assert_eq!(req.operation, "derive");
    phone
        .approve(req.request_id, nfc.clone(), PIN.to_vec())
        .unwrap();
    let secret = call.join().unwrap().unwrap();
    let card_pub = p256::PublicKey::from_sec1_bytes(&enc.public_key).unwrap();
    let want = p256::ecdh::diffie_hellman(peer.to_nonzero_scalar(), card_pub.as_affine());
    assert_eq!(secret, want.raw_secret_bytes().to_vec());

    // A key the client isn't granted: answered at once with the signed denial.
    let call = run(
        &ext,
        &fp("auth-ec"),
        KeychainAlg::EcdsaSignatureDigestX962,
        &[7; 32],
    );
    let rejected = wait_for("the rejection", || {
        phone.poll_keychain().unwrap().rejections.into_iter().next()
    });
    assert_eq!(rejected.reason, "key_not_granted");
    assert!(matches!(call.join().unwrap(), Err(KeychainError::Canceled)));

    // Nothing the extension logged carries a result.
    let lines = me.log.0.lock().unwrap().join("\n");
    assert!(!lines.contains(&hex::encode(&der)) && !lines.contains(&hex::encode(&secret)));

    // The answered pairs reach the relay's log: the signature in full, the key exchange as
    // hashes only. The rejection isn't posted (the app keeps it in its own history).
    let flushed = phone.flush_audit().unwrap();
    assert_eq!((flushed.logged, flushed.remaining), (3, 0), "{flushed:?}");
    let log = rt.block_on(async {
        let db = relay_server::db::open(&dir.join("relay")).await.unwrap();
        relay_server::db::audit_since(&db, 0).await.unwrap()
    });
    let local: Vec<_> = log.iter().filter(|e| e.event == "local_response").collect();
    assert_eq!(local.len(), 3);
    assert!(local
        .iter()
        .all(|e| e.client_id.as_deref() == Some("brian-iphone-keychain")));
    let derive = local
        .iter()
        .find(|e| e.op.as_deref() == Some("derive"))
        .unwrap();
    assert!(derive.request.is_none() && derive.response.is_none());
    assert!(derive
        .detail
        .as_deref()
        .unwrap()
        .contains("request_sha256="));
    assert!(
        !log.iter().any(
            |e| e.event == "request" && e.client_id.as_deref() == Some("brian-iphone-keychain")
        ),
        "local requests never went through the relay"
    );

    // An unanswered local request expires without ever reaching the relay. (The timeout is
    // shortened in the published config, as only a test would.)
    let mut cfg: serde_json::Value =
        serde_json::from_slice(&me.settings.0.read("config").unwrap().unwrap()).unwrap();
    assert_eq!(cfg["timeout_secs"], 90);
    cfg["timeout_secs"] = 2.into();
    me.settings
        .0
        .write("config", cfg.to_string().as_bytes())
        .unwrap();
    let short = me.extension();
    let started = Instant::now();
    assert!(matches!(
        short.run(
            fp("sign-ec"),
            KeychainAlg::EcdsaSignatureMessageX962Sha256,
            b"late".to_vec(),
            KeychainCancel::new()
        ),
        Err(KeychainError::Canceled)
    ));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(relay_core::store::records(&me.store.0).unwrap().is_empty());

    // The caller's token session ends while it waits: the request is withdrawn at once.
    let gone = KeychainCancel::new();
    let waiting = {
        let (ext, gone, key) = (short.clone(), gone.clone(), fp("sign-ec"));
        std::thread::spawn(move || {
            ext.run(
                key,
                KeychainAlg::EcdsaSignatureMessageX962Sha256,
                b"gone".to_vec(),
                gone,
            )
        })
    };
    let started = Instant::now();
    while relay_core::store::records(&me.store.0).unwrap().is_empty() {
        assert!(started.elapsed() < Duration::from_secs(10), "never asked");
        std::thread::sleep(Duration::from_millis(20));
    }
    gone.cancel();
    assert!(matches!(
        waiting.join().unwrap(),
        Err(KeychainError::Canceled)
    ));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "well before the request's expiry"
    );
    assert!(relay_core::store::records(&me.store.0).unwrap().is_empty());

    // The Mac: not enrolled, so its extension takes the relay route, and the phone approves.
    let mac_app = new_app(ApproverConfig {
        device_id: "brian-mac".into(),
        setup_link: None,
        ..config.clone()
    });
    let mac = Device::new(&dir, "mac");
    mac.attach(&mac_app, "brian-mac");
    let mac_pairing = mac_app.pair_keychain().unwrap();
    let inbox = phone.poll(2).unwrap();
    let p = inbox
        .pairings
        .iter()
        .find(|p| p.client_id == "brian-mac-keychain")
        .unwrap();
    assert_eq!(
        p.own_keychain, None,
        "another device's client: compare its code"
    );
    assert_eq!(p.fingerprint, mac_pairing.fingerprint);
    assert_eq!(
        p.code, mac_pairing.code,
        "the Mac shows the code the phone compares"
    );
    phone
        .approve_pairing(
            "brian-mac-keychain".into(),
            vec![fp("sign-ec")],
            3_600,
            nfc.clone(),
            PIN.to_vec(),
        )
        .unwrap();
    let mac_ext = mac.extension();
    let msg = b"keychain relay sign".to_vec();
    let call = run(
        &mac_ext,
        &fp("sign-ec"),
        KeychainAlg::EcdsaSignatureMessageX962Sha256,
        &msg,
    );
    let req = wait_for("the relayed request", || {
        phone.poll(2).unwrap().requests.into_iter().next()
    });
    assert!(!req.local);
    assert_eq!(
        (req.client_id.as_str(), req.claimed_consumer.as_str()),
        ("brian-mac-keychain", "keychain")
    );
    phone
        .approve(req.request_id, nfc.clone(), PIN.to_vec())
        .unwrap();
    let der = call.join().unwrap().unwrap();
    vk.verify(&msg, &p256::ecdsa::Signature::from_der(&der).unwrap())
        .unwrap();
    assert_eq!(
        mac.posted.0.load(Ordering::SeqCst),
        0,
        "no local request on the relay route"
    );
    assert!(relay_core::store::records(&mac.store.0).unwrap().is_empty());

    // Revoking the phone's keychain client empties its token, and its requests are refused.
    phone
        .revoke_client("brian-iphone-keychain".into(), nfc.clone(), PIN.to_vec())
        .unwrap();
    assert!(phone.keychain_keys().is_empty());
    let call = run(
        &ext,
        &fp("sign-ec"),
        KeychainAlg::EcdsaSignatureMessageX962Sha256,
        b"x",
    );
    let rejected = wait_for("the revoked client's request", || {
        phone.poll_keychain().unwrap().rejections.into_iter().next()
    });
    assert_eq!(rejected.reason, "client_revoked");
    assert!(matches!(call.join().unwrap(), Err(KeychainError::Canceled)));

    // Turning it off removes what was published; the extension can't start.
    phone.detach_keychain().unwrap();
    assert!(me.settings.0.list().unwrap().is_empty());
    assert!(matches!(
        KeychainExtension::new(
            me.settings.clone(),
            me.store.clone(),
            me.notify.clone(),
            me.client_key.clone(),
            None,
            me.log.clone(),
        ),
        Err(KeychainError::NotAvailable { .. })
    ));
    assert!(phone.keychain_keys().is_empty());
}
