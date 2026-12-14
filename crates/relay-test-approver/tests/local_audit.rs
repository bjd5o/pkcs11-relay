//! `POST /v1/audit/local` against a real relay (wire-format §10; keychain plan, step 6): pairs
//! an approver answered on the local route, made by `relay-approver`'s engine on the software
//! card, posted with the device's relay-auth key, and read back from the relay's audit log.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use relay_approver::audit_queue::{AuditQueue, AuditSink, Posted};
use relay_approver::relay::RelayClient;
use relay_approver::{Checked, Engine, EngineConfig, RateLimit};
use relay_core::manifest::{ManifestDraft, PgpSecretKey};
use relay_core::request::{RequestContext, SignedRequest, UnsignedRequest};
use relay_core::seal::ReplyKey;
use relay_core::signing::{DeviceSigner, SoftwareKey};
use relay_core::{Manifest, ManifestKey, ManifestSigner, Mechanism, Op};
use relay_softcard::SoftCard;
use relay_test_approver::fixtures::CLIENT_ID;
use relay_test_approver::relay::now;

const PIN: &[u8] = b"123456";

fn temp_dir() -> PathBuf {
    let mut b = [0u8; 8];
    relay_core::signing::random_bytes(&mut b);
    let d = std::env::temp_dir().join(format!("relay-local-audit-{}", hex::encode(b)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// One enrolled approver: its engine, card and relay clients (auth and admin keys).
struct Phone {
    engine: Engine,
    card: SoftCard,
    rc: RelayClient,
    admin: RelayClient,
}

struct Env {
    dir: PathBuf,
    url: String,
    ca: Vec<u8>,
    manifest: Manifest,
    client: SoftwareKey,
    rt: tokio::runtime::Runtime,
}

impl Env {
    fn start() -> Env {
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
        let ca = std::fs::read(dir.join("relay-ca.pem")).unwrap();
        let signer =
            ManifestSigner::from_bytes(&std::fs::read(dir.join("signer.asc")).unwrap()).unwrap();
        let policy = relay_core::hw_attestation::PolicyConfig {
            roots_file: Some(dir.join("attestation-root.pem")),
        }
        .policy()
        .unwrap();
        let probe =
            RelayClient::new(&url, Some(&ca), Arc::new(SoftwareKey::generate_dual())).unwrap();
        let start = Instant::now();
        let manifest = loop {
            match probe.fetch_manifest(
                &format!("{url}/v1/manifest"),
                &signer,
                &policy,
                None,
                now(),
                60,
            ) {
                Ok((m, _)) => break m,
                Err(_) if start.elapsed() < Duration::from_secs(10) => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                Err(e) => panic!("manifest: {e}"),
            }
        };
        let client =
            SoftwareKey::from_pkcs8_pem(&std::fs::read_to_string(dir.join("client.pem")).unwrap())
                .unwrap();
        Env {
            dir,
            url,
            ca,
            manifest,
            client,
            rt,
        }
    }

    fn key(&self, label: &str) -> ManifestKey {
        self.manifest
            .keys
            .iter()
            .find(|k| k.label == label)
            .unwrap()
            .clone()
    }

    /// Enroll a device on card `a`, with its own device, auth and admin keys.
    fn phone(&self, id: &str) -> Phone {
        let device: Arc<dyn DeviceSigner> = Arc::new(SoftwareKey::generate_dual());
        let auth: Arc<dyn DeviceSigner> = Arc::new(SoftwareKey::generate_dual());
        let admin: Arc<dyn DeviceSigner> = Arc::new(SoftwareKey::generate_dual());
        let mut card = SoftCard::load_dir(&self.dir.join("softcard-a"), PIN).unwrap();
        let engine = Engine::new(
            EngineConfig {
                device_id: id.into(),
                attestation_window_secs: 86_400,
                skew_secs: 60,
                renew_attestation: false,
                rate_limit: Some(RateLimit::default()),
                pin_latch_at: relay_approver::PIN_LATCH_LAST_TRY,
            },
            self.manifest.clone(),
            device,
        );
        engine.discover(&mut card).unwrap();
        engine
            .attest(&mut card, PIN, now(), now() + 86_400)
            .unwrap();
        let link =
            relay_test_approver::fixtures::setup_link(&self.dir, &self.url, id, now()).unwrap();
        let rc = RelayClient::new(&self.url, Some(&self.ca), auth.clone()).unwrap();
        let body = engine
            .registration_with_admin(
                serde_json::Value::Null,
                Some(&engine.bind_auth_key(&auth.public_key()).unwrap()),
                Some(&engine.bind_admin_key(&admin.public_key()).unwrap()),
                Some(&link),
            )
            .unwrap();
        rc.register(&body).unwrap();
        Phone {
            engine,
            card,
            rc,
            admin: RelayClient::new(&self.url, Some(&self.ca), admin).unwrap(),
        }
    }

    /// Pair the client for `labels` through `phone`.
    fn pair(&self, phone: &mut Phone, labels: &[&str]) {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let client = RelayClient::new(
            &self.url,
            Some(&self.ca),
            Arc::new(
                SoftwareKey::from_pkcs8_pem(
                    &std::fs::read_to_string(self.dir.join("client.pem")).unwrap(),
                )
                .unwrap(),
            ),
        )
        .unwrap();
        let body = serde_json::json!({"client_id": CLIENT_ID, "public_key": b64.encode(self.client.public_key().spki()), "host": "phone"});
        let r = client
            .call(
                "POST",
                "/v1/clients/pending",
                body.to_string().as_bytes(),
                "application/json",
            )
            .unwrap();
        assert!(r.ok(), "{}", String::from_utf8_lossy(&r.body));
        let items = phone
            .rc
            .pending(&phone.engine.config().device_id, 5)
            .unwrap();
        let view = phone.engine.pairing_view(&items.pairings[0]).unwrap();
        let fps: Vec<_> = labels.iter().map(|l| self.key(l).fingerprint).collect();
        let post = phone
            .engine
            .pairing_approval(&view, &fps, 3_600, &mut phone.card, PIN, now())
            .unwrap();
        phone.rc.approve_pairing(&post.path, &post.body).unwrap();
    }

    fn request(&self, label: &str, op: Op, mechanism: Mechanism, input: &[u8]) -> SignedRequest {
        let t = now();
        let u = UnsignedRequest::new(
            CLIENT_ID,
            &self.key(label),
            op,
            mechanism,
            input.to_vec(),
            RequestContext {
                host: "phone".into(),
                purpose: "Keychain on phone".into(),
                consumer: "keychain".into(),
            },
            ReplyKey::generate().public_bytes(),
            t,
            t + 90,
        )
        .unwrap();
        let sig = self.client.sign(&u.to_be_signed());
        u.with_signature(sig)
    }

    fn sign_request(&self, msg: &[u8]) -> SignedRequest {
        self.request("sign-ec", Op::Sign, Mechanism::EcdsaSha256, msg)
    }

    /// Re-sign the manifest with a change; the relay rereads it on its next call.
    fn resign(&self, change: impl FnOnce(&mut ManifestDraft)) {
        let mut d =
            ManifestDraft::from_json(&std::fs::read(self.dir.join("manifest.json")).unwrap())
                .unwrap();
        d.version += 1;
        d.issued_at = now() - 10;
        change(&mut d);
        let json = d.to_json().unwrap();
        let pgp =
            PgpSecretKey::from_bytes(&std::fs::read(self.dir.join("signer-secret.asc")).unwrap())
                .unwrap();
        std::fs::write(self.dir.join("manifest.json"), &json).unwrap();
        std::fs::write(
            self.dir.join("manifest.json.asc"),
            pgp.sign_detached(&json).unwrap(),
        )
        .unwrap();
    }

    fn audit(&self) -> Vec<relay_server::db::AuditEvent> {
        let dir = self.dir.join("relay");
        self.rt.block_on(async {
            let db = relay_server::db::open(&dir).await.unwrap();
            relay_server::db::audit_since(&db, 0).await.unwrap()
        })
    }
}

impl Phone {
    /// Answer `req` as the local route does: check it, then approve (or deny).
    fn answer(&mut self, req: &SignedRequest, approve: bool) -> Vec<u8> {
        let Checked::Show(p) = self.engine.check_request(req.bytes(), now()).unwrap() else {
            panic!("rejected")
        };
        if approve {
            let a = self.engine.approve(&p, &mut self.card, PIN, now()).unwrap();
            assert!(a.approved);
            a.response
        } else {
            self.engine.deny(&p, now()).unwrap()
        }
    }

    /// Post a pair; the status and the error kind, if any.
    fn post(&self, request: &[u8], response: &[u8]) -> (u16, String) {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let body =
            serde_json::json!({"request": b64.encode(request), "response": b64.encode(response)});
        let r = self
            .rc
            .call(
                "POST",
                "/v1/audit/local",
                body.to_string().as_bytes(),
                "application/json",
            )
            .unwrap();
        let kind = r.json()["error"].as_str().unwrap_or_default().to_string();
        (r.status, kind)
    }
}

fn row<'a>(
    log: &'a [relay_server::db::AuditEvent],
    req: &SignedRequest,
) -> Vec<&'a relay_server::db::AuditEvent> {
    let id = hex::encode(req.fields.req_id);
    log.iter()
        .filter(|e| e.req_id.as_deref() == Some(id.as_str()))
        .collect()
}

#[test]
fn local_pairs_are_checked_and_logged_once() {
    let env = Env::start();
    let mut phone = env.phone("phone");
    env.pair(&mut phone, &["sign-ec", "enc-p256"]);

    // A valid sign pair: logged in full, once.
    let req = env.sign_request(b"a commit");
    let resp = phone.answer(&req, true);
    assert_eq!(phone.post(req.bytes(), &resp), (204, String::new()));
    assert_eq!(
        phone.post(req.bytes(), &resp),
        (409, "DuplicateRequestId".into()),
        "replayed"
    );
    let log = env.audit();
    let rows = row(&log, &req);
    assert_eq!(rows.len(), 1);
    let e = rows[0];
    assert_eq!(e.event, "local_response");
    assert_eq!(e.device_id.as_deref(), Some("phone"));
    assert_eq!(e.status.as_deref(), Some("approved"));
    assert_eq!(e.request.as_deref(), Some(req.bytes()));
    assert_eq!(e.response.as_deref(), Some(resp.as_slice()));

    // A denial is logged too.
    let denied = env.sign_request(b"no");
    let resp_d = phone.answer(&denied, false);
    assert_eq!(phone.post(denied.bytes(), &resp_d).0, 204);
    assert_eq!(
        row(&env.audit(), &denied)[0].status.as_deref(),
        Some("denied")
    );

    // A key exchange: hashes only.
    let peer = SoftwareKey::generate_p256()
        .public_key()
        .ec_point()
        .unwrap();
    let ecdh =
        Mechanism::ecdh_from_pkcs11(relay_core::mechanism::ckm::CKD_NULL, vec![], 32).unwrap();
    let derive = env.request("enc-p256", Op::Derive, ecdh, &peer);
    let resp_x = phone.answer(&derive, true);
    assert_eq!(phone.post(derive.bytes(), &resp_x).0, 204);
    let log = env.audit();
    let e = row(&log, &derive)[0];
    assert_eq!((e.request.as_ref(), e.response.as_ref()), (None, None));
    let detail = e.detail.as_deref().unwrap();
    assert!(detail.contains(&format!("request_sha256={}", hex::encode(derive.hash()))));
    assert!(detail.contains("response_sha256="));

    // Mismatched: a response to another request.
    let other = env.sign_request(b"other");
    let resp_o = phone.answer(&other, true);
    assert_eq!(
        phone.post(req.bytes(), &resp_o),
        (400, "LocalAuditInvalid".into())
    );
    // Unsigned: the client's signature broken.
    let fresh = env.sign_request(b"fresh");
    let resp_f = phone.answer(&fresh, true);
    let mut forged = fresh.bytes().to_vec();
    let n = forged.len();
    forged[n - 2] ^= 1;
    assert_eq!(
        phone.post(&forged, &resp_f),
        (400, "LocalAuditInvalid".into())
    );
    assert!(row(&env.audit(), &fresh).is_empty());

    // Foreign device: another registered device posts this phone's pair.
    let tablet = env.phone("tablet");
    assert_eq!(
        tablet.post(fresh.bytes(), &resp_f),
        (400, "LocalAuditInvalid".into())
    );
    assert_eq!(phone.post(fresh.bytes(), &resp_f).0, 204);

    // A request the relay carried itself can't be logged again as local.
    let relayed = env.sign_request(b"relayed");
    let client = RelayClient::new(
        &env.url,
        Some(&env.ca),
        Arc::new(
            SoftwareKey::from_pkcs8_pem(
                &std::fs::read_to_string(env.dir.join("client.pem")).unwrap(),
            )
            .unwrap(),
        ),
    )
    .unwrap();
    let r = client
        .call("POST", "/v1/requests", relayed.bytes(), "application/cbor")
        .unwrap();
    assert_eq!(r.status, 202);
    let resp_r = phone.answer(&relayed, true);
    assert_eq!(
        phone.post(relayed.bytes(), &resp_r),
        (409, "DuplicateRequestId".into())
    );
    // Nor can a request logged locally be relayed afterwards.
    let r = client
        .call("POST", "/v1/requests", req.bytes(), "application/cbor")
        .unwrap();
    assert_eq!(r.status, 409);

    // A large message: the pair fits the route's larger body limit.
    let big = env.sign_request(&vec![b'x'; 32_768]);
    let resp_b = phone.answer(&big, true);
    assert_eq!(phone.post(big.bytes(), &resp_b).0, 204);

    // The app's queue posts through the same call.
    let dir = env.dir.join("queue");
    let q = AuditQueue::open(&dir).unwrap();
    let queued = env.sign_request(b"queued");
    let resp_q = phone.answer(&queued, true);
    q.push(queued.bytes(), &resp_q, now()).unwrap();
    q.push(req.bytes(), &resp, now()).unwrap(); // already logged: a 409, taken as done
    let r = q.flush(&phone.rc, now()).unwrap();
    assert_eq!((r.logged, r.remaining), (2, 0), "{r:?}");
    assert_eq!(
        phone.rc.post_local_audit(queued.bytes(), &resp_q),
        Posted::Duplicate
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn revoked_clients_and_devices_are_refused() {
    let env = Env::start();
    let mut phone = env.phone("phone");
    env.pair(&mut phone, &["sign-ec"]);
    let req = env.sign_request(b"before");
    let resp = phone.answer(&req, true);
    let later = env.sign_request(b"later");
    let resp_l = phone.answer(&later, true);

    // The client revoked by an attest key (the relay deletes it and keeps the revocation).
    let post = phone
        .engine
        .revoke_client(CLIENT_ID, &mut phone.card, PIN, now())
        .unwrap();
    phone
        .admin
        .post_json(&post.path, &post.body, "posting the revocation")
        .unwrap();
    assert_eq!(
        phone.post(req.bytes(), &resp),
        (403, "ClientRevoked".into())
    );
    assert!(row(&env.audit(), &req).is_empty());

    // The relay keeps the removed client for good, even once its revocation is pruned.
    let dir = env.dir.join("relay");
    let former = env.rt.block_on(async {
        let db = relay_server::db::open(&dir).await.unwrap();
        relay_server::db::prune_revocations(&db, i64::MAX as u64)
            .await
            .unwrap();
        assert!(relay_server::db::live_revocations(&db, now())
            .await
            .unwrap()
            .is_empty());
        relay_server::db::former_clients_by_id(&db, CLIENT_ID)
            .await
            .unwrap()
    });
    assert_eq!(former.len(), 1);
    assert_eq!(former[0].removed_by, "grant_revocation");
    assert_eq!(
        former[0].client.public_key,
        env.client.public_key().spki().to_vec()
    );
    assert_eq!(
        phone.post(req.bytes(), &resp),
        (403, "ClientRevoked".into()),
        "still refused as revoked, from the permanent record"
    );
    let client = RelayClient::new(
        &env.url,
        Some(&env.ca),
        Arc::new(
            SoftwareKey::from_pkcs8_pem(
                &std::fs::read_to_string(env.dir.join("client.pem")).unwrap(),
            )
            .unwrap(),
        ),
    )
    .unwrap();
    let r = client
        .call("GET", "/v1/keys", b"", "application/octet-stream")
        .unwrap();
    assert_eq!(
        (r.status, r.json()["error"].as_str()),
        (403, Some("ClientRevoked"))
    );

    // The device revoked in the manifest.
    let device_fp = phone.engine.device_key().fingerprint().clone();
    env.resign(|d| d.revoked_devices.push(device_fp));
    assert_eq!(
        phone.post(later.bytes(), &resp_l),
        (403, "DeviceRevoked".into())
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// Every way a client leaves the relay keeps its record: by hand, then (paired again) through
/// the manifest's `revoked_clients`.
#[test]
fn every_removal_keeps_the_client_on_record() {
    let env = Env::start();
    let mut phone = env.phone("phone");
    env.pair(&mut phone, &["sign-ec"]);
    let dir = env.dir.join("relay");
    let former = || {
        env.rt.block_on(async {
            let db = relay_server::db::open(&dir).await.unwrap();
            relay_server::db::former_clients_by_id(&db, CLIENT_ID)
                .await
                .unwrap()
        })
    };
    env.rt.block_on(async {
        let db = relay_server::db::open(&dir).await.unwrap();
        relay_server::admin::revoke_client(&db, CLIENT_ID)
            .await
            .unwrap();
    });
    assert_eq!(former().len(), 1);
    assert_eq!(former()[0].removed_by, "admin");
    assert_eq!(
        former()[0].client.approved_keys,
        vec![env.key("sign-ec").fingerprint.to_string()]
    );

    // Paired again (from another device, whose engine has no grant for it yet), then revoked
    // in the manifest: removed when it next calls.
    let mut tablet = env.phone("tablet");
    env.pair(&mut tablet, &["sign-ec"]);
    let fp = env.client.public_key().fingerprint().clone();
    env.resign(|d| d.revoked_clients.push(fp));
    let client = RelayClient::new(
        &env.url,
        Some(&env.ca),
        Arc::new(
            SoftwareKey::from_pkcs8_pem(
                &std::fs::read_to_string(env.dir.join("client.pem")).unwrap(),
            )
            .unwrap(),
        ),
    )
    .unwrap();
    let r = client
        .call("GET", "/v1/keys", b"", "application/octet-stream")
        .unwrap();
    assert_eq!(r.status, 403);
    let f = former();
    assert_eq!(f.len(), 2, "both removals, in order");
    assert_eq!(f[1].removed_by, "manifest_revocation");
    let _ = std::fs::remove_dir_all(&env.dir);
}
