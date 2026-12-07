//! The relay's listener offers and accepts only SecP384r1MLKEM1024 over TLS 1.3
//! (wire-format §8). A client that offers anything else, classical or post-quantum, fails the
//! handshake; the relay link's own client config succeeds and negotiates 0x11ED.

use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::ServerName;
use rustls::{AlertDescription, ClientConfig, ClientConnection, Error, NamedGroup};

fn temp_dir() -> PathBuf {
    let mut b = [0u8; 8];
    relay_core::signing::random_bytes(&mut b);
    let d = std::env::temp_dir().join(format!("relay-tls-{}", hex::encode(b)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Start a relay on a local port; returns its port and the CA PEM.
fn start(rt: &tokio::runtime::Runtime) -> (u16, Vec<u8>) {
    let dir = temp_dir();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    relay_test_approver::fixtures::generate(
        &dir,
        dir.to_str().unwrap(),
        &format!("https://localhost:{port}"),
        &["127.0.0.0/8".into()],
        relay_test_approver::relay::now(),
    )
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
    // Wait for the listener to accept.
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    (port, ca)
}

/// A client config trusting `ca` with the given key-exchange groups and TLS versions.
fn client(
    ca: &[u8],
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> ClientConfig {
    let provider = CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(relay_core::tls::roots_from_pem(ca).unwrap())
        .with_no_client_auth()
}

/// Run the handshake; Ok(negotiated group) or the client's error.
fn handshake(port: u16, config: ClientConfig) -> Result<NamedGroup, Error> {
    let name = ServerName::try_from("localhost").unwrap();
    let mut conn = ClientConnection::new(Arc::new(config), name).unwrap();
    let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            return Err(match e.into_inner() {
                Some(inner) => match inner.downcast::<Error>() {
                    Ok(tls) => *tls,
                    Err(other) => Error::General(other.to_string()),
                },
                None => Error::General("I/O error".into()),
            });
        }
    }
    Ok(conn.negotiated_key_exchange_group().unwrap().name())
}

fn refused(r: Result<NamedGroup, Error>, what: &str) {
    match r {
        Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
        | Err(Error::AlertReceived(AlertDescription::ProtocolVersion)) => {}
        other => panic!("{what}: expected a handshake failure, got {other:?}"),
    }
}

#[test]
fn only_secp384r1mlkem1024_is_accepted() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (port, ca) = start(&rt);
    let tls13 = &[&rustls::version::TLS13];

    // The relay link's own client config.
    let ours = relay_core::tls::client_config(relay_core::tls::roots_from_pem(&ca).unwrap());
    assert_eq!(
        handshake(port, ours.unwrap()).unwrap(),
        NamedGroup::Unknown(relay_core::tls::CODEPOINT)
    );

    // The aws-lc-rs defaults: X25519MLKEM768 first, then classical groups.
    let defaults = aws_lc_rs::default_provider().kx_groups;
    refused(
        handshake(port, client(&ca, defaults, tls13)),
        "aws-lc defaults",
    );
    // Classical only, including the hybrid's own classical half.
    refused(
        handshake(
            port,
            client(&ca, vec![kx_group::SECP384R1, kx_group::X25519], tls13),
        ),
        "classical only",
    );
    // Pure ML-KEM-1024 and X25519MLKEM768: post-quantum, but not the relay's group.
    refused(
        handshake(port, client(&ca, vec![kx_group::MLKEM1024], tls13)),
        "pure ML-KEM-1024",
    );
    refused(
        handshake(port, client(&ca, vec![kx_group::X25519MLKEM768], tls13)),
        "X25519MLKEM768",
    );
    // TLS 1.2 only.
    refused(
        handshake(
            port,
            client(
                &ca,
                aws_lc_rs::default_provider().kx_groups,
                &[&rustls::version::TLS12],
            ),
        ),
        "TLS 1.2",
    );
}
