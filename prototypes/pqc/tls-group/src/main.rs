//! `pqc-tls-group server <cert.pem> <key.pem> <port>` serves one TLS 1.3 connection per accept
//! with only SecP384r1MLKEM1024 and echoes a line.
//! `pqc-tls-group client <ca.pem> <host> <port>` connects with only SecP384r1MLKEM1024.
//! Both print the negotiated group.

mod group;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use rustls::crypto::aws_lc_rs;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![group::SECP384R1MLKEM1024],
        ..aws_lc_rs::default_provider()
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("server") => server(&args[2], &args[3], &args[4]),
        Some("client") => client(&args[2], &args[3], &args[4]),
        _ => {
            eprintln!("usage: server <cert> <key> <port> | client <ca> <host> <port>");
            std::process::exit(2);
        }
    }
}

fn server(cert: &str, key: &str, port: &str) {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .unwrap()
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_file(key).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind(format!("127.0.0.1:{port}")).unwrap();
    println!("listening on {port}");
    for stream in listener.incoming() {
        let mut sock = stream.unwrap();
        let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        let mut line = String::new();
        let result = BufReader::new(&mut tls).read_line(&mut line);
        match result {
            Ok(_) => {
                let group = tls.conn.negotiated_key_exchange_group().map(|g| g.name());
                println!(
                    "server: handshake ok, group {group:?}, got {:?}",
                    line.trim()
                );
                let _ = tls.write_all(format!("echo {line}").as_bytes());
                let _ = tls.flush();
            }
            Err(e) => println!("server: handshake failed: {e}"),
        }
    }
}

fn client(ca: &str, host: &str, port: &str) {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(ca).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let mut sock = TcpStream::connect(format!("{host}:{port}")).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    match tls.write_all(b"hello from rustls\n") {
        Ok(()) => {}
        Err(e) => {
            println!("client: handshake failed: {e}");
            std::process::exit(1);
        }
    }
    let _ = tls.flush();
    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf);
    let group = tls.conn.negotiated_key_exchange_group().map(|g| g.name());
    println!(
        "client: group {group:?}, got {:?}",
        String::from_utf8_lossy(&buf).trim()
    );
}
