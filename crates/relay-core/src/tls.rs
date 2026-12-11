//! TLS between clients, apps and the relay (wire-format §8): TLS 1.3 with the
//! SecP384r1MLKEM1024 key exchange (RFC 10024, codepoint 0x11ED) and nothing else.
//!
//! rustls has no SecP384r1MLKEM1024 group yet, so [`SECP384R1MLKEM1024`] composes rustls's own
//! aws-lc-rs P-384 ECDH and ML-KEM-1024 groups. aws-lc does every cryptographic operation and
//! rustls runs the key schedule. This module only lays out the bytes as the RFC specifies,
//! classical element first, and checks lengths:
//!
//! - client share: P-384 uncompressed point (97) ‖ ML-KEM-1024 encapsulation key (1568)
//! - server share: P-384 uncompressed point (97) ‖ ML-KEM-1024 ciphertext (1568)
//! - shared secret: ECDH secret (48) ‖ ML-KEM shared secret (32)
//!
//! Modelled on rustls's internal `Hybrid` (crypto/aws_lc_rs/pq/hybrid.rs), which isn't public.
//! Interop with OpenSSL 3.5 was checked by prototype 0(c) (`prototypes/pqc/tls-group`).
//!
//! [`provider`] is for the relay link only. Calls to third parties (APNs, ntfy, keyservers) use
//! [`outbound_provider`], the aws-lc-rs defaults, because those servers don't offer the group.

use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion, SupportedCipherSuite};

/// The SecP384r1MLKEM1024 codepoint (RFC 10024).
pub const CODEPOINT: u16 = 0x11ed;
const P384_SHARE_LEN: usize = 97;
const MLKEM1024_ENCAP_KEY_LEN: usize = 1568;
const MLKEM1024_CIPHERTEXT_LEN: usize = 1568;

/// The SecP384r1MLKEM1024 key-exchange group.
pub static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &SecP384r1MlKem1024;

/// The relay link's provider: aws-lc-rs with SecP384r1MLKEM1024 as the only key exchange and
/// TLS 1.3 cipher suites only. A peer that doesn't offer the group fails the handshake.
pub fn provider() -> Arc<CryptoProvider> {
    let base = aws_lc_rs::default_provider();
    Arc::new(CryptoProvider {
        kx_groups: vec![SECP384R1MLKEM1024],
        cipher_suites: base
            .cipher_suites
            .iter()
            .copied()
            .filter(|s| matches!(s, SupportedCipherSuite::Tls13(_)))
            .collect(),
        ..base
    })
}

/// The provider for calls to third parties: the aws-lc-rs defaults (X25519MLKEM768 first).
pub fn outbound_provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// Make [`outbound_provider`] the process default, for clients that read it (reqwest). The
/// relay link never relies on the default: its configs name [`provider`] explicitly.
pub fn install_outbound_default() {
    // Err means a default is already installed; keep it.
    let _ = aws_lc_rs::default_provider().install_default();
}

/// Trust anchors from a PEM bundle. An empty bundle is an error.
pub fn roots_from_pem(pem: &[u8]) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(pem) {
        roots
            .add(c.map_err(|e| format!("trust anchors: {e}"))?)
            .map_err(|e| format!("trust anchors: {e}"))?;
    }
    if roots.is_empty() {
        return Err("trust anchors: no certificates in the PEM".into());
    }
    Ok(roots)
}

/// A client config for the relay link that trusts only `roots`.
pub fn client_config(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig, String> {
    Ok(rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// The relay's server config from a PEM certificate chain and a PEM private key.
pub fn server_config(cert_pem: &[u8], key_pem: &[u8]) -> Result<rustls::ServerConfig, String> {
    let certs = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("TLS certificate: {e}"))?;
    if certs.is_empty() {
        return Err("TLS certificate: no certificates in the PEM".into());
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| format!("TLS key: {e}"))?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS certificate and key: {e}"))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

#[derive(Debug)]
struct SecP384r1MlKem1024;

fn invalid_share() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

/// Split a received share into (classical, post-quantum), checking its exact length.
fn split(share: &[u8], pq_len: usize) -> Result<(&[u8], &[u8]), Error> {
    if share.len() != P384_SHARE_LEN + pq_len {
        return Err(invalid_share());
    }
    Ok(share.split_at(P384_SHARE_LEN))
}

impl SupportedKxGroup for SecP384r1MlKem1024 {
    // Client side: a fresh P-384 key pair and a fresh ML-KEM-1024 key pair.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = kx_group::SECP384R1.start()?;
        let post_quantum = kx_group::MLKEM1024.start()?;
        let pub_key = [classical.pub_key(), post_quantum.pub_key()].concat();
        Ok(Box::new(Active {
            classical,
            post_quantum,
            pub_key,
        }))
    }

    // Server side: ECDH with the client's point, encapsulate to the client's ML-KEM key.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (cl_share, pq_share) = split(client_share, MLKEM1024_ENCAP_KEY_LEN)?;
        let cl = kx_group::SECP384R1.start_and_complete(cl_share)?;
        let pq = kx_group::MLKEM1024.start_and_complete(pq_share)?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: [cl.pub_key.as_slice(), pq.pub_key.as_slice()].concat(),
            secret: SharedSecret::from(
                [cl.secret.secret_bytes(), pq.secret.secret_bytes()].concat(),
            ),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::Unknown(CODEPOINT)
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    classical: Box<dyn ActiveKeyExchange>,
    post_quantum: Box<dyn ActiveKeyExchange>,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    // Client side: ECDH with the server's point, decapsulate the server's ciphertext.
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let (cl_share, pq_share) = split(peer_pub_key, MLKEM1024_CIPHERTEXT_LEN)?;
        let cl = self.classical.complete(cl_share)?;
        let pq = self.post_quantum.complete(pq_share)?;
        Ok(SharedSecret::from(
            [cl.secret_bytes(), pq.secret_bytes()].concat(),
        ))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::Unknown(CODEPOINT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_lengths() {
        let client = SECP384R1MLKEM1024.start().unwrap();
        assert_eq!(client.pub_key().len(), 97 + 1568);
        assert_eq!(client.pub_key()[0], 0x04, "uncompressed P-384 point first");
        let server = SECP384R1MLKEM1024
            .start_and_complete(client.pub_key())
            .unwrap();
        assert_eq!(server.pub_key.len(), 97 + 1568);
        let secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(secret.secret_bytes().len(), 48 + 32);
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn rejects_wrong_lengths() {
        let client = SECP384R1MLKEM1024.start().unwrap();
        let share = client.pub_key().to_vec();
        for bad in [
            &share[..share.len() - 1],
            &[share.as_slice(), &[0]].concat()[..],
        ] {
            assert!(SECP384R1MLKEM1024.start_and_complete(bad).is_err());
        }
        let server = SECP384R1MLKEM1024.start_and_complete(&share).unwrap();
        let short = &server.pub_key[..server.pub_key.len() - 1];
        assert!(client.complete(short).is_err());
    }

    #[test]
    fn rejects_swapped_order() {
        // A share laid out post-quantum first (X25519MLKEM768 style) must fail.
        let client = SECP384R1MLKEM1024.start().unwrap();
        let (cl, pq) = client.pub_key().split_at(97);
        let swapped = [pq, cl].concat();
        assert!(SECP384R1MLKEM1024.start_and_complete(&swapped).is_err());
    }

    #[test]
    fn provider_offers_only_the_hybrid_and_tls13() {
        let p = provider();
        let groups: Vec<_> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, [NamedGroup::Unknown(CODEPOINT)]);
        assert!(!p.cipher_suites.is_empty());
        assert!(p
            .cipher_suites
            .iter()
            .all(|s| matches!(s, SupportedCipherSuite::Tls13(_))));
        assert!(!SECP384R1MLKEM1024.usable_for_version(ProtocolVersion::TLSv1_2));
    }

    #[test]
    fn empty_trust_anchors_are_refused() {
        assert!(roots_from_pem(b"").is_err());
        assert!(server_config(b"", b"").is_err());
    }
}
