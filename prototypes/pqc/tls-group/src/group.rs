//! SecP384r1MLKEM1024 (RFC 10024, codepoint 0x11ED) as a rustls key-exchange group.
//!
//! Every cryptographic operation is rustls's own aws-lc-rs P-384 ECDH and ML-KEM-1024 groups.
//! This module only lays out the bytes as the RFC specifies, classical element first:
//!
//! - client share: P-384 uncompressed point (97) || ML-KEM-1024 encapsulation key (1568)
//! - server share: P-384 uncompressed point (97) || ML-KEM-1024 ciphertext (1568)
//! - shared secret: ECDH secret (48) || ML-KEM shared secret (32)
//!
//! Modelled on rustls's internal `Hybrid` (crypto/aws_lc_rs/pq/hybrid.rs), which isn't public.

use rustls::crypto::aws_lc_rs::kx_group::{MLKEM1024, SECP384R1};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

pub const CODEPOINT: u16 = 0x11ed;
const P384_SHARE_LEN: usize = 97;
const MLKEM1024_ENCAP_KEY_LEN: usize = 1568;
const MLKEM1024_CIPHERTEXT_LEN: usize = 1568;

pub static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &SecP384r1MlKem1024;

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
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = SECP384R1.start()?;
        let post_quantum = MLKEM1024.start()?;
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
        let cl = SECP384R1.start_and_complete(cl_share)?;
        let pq = MLKEM1024.start_and_complete(pq_share)?;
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
}
