//! Software signing keys: the provider's client identity key and the test approver's device
//! key. Hardware-backed signers (Secure Enclave, Keystore, TPM, PIV) live behind platform code;
//! they sign the same `to_be_signed()` bytes and hand back a [`Signature`].

use rand_core::UnwrapErr;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::keys::{PublicKey, Signature};

/// Fill `buf` from the OS CSPRNG.
pub fn random_bytes(buf: &mut [u8]) {
    getrandom::fill(buf).expect("OS random number generator failed");
}

pub(crate) fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

/// A software Ed25519, P-256 or dual (P-256 + ML-DSA-87) signing key. Private material is
/// zeroized on drop by the underlying crates.
pub enum SoftwareKey {
    Ed25519(ed25519_dalek::SigningKey),
    P256(p256::ecdsa::SigningKey),
    Dual(Box<DualSigningKey>),
}

/// The two halves of a software dual key (wire-format §2).
pub struct DualSigningKey {
    p256: p256::ecdsa::SigningKey,
    mldsa87: ml_dsa::SigningKey<ml_dsa::MlDsa87>,
}

impl SoftwareKey {
    pub fn generate_ed25519() -> Self {
        SoftwareKey::Ed25519(ed25519_dalek::SigningKey::generate(&mut rng()))
    }

    pub fn generate_p256() -> Self {
        SoftwareKey::P256(
            <p256::ecdsa::SigningKey as p256::elliptic_curve::Generate>::generate_from_rng(
                &mut rng(),
            ),
        )
    }

    /// A dual key: a P-256 key and an ML-DSA-87 key from a fresh 32-byte seed.
    pub fn generate_dual() -> Self {
        let p256 = <p256::ecdsa::SigningKey as p256::elliptic_curve::Generate>::generate_from_rng(
            &mut rng(),
        );
        let mut seed = Zeroizing::new(ml_dsa::Seed::default());
        random_bytes(seed.as_mut_slice());
        let mldsa87 = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&seed);
        SoftwareKey::Dual(Box::new(DualSigningKey { p256, mldsa87 }))
    }

    /// Load a PKCS#8 PEM private key (Ed25519 or P-256), or a dual key: a P-256 block followed
    /// by an ML-DSA-87 block (seed form, RFC 9881).
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self> {
        const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
        if pem.matches(BEGIN).count() == 2 {
            let second = pem[BEGIN.len()..]
                .find(BEGIN)
                .map(|i| i + BEGIN.len())
                .expect("two blocks");
            let p256 = <p256::ecdsa::SigningKey as p256::pkcs8::DecodePrivateKey>::from_pkcs8_pem(
                &pem[..second],
            )
            .map_err(|_| Error::InvalidKey("the first block of a dual key must be P-256".into()))?;
            let mldsa87 = <ml_dsa::SigningKey<ml_dsa::MlDsa87> as p256::pkcs8::DecodePrivateKey>::from_pkcs8_pem(
                &pem[second..],
            )
            .map_err(|_| {
                Error::InvalidKey("the second block of a dual key must be ML-DSA-87".into())
            })?;
            return Ok(SoftwareKey::Dual(Box::new(DualSigningKey {
                p256,
                mldsa87,
            })));
        }
        if let Ok(k) =
            <ed25519_dalek::SigningKey as ed25519_dalek::pkcs8::DecodePrivateKey>::from_pkcs8_pem(
                pem,
            )
        {
            return Ok(SoftwareKey::Ed25519(k));
        }
        <p256::ecdsa::SigningKey as p256::pkcs8::DecodePrivateKey>::from_pkcs8_pem(pem)
            .map(SoftwareKey::P256)
            .map_err(|_| {
                Error::InvalidKey("not an Ed25519, P-256 or dual PKCS#8 private key".into())
            })
    }

    /// PKCS#8 PEM encoding of the private key; two blocks for a dual key.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>> {
        use p256::pkcs8::EncodePrivateKey;
        let le = p256::pkcs8::LineEnding::LF;
        let err = |e: p256::pkcs8::Error| Error::InvalidKey(e.to_string());
        let pem = match self {
            SoftwareKey::Ed25519(k) => ed25519_dalek::pkcs8::EncodePrivateKey::to_pkcs8_pem(k, le)
                .map_err(|e| Error::InvalidKey(e.to_string()))?,
            SoftwareKey::P256(k) => k.to_pkcs8_pem(le).map_err(err)?,
            SoftwareKey::Dual(d) => {
                let mut both = Zeroizing::new(d.p256.to_pkcs8_pem(le).map_err(err)?.to_string());
                both.push_str(&d.mldsa87.to_pkcs8_pem(le).map_err(err)?);
                return Ok(both);
            }
        };
        Ok(Zeroizing::new(pem.to_string()))
    }

    pub fn public_key(&self) -> PublicKey {
        let der = match self {
            SoftwareKey::Ed25519(k) => {
                ed25519_dalek::pkcs8::EncodePublicKey::to_public_key_der(&k.verifying_key())
            }
            SoftwareKey::P256(k) => {
                p256::pkcs8::EncodePublicKey::to_public_key_der(k.verifying_key())
            }
            SoftwareKey::Dual(d) => {
                let m: &ml_dsa::VerifyingKey<ml_dsa::MlDsa87> = d.mldsa87.as_ref();
                return PublicKey::dual_from_parts(
                    d.p256.verifying_key().to_sec1_point(false).as_bytes(),
                    &m.encode(),
                )
                .expect("own public key is canonical");
            }
        }
        .expect("encoding a valid public key cannot fail");
        PublicKey::from_spki(der.as_bytes()).expect("own public key is canonical")
    }

    /// Sign protocol bytes (wire-format §1.4). A dual key signs `msg` with both halves; the
    /// ML-DSA-87 half is hedged (randomized) with an empty context.
    pub fn sign(&self, msg: &[u8]) -> Signature {
        let p256_sign = |k: &p256::ecdsa::SigningKey| {
            use p256::ecdsa::signature::Signer;
            let sig: p256::ecdsa::Signature = k.sign(msg);
            sig.to_bytes().to_vec()
        };
        let bytes = match self {
            SoftwareKey::Ed25519(k) => {
                use ed25519_dalek::Signer;
                k.sign(msg).to_bytes().to_vec()
            }
            SoftwareKey::P256(k) => p256_sign(k),
            SoftwareKey::Dual(d) => {
                let mut out = p256_sign(&d.p256);
                let m = d
                    .mldsa87
                    .expanded_key()
                    .sign_randomized(msg, &[], &mut rng())
                    .expect("ML-DSA-87 signing with an empty context cannot fail");
                out.extend_from_slice(&m.encode());
                out
            }
        };
        Signature::from_bytes(bytes).expect("own signature has a protocol length")
    }
}

/// A key that signs for this approver device: the Secure Enclave, Android Keystore or a TPM in
/// the apps, a [`SoftwareKey`] in tests. A dual key: P-256 `r || s` followed by a pure
/// ML-DSA-87 signature, both over the message (wire-format §1.4). Platform code only signs
/// bytes the core hands it.
pub trait DeviceSigner: Send + Sync {
    fn public_key(&self) -> PublicKey;
    /// Sign `msg`; an error when the platform refuses (no biometric, key invalidated).
    fn sign_message(&self, msg: &[u8]) -> std::result::Result<Signature, String>;
}

impl DeviceSigner for SoftwareKey {
    fn public_key(&self) -> PublicKey {
        SoftwareKey::public_key(self)
    }
    fn sign_message(&self, msg: &[u8]) -> std::result::Result<Signature, String> {
        Ok(self.sign(msg))
    }
}

/// Sign with a device signer and check the signature against its public key before anything
/// uses it, so a platform binding that signs the wrong bytes fails here instead of at a client.
pub fn sign_checked(signer: &dyn DeviceSigner, msg: &[u8]) -> Result<Signature> {
    let sig = signer.sign_message(msg).map_err(Error::Crypto)?;
    signer
        .public_key()
        .verify_message(msg, sig.as_bytes())
        .map_err(|_| {
            Error::Crypto("device signer returned a signature that does not verify".into())
        })?;
    Ok(sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_pem_round_trip() {
        for key in [
            SoftwareKey::generate_ed25519(),
            SoftwareKey::generate_p256(),
            SoftwareKey::generate_dual(),
        ] {
            let sig = key.sign(b"hello");
            key.public_key()
                .verify_message(b"hello", sig.as_bytes())
                .unwrap();
            assert!(key
                .public_key()
                .verify_message(b"hellO", sig.as_bytes())
                .is_err());
            let again = SoftwareKey::from_pkcs8_pem(&key.to_pkcs8_pem().unwrap()).unwrap();
            assert_eq!(again.public_key(), key.public_key());
        }
    }
}
